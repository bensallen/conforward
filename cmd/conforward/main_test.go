package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/client"
	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/frontend"
	hist "github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sshauth"
	"github.com/bensallen/conforward/pkg/sshconfig"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newSigner(t testing.TB) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type console struct {
	r *ring.Ring

	mu     sync.Mutex
	in     bytes.Buffer
	breaks int
}

func (c *console) Ring() *ring.Ring { return c.r }
func (c *console) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in.Write(p)
}
func (c *console) Break(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.breaks++
	return nil
}
func (c *console) Status() collector.Status {
	return collector.Status{State: collector.StateUp, Connects: 1, LastError: "bmc\x1b[31m red"}
}
func (c *console) Reconnect() {}
func (c *console) input() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in.String()
}

type backend struct {
	name     string
	consoles map[string]*console
	owners   map[string]string
	history  frontend.History
}

func (b *backend) Expand(expr string) ([]string, error) {
	s, err := nodeset.Parse(expr)
	if err != nil {
		return nil, err
	}
	return s.Nodes(), nil
}
func (b *backend) Names() []string {
	var out []string
	for n := range b.consoles {
		out = append(out, n)
	}
	return nodeset.New(out...).Nodes()
}
func (b *backend) Locate(n string) frontend.Location {
	if c, ok := b.consoles[n]; ok {
		return frontend.Location{Console: c}
	}
	return frontend.Location{Owner: b.owners[n]}
}
func (b *backend) Rekey(n string) error {
	if n == "node0102" {
		return errors.New("no learned key")
	}
	return nil
}
func (b *backend) Info() frontend.Info {
	return frontend.Info{Instance: b.name, Version: "test", Fingerprint: "SHA256:x"}
}

// history serves each node's text as one record an hour ago.
type history struct{}

func (history) Scan(ctx context.Context, q hist.Query, fn func(hist.Record) error) (hist.Stats, error) {
	for _, n := range q.Nodes {
		if err := fn(hist.Record{Node: n, Epoch: 1, Time: time.Now().Add(-time.Hour), Data: []byte("boot " + n + "\npanic " + n + "\n")}); err != nil {
			return hist.Stats{}, err
		}
	}
	return hist.Stats{}, nil
}

func (history) Last(context.Context, []hist.Want, int64) (map[string][]hist.Record, hist.Stats, error) {
	return nil, hist.Stats{}, nil
}

// cluster is two frontends. Instance i collects node[i*100+1 .. i*100+3].
type cluster struct {
	t      *testing.T
	addrs  []string
	insts  []*backend
	dir    string
	known  string // known_hosts file with both host keys
	userID string // identity file
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	c := &cluster{t: t, dir: t.TempDir()}
	// Write the user's key as an OpenSSH private key file.
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(k, "")
	c.userID = filepath.Join(c.dir, "id")
	os.WriteFile(c.userID, pem.EncodeToMemory(blk), 0o600)
	user, _ := ssh.NewSignerFromKey(k)
	userKey := string(user.PublicKey().Marshal())
	auth := func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) != userKey {
			return nil, errors.New("unknown key")
		}
		id := &sshauth.Identity{User: m.User(), Method: "key"}
		if m.User() == "root" {
			id.CertGroups = []string{"admins"}
		}
		return sshauth.Permissions(id), nil
	}
	policy := authz.New(authz.RW, []authz.Rule{
		{Groups: []string{"admins"}, Access: authz.RW},
		{Users: []string{"alice"}, Access: authz.RW},
		{Users: []string{"bob"}, Access: authz.RO},
	}, authz.Admin{Groups: []string{"admins"}})
	var lns []net.Listener
	for range 2 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
		c.addrs = append(c.addrs, ln.Addr().String())
	}
	var known strings.Builder
	for i := range 2 {
		b := &backend{name: c.addrs[i], consoles: map[string]*console{}, owners: map[string]string{}, history: history{}}
		for j := range 2 {
			for k := 1; k <= 3; k++ {
				name := nodeName(j*100 + k)
				if j == i {
					b.consoles[name] = &console{r: ring.New(64 << 10)}
				} else {
					b.owners[name] = c.addrs[j]
				}
			}
		}
		hk := newSigner(t)
		known.WriteString(knownhosts.Line([]string{c.addrs[i]}, hk.PublicKey()) + "\n")
		srv, err := frontend.New(frontend.Config{
			HostKey: hk, Auth: auth, Backend: b, Policy: policy, RWExclusive: true,
			Groups: func(string) ([]string, error) { return nil, nil }, History: b.history, Logger: quiet,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ctx, lns[i]) }()
		t.Cleanup(func() {
			cancel()
			<-done
		})
		c.insts = append(c.insts, b)
	}
	// Instance 0 sends node0201 to an owner that does not listen.
	c.insts[0].owners["node0201"] = "127.81.13.1:9"
	c.known = filepath.Join(c.dir, "known_hosts")
	os.WriteFile(c.known, []byte(known.String()), 0o600)
	return c
}

func nodeName(i int) string {
	s := "0000" + string(rune('0'+i/1000%10)) + string(rune('0'+i/100%10)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10))
	return "node" + s[len(s)-4:]
}

func (c *cluster) console(node string) *console {
	for _, b := range c.insts {
		if k, ok := b.consoles[node]; ok {
			return k
		}
	}
	c.t.Fatalf("no console %s", node)
	return nil
}

func (c *cluster) write(node, s string) { c.console(node).r.Write(time.Now(), []byte(s)) }

// fakeTTY is a terminal with scripted answers.
type fakeTTY struct {
	lines   []string
	rawErr  error
	mu      sync.Mutex
	raw     int
	restore int
}

func (f *fakeTTY) Password(string) ([]byte, error) { return nil, sshconfig.ErrNoPrompt }
func (f *fakeTTY) Line(string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.lines) == 0 {
		return "", sshconfig.ErrNoPrompt
	}
	l := f.lines[0]
	f.lines = f.lines[1:]
	return l, nil
}
func (f *fakeTTY) MakeRaw() (func(), error) {
	if f.rawErr != nil {
		return nil, f.rawErr
	}
	f.mu.Lock()
	f.raw++
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.restore++
		f.mu.Unlock()
	}, nil
}
func (f *fakeTTY) Close() error { return nil }

// result is one CLI run.
type result struct {
	code           int
	stdout, stderr string
	// resolved is the host and options resolve got.
	host string
	opts sshconfig.Options
}

// run runs the CLI as user against instance 0. mod adjusts the resolved
// ssh settings.
func (c *cluster) run(t *testing.T, ctx context.Context, user string, stdin io.Reader, tty terminal, mod func(*sshconfig.Config), args ...string) result {
	t.Helper()
	var out, errb syncBuffer
	res := c.runIO(ctx, user, stdin, &out, &errb, tty, mod, args...)
	res.stdout, res.stderr = out.String(), errb.String()
	return res
}

// runIO is run with caller-supplied output writers.
func (c *cluster) runIO(ctx context.Context, user string, stdin io.Reader, stdout, stderr io.Writer, tty terminal, mod func(*sshconfig.Config), args ...string) result {
	var res result
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	a := &app{
		stdin: stdin, stdout: stdout, stderr: stderr, tty: tty,
		getenv: func(k string) string {
			if k == "CONFORWARD_SERVER" {
				return "fe1"
			}
			return ""
		},
		resolve: func(_ context.Context, host string, o sshconfig.Options) (*sshconfig.Config, error) {
			res.host, res.opts = host, o
			h, p, _ := net.SplitHostPort(c.addrs[0])
			sc := &sshconfig.Config{Host: host, HostName: h, User: user, Port: 22, IdentityFiles: []string{c.userID},
				StrictHostKeyChecking: "yes", UserKnownHostsFiles: []string{c.known}}
			if o.Port != 0 {
				sc.Port = o.Port
			} else {
				sc.Port = atoi(p)
			}
			if mod != nil {
				mod(sc)
			}
			return sc, nil
		},
	}
	res.code = a.run(ctx, args)
	return res
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestCommands(t *testing.T) {
	c := newCluster(t)
	c.write("node0001", "boot 1\nready 1\n")
	c.write("node0101", "boot 101\npartial 101")
	tests := []struct {
		name       string
		user       string
		args       []string
		code       int
		wantOut    []string
		wantNotOut []string
		wantErr    string
	}{
		{"version", "alice", []string{"--version"}, 0, []string{"conforward dev"}, nil, ""},
		{"help", "alice", []string{"--help"}, 0, nil, nil, "usage: conforward"},
		{"command help", "alice", []string{"tail", "--help"}, 0, nil, nil, "usage: conforward tail"},
		{"no command", "alice", nil, 2, nil, nil, "missing command"},
		{"unknown command", "alice", []string{"frob"}, 2, nil, nil, `unknown command "frob"`},
		{"bad global flag", "alice", []string{"--bogus"}, 2, nil, nil, "bogus"},
		{"bad command flag", "alice", []string{"tail", "--bogus", "n"}, 2, nil, nil, "tail: unknown flag"},
		{"tail missing", "alice", []string{"tail"}, 2, nil, nil, "tail: missing operand"},
		{"tail extra", "alice", []string{"tail", "a", "b"}, 2, nil, nil, "unexpected arguments"},
		{"tail negative", "alice", []string{"tail", "-n", "-1", "a"}, 2, nil, nil, "negative"},
		{"tail one", "alice", []string{"tail", "-n", "1", "node0001"}, 0, []string{"ready 1\n"}, []string{"node0001:", "boot"}, ""},
		{"tail many", "alice", []string{"tail", "node[0001,0101]"}, 0,
			[]string{"node0001: boot 1\n", "node0001: ready 1\n", "node0101: boot 101\n", "node0101: partial 101\n"}, nil, ""},
		{"tail json", "alice", []string{"--json", "tail", "node0001"}, 0, []string{`"node":"node0001"`, `"data":"Ym9vdCAxCnJlYWR5IDEK"`}, nil, ""},
		{"tail denied", "eve", []string{"tail", "node0001"}, 4, nil, nil, "[conforward] node0001: access denied\n"},
		{"tail denied quiet", "eve", []string{"tail", "node0001"}, 4, nil, nil, ""},
		{"grep", "alice", []string{"grep", "--since", "2h", "panic", "node[0001,0101]"}, 0,
			[]string{"node0001: panic node0001\n", "node0101: panic node0101\n"}, []string{"boot"}, ""},
		{"grep bad since", "alice", []string{"grep", "--since", "yesterday", "p", "n1"}, 2, nil, nil, "--since"},
		{"grep bad until", "alice", []string{"grep", "--until", "x", "p", "n1"}, 2, nil, nil, "--until"},
		{"grep operands", "alice", []string{"grep", "p"}, 2, nil, nil, "missing operand"},
		{"grep bad re", "alice", []string{"grep", "(", "node0001"}, 2, nil, nil, "missing closing"},
		{"grep no access", "eve", []string{"grep", "x", "node0001"}, 4, nil, nil, "access denied"},
		{"nodes", "alice", []string{"nodes", "node[0001,0101]"}, 0,
			[]string{"NODE", "node0001  up", "node0101  up", "bmc [31m red"}, []string{"\x1b"}, ""},
		{"nodes default", "alice", []string{"nodes"}, 0, []string{"node0003"}, []string{"node0101"}, ""},
		{"nodes json", "alice", []string{"--json", "nodes", "node0101"}, 0, []string{`"name":"node0101"`, `"state":"up"`}, nil, ""},
		{"nodes extra", "alice", []string{"nodes", "a", "b"}, 2, nil, nil, "unexpected"},
		{"status", "alice", []string{"status"}, 0, []string{"instance: " + c.addrs[0], "consoles: 3", "  up:     3", "host key: SHA256:x"}, nil, ""},
		{"status json", "alice", []string{"--json", "status"}, 0, []string{`"consoles":3`}, nil, ""},
		{"status extra", "alice", []string{"status", "x"}, 2, nil, nil, "unexpected"},
		{"who", "root", []string{"who", "node[0001,0101]"}, 0, []string{"NODE  USER  MODE"}, nil, ""},
		{"who json empty", "root", []string{"--json", "who"}, 0, nil, nil, ""},
		{"who denied", "alice", []string{"who"}, 4, nil, nil, "admin access required"},
		{"who extra", "root", []string{"who", "a", "b"}, 2, nil, nil, "unexpected"},
		{"reconnect", "root", []string{"reconnect", "node[0001,0101]"}, 0, []string{"node0001  ok", "node0101  ok"}, nil, ""},
		{"reconnect json", "root", []string{"--json", "reconnect", "node0001"}, 0, []string{`{"node":"node0001"}`}, nil, ""},
		{"reconnect missing", "root", []string{"reconnect"}, 2, nil, nil, "reconnect: missing operand"},
		{"rekey partial", "root", []string{"rekey", "node[0101-0102]"}, 1, []string{"node0101  ok", "node0102  error: no learned key"}, nil, "some nodes failed"},
		{"rekey denied", "alice", []string{"rekey", "node0001"}, 4, nil, nil, "admin access required"},
		{"kick", "root", []string{"kick", "--user", "bob", "node0001"}, 0, []string{"node0001  ok"}, nil, ""},
		{"kick missing", "root", []string{"kick"}, 2, nil, nil, "kick: missing operand"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := c.run(t, ctxT(t), tt.user, nil, nil, nil, tt.args...)
			if r.code != tt.code {
				t.Errorf("code %d, want %d; stderr %q", r.code, tt.code, r.stderr)
			}
			for _, w := range tt.wantOut {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("stdout %q lacks %q", r.stdout, w)
				}
			}
			for _, w := range tt.wantNotOut {
				if strings.Contains(r.stdout, w) {
					t.Errorf("stdout %q has %q", r.stdout, w)
				}
			}
			if !strings.Contains(r.stderr, tt.wantErr) {
				t.Errorf("stderr %q lacks %q", r.stderr, tt.wantErr)
			}
		})
	}
}

func TestTailFollow(t *testing.T) {
	c := newCluster(t)
	ctx, cancel := context.WithCancel(ctxT(t))
	var out syncBuffer
	done := make(chan int, 1)
	go func() {
		r := c.run(t, ctx, "alice", nil, nil, nil, "tail", "-f", "node[0002,0102]")
		out.Write([]byte(r.stdout))
		done <- r.code
	}()
	time.Sleep(200 * time.Millisecond)
	c.write("node0002", "a\n")
	c.write("node0102", "b")
	time.Sleep(200 * time.Millisecond)
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("code %d", code)
	}
	// The partial line is flushed at exit.
	if s := out.String(); !strings.Contains(s, "node0002: a\n") || !strings.Contains(s, "node0102: b\n") {
		t.Errorf("stdout %q", s)
	}
}

func TestDialErrors(t *testing.T) {
	c := newCluster(t)
	tests := []struct {
		name string
		args []string
		user string
		mod  func(*sshconfig.Config)
		code int
		want string
	}{
		{"no server", []string{"-s", "", "status"}, "alice", nil, 2, "no server"},
		{"bad server", []string{"-s", "a:b:c]", "status"}, "alice", nil, 2, "bad server"},
		{"bad port", []string{"-s", "fe:0", "status"}, "alice", nil, 2, "bad server"},
		{"unknown host key", []string{"status"}, "alice", func(sc *sshconfig.Config) {
			sc.UserKnownHostsFiles = []string{filepath.Join(c.dir, "none")}
		}, 1, "no ssh-ed25519 host key is known"},
		{"no keys", []string{"status"}, "alice", func(sc *sshconfig.Config) { sc.IdentityFiles = nil }, 1, "no SSH keys"},
		{"bad key", []string{"status"}, "alice", func(sc *sshconfig.Config) {
			os.WriteFile(filepath.Join(c.dir, "bad"), []byte("junk"), 0o600)
			sc.IdentityFiles = []string{filepath.Join(c.dir, "bad")}
		}, 1, "bad"},
		{"refused", []string{"status"}, "alice", func(sc *sshconfig.Config) {
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			sc.Port = ln.Addr().(*net.TCPAddr).Port
			ln.Close()
		}, 1, "refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := c.run(t, ctxT(t), tt.user, nil, nil, tt.mod, tt.args...)
			if r.code != tt.code || !strings.Contains(r.stderr, tt.want) {
				t.Errorf("code %d stderr %q, want %d %q", r.code, r.stderr, tt.code, tt.want)
			}
		})
	}
	// A resolve error.
	a := &app{stdout: io.Discard, stderr: io.Discard, getenv: func(string) string { return "fe" },
		resolve: func(context.Context, string, sshconfig.Options) (*sshconfig.Config, error) {
			return nil, errors.New("ssh -G failed")
		}}
	if code := a.run(ctxT(t), []string{"status"}); code != 1 {
		t.Errorf("code %d", code)
	}
}

func TestHostKeyAsk(t *testing.T) {
	c := newCluster(t)
	kh := filepath.Join(t.TempDir(), "kh")
	mod := func(sc *sshconfig.Config) {
		sc.StrictHostKeyChecking = "ask"
		sc.UserKnownHostsFiles = []string{kh}
	}
	tty := &fakeTTY{lines: []string{"yes"}}
	if r := c.run(t, ctxT(t), "alice", nil, tty, mod, "status"); r.code != 0 {
		t.Fatalf("code %d %q", r.code, r.stderr)
	}
	if b, _ := os.ReadFile(kh); !strings.Contains(string(b), "ssh-ed25519") {
		t.Fatalf("known_hosts %q", b)
	}
	// Redirect targets are checked, and asked about, too.
	tty = &fakeTTY{lines: []string{"yes"}}
	r := c.run(t, ctxT(t), "alice", nil, tty, mod, "nodes", "node0101")
	if r.code != 0 || !strings.Contains(r.stdout, "node0101  up") {
		t.Fatalf("code %d %q %q", r.code, r.stdout, r.stderr)
	}
}

func TestServerHost(t *testing.T) {
	tests := []struct {
		in   string
		host string
		port int
		err  bool
	}{
		{"fe1", "fe1", 0, false},
		{"fe1:2300", "fe1", 2300, false},
		{"[::1]:2300", "::1", 2300, false},
		{"::1", "::1", 0, false},
		{"fe1:", "", 0, true},
		{":22", "", 0, true},
		{"fe1:x", "", 0, true},
		{"[::1]", "", 0, true},
		{"", "", 0, true},
	}
	for _, tt := range tests {
		h, p, err := serverHost(tt.in)
		if (err != nil) != tt.err || h != tt.host || p != tt.port {
			t.Errorf("%q: %q %d %v", tt.in, h, p, err)
		}
	}
}

// TestSSHOptions checks the options passed to resolve, and the port
// default.
func TestSSHOptions(t *testing.T) {
	c := newCluster(t)
	r := c.run(t, ctxT(t), "alice", nil, nil, nil, "-s", "fe2", "-F", "/cfg", "-o", "A=1", "-o", "B=2", "-l", "u", "-i", "/k", "status")
	want := sshconfig.Options{ConfigFile: "/cfg", Options: []string{"A=1", "B=2"}, User: "u", Identities: []string{"/k"}}
	if r.host != "fe2" || r.opts.ConfigFile != want.ConfigFile || len(r.opts.Options) != 2 || r.opts.User != "u" || r.opts.Identities[0] != "/k" || r.opts.Port != 0 {
		t.Errorf("host %q opts %+v", r.host, r.opts)
	}
	// The port from -s reaches resolve.
	r = c.run(t, ctxT(t), "alice", nil, nil, func(sc *sshconfig.Config) { sc.Port = 1 }, "-s", "fe2:2400", "status")
	if r.opts.Port != 2400 {
		t.Errorf("port %d", r.opts.Port)
	}
}

// TestDefaultPort checks that port 22 from ssh -G becomes 2222 unless
// -s or -p set the port. Nothing listens on 127.81.13.1.
func TestDefaultPort(t *testing.T) {
	c := newCluster(t)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"status"}, "127.81.13.1:2222"},
		{[]string{"-p", "22", "status"}, "127.81.13.1:22"},
		{[]string{"-s", "fe:22", "status"}, "127.81.13.1:22"},
	}
	for _, tt := range tests {
		r := c.run(t, ctxT(t), "alice", nil, nil, func(sc *sshconfig.Config) {
			sc.HostName, sc.Port = "127.81.13.1", 22
		}, tt.args...)
		if r.code != 1 || !strings.Contains(r.stderr, tt.want+":") {
			t.Errorf("%q: code %d stderr %q", tt.args, r.code, r.stderr)
		}
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{usageError{errors.New("x")}, 2},
		{errors.Join(errors.New("a"), &client.ExitError{Status: 4}), 4},
		{&client.RedirectError{Node: "n", Owner: "o:1"}, 3},
		{errors.New("x"), 1},
	}
	for _, tt := range tests {
		if got := exitCode(tt.err); got != tt.want {
			t.Errorf("%v: %d", tt.err, got)
		}
	}
}

func TestOutputs(t *testing.T) {
	c := newCluster(t)
	c.write("node0001", "line\n")
	c.console("node0001").r.Event(time.Now(), ring.Event{Type: "disconnected", Reason: "eof\x1b[2J"})
	tests := []struct {
		name    string
		user    string
		args    []string
		code    int
		wantOut []string
		wantErr []string
	}{
		{"tail event", "alice", []string{"tail", "node0001"}, 0, []string{"line\n"}, []string{"[conforward] node0001: disconnected (eof [2J)\n"}},
		{"tail json event", "alice", []string{"--json", "tail", "node0001"}, 0, []string{`"type":"disconnected"`}, nil},
		{"tail json denied", "eve", []string{"--json", "tail", "node0001"}, 4, []string{`"type":"denied"`}, nil},
		{"nodes remote down", "alice", []string{"nodes", "node0201"}, 1, []string{"node0201  remote (127.81.13.1:9)"}, []string{"127.81.13.1:9"}},
		{"rekey remote down", "root", []string{"rekey", "node0201"}, 1, []string{"served by 127.81.13.1:9"}, nil},
		{"reconnect count", "root", []string{"kick", "node0002"}, 0, []string{"node0002  ok"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := c.run(t, ctxT(t), tt.user, nil, nil, nil, tt.args...)
			if r.code != tt.code {
				t.Errorf("code %d, want %d; stderr %q", r.code, tt.code, r.stderr)
			}
			for _, w := range tt.wantOut {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("stdout %q lacks %q", r.stdout, w)
				}
			}
			for _, w := range tt.wantErr {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("stderr %q lacks %q", r.stderr, w)
				}
			}
		})
	}
}

func TestPrintJSONError(t *testing.T) {
	a := &app{stdout: writerFunc(func([]byte) (int, error) { return 0, errors.New("closed") })}
	if err := printJSON(a, 1, 2); err == nil {
		t.Fatal("no error")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
