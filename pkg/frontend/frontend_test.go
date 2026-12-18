package frontend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sshauth"
	"github.com/bensallen/conforward/pkg/wire"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeConsole struct {
	r *ring.Ring

	mu         sync.Mutex
	in         bytes.Buffer
	breaks     int
	reconnects int
	writeErr   error
	breakErr   error
	refs       int
}

func newConsole() *fakeConsole { return &fakeConsole{r: ring.New(64 << 10)} }

func (f *fakeConsole) Ring() *ring.Ring {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refs++
	return f.r
}
func (f *fakeConsole) Release() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refs--
}
func (f *fakeConsole) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.in.Write(p)
}
func (f *fakeConsole) Break(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.breaks++
	return f.breakErr
}
func (f *fakeConsole) Status() collector.Status {
	return collector.Status{State: collector.StateUp, Connects: 1, BytesIn: uint64(f.r.Stats().Head)}
}
func (f *fakeConsole) Reconnect() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconnects++
}
func (f *fakeConsole) input() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.in.String()
}
func (f *fakeConsole) write(s string) { f.r.Write(time.Now(), []byte(s)) }

type fakeBackend struct {
	consoles map[string]*fakeConsole
	owners   map[string]string
	rekeyErr error

	mu     sync.Mutex
	rekeys []string
}

func (b *fakeBackend) Expand(expr string) ([]string, error) {
	s, err := nodeset.Parse(expr)
	if err != nil {
		return nil, err
	}
	return s.Nodes(), nil
}
func (b *fakeBackend) Names() []string {
	var out []string
	for n := range b.consoles {
		out = append(out, n)
	}
	return nodeset.New(out...).Nodes()
}
func (b *fakeBackend) Locate(n string) Location {
	if c, ok := b.consoles[n]; ok {
		return Location{Console: c}
	}
	return Location{Owner: b.owners[n]}
}
func (b *fakeBackend) Rekey(n string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rekeys = append(b.rekeys, n)
	return b.rekeyErr
}
func (b *fakeBackend) Info() Info {
	return Info{Instance: "cf1.example:2222", Fingerprint: "4a53abe3c0fd", Version: "test"}
}

func signer(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// users maps user names to their identity in tests; any key is accepted.
type users map[string]*sshauth.Identity

func (u users) auth(conn ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
	id, ok := u[conn.User()]
	if !ok {
		return nil, errors.New("no such user")
	}
	return sshauth.Permissions(id), nil
}

type harness struct {
	t       testing.TB
	srv     *Server
	backend *fakeBackend
	addr    string
	key     ssh.Signer
	cancel  context.CancelFunc
	done    chan error
}

func rules() []authz.Rule {
	return []authz.Rule{
		{Groups: []string{"admins"}, Access: authz.RW},
		{Nodes: nodeset.New("node0001", "node0002"), Users: []string{"alice"}, Access: authz.RW},
		{Users: []string{"alice", "bob"}, Access: authz.RO},
	}
}

func defaultPolicy() *authz.Policy {
	return authz.New(authz.RW, rules(), authz.Admin{Groups: []string{"admins"}})
}

func newHarness(t testing.TB, mod func(*Config)) *harness {
	t.Helper()
	return newTunedHarness(t, mod, nil)
}

func newTunedHarness(t testing.TB, mod func(*Config), tune func(*Server)) *harness {
	t.Helper()
	b := &fakeBackend{
		consoles: map[string]*fakeConsole{"node0001": newConsole(), "node0002": newConsole(), "node0003": newConsole()},
		owners:   map[string]string{"node0100": "cf2.example:2222", "node0101": "cf2.example:2222", "node0200": "cf3.example:2222"},
	}
	u := users{
		"alice": {User: "alice", Method: "key", PTY: true},
		"bob":   {User: "bob", Method: "key"},
		"root":  {User: "root", Method: "cert", CertGroups: []string{"admins"}, PTY: true},
		"eve":   {User: "eve", Method: "key"},
	}
	cfg := Config{
		HostKey: signer(t),
		Auth:    u.auth,
		Groups:  func(string) ([]string, error) { return nil, nil },
		Backend: b,
		Policy:  defaultPolicy(),
		Logger:  quiet,
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tune != nil {
		tune(srv)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{t: t, srv: srv, backend: b, addr: ln.Addr().String(), key: signer(t), cancel: cancel, done: make(chan error, 1)}
	go func() { h.done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-h.done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return")
		}
		// Serve returns before handlers finish; wait for releases.
		deadline := time.Now().Add(5 * time.Second)
		for n, c := range b.consoles {
			for {
				c.mu.Lock()
				refs := c.refs
				c.mu.Unlock()
				if refs == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Errorf("%s: %d ring references not released", n, refs)
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	})
	return h
}

func (h *harness) console(n string) *fakeConsole { return h.backend.consoles[n] }

func (h *harness) dial(user string) *ssh.Client {
	h.t.Helper()
	c, err := ssh.Dial("tcp", h.addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(h.key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c
}

// result is a finished exec session.
type result struct {
	stdout, stderr string
	status         int
}

// run runs an exec command to completion.
func (h *harness) run(user, cmd string) result {
	h.t.Helper()
	c := h.dial(user)
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Close()
	var out, errb bytes.Buffer
	s.Stdout, s.Stderr = &out, &errb
	err = s.Run(cmd)
	r := result{stdout: out.String(), stderr: errb.String()}
	var ee *ssh.ExitError
	switch {
	case errors.As(err, &ee):
		r.status = ee.ExitStatus()
	case err != nil:
		h.t.Fatalf("run %q: %v", cmd, err)
	}
	return r
}

// live is an exec or library channel being read concurrently.
type live struct {
	t      testing.TB
	stdin  io.WriteCloser
	close  func()
	req    func(name string, payload []byte) bool
	mu     sync.Mutex
	stdout bytes.Buffer
	stderr bytes.Buffer
	status chan int
}

func (l *live) out() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stdout.String()
}

func (l *live) errs() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stderr.String()
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (l *live) write(s string) {
	l.t.Helper()
	if _, err := io.WriteString(l.stdin, s); err != nil {
		l.t.Fatal(err)
	}
}

func (l *live) waitOut(s string) {
	l.t.Helper()
	waitFor(l.t, fmt.Sprintf("stdout %q", s), func() bool { return strings.Contains(l.out(), s) })
}

func (l *live) waitErr(s string) {
	l.t.Helper()
	waitFor(l.t, fmt.Sprintf("stderr %q", s), func() bool { return strings.Contains(l.errs(), s) })
}

// detach closes the channel and waits for the server to finish.
func (l *live) detach() {
	l.t.Helper()
	l.close()
	l.wait()
}

func (l *live) wait() int {
	l.t.Helper()
	select {
	case st := <-l.status:
		return st
	case <-time.After(10 * time.Second):
		l.t.Fatalf("session did not end; stdout %q stderr %q", l.out(), l.errs())
		return -1
	}
}

// start starts an exec command and returns while it runs.
func (h *harness) start(c *ssh.Client, cmd string, pty bool) *live {
	h.t.Helper()
	s, err := c.NewSession()
	if err != nil {
		h.t.Fatal(err)
	}
	l := &live{t: h.t, status: make(chan int, 1), close: func() { s.Close() }}
	l.req = func(name string, payload []byte) bool {
		ok, err := s.SendRequest(name, true, payload)
		return ok && err == nil
	}
	s.Stdout = lockedWriter{&l.mu, &l.stdout}
	s.Stderr = lockedWriter{&l.mu, &l.stderr}
	if pty {
		if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
			h.t.Fatal(err)
		}
	}
	stdin, err := s.StdinPipe()
	if err != nil {
		h.t.Fatal(err)
	}
	l.stdin = stdin
	if err := s.Start(cmd); err != nil {
		h.t.Fatal(err)
	}
	go func() {
		err := s.Wait()
		var ee *ssh.ExitError
		var em *ssh.ExitMissingError
		switch {
		case errors.As(err, &ee):
			l.status <- ee.ExitStatus()
		case errors.As(err, &em):
			l.status <- -2
		case err != nil:
			l.status <- -1
		default:
			l.status <- 0
		}
	}()
	return l
}

// open opens a library channel and reads it concurrently.
func (h *harness) open(c *ssh.Client, cmd wire.Command) (*live, error) {
	h.t.Helper()
	ch, reqs, err := c.OpenChannel(cmd.Channel(), wire.Encode(cmd))
	if err != nil {
		return nil, err
	}
	l := &live{t: h.t, stdin: ch, status: make(chan int, 1), close: func() { ch.Close() }}
	l.req = func(name string, payload []byte) bool {
		ok, err := ch.SendRequest(name, true, payload)
		return ok && err == nil
	}
	var wg sync.WaitGroup
	wg.Go(func() { io.Copy(lockedWriter{&l.mu, &l.stdout}, ch) })
	wg.Go(func() { io.Copy(lockedWriter{&l.mu, &l.stderr}, ch.Stderr()) })
	go func() {
		st := -1
		for r := range reqs {
			if r.Type == "exit-status" && len(r.Payload) == 4 {
				st = int(r.Payload[3]) | int(r.Payload[2])<<8
			}
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
		wg.Wait()
		l.status <- st
	}()
	return l, nil
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func jsonLines[T any](t *testing.T, s string) []T {
	t.Helper()
	var out []T
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		var v T
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("%q: %v", sc.Text(), err)
		}
		out = append(out, v)
	}
	return out
}

// plainConsole has no Release method.
type plainConsole struct{ Console }

func TestConsoleRing(t *testing.T) {
	f := newConsole()
	r, release := consoleRing(plainConsole{f})
	release()
	if r != f.r || f.refs != 1 {
		t.Fatalf("ring %p refs %d", r, f.refs)
	}
	f.Release()
	_, release = consoleRing(f)
	if release(); f.refs != 0 {
		t.Fatalf("refs %d after release", f.refs)
	}
}
