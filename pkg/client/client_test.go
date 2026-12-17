package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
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
	"github.com/bensallen/conforward/pkg/frontend"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sshauth"
	"github.com/bensallen/conforward/pkg/wire"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func signer(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type console struct {
	r *ring.Ring

	mu         sync.Mutex
	in         strings.Builder
	breaks     int
	reconnects int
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
	return collector.Status{State: collector.StateUp, Connects: 1}
}
func (c *console) Reconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reconnects++
}
func (c *console) input() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in.String()
}

// backend is one instance's view of a cluster: its own consoles, and
// the owner of every other node.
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
	if n == "node0003" {
		return errors.New("no learned key")
	}
	return nil
}
func (b *backend) Info() frontend.Info { return frontend.Info{Instance: b.name, Version: "test"} }

// cluster is a set of frontend instances that share a shard map. Node
// nodeNNNN is collected by instance (NNNN-1)/100.
type cluster struct {
	t     *testing.T
	addrs []string
	insts []*backend
	srvs  []*frontend.Server
	key   ssh.Signer
}

func ownerIndex(n string) int {
	var i int
	for _, r := range strings.TrimPrefix(n, "node") {
		i = i*10 + int(r-'0')
	}
	return (i - 1) / 100
}

// newCluster starts n instances. Instance i collects node[i*100+1 ..
// i*100+3]. mod, if set, adjusts each backend before its server starts.
func newCluster(t *testing.T, n int, mod ...func(i int, b *backend)) *cluster {
	t.Helper()
	c := &cluster{t: t, key: signer(t)}
	var lns []net.Listener
	for range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
		c.addrs = append(c.addrs, ln.Addr().String())
	}
	ids := map[string]*sshauth.Identity{
		"alice": {User: "alice", Method: "key"},
		"root":  {User: "root", Method: "key", CertGroups: []string{"admins"}},
		"eve":   {User: "eve", Method: "key"},
	}
	auth := func(m ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
		id, ok := ids[m.User()]
		if !ok {
			return nil, errors.New("no such user")
		}
		return sshauth.Permissions(id), nil
	}
	policy := authz.New(authz.RW, []authz.Rule{
		{Groups: []string{"admins"}, Access: authz.RW},
		{Users: []string{"alice"}, Access: authz.RW},
	}, authz.Admin{Groups: []string{"admins"}})
	for i := range n {
		b := &backend{name: c.addrs[i], consoles: map[string]*console{}, owners: map[string]string{}}
		for j := range n {
			for k := 1; k <= 3; k++ {
				name := nodeName(j*100 + k)
				if j == i {
					b.consoles[name] = &console{r: ring.New(64 << 10)}
				} else {
					b.owners[name] = c.addrs[j]
				}
			}
		}
		for _, m := range mod {
			m(i, b)
		}
		srv, err := frontend.New(frontend.Config{
			HostKey: signer(t), Auth: auth, Backend: b, Policy: policy, RWExclusive: true,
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
		c.srvs = append(c.srvs, srv)
	}
	return c
}

func nodeName(i int) string {
	s := "0000" + itoa(i)
	return "node" + s[len(s)-4:]
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func (c *cluster) console(node string) *console {
	return c.insts[ownerIndex(node)].consoles[node]
}

func (c *cluster) write(node, s string) { c.console(node).r.Write(time.Now(), []byte(s)) }

func (c *cluster) config(user string) Config {
	return Config{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(c.key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}
}

func (c *cluster) dial(user string, inst int) *Client {
	c.t.Helper()
	cl, err := Dial(context.Background(), c.addrs[inst], c.config(user))
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { cl.Close() })
	return cl
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestDialErrors(t *testing.T) {
	c := newCluster(t, 1)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		addr string
		cfg  func(*Config)
		want string
	}{
		{"no user", context.Background(), c.addrs[0], func(cfg *Config) { cfg.User = "" }, "required"},
		{"no auth", context.Background(), c.addrs[0], func(cfg *Config) { cfg.Auth = nil }, "required"},
		{"no host key check", context.Background(), c.addrs[0], func(cfg *Config) { cfg.HostKeyCallback = nil }, "required"},
		{"refused", context.Background(), dead, nil, "refused"},
		{"unknown user", context.Background(), c.addrs[0], func(cfg *Config) { cfg.User = "mallory" }, "unable to authenticate"},
		{"host key", context.Background(), c.addrs[0], func(cfg *Config) {
			cfg.HostKeyCallback = ssh.FixedHostKey(signer(t).PublicKey())
		}, "host key mismatch"},
		{"cancelled", cancelled, c.addrs[0], nil, "canceled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := c.config("alice")
			if tt.cfg != nil {
				tt.cfg(&cfg)
			}
			cl, err := Dial(tt.ctx, tt.addr, cfg)
			if err == nil {
				cl.Close()
				t.Fatal("Dial succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestDialHandshakeTimeout dials a server that accepts TCP and never
// speaks SSH.
func TestDialHandshakeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			defer nc.Close()
		}
	}()
	c := &cluster{key: signer(t)}
	for _, tt := range []struct {
		name    string
		timeout time.Duration
		ctx     time.Duration
		want    string
	}{
		{"config timeout", 50 * time.Millisecond, time.Minute, "timeout"},
		{"ctx deadline", time.Minute, 50 * time.Millisecond, "deadline exceeded"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tt.ctx)
			defer cancel()
			cfg := c.config("alice")
			cfg.Timeout = tt.timeout
			_, err := Dial(ctx, ln.Addr().String(), cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestClose(t *testing.T) {
	c := newCluster(t, 2)
	cl := c.dial("alice", 0)
	if cl.Addr() != c.addrs[0] {
		t.Fatalf("Addr = %q", cl.Addr())
	}
	ctx := ctxT(t)
	if _, err := cl.Nodes(ctx, "node[0001,0101]"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Status(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("Status after Close: %v", err)
	}
}

// TestReconnect checks that a request after the server closed the
// connection dials again.
func TestReconnect(t *testing.T) {
	c := newCluster(t, 1)
	cl := c.dial("alice", 0)
	ctx := ctxT(t)
	cl.mu.Lock()
	cl.conns[c.addrs[0]].sc.Close()
	cl.mu.Unlock()
	if _, err := cl.Status(ctx); err == nil || !strings.Contains(err.Error(), c.addrs[0]) {
		t.Fatalf("Status on closed conn: %v", err)
	}
	if _, err := cl.Status(ctx); err != nil {
		t.Fatalf("Status after redial: %v", err)
	}
}

// TestConcurrentDial checks that concurrent requests to a new owner share
// one dial.
func TestConcurrentDial(t *testing.T) {
	c := newCluster(t, 2)
	cl := c.dial("alice", 0)
	ctx := ctxT(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := cl.Attach(ctx, "node0101", AttachOptions{Mode: wire.ModeRO}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if len(cl.conns) != 2 {
		t.Fatalf("conns = %d, want 2", len(cl.conns))
	}
}

func TestConnWaitCancelled(t *testing.T) {
	cl := &Client{conns: map[string]*conn{"x:1": {ready: make(chan struct{})}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cl.conn(ctx, "x:1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}
