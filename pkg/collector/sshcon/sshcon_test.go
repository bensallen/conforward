package sshcon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/sshbmc"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func newSigner(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func serve(t *testing.T, cfg sshbmc.Config) (*sshbmc.Server, string) {
	t.Helper()
	s, err := sshbmc.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return s, ln.Addr().String()
}

func pw(s string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(s), nil } }

func fixed(s ...ssh.Signer) func() ([]ssh.Signer, error) {
	return func() ([]ssh.Signer, error) { return s, nil }
}

func run(t *testing.T, c collector.Conn) (*syncBuf, chan error, context.CancelFunc) {
	t.Helper()
	out := &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, out) }()
	t.Cleanup(func() {
		cancel()
		_ = c.Close()
	})
	return out, done, cancel
}

func TestNew(t *testing.T) {
	hk := ssh.InsecureIgnoreHostKey()
	tests := []struct {
		name string
		cfg  Config
	}{
		{"no addr", Config{User: "u", HostKeyCallback: hk, Password: pw("x")}},
		{"no user", Config{Addr: "a:1", HostKeyCallback: hk, Password: pw("x")}},
		{"no hostkey", Config{Addr: "a:1", User: "u", Password: pw("x")}},
		{"no auth", Config{Addr: "a:1", User: "u", HostKeyCallback: hk}},
	}
	for _, tt := range tests {
		if _, err := New(tt.cfg); err == nil {
			t.Errorf("%s: expected error", tt.name)
		}
	}
	d, err := New(Config{Addr: "a:1", User: "u", HostKeyCallback: hk, Password: pw("x")})
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg.Timeout != 15*time.Second || d.cfg.KeepaliveInterval != 30*time.Second || d.cfg.KeepaliveMax != 3 || d.cfg.BreakDuration != 300*time.Millisecond {
		t.Fatalf("defaults %+v", d.cfg)
	}
}

func TestSessionWithMock(t *testing.T) {
	key := newSigner(t)
	tests := []struct {
		name string
		cfg  Config
	}{
		{"password pty shell", Config{User: "root", Password: pw("0penBmc")}},
		{"key no pty", Config{User: "root", Signers: fixed(key), NoPTY: true}},
		{"key then password", Config{User: "root", Signers: fixed(), Password: pw("0penBmc")}},
		{"command", Config{User: "root", Password: pw("0penBmc"), Command: "console"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New(console.WithEcho(true))
			srv, addr := serve(t, sshbmc.Config{
				Console:        con,
				Passwords:      map[string]string{"root": "0penBmc"},
				AuthorizedKeys: map[string][]ssh.PublicKey{"root": {key.PublicKey()}},
			})
			cfg := tt.cfg
			cfg.Addr = addr
			cfg.HostKeyCallback = ssh.FixedHostKey(srv.HostKey())
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			c, err := d.Dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			out, done, _ := run(t, c)
			waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
			_, _ = con.Write([]byte("U-Boot\r\n"))
			waitFor(t, "output", func() bool { return strings.Contains(out.String(), "U-Boot") })
			if _, err := c.Write([]byte("root\r")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "input", func() bool { return string(con.Input()) == "root\r" })
			if err := c.Break(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "break", func() bool { return con.Breaks() == 1 })

			_ = con.Close()
			select {
			case err := <-done:
				if err == nil || err.Error() != "EOF from BMC" {
					t.Fatalf("Run = %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not end on console close")
			}
		})
	}
}

func TestPerUserConsole(t *testing.T) {
	n0, n1 := console.New(), console.New()
	srv, addr := serve(t, sshbmc.Config{
		Consoles:  map[string]*console.Console{"n0": n0, "n1": n1},
		Passwords: map[string]string{"n0": "pw", "n1": "pw"},
	})
	for _, tc := range []struct {
		user string
		con  *console.Console
	}{{"n0", n0}, {"n1", n1}} {
		d, _ := New(Config{Addr: addr, User: tc.user, Password: pw("pw"), HostKeyCallback: ssh.FixedHostKey(srv.HostKey())})
		c, err := d.Dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out, _, _ := run(t, c)
		waitFor(t, "attach", func() bool { return tc.con.Attachments() == 1 })
		_, _ = tc.con.Write([]byte("I am " + tc.user))
		waitFor(t, tc.user, func() bool { return out.String() == "I am "+tc.user })
	}
}

func TestDialErrors(t *testing.T) {
	con := console.New()
	srv, addr := serve(t, sshbmc.Config{Console: con, Passwords: map[string]string{"root": "pw"}, MaxSessions: 1})
	good := ssh.FixedHostKey(srv.HostKey())
	refused := func() string {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		a := ln.Addr().String()
		_ = ln.Close()
		return a
	}()

	// Hold the only session so the next dial is busy.
	d, _ := New(Config{Addr: addr, User: "root", Password: pw("pw"), HostKeyCallback: good})
	held, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	tests := []struct {
		name string
		cfg  Config
		want error
		text string
	}{
		{"bad password", Config{Addr: addr, User: "root", Password: pw("nope"), HostKeyCallback: good}, collector.ErrAuth, ""},
		{"no methods", Config{Addr: addr, User: "root", Signers: fixed(), HostKeyCallback: good}, collector.ErrAuth, ""},
		{"host key", Config{Addr: addr, User: "root", Password: pw("pw"), HostKeyCallback: ssh.FixedHostKey(newSigner(t).PublicKey())}, collector.ErrHostKey, "host key mismatch"},
		{"busy", Config{Addr: addr, User: "root", Password: pw("pw"), HostKeyCallback: good}, collector.ErrBusy, "too many sessions"},
		{"refused", Config{Addr: refused, User: "root", Password: pw("pw"), HostKeyCallback: good}, nil, "connection refused"},
		{"password error", Config{Addr: addr, User: "root", Password: func() ([]byte, error) { return nil, errors.New("no cred") }, HostKeyCallback: good}, nil, "password: no cred"},
		{"signers error", Config{Addr: addr, User: "root", Signers: func() ([]ssh.Signer, error) { return nil, errors.New("no key") }, HostKeyCallback: good}, nil, "keys: no key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := New(tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, err = d.Dial(context.Background())
			if err == nil {
				t.Fatal("expected error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.text != "" && !strings.Contains(err.Error(), tt.text) {
				t.Fatalf("err = %v, want %q", err, tt.text)
			}
		})
	}
}

// silentListener accepts connections and never speaks SSH.
func silentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String()
}

func TestDialTimeoutAndCancel(t *testing.T) {
	addr := silentListener(t)
	d, _ := New(Config{Addr: addr, User: "u", Password: pw("p"), HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 50 * time.Millisecond})
	if _, err := d.Dial(context.Background()); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	d2, _ := New(Config{Addr: addr, User: "u", Password: pw("p"), HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, err := d2.Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestDialTimeoutAfterHandshake(t *testing.T) {
	// A handshake that completes just as the deadline fires must not leak
	// the client connection.
	srv, addr := serve(t, sshbmc.Config{Console: console.New(), Passwords: map[string]string{"u": "p"}})
	d, _ := New(Config{Addr: addr, User: "u", Password: pw("p"), HostKeyCallback: ssh.FixedHostKey(srv.HostKey())})
	var once sync.Once
	d.cfg.HostKeyCallback = func(string, net.Addr, ssh.PublicKey) error {
		once.Do(func() { time.Sleep(80 * time.Millisecond) })
		return nil
	}
	d.cfg.Timeout = 40 * time.Millisecond
	if _, err := d.Dial(context.Background()); err == nil {
		t.Fatal("expected timeout")
	}
	waitFor(t, "server sessions drained", func() bool { return srv.Sessions() == 0 })
}

// stickyConn ignores Close until the test ends, so a handshake can finish
// after the dial deadline has fired.
type stickyConn struct{ net.Conn }

func (stickyConn) Close() error { return nil }

func TestCancelAsHandshakeFinishes(t *testing.T) {
	srv, addr := serve(t, sshbmc.Config{Console: console.New(), Passwords: map[string]string{"u": "p"}})
	d, _ := New(Config{Addr: addr, User: "u", Password: pw("p"), HostKeyCallback: ssh.FixedHostKey(srv.HostKey())})
	ctx, cancel := context.WithCancel(context.Background())
	var raw net.Conn
	d.dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, n, a)
		raw = c
		return stickyConn{c}, err
	}
	hk := d.cfg.HostKeyCallback
	d.cfg.HostKeyCallback = func(h string, r net.Addr, k ssh.PublicKey) error {
		cancel()
		time.Sleep(10 * time.Millisecond)
		return hk(h, r, k)
	}
	if _, err := d.Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	_ = raw.Close()
}

// edgeServer is a minimal SSH server for behaviors the mock doesn't have.
type edgeServer struct {
	result                              chan error
	rejectPty, rejectShell, rejectBreak bool
	closeAfterAuth                      bool
	ignoreGlobal                        bool
	rejectSession                       bool
	kbdInteractive                      string
}

func (e edgeServer) start(t *testing.T) string {
	t.Helper()
	cfg := &ssh.ServerConfig{NoClientAuth: e.kbdInteractive == ""}
	if e.kbdInteractive != "" {
		cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(ans) != 1 || ans[0] != e.kbdInteractive {
				return nil, errors.New("denied")
			}
			return nil, nil
		}
	}
	cfg.AddHostKey(newSigner(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go e.handle(nc, cfg)
		}
	}()
	return ln.Addr().String()
}

func (e edgeServer) handle(nc net.Conn, cfg *ssh.ServerConfig) {
	defer nc.Close()
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	if e.closeAfterAuth {
		return
	}
	if e.ignoreGlobal {
		go func() {
			for range reqs {
			}
		}()
	} else {
		go ssh.DiscardRequests(reqs)
	}
	if e.result != nil {
		ok, _, err := sc.SendRequest("probe@example", true, nil)
		if err != nil || ok {
			e.result <- errors.New("global request was not answered with false")
		} else {
			e.result <- nil
		}
		if _, _, err := sc.OpenChannel("probe", nil); err == nil {
			e.result <- errors.New("incoming channel was accepted")
		} else {
			e.result <- nil
		}
	}
	for nch := range chans {
		if e.rejectSession {
			_ = nch.Reject(ssh.ResourceShortage, "no free sessions")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				ok := true
				switch r.Type {
				case "pty-req":
					ok = !e.rejectPty
				case "shell":
					ok = !e.rejectShell
				case "break":
					ok = !e.rejectBreak
				}
				_ = r.Reply(ok, nil)
			}
			_ = ch.Close()
		}()
	}
}

func dialEdge(t *testing.T, e edgeServer, mod func(*Config)) (collector.Conn, error) {
	t.Helper()
	cfg := Config{Addr: e.start(t), User: "u", Password: pw("p"), HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	if mod != nil {
		mod(&cfg)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d.Dial(context.Background())
}

func TestClientRequestHandling(t *testing.T) {
	result := make(chan error, 2)
	c, err := dialEdge(t, edgeServer{result: result}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 {
		select {
		case err := <-result:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("client did not service requests")
		}
	}
}

func TestEdgeCases(t *testing.T) {
	if _, err := dialEdge(t, edgeServer{rejectPty: true}, nil); err == nil || !strings.Contains(err.Error(), "pty") {
		t.Fatalf("pty: %v", err)
	}
	if _, err := dialEdge(t, edgeServer{rejectShell: true}, nil); err == nil {
		t.Fatal("shell: expected error")
	}
	if _, err := dialEdge(t, edgeServer{rejectSession: true}, nil); !errors.Is(err, collector.ErrBusy) {
		t.Fatalf("reject session: %v", err)
	}
	if c, err := dialEdge(t, edgeServer{kbdInteractive: "p"}, nil); err != nil {
		t.Fatalf("keyboard-interactive: %v", err)
	} else {
		_ = c.Close()
	}
	if _, err := dialEdge(t, edgeServer{closeAfterAuth: true}, nil); !errors.Is(err, collector.ErrBusy) {
		t.Fatalf("close after auth: %v", err)
	}
	c, err := dialEdge(t, edgeServer{rejectBreak: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Break(context.Background()); !errors.Is(err, collector.ErrUnsupported) {
		t.Fatalf("break: %v", err)
	}
	_ = c.Close()
	if err := c.Break(context.Background()); err == nil {
		t.Fatal("break after close: expected error")
	}
}

func TestKeepalive(t *testing.T) {
	// Replies keep the session up.
	c, err := dialEdge(t, edgeServer{}, func(c *Config) { c.KeepaliveInterval = 10 * time.Millisecond; c.KeepaliveMax = 2 })
	if err != nil {
		t.Fatal(err)
	}
	_, done, cancel := run(t, c)
	select {
	case err := <-done:
		t.Fatalf("Run ended: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}

	// No replies drop it.
	c, err = dialEdge(t, edgeServer{ignoreGlobal: true}, func(c *Config) { c.KeepaliveInterval = 10 * time.Millisecond; c.KeepaliveMax = 2 })
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ = run(t, c)
	select {
	case err := <-done:
		if !errors.Is(err, errKeepalive) {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("keepalive did not fire")
	}

	// Disabled keepalives.
	c, err = dialEdge(t, edgeServer{ignoreGlobal: true}, func(c *Config) { c.KeepaliveInterval = -1 })
	if err != nil {
		t.Fatal(err)
	}
	_, done, cancel = run(t, c)
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
}

func TestDropConnections(t *testing.T) {
	con := console.New()
	srv, addr := serve(t, sshbmc.Config{Console: con, Passwords: map[string]string{"root": "pw"}})
	d, _ := New(Config{Addr: addr, User: "root", Password: pw("pw"), HostKeyCallback: ssh.FixedHostKey(srv.HostKey())})
	c, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ := run(t, c)
	waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
	srv.DropConnections()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("nil error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end")
	}
}

func TestHelpers(t *testing.T) {
	dir := t.TempDir()
	key := newSigner(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id")
	if err := os.WriteFile(keyPath, pemEncode(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := KeyFile(keyPath)(); err != nil || len(s) != 1 {
		t.Fatalf("KeyFile = %v, %v", s, err)
	}
	if _, err := KeyFile(filepath.Join(dir, "nope"))(); err == nil {
		t.Fatal("missing key: expected error")
	}
	bad := filepath.Join(dir, "bad")
	_ = os.WriteFile(bad, []byte("junk"), 0o600)
	if _, err := KeyFile(bad)(); err == nil {
		t.Fatal("bad key: expected error")
	}

	kh := filepath.Join(dir, "known_hosts")
	_ = os.WriteFile(kh, []byte(knownhosts.Line([]string{"bmc1"}, key.PublicKey())+"\n"), 0o600)
	cb, err := KnownHosts(kh)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("bmc1:22", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, key.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := KnownHosts(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("missing known_hosts: expected error")
	}

	if Signers(nil, nil) != nil {
		t.Fatal("Signers(nil) should be nil")
	}
	both := Signers(fixed(key), nil, KeyFile(keyPath))
	if s, err := both(); err != nil || len(s) != 2 {
		t.Fatalf("Signers = %d, %v", len(s), err)
	}
	if _, err := Signers(KeyFile(bad))(); err == nil {
		t.Fatal("Signers error not propagated")
	}
}

func TestAgent(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := Agent("")(); err == nil {
		t.Fatal("expected error without SSH_AUTH_SOCK")
	}
	dir, err := os.MkdirTemp("", "cfagent")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "a")
	if _, err := Agent(sock)(); err == nil {
		t.Fatal("expected dial error")
	}
	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := kr.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() { _ = agent.ServeAgent(kr, c) }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
	fn := Agent("")
	if s, err := fn(); err != nil || len(s) != 1 {
		t.Fatalf("Agent = %v, %v", s, err)
	}
	// The agent connection drops; the next call redials.
	mu.Lock()
	for _, c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	if s, err := fn(); err != nil || len(s) != 1 {
		t.Fatalf("Agent after drop = %v, %v", s, err)
	}
	// The agent accepts but always fails.
	mu.Lock()
	for _, c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	_ = ln.Close()
	_ = os.Remove(sock)
	ln2, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if _, err := fn(); err == nil {
		t.Fatal("expected error from failing agent")
	}
	_ = ln2.Close()
	// The agent goes away entirely.
	mu.Lock()
	for _, c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	_ = ln.Close()
	if _, err := fn(); err == nil {
		t.Fatal("expected error after agent exit")
	}
}

func TestAgentAuthWithMock(t *testing.T) {
	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = kr.Add(agent.AddedKey{PrivateKey: priv})
	signers, _ := kr.Signers()
	srv, addr := serve(t, sshbmc.Config{Console: console.New(), AuthorizedKeys: map[string][]ssh.PublicKey{"root": {signers[0].PublicKey()}}})
	a, b := net.Pipe()
	go func() { _ = agent.ServeAgent(kr, b) }()
	defer a.Close()
	ag := agent.NewClient(a)
	d, _ := New(Config{Addr: addr, User: "root", Signers: ag.Signers, HostKeyCallback: ssh.FixedHostKey(srv.HostKey())})
	c, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = c.Close()
	var _ io.Closer = c
}

func pemEncode(b *pem.Block) []byte { return pem.EncodeToMemory(b) }
