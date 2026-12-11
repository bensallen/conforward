package sshbmc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/console"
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

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func newSigner(t *testing.T) ssh.Signer {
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

func start(t *testing.T, cfg Config) (*Server, string) {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	t.Cleanup(func() {
		_ = s.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve = %v", err)
		}
	})
	return s, ln.Addr().String()
}

func dial(addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	if cfg.HostKeyCallback == nil {
		cfg.HostKeyCallback = ssh.InsecureIgnoreHostKey()
	}
	cfg.Timeout = 5 * time.Second
	return ssh.Dial("tcp", addr, cfg)
}

func TestNew(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected error without console")
	}
	hk := newSigner(t)
	s, err := New(Config{Console: console.New(), HostKey: hk})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.HostKey().Marshal(), hk.PublicKey().Marshal()) {
		t.Fatal("host key mismatch")
	}
	if !s.sshCfg.NoClientAuth {
		t.Fatal("expected NoClientAuth with no credentials")
	}
}

func TestAuth(t *testing.T) {
	good, bad := newSigner(t), newSigner(t)
	cfg := Config{
		Passwords:      map[string]string{"root": "0penBmc"},
		AuthorizedKeys: map[string][]ssh.PublicKey{"root": {good.PublicKey()}},
		AuthDelay:      time.Millisecond,
	}
	tests := []struct {
		name string
		cfg  Config
		user string
		auth []ssh.AuthMethod
		ok   bool
	}{
		{"password", cfg, "root", []ssh.AuthMethod{ssh.Password("0penBmc")}, true},
		{"bad password", cfg, "root", []ssh.AuthMethod{ssh.Password("nope")}, false},
		{"unknown user", cfg, "admin", []ssh.AuthMethod{ssh.Password("0penBmc")}, false},
		{"pubkey", cfg, "root", []ssh.AuthMethod{ssh.PublicKeys(good)}, true},
		{"bad pubkey", cfg, "root", []ssh.AuthMethod{ssh.PublicKeys(bad)}, false},
		{"no auth configured", Config{}, "any", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Console = console.New()
			s, addr := start(t, tt.cfg)
			c, err := dial(addr, &ssh.ClientConfig{User: tt.user, Auth: tt.auth})
			if tt.ok != (err == nil) {
				t.Fatalf("err = %v", err)
			}
			if c != nil {
				_ = c.Close()
			}
			if len(tt.auth) > 0 && s.AuthAttempts() == 0 {
				t.Fatal("no auth attempts recorded")
			}
		})
	}
}

func TestSession(t *testing.T) {
	tests := []struct {
		name  string
		pty   bool
		start func(*ssh.Session) error
	}{
		{"shell with pty", true, func(s *ssh.Session) error { return s.Shell() }},
		{"shell without pty", false, func(s *ssh.Session) error { return s.Shell() }},
		{"exec", false, func(s *ssh.Session) error { return s.Start("ignored") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New(console.WithEcho(true))
			srv, addr := start(t, Config{Console: con})
			c, err := dial(addr, &ssh.ClientConfig{User: "root"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			sess, err := c.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if tt.pty {
				if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
					t.Fatal(err)
				}
				if err := sess.WindowChange(30, 100); err != nil {
					t.Fatal(err)
				}
			}
			if err := sess.Setenv("LANG", "C"); err != nil {
				t.Fatal(err)
			}
			out := &syncBuf{}
			sess.Stdout = out
			in, _ := sess.StdinPipe()
			if err := tt.start(sess); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return con.Attachments() == 1 })
			if srv.Sessions() != 1 {
				t.Fatalf("Sessions = %d", srv.Sessions())
			}
			_, _ = con.Write([]byte("boot ok\n"))
			waitFor(t, func() bool { return strings.Contains(out.String(), "boot ok") })
			_, _ = in.Write([]byte("ls\n"))
			waitFor(t, func() bool { return string(con.Input()) == "ls\n" })

			ok, err := sess.SendRequest("break", true, ssh.Marshal(struct{ Ms uint32 }{300}))
			if err != nil || !ok {
				t.Fatalf("break = %v %v", ok, err)
			}
			waitFor(t, func() bool { return con.Breaks() == 1 })
			if ok, _ := sess.SendRequest("shell", true, nil); ok {
				t.Fatal("second shell accepted")
			}
			if ok, _ := sess.SendRequest("subsystem", true, nil); ok {
				t.Fatal("unknown request accepted")
			}
			_ = in.Close()
			_ = sess.Close()
			waitFor(t, func() bool { return con.Attachments() == 0 && srv.Sessions() == 0 })
		})
	}
}

func TestBreakBeforeShell(t *testing.T) {
	_, addr := start(t, Config{Console: console.New()})
	c, err := dial(addr, &ssh.ClientConfig{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := sess.SendRequest("break", true, nil); ok {
		t.Fatal("break accepted before shell")
	}
}

func TestConsoleClosed(t *testing.T) {
	con := console.New()
	_, addr := start(t, Config{Console: con})
	c, err := dial(addr, &ssh.ClientConfig{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	sess, _ := c.NewSession()
	out := &syncBuf{}
	sess.Stdout = out
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return con.Attachments() == 1 })
	_ = con.Close()
	if err := sess.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}

	sess2, _ := c.NewSession()
	if err := sess2.Shell(); err == nil {
		t.Fatal("shell on closed console succeeded")
	}
}

func TestMaxSessionsAndChannelTypes(t *testing.T) {
	con := console.New()
	_, addr := start(t, Config{Console: con, MaxSessions: 1})
	c, err := dial(addr, &ssh.ClientConfig{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s1, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	if _, err := c.NewSession(); err == nil {
		t.Fatal("second session allowed")
	}
	if _, _, err := c.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("direct-tcpip allowed")
	}
}

func TestDropConnections(t *testing.T) {
	con := console.New()
	srv, addr := start(t, Config{Console: con})
	c, err := dial(addr, &ssh.ClientConfig{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := c.NewSession()
	_ = sess.Shell()
	waitFor(t, func() bool { return con.Attachments() == 1 })
	srv.DropConnections()
	if err := c.Wait(); err == nil {
		t.Fatal("expected connection error")
	}
	waitFor(t, func() bool { return con.Attachments() == 0 })

	c2, err := dial(addr, &ssh.ClientConfig{User: "root"})
	if err != nil {
		t.Fatalf("redial after drop: %v", err)
	}
	_ = c2.Close()
}

// failListener returns a non-close error from Accept.
type failListener struct{ net.Listener }

func (failListener) Accept() (net.Conn, error) { return nil, io.ErrUnexpectedEOF }

func TestServeErrors(t *testing.T) {
	s, err := New(Config{Console: console.New()})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	if err := s.Serve(failListener{ln}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Serve = %v", err)
	}
	_ = s.Close()
	_ = s.Close()
	if err := s.Serve(ln); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve after close = %v", err)
	}
	if s.track(nil) {
		t.Fatal("track after close")
	}
}

// Handshake failures (e.g. a port scanner) must not wedge the server.
func TestBadHandshake(t *testing.T) {
	_, addr := start(t, Config{Console: console.New()})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_ = conn.Close()
	c, err := dial(addr, &ssh.ClientConfig{User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

func TestHostKeyError(t *testing.T) {
	old := randReader
	randReader = io.LimitReader(rand.Reader, 0)
	defer func() { randReader = old }()
	if _, err := NewHostKey(); err == nil {
		t.Fatal("expected error")
	}
	if _, err := New(Config{Console: console.New()}); err == nil {
		t.Fatal("expected error")
	}
}

// closingListener closes the server from inside Accept, so the accepted
// connection arrives after shutdown.
type closingListener struct {
	net.Listener
	s *Server
}

func (l closingListener) Accept() (net.Conn, error) {
	go func() { _ = l.s.Close() }()
	for !l.s.isClosed() {
		time.Sleep(time.Millisecond)
	}
	a, _ := net.Pipe()
	return a, nil
}

func TestAcceptAfterClose(t *testing.T) {
	s, _ := New(Config{Console: console.New()})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	if err := s.Serve(closingListener{ln, s}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve = %v", err)
	}
}

func TestConsolesByUser(t *testing.T) {
	n0 := console.New(console.WithEcho(true))
	n1 := console.New(console.WithEcho(true))
	def := console.New()
	tests := []struct {
		name    string
		cfg     Config
		user    string
		want    *console.Console
		wantErr bool
	}{
		{"n0", Config{Consoles: map[string]*console.Console{"n0": n0, "n1": n1}}, "n0", n0, false},
		{"n1", Config{Consoles: map[string]*console.Console{"n0": n0, "n1": n1}}, "n1", n1, false},
		{"unknown refused", Config{Consoles: map[string]*console.Console{"n0": n0}}, "root", nil, true},
		{"unknown falls back", Config{Console: def, Consoles: map[string]*console.Console{"n0": n0}}, "root", def, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, addr := start(t, tt.cfg)
			c, err := dial(addr, &ssh.ClientConfig{User: tt.user})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			sess, err := c.NewSession()
			if tt.wantErr {
				var oce *ssh.OpenChannelError
				if !errors.As(err, &oce) || oce.Reason != ssh.Prohibited {
					t.Fatalf("NewSession = %v, want Prohibited", err)
				}
				if srv.Sessions() != 0 {
					t.Fatalf("Sessions = %d", srv.Sessions())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := &syncBuf{}
			sess.Stdout = out
			in, _ := sess.StdinPipe()
			if err := sess.Shell(); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return tt.want.Attachments() == 1 })
			msg := "hello " + tt.name + "\n"
			_, _ = tt.want.Write([]byte(msg))
			waitFor(t, func() bool { return strings.Contains(out.String(), msg) })
			_, _ = in.Write([]byte(tt.user))
			waitFor(t, func() bool { return strings.HasSuffix(string(tt.want.Input()), tt.user) })
			_ = sess.Close()
			waitFor(t, func() bool { return tt.want.Attachments() == 0 })
		})
	}
}
