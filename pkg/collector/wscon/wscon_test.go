package wscon

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/pki"
	"github.com/bensallen/conforward/pkg/mock/wsbmc"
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

func pw(s string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(s), nil } }

func certFn(c tls.Certificate) func() (*tls.Certificate, error) {
	return func() (*tls.Certificate, error) { return &c, nil }
}

type env struct {
	ca, srvCA *pki.CA
	srv       *wsbmc.Server
	host      string
}

func serve(t *testing.T, cfg wsbmc.Config) *env {
	t.Helper()
	ca, err := pki.NewCA("client ca")
	if err != nil {
		t.Fatal(err)
	}
	srvCA, err := pki.NewCA("server ca")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certificate.Certificate) == 0 {
		if cfg.Certificate, err = srvCA.Server("127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	if cfg.ClientCAs == nil {
		cfg.ClientCAs = ca.Pool()
	}
	if cfg.Passwords == nil {
		cfg.Passwords = map[string]string{"root": "0penBmc"}
	}
	s, err := wsbmc.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })
	return &env{ca: ca, srvCA: srvCA, srv: s, host: ln.Addr().String()}
}

func (e *env) dialer(t *testing.T, mod func(*Config)) *Dialer {
	t.Helper()
	cfg := Config{URL: "wss://" + e.host + "/console0", User: "root", Password: pw("0penBmc"), RootCAs: e.srvCA.Pool(), Settle: -1}
	if mod != nil {
		mod(&cfg)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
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

func wait(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end")
	}
	return nil
}

func TestNew(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{"bad scheme", Config{URL: "https://bmc/console0", User: "u", Password: pw("p")}},
		{"no auth", Config{URL: "wss://bmc/console0"}},
		{"no user", Config{URL: "wss://bmc/console0", Password: pw("p")}},
		{"bad pin", Config{URL: "wss://bmc/console0", User: "u", Password: pw("p"), PinSHA256: "abc"}},
	}
	for _, tt := range tests {
		if _, err := New(tt.cfg); err == nil {
			t.Errorf("%s: expected error", tt.name)
		}
	}
	d, err := New(Config{URL: "wss://bmc/console0", User: "u", Password: pw("p")})
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg.Timeout != 15*time.Second || d.cfg.PingInterval != 30*time.Second || d.cfg.Settle != 250*time.Millisecond {
		t.Fatalf("defaults %+v", d.cfg)
	}
}

// TestTLSResume checks that a reconnect can use the TLS session cache.
// Reading an HTTP response makes the client process TLS 1.3 tickets.
func TestTLSResume(t *testing.T) {
	e := serve(t, wsbmc.Config{Console: console.New(), TLSStrict: false})
	d := e.dialer(t, nil)
	tc := d.client.Transport.(*http.Transport).TLSClientConfig
	for i := range 2 {
		c, err := tls.Dial("tcp", e.host, tc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: bmc1\r\nConnection: close\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1024)
		if _, err := c.Read(buf); err != nil {
			t.Fatal(err)
		}
		resumed := c.ConnectionState().DidResume
		_ = c.Close()
		if resumed != (i == 1) {
			t.Errorf("handshake %d: DidResume = %v", i, resumed)
		}
	}
}

func TestSession(t *testing.T) {
	e0 := serve(t, wsbmc.Config{Console: console.New()})
	client, _ := e0.ca.Client("root")
	srvCert := certOf(t, e0)
	tests := []struct {
		name string
		mod  func(*Config)
	}{
		{"basic", nil},
		{"mtls", func(c *Config) { c.Password = nil; c.ClientCert = certFn(client) }},
		{"pin", func(c *Config) { c.RootCAs = nil; c.PinSHA256 = pki.SPKIHash(srvCert.Leaf) }},
		{"insecure", func(c *Config) { c.RootCAs = nil; c.InsecureSkipVerify = true }},
		{"console path", func(c *Config) { c.URL = strings.Replace(c.URL, "/console0", "/console/default", 1) }},
		{"settle", func(c *Config) { c.Settle = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New(console.WithEcho(true))
			e := serve(t, wsbmc.Config{Console: con, ClientCAs: e0.ca.Pool(), Certificate: srvCert})
			e.srvCA = e0.srvCA
			c, err := e.dialer(t, tt.mod).Dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			out, done, _ := run(t, c)
			waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
			_, _ = con.Write([]byte("login: "))
			waitFor(t, "output", func() bool { return out.String() == "login: " })
			if _, err := c.Write([]byte("root\r")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "input", func() bool { return string(con.Input()) == "root\r" })
			if err := c.Break(context.Background()); !errors.Is(err, collector.ErrUnsupported) {
				t.Fatalf("Break = %v", err)
			}
			_ = con.Close()
			if err := wait(t, done); err == nil || !strings.Contains(err.Error(), wsbmc.ReasonHostPortError) {
				t.Fatalf("Run = %v", err)
			}
			if _, err := c.Write([]byte("x")); err == nil {
				t.Fatal("Write after end: expected error")
			}
		})
	}
}

// certOf issues a server certificate from e's CA.
func certOf(t *testing.T, e *env) tls.Certificate {
	t.Helper()
	c, err := e.srvCA.Server("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDialErrors(t *testing.T) {
	e := serve(t, wsbmc.Config{Console: console.New(), NoConsolePrivilege: []string{"op"}, Passwords: map[string]string{"root": "0penBmc", "op": "x"}})
	other, _ := pki.NewCA("other")
	wrongClient, _ := other.Client("root")
	otherSrv, _ := other.Server("127.0.0.1")
	otherPin := pki.SPKIHash(otherSrv.Leaf)
	strict := serve(t, wsbmc.Config{Console: console.New(), TLSStrict: true})
	refused := func() string {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		a := ln.Addr().String()
		_ = ln.Close()
		return a
	}()
	tests := []struct {
		name string
		e    *env
		mod  func(*Config)
		want error
		text string
	}{
		{"bad password", e, func(c *Config) { c.Password = pw("nope") }, collector.ErrAuth, "401"},
		{"no privilege", e, func(c *Config) { c.User = "op"; c.Password = pw("x") }, collector.ErrAuth, "403"},
		{"untrusted cert", e, func(c *Config) { c.RootCAs = x509.NewCertPool() }, collector.ErrHostKey, ""},
		{"pin mismatch", e, func(c *Config) { c.RootCAs = nil; c.PinSHA256 = otherPin }, collector.ErrHostKey, "pin_sha256"},
		{"strict no cert", strict, nil, collector.ErrAuth, ""},
		{"strict wrong ca", strict, func(c *Config) { c.Password = nil; c.ClientCert = certFn(wrongClient) }, collector.ErrAuth, ""},
		{"refused", e, func(c *Config) { c.URL = "wss://" + refused + "/console0" }, nil, "refused"},
		{"password error", e, func(c *Config) { c.Password = func() ([]byte, error) { return nil, errors.New("no cred") } }, nil, "password: no cred"},
		{"not found", e, func(c *Config) { c.URL = "wss://" + e.host + "/redfish" }, nil, "404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.e.dialer(t, tt.mod).Dial(context.Background())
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

func TestBusy(t *testing.T) {
	con := console.New()
	e := serve(t, wsbmc.Config{Console: con, MaxSessions: 1})
	first, err := e.dialer(t, nil).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_, err = e.dialer(t, func(c *Config) { c.Settle = time.Second }).Dial(context.Background())
	if !errors.Is(err, collector.ErrBusy) {
		t.Fatalf("settle: err = %v", err)
	}
	// Without settling, busy shows up from Run.
	c, err := e.dialer(t, nil).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ := run(t, c)
	if err := wait(t, done); !errors.Is(err, collector.ErrBusy) {
		t.Fatalf("Run = %v", err)
	}
}

func TestSettleCancel(t *testing.T) {
	e := serve(t, wsbmc.Config{Console: console.New()})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := e.dialer(t, func(c *Config) { c.Settle = time.Hour }).Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	// A non-busy close during settle still returns the conn.
	con := console.New()
	e2 := serve(t, wsbmc.Config{Console: con})
	go func() {
		waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
		_ = con.Close()
	}()
	c, err := e2.dialer(t, func(c *Config) { c.Settle = 2 * time.Second }).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ := run(t, c)
	if err := wait(t, done); err == nil || !strings.Contains(err.Error(), wsbmc.ReasonHostPortError) {
		t.Fatalf("Run = %v", err)
	}
}

func TestUnknownConsole(t *testing.T) {
	e := serve(t, wsbmc.Config{Console: console.New()})
	c, err := e.dialer(t, func(c *Config) { c.URL = "wss://" + e.host + "/console/nope" }).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ := run(t, c)
	if err := wait(t, done); err == nil || !strings.Contains(err.Error(), wsbmc.ReasonUnknownConsole) {
		t.Fatalf("Run = %v", err)
	}
}

func TestRunEnds(t *testing.T) {
	con := console.New()
	e := serve(t, wsbmc.Config{Console: con, MaxSessions: -1})

	// Cancel.
	c, err := e.dialer(t, nil).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, cancel := run(t, c)
	cancel()
	if err := wait(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: Run = %v", err)
	}

	// Close.
	c, _ = e.dialer(t, nil).Dial(context.Background())
	_, done, _ = run(t, c)
	_ = c.Close()
	if err := wait(t, done); err == nil || err.Error() != "closed" {
		t.Fatalf("close: Run = %v", err)
	}

	// Connection dropped without a close frame.
	c, _ = e.dialer(t, nil).Dial(context.Background())
	_, done, _ = run(t, c)
	waitFor(t, "session", func() bool { return e.srv.Sessions() >= 1 })
	e.srv.DropConnections()
	if err := wait(t, done); err == nil {
		t.Fatal("drop: nil error")
	}

	// Output writer fails.
	c, _ = e.dialer(t, nil).Dial(context.Background())
	done = make(chan error, 1)
	go func() { done <- c.Run(context.Background(), failWriter{}) }()
	waitFor(t, "attach", func() bool { return con.Attachments() >= 1 })
	_, _ = con.Write([]byte("x"))
	if err := wait(t, done); err == nil || err.Error() != "sink full" {
		t.Fatalf("writer: Run = %v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("sink full") }

// rawServer upgrades and then runs fn on the websocket.
func rawServer(t *testing.T, fn func(*websocket.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		fn(ws)
	}))
	t.Cleanup(srv.Close)
	return "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/console0"
}

func TestPing(t *testing.T) {
	// A peer that never reads never answers pings.
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	url := rawServer(t, func(*websocket.Conn) { <-stall })
	d, _ := New(Config{URL: url, User: "u", Password: pw("p"), PingInterval: 20 * time.Millisecond, Settle: -1})
	c, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ := run(t, c)
	if err := wait(t, done); !errors.Is(err, errPing) {
		t.Fatalf("Run = %v", err)
	}

	// A reading peer answers and the session stays up.
	url = rawServer(t, func(ws *websocket.Conn) {
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				return
			}
		}
	})
	d, _ = New(Config{URL: url, User: "u", Password: pw("p"), PingInterval: 10 * time.Millisecond, Settle: -1})
	c, err = d.Dial(context.Background())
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
	if err := wait(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
}

func TestCloseWithoutReason(t *testing.T) {
	url := rawServer(t, func(ws *websocket.Conn) { _ = ws.Close(websocket.StatusGoingAway, "") })
	d, _ := New(Config{URL: url, User: "u", Password: pw("p"), PingInterval: -1, Settle: -1})
	c, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done, _ := run(t, c)
	if err := wait(t, done); err == nil || !strings.Contains(err.Error(), "status 1001") {
		t.Fatalf("Run = %v", err)
	}
}

func TestDialTimeoutAndCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
	url := "wss://" + ln.Addr().String() + "/console0"
	d, _ := New(Config{URL: url, User: "u", Password: pw("p"), Timeout: 50 * time.Millisecond})
	if _, err := d.Dial(context.Background()); err == nil {
		t.Fatal("expected timeout")
	}
	d, _ = New(Config{URL: url, User: "u", Password: pw("p")})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, err := d.Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestVerifyPinNoCert(t *testing.T) {
	d := &Dialer{pin: make([]byte, 32)}
	if err := d.verifyPin(tls.ConnectionState{}); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Fatalf("err = %v", err)
	}
}

func TestCloseWhileFrameQueued(t *testing.T) {
	con := console.New()
	e := serve(t, wsbmc.Config{Console: con})
	c, err := e.dialer(t, nil).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
	// Nobody runs the conn, so read blocks handing over the second frame.
	_, _ = con.Write([]byte("a"))
	time.Sleep(20 * time.Millisecond)
	_, _ = con.Write([]byte("b"))
	time.Sleep(20 * time.Millisecond)
	_ = c.Close()
	cc := c.(*conn)
	<-cc.ended
	if cc.err == nil || cc.err.Error() != "closed" {
		t.Fatalf("err = %v", cc.err)
	}
}
