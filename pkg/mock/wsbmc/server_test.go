package wsbmc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/pki"
)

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

type client struct {
	user, pass string
	cert       *tls.Certificate
	roots      *x509.CertPool
}

func (c client) dial(ctx context.Context, addr, path string) (*websocket.Conn, *http.Response, error) {
	tc := &tls.Config{InsecureSkipVerify: c.roots == nil, RootCAs: c.roots, ServerName: "bmc1"}
	if c.cert != nil {
		tc.Certificates = []tls.Certificate{*c.cert}
	}
	opts := &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}},
		HTTPHeader: http.Header{},
	}
	if c.user != "" {
		opts.HTTPHeader.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.user+":"+c.pass)))
	}
	return websocket.Dial(ctx, "wss://"+addr+path, opts)
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// readUntil reads binary messages until want has been seen.
func readUntil(t *testing.T, ctx context.Context, c *websocket.Conn, want string) {
	t.Helper()
	var got bytes.Buffer
	for !strings.Contains(got.String(), want) {
		typ, p, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read: %v (got %q)", err, got.String())
		}
		if typ != websocket.MessageBinary {
			t.Fatalf("message type = %v", typ)
		}
		got.Write(p)
	}
}

func closeReason(err error) string {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return "err: " + err.Error()
}

func TestNewErrors(t *testing.T) {
	con := console.New()
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"no console", Config{}, "Console is required"},
		{"bad mapping", Config{Console: con, CertMapping: "Serial"}, "unknown CertMapping"},
		{"strict without CA", Config{Console: con, TLSStrict: true}, "requires ClientCAs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
	t.Run("cert", func(t *testing.T) {
		old := selfSigned
		selfSigned = func(...string) (tls.Certificate, error) { return tls.Certificate{}, errors.New("boom") }
		defer func() { selfSigned = old }()
		if _, err := New(Config{Console: con}); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestBasicAuthConsoles(t *testing.T) {
	def := console.New(console.WithEcho(true))
	host2 := console.New()
	srv, addr := start(t, Config{
		Console:   def,
		Consoles:  map[string]*console.Console{"hypervisor": host2},
		Passwords: map[string]string{"root": "0penBmc"},
		AuthDelay: time.Millisecond,
	})
	root := client{user: "root", pass: "0penBmc"}
	tests := []struct {
		path string
		con  *console.Console
	}{
		{"/console0", def},
		{"/console0/", def},
		{"/console/default", def},
		{"/console/hypervisor/", host2},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			ctx := ctxT(t)
			c, _, err := root.dial(ctx, addr, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			waitFor(t, func() bool { return tt.con.Attachments() == 1 })
			_, _ = tt.con.Write([]byte("hello " + tt.path + "\r\n"))
			readUntil(t, ctx, c, "hello "+tt.path)
			if err := c.Write(ctx, websocket.MessageText, []byte("txt")); err != nil {
				t.Fatal(err)
			}
			if err := c.Write(ctx, websocket.MessageBinary, []byte("bin")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return bytes.HasSuffix(tt.con.Input(), []byte("txtbin")) })
			_ = c.Close(websocket.StatusNormalClosure, "")
			waitFor(t, func() bool { return tt.con.Attachments() == 0 && srv.Sessions() == 0 })
		})
	}
	if srv.AuthAttempts() != len(tests) {
		t.Fatalf("AuthAttempts = %d", srv.AuthAttempts())
	}
	if srv.Certificate().Subject.CommonName != "" {
		t.Fatalf("cert CN = %q", srv.Certificate().Subject.CommonName)
	}
}

func TestAuthFailures(t *testing.T) {
	tests := []struct {
		name       string
		cfg        Config
		c          client
		status     int
		wwwAuth    string
		wantReason string
	}{
		{"no credentials", Config{}, client{}, 401, "Basic", ""},
		{"wrong password", Config{}, client{user: "root", pass: "x"}, 401, "Basic", ""},
		{"unknown user", Config{}, client{user: "bob", pass: "0penBmc"}, 401, "Basic", ""},
		{"empty password user", Config{Passwords: map[string]string{"svc": ""}}, client{user: "svc", pass: ""}, 401, "Basic", ""},
		{"basic disabled", Config{DisableBasicAuth: true}, client{user: "root", pass: "0penBmc"}, 401, "", ""},
		{"no privilege", Config{NoConsolePrivilege: []string{"root"}}, client{user: "root", pass: "0penBmc"}, 403, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			cfg.Console = console.New()
			if cfg.Passwords == nil {
				cfg.Passwords = map[string]string{"root": "0penBmc"}
			}
			_, addr := start(t, cfg)
			_, resp, err := tt.c.dial(ctxT(t), addr, "/console0")
			if err == nil {
				t.Fatal("expected error")
			}
			if resp == nil || resp.StatusCode != tt.status || resp.Header.Get("WWW-Authenticate") != tt.wwwAuth {
				t.Fatalf("resp = %+v", resp)
			}
		})
	}
}

func TestCloseReasons(t *testing.T) {
	closed := console.New()
	_ = closed.Close()
	tests := []struct {
		name string
		cfg  Config
		path string
		want string
	}{
		{"unknown console", Config{}, "/console/nope", ReasonUnknownConsole},
		{"console closed", Config{Console: closed}, "/console0", ReasonHostPortError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			if cfg.Console == nil {
				cfg.Console = console.New()
			}
			cfg.Passwords = map[string]string{"root": "pw"}
			_, addr := start(t, cfg)
			ctx := ctxT(t)
			c, _, err := client{user: "root", pass: "pw"}.dial(ctx, addr, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			_, _, err = c.Read(ctx)
			if got := closeReason(err); got != tt.want {
				t.Fatalf("close reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMaxSessions(t *testing.T) {
	con := console.New()
	srv, addr := start(t, Config{Console: con, Passwords: map[string]string{"root": "pw"}, MaxSessions: 1})
	ctx := ctxT(t)
	root := client{user: "root", pass: "pw"}
	c1, _, err := root.dial(ctx, addr, "/console0")
	if err != nil {
		t.Fatal(err)
	}
	defer c1.CloseNow()
	waitFor(t, func() bool { return srv.Sessions() == 1 })
	c2, _, err := root.dial(ctx, addr, "/console/default")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.CloseNow()
	if _, _, err := c2.Read(ctx); closeReason(err) != ReasonMaxSessions {
		t.Fatalf("err = %v", err)
	}
	_ = c1.CloseNow()
	waitFor(t, func() bool { return srv.Sessions() == 0 })
}

func TestMTLS(t *testing.T) {
	ca, _ := pki.NewCA("bmc client ca")
	other, _ := pki.NewCA("other ca")
	srvCA, _ := pki.NewCA("bmc server ca")
	srvCert, _ := srvCA.Server("bmc1", "127.0.0.1")
	issue := func(c tls.Certificate, err error) *tls.Certificate {
		if err != nil {
			t.Fatal(err)
		}
		return &c
	}
	cnRoot := issue(ca.Client("root"))
	cnBob := issue(ca.Client("bob"))
	upnRoot := issue(ca.Client("ignored", pki.WithUPN("root@example.com")))
	upnWrong := issue(ca.Client("root", pki.WithUPN("root@elsewhere.org")))
	foreign := issue(other.Client("root"))
	noClientAuth := issue(ca.Client("root", pki.WithoutClientAuth()))
	chained := *cnRoot
	chained.Certificate = append(chained.Certificate, ca.Cert.Raw)

	tests := []struct {
		name    string
		mapping CertMapping
		strict  bool
		c       client
		ok      bool
		hsFail  bool
	}{
		{"cn", CommonName, false, client{cert: cnRoot}, true, false},
		{"cn with chain", CommonName, false, client{cert: &chained}, true, false},
		{"cn unknown user", CommonName, false, client{cert: cnBob}, false, false},
		{"upn", UserPrincipalName, false, client{cert: upnRoot}, true, false},
		{"upn wrong domain", UserPrincipalName, false, client{cert: upnWrong}, false, false},
		{"whole maps nobody", Whole, false, client{cert: cnRoot}, false, false},
		{"foreign ca", CommonName, false, client{cert: foreign}, false, false},
		{"no clientAuth usage", CommonName, false, client{cert: noClientAuth}, false, false},
		{"fallback to basic", CommonName, false, client{cert: foreign, user: "root", pass: "pw"}, true, false},
		{"strict cn", CommonName, true, client{cert: cnRoot}, true, false},
		{"strict no cert", CommonName, true, client{user: "root", pass: "pw"}, false, true},
		{"strict foreign", CommonName, true, client{cert: foreign}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New()
			_, addr := start(t, Config{
				Console:     con,
				Passwords:   map[string]string{"root": "pw", "nobody": ""},
				ClientCAs:   ca.Pool(),
				CertMapping: tt.mapping,
				Hostname:    "bmc1.example.com",
				TLSStrict:   tt.strict,
				Certificate: srvCert,
			})
			tt.c.roots = srvCA.Pool()
			ctx := ctxT(t)
			c, resp, err := tt.c.dial(ctx, addr, "/console0")
			if !tt.ok {
				if err == nil {
					c.CloseNow()
					t.Fatal("expected error")
				}
				if tt.hsFail != (resp == nil) {
					t.Fatalf("handshake failure = %v, resp = %v, err = %v", resp == nil, resp, err)
				}
				if resp != nil && resp.StatusCode != 401 {
					t.Fatalf("status = %d", resp.StatusCode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			waitFor(t, func() bool { return con.Attachments() == 1 })
			_, _ = con.Write([]byte("mtls ok\r\n"))
			readUntil(t, ctx, c, "mtls ok")
		})
	}
}

func TestUPNMatch(t *testing.T) {
	tests := []struct {
		upn, host string
		want      bool
	}{
		{"root@bmc1.example.com", "bmc1.example.com", true},
		{"root@BMC1", "bmc1", true},
		{"root@example.com", "bmc1.example.com", true},
		{"root@EXAMPLE.com", "bmc1.example.com", true},
		{"root@com", "bmc1.example.com", false},
		{"root@other.com", "bmc1.example.com", false},
		{"root@a.bmc1.example.com", "bmc1.example.com", false},
		{"root@", "bmc1", false},
		{"root", "bmc1", false},
	}
	for _, tt := range tests {
		t.Run(tt.upn+"/"+tt.host, func(t *testing.T) {
			if got := UPNMatch(tt.upn, tt.host); got != tt.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestPings(t *testing.T) {
	tests := []struct {
		name   string
		read   bool
		closes bool
	}{
		// coder/websocket answers pings only while reading.
		{"reader answers", true, false},
		{"silent client times out", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New()
			srv, addr := start(t, Config{Console: con, Passwords: map[string]string{"root": "pw"}, PingInterval: 5 * time.Millisecond})
			ctx := ctxT(t)
			c, _, err := client{user: "root", pass: "pw"}.dial(ctx, addr, "/console0")
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			if tt.read {
				go func() {
					for {
						if _, _, err := c.Read(ctx); err != nil {
							return
						}
					}
				}()
			}
			waitFor(t, func() bool { return srv.Sessions() == 1 })
			time.Sleep(50 * time.Millisecond)
			if tt.closes {
				// The server's ping blocks without a pong; dropping the
				// client ends it.
				_ = c.CloseNow()
				waitFor(t, func() bool { return srv.Sessions() == 0 })
				return
			}
			if srv.Sessions() != 1 {
				t.Fatal("session dropped while client was answering pings")
			}
		})
	}
}

func TestPingFailure(t *testing.T) {
	con := console.New()
	srv, addr := start(t, Config{Console: con, Passwords: map[string]string{"root": "pw"}, PingInterval: 5 * time.Millisecond})
	ctx := ctxT(t)
	c, _, err := client{user: "root", pass: "pw"}.dial(ctx, addr, "/console0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	waitFor(t, func() bool { return srv.Sessions() == 1 })
	// Closing the underlying connection server-side makes the in-flight
	// ping fail.
	srv.DropConnections()
	waitFor(t, func() bool { return srv.Sessions() == 0 })
}

func TestConsoleClosedMidSession(t *testing.T) {
	con := console.New()
	_, addr := start(t, Config{Console: con, Passwords: map[string]string{"root": "pw"}, PingInterval: -1})
	ctx := ctxT(t)
	c, _, err := client{user: "root", pass: "pw"}.dial(ctx, addr, "/console0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	waitFor(t, func() bool { return con.Attachments() == 1 })
	_ = con.Close()
	if _, _, err := c.Read(ctx); closeReason(err) != ReasonHostPortError {
		t.Fatalf("err = %v", err)
	}
}

func TestClientGoneWhileStreaming(t *testing.T) {
	con := console.New()
	srv, addr := start(t, Config{Console: con, Passwords: map[string]string{"root": "pw"}})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		line := bytes.Repeat([]byte("x"), 1024)
		for ctx.Err() == nil {
			_, _ = con.Write(line)
		}
	})
	defer func() { cancel(); wg.Wait() }()
	for range 5 {
		c, _, err := client{user: "root", pass: "pw"}.dial(ctxT(t), addr, "/console0")
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = c.Read(ctxT(t))
		_ = c.CloseNow()
		waitFor(t, func() bool { return srv.Sessions() == 0 })
	}
}

func TestHandleEdges(t *testing.T) {
	tests := []struct {
		name      string
		closeSrv  bool
		websocket bool
		status    int
	}{
		{"plain GET", false, false, http.StatusUpgradeRequired},
		{"after Close", true, true, http.StatusSwitchingProtocols},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, err := New(Config{Console: console.New(), Passwords: map[string]string{"root": "pw"}})
			if err != nil {
				t.Fatal(err)
			}
			if tt.closeSrv {
				_ = srv.Close()
			}
			hs := httptest.NewServer(http.HandlerFunc(srv.handle))
			defer hs.Close()
			if tt.websocket {
				c, resp, err := websocket.Dial(ctxT(t), "ws"+strings.TrimPrefix(hs.URL, "http"), &websocket.DialOptions{
					HTTPHeader: http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("root:pw"))}},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer c.CloseNow()
				if resp.StatusCode != tt.status {
					t.Fatalf("status = %d", resp.StatusCode)
				}
				if _, _, err := c.Read(ctxT(t)); err == nil {
					t.Fatal("expected closed connection")
				}
				return
			}
			req, _ := http.NewRequest("GET", hs.URL, nil)
			req.SetBasicAuth("root", "pw")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d", resp.StatusCode)
			}
		})
	}
}

func TestLifecycle(t *testing.T) {
	con := console.New()
	srv, err := New(Config{Console: con, Passwords: map[string]string{"root": "pw"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_ = ln.Close()
	if err := srv.Serve(ln); err == nil {
		t.Fatalf("Serve on closed listener = %v", err)
	}
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln2) }()
	ctx := ctxT(t)
	c, _, err := client{user: "root", pass: "pw"}.dial(ctx, ln2.Addr().String(), "/console0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	waitFor(t, func() bool { return srv.Sessions() == 1 })
	srv.DropConnections()
	if _, _, err := c.Read(ctx); err == nil {
		t.Fatal("expected read error after drop")
	}
	waitFor(t, func() bool { return srv.Sessions() == 0 })
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve = %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(ln2); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve after Close = %v", err)
	}
	if srv.track(nil) {
		t.Fatal("track after Close succeeded")
	}
}
