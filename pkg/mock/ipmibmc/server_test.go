package ipmibmc

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bougou/go-ipmi/pkg/client"
	"github.com/bougou/go-ipmi/pkg/command/transport"
	"github.com/bougou/go-ipmi/pkg/types"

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

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func startServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	s, err := New("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	s.Start()
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func dial(t *testing.T, s *Server, user, pass string, suite uint8) (*client.Client, error) {
	t.Helper()
	c, err := client.NewClient("127.0.0.1", s.Addr().Port, user, pass)
	if err != nil {
		t.Fatal(err)
	}
	c.WithCipherSuiteID(types.CipherSuiteID(suite)).WithTimeout(500 * time.Millisecond).WithRetry(0)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c, nil
}

func TestNewErrors(t *testing.T) {
	con := console.New()
	many := make([]User, 63)
	for i := range many {
		many[i] = User{Name: "u" + strings.Repeat("x", i%5) + string(rune('a'+i%26)), Password: "p"}
	}
	tests := []struct {
		name string
		addr string
		cfg  Config
		want string
	}{
		{"no console", "127.0.0.1:0", Config{}, "Console is required"},
		{"bad suite", "127.0.0.1:0", Config{Console: con, CipherSuites: []uint8{99}}, "unsupported cipher suite"},
		{"too many users", "127.0.0.1:0", Config{Console: con, Users: many}, "at most 62"},
		{"dup user", "127.0.0.1:0", Config{Console: con, Users: []User{{Name: "a"}, {Name: "a"}}}, "add user"},
		{"bad addr", "nope:xx", Config{Console: con}, "ipmibmc:"},
		{"listen fail", "192.0.2.1:0", Config{Console: con}, "ipmibmc:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.addr, tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestSupportedCipherSuite(t *testing.T) {
	tests := []struct {
		id   uint8
		want bool
	}{{0, true}, {3, true}, {17, true}, {4, false}, {99, false}}
	for _, tt := range tests {
		if got := SupportedCipherSuite(tt.id); got != tt.want {
			t.Errorf("SupportedCipherSuite(%d) = %v", tt.id, got)
		}
	}
}

func TestSOL(t *testing.T) {
	tests := []struct {
		name  string
		cfg   Config
		user  string
		pass  string
		suite uint8
		fail  bool
	}{
		{"default suite 17", Config{}, "ADMIN", "ADMIN", 17, false},
		{"suite 3", Config{}, "ADMIN", "ADMIN", 3, false},
		{"custom user", Config{Users: []User{{Name: "op", Password: "secret"}}, Trace: true}, "op", "secret", 17, false},
		{"restricted suites", Config{CipherSuites: []uint8{17}}, "ADMIN", "ADMIN", 17, false},
		{"bad password", Config{}, "ADMIN", "wrong", 17, true},
		{"suite not offered", Config{CipherSuites: []uint8{17}}, "ADMIN", "ADMIN", 3, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New(console.WithEcho(true))
			tt.cfg.Console = con
			s := startServer(t, tt.cfg)
			c, err := dial(t, s, tt.user, tt.pass, tt.suite)
			if tt.fail {
				if err == nil {
					t.Fatal("expected connect failure")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if _, err := c.ActivatePayload(ctx, &transport.ActivatePayloadRequest{
				PayloadType: types.PayloadTypeSOL, PayloadInstance: 1,
				EnableEncryption: true, EnableAuthentication: true,
			}); err != nil {
				t.Fatal(err)
			}
			if !s.SOLActive() {
				t.Fatal("SOL not active")
			}
			inR, inW := io.Pipe()
			out := &syncBuf{}
			done := make(chan error, 1)
			go func() { done <- c.SOLStream(ctx, inR, out) }()
			waitFor(t, 2*time.Second, func() bool { return con.Attachments() == 1 })

			_, _ = con.Write([]byte("hello from host\r\n"))
			waitFor(t, 2*time.Second, func() bool { return strings.Contains(out.String(), "hello from host") })

			_, _ = inW.Write([]byte("typed"))
			waitFor(t, 2*time.Second, func() bool { return string(con.Input()) == "typed" })
			waitFor(t, 2*time.Second, func() bool { return strings.Contains(out.String(), "typed") })

			s.DeactivateSOL()
			if s.SOLActive() {
				t.Fatal("SOL still active")
			}
			s.DeactivateSOL()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("SOLStream returned nil after forced deactivate")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("SOLStream did not end on deactivate")
			}
		})
	}
}

func TestCloseBeforeStart(t *testing.T) {
	s, err := New("127.0.0.1:0", Config{Console: console.New()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
