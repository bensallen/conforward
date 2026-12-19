package ipmisol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bougou/go-ipmi/pkg/client"
	"github.com/bougou/go-ipmi/pkg/command/transport"
	"github.com/bougou/go-ipmi/pkg/types"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/ipmibmc"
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
		time.Sleep(2 * time.Millisecond)
	}
}

func pw(s string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(s), nil } }

func serve(t *testing.T, cfg ipmibmc.Config) *ipmibmc.Server {
	t.Helper()
	s, err := ipmibmc.New("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func dialer(t *testing.T, s *ipmibmc.Server, mod func(*Config)) *Dialer {
	t.Helper()
	cfg := Config{Host: "127.0.0.1", Port: s.Addr().Port, User: "ADMIN", Password: pw("ADMIN"),
		CipherSuite: 17, Timeout: 3 * time.Second, PacketTimeout: 300 * time.Millisecond}
	if mod != nil {
		mod(&cfg)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestNew(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{"no host", Config{User: "u", Password: pw("p")}},
		{"no user", Config{Host: "h", Password: pw("p")}},
		{"no password", Config{Host: "h", User: "u"}},
		{"bad suite", Config{Host: "h", User: "u", Password: pw("p"), CipherSuite: -2}},
		{"suite too big", Config{Host: "h", User: "u", Password: pw("p"), CipherSuite: 256}},
	}
	for _, tt := range tests {
		if _, err := New(tt.cfg); err == nil {
			t.Errorf("%s: expected error", tt.name)
		}
	}
	d, err := New(Config{Host: "bmc1", User: "u", Password: pw("p"), CipherSuite: AutoCipherSuite})
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg.Port != 623 || d.cfg.Timeout != 15*time.Second || d.cfg.PacketTimeout != 2*time.Second || d.Addr() != "bmc1:623" {
		t.Fatalf("defaults %+v", d.cfg)
	}
}

func TestSOL(t *testing.T) {
	for _, suite := range []int{17, 3, AutoCipherSuite} {
		t.Run(fmt.Sprint(suite), func(t *testing.T) {
			con := console.New(console.WithEcho(true))
			s := serve(t, ipmibmc.Config{Console: con})
			d := dialer(t, s, func(c *Config) { c.CipherSuite = suite })
			c, err := d.Dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !s.SOLActive() {
				t.Fatal("SOL not active")
			}
			out := &syncBuf{}
			done := make(chan error, 1)
			go func() { done <- c.Run(context.Background(), out) }()
			waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
			_, _ = con.Write([]byte("BIOS POST\r\n"))
			waitFor(t, "output", func() bool { return strings.Contains(out.String(), "BIOS POST") })
			if _, err := c.Write([]byte("root\r")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "input", func() bool { return string(con.Input()) == "root\r" })
			if err := c.Break(context.Background()); err != nil {
				t.Fatalf("Break = %v", err)
			}
			waitFor(t, "break", func() bool { return con.Breaks() == 1 })
			_ = c.Close()
			select {
			case err := <-done:
				if err == nil || err.Error() != "closed" {
					t.Fatalf("Run = %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not end on Close")
			}
			waitFor(t, "deactivated", func() bool { return !s.SOLActive() })
			if _, err := c.Write([]byte("x")); err == nil {
				t.Fatal("Write after Close: expected error")
			}
		})
	}
}

// TestStopUnderTraffic stops a session while the BMC streams output,
// by Close and by context cancel. A receive loop that checks for stop
// only on a read timeout never stops here, and Close waits out its
// deactivate timeout.
func TestStopUnderTraffic(t *testing.T) {
	for _, how := range []string{"close", "cancel"} {
		t.Run(how, func(t *testing.T) {
			con := console.New()
			s := serve(t, ipmibmc.Config{Console: con})
			c, err := dialer(t, s, nil).Dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			out := &syncBuf{}
			done := make(chan error, 1)
			go func() { done <- c.Run(ctx, out) }()
			flood := make(chan struct{})
			defer close(flood)
			go func() {
				for {
					select {
					case <-flood:
						return
					case <-time.After(5 * time.Millisecond):
						_, _ = con.Write([]byte("steady output line\r\n"))
					}
				}
			}()
			waitFor(t, "output", func() bool { return strings.Count(out.String(), "steady") > 20 })
			start := time.Now()
			if how == "close" {
				_ = c.Close()
			} else {
				cancel()
			}
			<-done
			_ = c.Close()
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("stop took %s", d)
			}
		})
	}
}

func TestRunEnds(t *testing.T) {
	tests := []struct {
		name string
		end  func(s *ipmibmc.Server, cancel context.CancelFunc)
		want func(error) bool
	}{
		{"cancel", func(_ *ipmibmc.Server, cancel context.CancelFunc) { cancel() },
			func(err error) bool { return errors.Is(err, context.Canceled) }},
		{"deactivated by another user", func(s *ipmibmc.Server, _ context.CancelFunc) { s.DeactivateSOL() },
			func(err error) bool { return err != nil && strings.Contains(err.Error(), "deactivation") }},
		{"BMC gone", func(s *ipmibmc.Server, _ context.CancelFunc) { _ = s.Close() },
			func(err error) bool { return err != nil }},
		{"session lost", nil,
			func(err error) bool { return err != nil && err.Error() == "IPMI session lost" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New()
			s := serve(t, ipmibmc.Config{Console: con})
			c, err := dialer(t, s, nil).Dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- c.Run(ctx, &syncBuf{}) }()
			waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
			if tt.end != nil {
				tt.end(s, cancel)
			} else {
				_ = c.(*conn).c.Close(context.Background())
			}
			select {
			case err := <-done:
				if !tt.want(err) {
					t.Fatalf("Run = %v", err)
				}
			case <-time.After(40 * time.Second):
				t.Fatal("Run did not end")
			}
		})
	}
}

func TestDialErrors(t *testing.T) {
	con := console.New()
	s := serve(t, ipmibmc.Config{Console: con, CipherSuites: []uint8{17}})
	tests := []struct {
		name string
		mod  func(*Config)
		want error
		text string
	}{
		{"bad password", func(c *Config) { c.Password = pw("wrong") }, collector.ErrAuth, ""},
		{"unknown user", func(c *Config) { c.User = "nobody" }, collector.ErrAuth, ""},
		{"suite not offered", func(c *Config) { c.CipherSuite = 3 }, nil, "ipmisol:"},
		{"password error", func(c *Config) { c.Password = func() ([]byte, error) { return nil, errors.New("no cred") } }, nil, "password: no cred"},
		{"user too long", func(c *Config) { c.User = strings.Repeat("u", 20) }, nil, "too long"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := dialer(t, s, tt.mod).Dial(context.Background())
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

func TestDialNoBMC(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	d, _ := New(Config{Host: "127.0.0.1", Port: port, User: "u", Password: pw("p"), CipherSuite: 17,
		Timeout: 300 * time.Millisecond, PacketTimeout: 50 * time.Millisecond})
	if _, err := d.Dial(context.Background()); err == nil {
		t.Fatal("expected timeout")
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	d.cfg.Timeout = 5 * time.Second
	if _, err := d.Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestBusyAndSteal(t *testing.T) {
	con := console.New()
	s := serve(t, ipmibmc.Config{Console: con})
	first, err := dialer(t, s, nil).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	firstDone := make(chan error, 1)
	go func() { firstDone <- first.Run(context.Background(), &syncBuf{}) }()

	if _, err := dialer(t, s, nil).Dial(context.Background()); !errors.Is(err, collector.ErrBusy) {
		t.Fatalf("no steal: err = %v", err)
	}

	second, err := dialer(t, s, func(c *Config) { c.Steal = true }).Dial(context.Background())
	if err != nil {
		t.Fatalf("steal: %v", err)
	}
	defer second.Close()
	select {
	case err := <-firstDone:
		if err == nil {
			t.Fatal("first Run returned nil")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stolen session did not end")
	}
}

type fakePayloader struct{ act, deact []error }

func (f *fakePayloader) ActivatePayload(context.Context, *transport.ActivatePayloadRequest) (*transport.ActivatePayloadResponse, error) {
	err := f.act[0]
	f.act = f.act[1:]
	return nil, err
}

func (f *fakePayloader) DeactivatePayload(context.Context, *transport.DeactivatePayloadRequest) (*transport.DeactivatePayloadResponse, error) {
	return nil, f.deact[0]
}

func TestActivate(t *testing.T) {
	active := types.NewResponseError(types.CodeActivatePayloadAlreadyActive, "")
	limit := types.NewResponseError(types.CodeActivatePayloadActivationLimitReached, "")
	tests := []struct {
		name  string
		steal bool
		f     *fakePayloader
		want  error
		text  string
	}{
		{"ok", false, &fakePayloader{act: []error{nil}}, nil, ""},
		{"busy", false, &fakePayloader{act: []error{active}}, collector.ErrBusy, ""},
		{"limit", false, &fakePayloader{act: []error{limit}}, collector.ErrBusy, ""},
		{"steal ok", true, &fakePayloader{act: []error{active, nil}, deact: []error{nil}}, nil, ""},
		{"steal deactivate fails", true, &fakePayloader{act: []error{active}, deact: []error{errors.New("denied")}}, nil, "steal SOL: denied"},
		{"steal still busy", true, &fakePayloader{act: []error{active, active}, deact: []error{nil}}, collector.ErrBusy, ""},
		{"other", false, &fakePayloader{act: []error{errors.New("timeout")}}, nil, "activate SOL: timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Dialer{cfg: Config{Steal: tt.steal}}
			err := d.activate(context.Background(), tt.f)
			switch {
			case tt.want == nil && tt.text == "":
				if err != nil {
					t.Fatal(err)
				}
			case tt.want != nil && !errors.Is(err, tt.want):
				t.Fatalf("err = %v, want %v", err, tt.want)
			case tt.text != "" && (err == nil || err.Error() != tt.text):
				t.Fatalf("err = %v, want %q", err, tt.text)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		err  error
		want error
	}{
		{client.ErrRAKPAuthentication, collector.ErrAuth},
		{fmt.Errorf("connect20 failed: %v", types.NewRmcpStatusError(types.RmcpStatusCodeUnauthorizedName)), collector.ErrAuth},
		{types.NewRmcpStatusError(types.RmcpStatusCodeUnauthorizedName), collector.ErrAuth},
		{types.NewRmcpStatusError(types.RmcpStatusCodeUnauthorizedRoleOfPriLevel), collector.ErrAuth},
		{types.NewRmcpStatusError(types.RmcpStatusCodeInvalidRole), collector.ErrAuth},
		{types.NewRmcpStatusError(types.RmcpStatusCodeNoResToCreateSess), collector.ErrBusy},
		{types.NewRmcpStatusError(types.RmcpStatusCodeNoResToCreateSessAtRole), collector.ErrBusy},
		{types.NewRmcpStatusError(types.RmcpStatusCodeNoCipherSuiteMatch), nil},
		{errors.New("other"), nil},
	}
	for _, tt := range tests {
		got := classify(tt.err)
		if tt.want == nil {
			if got != tt.err {
				t.Errorf("classify(%v) = %v", tt.err, got)
			}
			continue
		}
		if !errors.Is(got, tt.want) {
			t.Errorf("classify(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}
