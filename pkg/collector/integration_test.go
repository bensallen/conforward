package collector_test

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/collector/ipmisol"
	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/collector/wscon"
	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/ipmibmc"
	"github.com/bensallen/conforward/pkg/mock/sshbmc"
	"github.com/bensallen/conforward/pkg/mock/wsbmc"
)

type output struct {
	mu     sync.Mutex
	data   bytes.Buffer
	events []collector.Event
}

func (o *output) Data(_ time.Time, p []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data.Write(p)
}

func (o *output) Event(e collector.Event) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, e)
}

func (o *output) has(s string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Contains(o.data.String(), s)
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

func pw(s string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(s), nil } }

// TestSupervisorWithMocks runs each collector under a supervisor, drops
// the BMC side, and checks that output resumes after the reconnect.
func TestSupervisorWithMocks(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, con *console.Console) (collector.Dialer, func())
	}{
		{"ssh", func(t *testing.T, con *console.Console) (collector.Dialer, func()) {
			srv, err := sshbmc.New(sshbmc.Config{Console: con, Passwords: map[string]string{"root": "0penBmc"}})
			if err != nil {
				t.Fatal(err)
			}
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = srv.Close() })
			d, err := sshcon.New(sshcon.Config{Addr: ln.Addr().String(), User: "root", Password: pw("0penBmc"),
				HostKeyCallback: ssh.FixedHostKey(srv.HostKey())})
			if err != nil {
				t.Fatal(err)
			}
			return d, srv.DropConnections
		}},
		{"ipmi", func(t *testing.T, con *console.Console) (collector.Dialer, func()) {
			srv, err := ipmibmc.New("127.0.0.1:0", ipmibmc.Config{Console: con})
			if err != nil {
				t.Fatal(err)
			}
			srv.Start()
			t.Cleanup(func() { _ = srv.Close() })
			d, err := ipmisol.New(ipmisol.Config{Host: "127.0.0.1", Port: srv.Addr().Port, User: "ADMIN", Password: pw("ADMIN"),
				CipherSuite: 17, PacketTimeout: 300 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			return d, srv.DeactivateSOL
		}},
		{"websocket", func(t *testing.T, con *console.Console) (collector.Dialer, func()) {
			srv, err := wsbmc.New(wsbmc.Config{Console: con, Passwords: map[string]string{"root": "0penBmc"}})
			if err != nil {
				t.Fatal(err)
			}
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = srv.Close() })
			d, err := wscon.New(wscon.Config{URL: "wss://" + ln.Addr().String() + "/console0", User: "root", Password: pw("0penBmc"),
				InsecureSkipVerify: true, Settle: -1})
			if err != nil {
				t.Fatal(err)
			}
			return d, srv.DropConnections
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New()
			d, drop := tt.setup(t, con)
			out := &output{}
			s, err := collector.New(collector.Config{Name: "node01", BMC: "bmc1", Dialer: d, Output: out,
				ReconnectMin: 10 * time.Millisecond, ReconnectMax: 50 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- s.Run(ctx) }()
			defer func() {
				cancel()
				<-done
			}()

			waitFor(t, "attach", func() bool { return con.Attachments() == 1 })
			_, _ = con.Write([]byte("first boot\r\n"))
			waitFor(t, "first output", func() bool { return out.has("first boot") })
			if _, err := s.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "input", func() bool { return string(con.Input()) == "x" })

			drop()
			waitFor(t, "reconnect", func() bool { return s.Status().Connects == 2 && con.Attachments() == 1 })
			_, _ = con.Write([]byte("second boot\r\n"))
			waitFor(t, "second output", func() bool { return out.has("second boot") })

			out.mu.Lock()
			ev := append([]collector.Event(nil), out.events...)
			out.mu.Unlock()
			if len(ev) < 3 || ev[0].Type != collector.EventConnected || ev[1].Type != collector.EventDisconnected || ev[2].Type != collector.EventConnected {
				t.Fatalf("events = %+v", ev)
			}
		})
	}
}
