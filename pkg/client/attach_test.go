package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/bensallen/conforward/pkg/wire"
)

// reader collects a session's output.
type reader struct {
	mu  sync.Mutex
	out bytes.Buffer
}

func (r *reader) start(s *Session) {
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := s.Read(buf)
			r.mu.Lock()
			r.out.Write(buf[:n])
			r.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
}

func (r *reader) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.String()
}

type events struct {
	mu sync.Mutex
	ev []wire.Event
}

func (e *events) add(ev wire.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ev = append(e.ev, ev)
}

func (e *events) has(typ, msg string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.ev {
		if ev.Type == typ && strings.Contains(ev.Message, msg) {
			return true
		}
	}
	return false
}

func TestAttach(t *testing.T) {
	c := newCluster(t, 2)
	ctx := ctxT(t)
	tests := []struct {
		name string
		node string
		addr int
	}{
		{"local", "node0001", 0},
		{"redirect", "node0102", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.write(tt.node, "old output\r\n")
			var ev events
			s, err := c.dial("alice", 0).Attach(ctx, tt.node, AttachOptions{Replay: 4 << 10, Events: ev.add})
			if err != nil {
				t.Fatal(err)
			}
			if s.Node != tt.node || s.Addr != c.addrs[tt.addr] {
				t.Fatalf("session %s at %s", s.Node, s.Addr)
			}
			var r reader
			r.start(s)
			waitFor(t, "replay", func() bool { return strings.Contains(r.String(), "old output") && ev.has(wire.EventReplayEnd, "") })
			waitFor(t, "mode", func() bool { return s.Mode() == wire.ModeRW })
			c.write(tt.node, "new output\r\n")
			waitFor(t, "output", func() bool { return strings.Contains(r.String(), "new output") })
			if _, err := s.Write([]byte("ls\r")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "input", func() bool { return c.console(tt.node).input() == "ls\r" })
			if err := s.Break(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.SetMode(ctx, wire.ModeRO); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "ro", func() bool { return s.Mode() == wire.ModeRO })
			if err := s.Break(ctx); !errors.Is(err, ErrRefused) {
				t.Fatalf("ro break: %v", err)
			}
			if err := s.Takeover(ctx); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "rw", func() bool { return s.Mode() == wire.ModeRW })
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if err := s.Wait(); err != nil {
				t.Fatalf("Wait = %v", err)
			}
		})
	}
}

func TestAttachExclusive(t *testing.T) {
	c := newCluster(t, 1)
	ctx := ctxT(t)
	a, err := c.dial("alice", 0).Attach(ctx, "node0001", AttachOptions{Mode: wire.ModeRW})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var ev events
	b, err := c.dial("root", 0).Attach(ctx, "node0001", AttachOptions{Events: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	waitFor(t, "notice", func() bool { return ev.has(wire.EventNotice, "alice is writing") })
	if err := b.SetMode(ctx, wire.ModeRW); !errors.Is(err, ErrRefused) {
		t.Fatalf("SetMode = %v", err)
	}
	if err := b.Takeover(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "demoted", func() bool { return a.Mode() == wire.ModeRO })
}

func TestAttachErrors(t *testing.T) {
	c := newCluster(t, 3, func(i int, b *backend) {
		switch i {
		case 0:
			b.owners["node0902"] = "127.0.0.1:1"
		case 1:
			delete(b.consoles, "node0103")
			b.owners["node0103"] = "elsewhere.example:2222"
		}
	})
	ctx := ctxT(t)
	var re *RejectError
	var rd *RedirectError
	tests := []struct {
		name  string
		user  string
		node  string
		mode  wire.Mode
		check func(error) bool
	}{
		{"denied", "eve", "node0001", "", func(err error) bool {
			return errors.As(err, &re) && strings.Contains(re.Message, "access denied")
		}},
		{"not collected", "alice", "node0999", "", func(err error) bool {
			return errors.As(err, &re) && strings.Contains(re.Message, "not collected")
		}},
		{"invalid", "alice", "", "", func(err error) bool {
			return errors.As(err, &re) && strings.Contains(re.Message, "node is required")
		}},
		{"second redirect", "alice", "node0103", "", func(err error) bool {
			return errors.As(err, &rd) && rd.Owner == "elsewhere.example:2222" && rd.Error() == "node0103 is served by elsewhere.example:2222"
		}},
		{"owner down", "alice", "node0902", "", func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "127.0.0.1:1")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.dial(tt.user, 0).Attach(ctx, tt.node, AttachOptions{Mode: tt.mode})
			if !tt.check(err) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestAttachRemoved(t *testing.T) {
	c := newCluster(t, 1)
	s, err := c.dial("alice", 0).Attach(ctxT(t), "node0001", AttachOptions{})
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, s)
	c.console("node0001").r.Close()
	var ee *ExitError
	if err := s.Wait(); !errors.As(err, &ee) || ee.Status != wire.ExitError || !strings.Contains(ee.Message, "console removed") {
		t.Fatalf("Wait = %v", err)
	}
}

func TestSessionRequestCancelled(t *testing.T) {
	c := newCluster(t, 1)
	s, err := c.dial("alice", 0).Attach(ctxT(t), "node0001", AttachOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Takeover(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}
