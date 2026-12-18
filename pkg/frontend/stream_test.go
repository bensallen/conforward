package frontend

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/wire"
)

// fakeChannel is an ssh.Channel whose writes block while stalled.
type fakeChannel struct {
	mu      sync.Mutex
	stdout  bytes.Buffer
	stderr  bytes.Buffer
	reqs    []string
	closed  bool
	stall   chan struct{} // writes wait for this to close
	waiting atomic.Int32  // writes waiting on stall
	failErr error
}

func newFakeChannel() *fakeChannel {
	c := &fakeChannel{stall: make(chan struct{})}
	close(c.stall)
	return c
}

func (c *fakeChannel) write(b *bytes.Buffer, p []byte) (int, error) {
	c.waiting.Add(1)
	<-c.stall
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.EOF
	}
	if c.failErr != nil {
		return 0, c.failErr
	}
	return b.Write(p)
}

func (c *fakeChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *fakeChannel) Write(p []byte) (int, error) { return c.write(&c.stdout, p) }
func (c *fakeChannel) CloseWrite() error           { return nil }
func (c *fakeChannel) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}
func (c *fakeChannel) SendRequest(name string, _ bool, _ []byte) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, name)
	return true, nil
}
func (c *fakeChannel) Stderr() io.ReadWriter { return stderrOf{c} }

type stderrOf struct{ c *fakeChannel }

func (s stderrOf) Read([]byte) (int, error)    { return 0, io.EOF }
func (s stderrOf) Write(p []byte) (int, error) { return s.c.write(&s.c.stderr, p) }

func (c *fakeChannel) errs() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stderr.String()
}

var _ ssh.Channel = (*fakeChannel)(nil)

func testStream(ch *fakeChannel, lib, pty bool) *stream {
	c := &conn{srv: &Server{now: time.Now, drainTimeout: 50 * time.Millisecond}}
	return c.newStream(ch, lib, pty)
}

func TestFormat(t *testing.T) {
	tests := []struct {
		e    wire.Event
		pty  bool
		want string
	}{
		{wire.Event{Type: wire.EventLost, Node: "n1", Lost: 7}, false, "[conforward] n1: 7 bytes lost (output too slow)\n"},
		{wire.Event{Type: wire.EventNotice, Message: "a\x1b[2J\nb\x7f"}, true, "[conforward] a [2J b \r\n"},
		{wire.Event{Type: wire.EventRedirect, Node: "n1", Owner: "cf2"}, false, "[conforward] n1 is served by cf2\n"},
		{wire.Event{Type: "connected", Node: "n1"}, false, "[conforward] n1: connected\n"},
	}
	for _, tt := range tests {
		st := &stream{pty: tt.pty}
		if got := st.format(tt.e); got != tt.want {
			t.Errorf("format(%+v) = %q, want %q", tt.e, got, tt.want)
		}
	}
}

func TestStreamExitPlainError(t *testing.T) {
	ch := newFakeChannel()
	st := testStream(ch, false, false)
	st.exit(errors.New("boom"))
	st.exit(nil) // once
	if !strings.Contains(ch.errs(), "[conforward] boom") || len(ch.reqs) != 1 || !ch.closed {
		t.Errorf("stderr %q reqs %v closed %v", ch.errs(), ch.reqs, ch.closed)
	}
}

// TestStreamStalled checks nothing blocks forever on a client that stopped
// reading: queued events, the exit message, and the exit itself.
func TestStreamStalled(t *testing.T) {
	ch := newFakeChannel()
	ch.stall = make(chan struct{})
	st := testStream(ch, true, false)
	// Fill the queue behind a writer blocked on the first event.
	waitFor(t, "full queue behind a blocked writer", func() bool {
		st.tryEvent(wire.Event{Type: wire.EventNotice}) // drops once full
		return ch.waiting.Load() > 0 && len(st.events) == eventQueue
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st.event(ctx, wire.Event{Type: wire.EventNotice}) // full: returns on ctx
	start := time.Now()
	st.exit(fail(wire.ExitError, "never written"))
	if d := time.Since(start); d < 2*st.drain {
		t.Errorf("exit returned after %v without waiting", d)
	}
	st.tryEvent(wire.Event{Type: wire.EventNotice})       // after quit
	st.event(context.Background(), wire.Event{Type: "x"}) // after quit
	close(ch.stall)
	<-st.done
}

func TestStreamWriteError(t *testing.T) {
	ch := newFakeChannel()
	ch.failErr = errors.New("gone")
	st := testStream(ch, true, false)
	st.tryEvent(wire.Event{Type: wire.EventNotice})
	<-st.done
	// writeEvents is gone: event must not block on a full queue.
	for range eventQueue + 1 {
		st.event(context.Background(), wire.Event{Type: wire.EventNotice})
	}
	st.exit(fail(wire.ExitError, "lost"))
}

// TestHandlersClientGone runs handlers on a channel whose writes fail or
// whose context is done, as when the client disconnects mid-command.
func TestHandlersClientGone(t *testing.T) {
	h := newHarness(t, nil)
	h.console("node0001").write("a\nb\n")
	root := &conn{srv: h.srv, id: authzID("root", "admins")}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tt := range []struct {
		name string
		run  func(context.Context, *stream) error
	}{
		{"tail", func(ctx context.Context, st *stream) error { return root.tail(ctx, st, wire.Tail{Nodes: "node0001"}) }},
		{"tail follow", func(ctx context.Context, st *stream) error {
			return root.tail(ctx, st, wire.Tail{Nodes: "node0001", Follow: true, Bytes: 1})
		}},
		{"nodes", func(ctx context.Context, st *stream) error { return root.nodes(ctx, st, wire.Nodes{}) }},
		{"who", func(_ context.Context, st *stream) error { return root.who(st, wire.Who{}) }},
		{"admin", func(ctx context.Context, st *stream) error {
			return root.admin(ctx, st, "rekey", "node0001", nil, func(n string, _ Location) wire.Result { return wire.Result{Node: n} })
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := h.start(h.dial("alice"), "node0001", false)
			a.waitErr("mode (rw)")
			b := h.start(h.dial("alice"), "node0002", false)
			b.waitErr("mode (rw)")
			ch := newFakeChannel()
			ch.failErr = errors.New("gone")
			if err := tt.run(context.Background(), testStream(ch, false, false)); err != nil {
				t.Errorf("write error: %v", err)
			}
			if err := tt.run(done, testStream(newFakeChannel(), false, false)); err != nil {
				t.Errorf("cancelled: %v", err)
			}
			a.detach()
			b.detach()
		})
	}
	// follow stops when the client stops taking output.
	ch := newFakeChannel()
	st := testStream(ch, true, false)
	w := &tailWriter{st: st, node: "node0001"}
	cur := h.console("node0001").r.Cursor(0)
	fin := make(chan struct{})
	go func() {
		w.follow(context.Background(), cur)
		close(fin)
	}()
	ch.mu.Lock()
	ch.failErr = errors.New("gone")
	ch.mu.Unlock()
	h.console("node0001").write("c\n")
	<-fin
}

func TestDetachedModeChange(t *testing.T) {
	h := newHarness(t, nil)
	c := &conn{srv: h.srv, id: authzID("alice")}
	ss, err := c.prepareAttach(wire.Attach{Node: "node0001"})
	if err != nil {
		t.Fatal(err)
	}
	ss.register(context.Background(), testStream(newFakeChannel(), false, false))
	ss.unregister()
	if err := ss.setMode(wire.ModeRO); err == nil {
		t.Error("mode change on a detached session")
	}
	if err := ss.changeMode("xx", false); err == nil {
		t.Error("bad mode accepted")
	}
	if e := fail(1, "m %d", 1); e.Error() != "m 1" {
		t.Errorf("Error() = %q", e.Error())
	}
}

// fakeNewChannel is a channel open the client abandons before Accept.
type fakeNewChannel struct{ typ string }

func (f fakeNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, errors.New("connection closed")
}
func (f fakeNewChannel) Reject(ssh.RejectionReason, string) error { return nil }
func (f fakeNewChannel) ChannelType() string                      { return f.typ }
func (f fakeNewChannel) ExtraData() []byte                        { return []byte(`{}`) }

func TestAcceptFails(t *testing.T) {
	c := &conn{srv: &Server{}}
	c.channel(context.Background(), fakeNewChannel{"session"})
	c.channel(context.Background(), fakeNewChannel{wire.ChanStatus})
}

func authzID(user string, groups ...string) authz.Identity {
	return authz.Identity{User: user, Groups: groups}
}

// TestStreamWriteBatch blocks the channel on one write. Writes that
// arrive meanwhile must go out together in one later write, and a
// failed write must fail every writer in its batch.
func TestStreamWriteBatch(t *testing.T) {
	for _, fail := range []bool{false, true} {
		ch := newFakeChannel()
		ch.stall = make(chan struct{})
		st := testStream(ch, true, false)
		errs := make(chan error, 3)
		write := func(s string) {
			_, err := st.Write([]byte(s))
			errs <- err
		}
		go write("a")
		waitFor(t, "first write blocked", func() bool { return ch.waiting.Load() == 1 })
		go write("b")
		go write("c")
		waitFor(t, "writers queued", func() bool {
			st.outMu.Lock()
			defer st.outMu.Unlock()
			return len(st.pend) == 2
		})
		if fail {
			ch.mu.Lock()
			ch.failErr = errors.New("gone")
			ch.mu.Unlock()
		}
		close(ch.stall)
		for range 3 {
			if err := <-errs; (err != nil) != fail {
				t.Errorf("fail=%v: write error %v", fail, err)
			}
		}
		if fail {
			if _, err := st.Write([]byte("d")); err == nil {
				t.Error("write after a failure succeeded")
			}
			continue
		}
		if got := ch.stdout.String(); got != "abc" && got != "acb" {
			t.Errorf("stdout %q", got)
		}
		if n := ch.waiting.Load(); n != 2 {
			t.Errorf("%d channel writes, want 2", n)
		}
	}
}
