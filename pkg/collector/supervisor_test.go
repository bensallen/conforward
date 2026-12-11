package collector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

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

type recorder struct {
	mu     sync.Mutex
	data   bytes.Buffer
	events []Event
}

func (r *recorder) Data(_ time.Time, p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data.Write(p)
}

func (r *recorder) Event(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.data.String()
}

func (r *recorder) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

// fakeConn emits output written to out and ends when closed or fail fires.
type fakeConn struct {
	out    chan []byte
	fail   chan error
	closed chan struct{}
	once   sync.Once

	mu     sync.Mutex
	input  bytes.Buffer
	breaks int
	brkErr error
}

func newFakeConn() *fakeConn {
	return &fakeConn{out: make(chan []byte, 16), fail: make(chan error, 1), closed: make(chan struct{})}
}

func (c *fakeConn) Run(ctx context.Context, w io.Writer) error {
	for {
		select {
		case p := <-c.out:
			_, _ = w.Write(p)
		case err := <-c.fail:
			return err
		case <-c.closed:
			return errors.New("closed")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *fakeConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.input.Write(p)
}

func (c *fakeConn) Break(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.breaks++
	return c.brkErr
}

func (c *fakeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// fakeDialer returns queued results in order, then blocks.
type fakeDialer struct {
	mu      sync.Mutex
	results []dialResult
	dials   int
	times   []time.Time
}

type dialResult struct {
	conn *fakeConn
	err  error
}

func (d *fakeDialer) push(r ...dialResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.results = append(d.results, r...)
}

func (d *fakeDialer) Dial(ctx context.Context) (Conn, error) {
	for {
		d.mu.Lock()
		if len(d.results) > 0 {
			r := d.results[0]
			d.results = d.results[1:]
			d.dials++
			d.times = append(d.times, time.Now())
			d.mu.Unlock()
			if r.err != nil {
				return nil, r.err
			}
			return r.conn, nil
		}
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

func (d *fakeDialer) Dials() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials
}

func start(t *testing.T, cfg Config) (*Supervisor, context.CancelFunc, chan error) {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return s, cancel, done
}

func TestNewErrors(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected error")
	}
	s, err := New(Config{Dialer: &fakeDialer{}, Output: &recorder{}, ReconnectMin: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.ReconnectMax != time.Hour || s.cfg.StableAfter != 30*time.Second {
		t.Fatalf("defaults: %+v", s.cfg)
	}
}

func TestDataAndInput(t *testing.T) {
	d := &fakeDialer{}
	out := &recorder{}
	s, cancel, done := start(t, Config{Name: "node01", BMC: "bmc1", Dialer: d, Output: out})
	if s.Name() != "node01" {
		t.Fatal(s.Name())
	}
	if _, err := s.Write([]byte("x")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Write before up = %v", err)
	}
	if err := s.Break(context.Background()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Break before up = %v", err)
	}
	c := newFakeConn()
	d.push(dialResult{conn: c})
	waitFor(t, "up", func() bool { return s.Status().State == StateUp })
	c.out <- []byte("boot\n")
	c.out <- nil
	waitFor(t, "data", func() bool { return out.String() == "boot\n" })
	st := s.Status()
	if st.BytesIn != 5 || st.LastData.IsZero() || st.Connects != 1 {
		t.Fatalf("status = %+v", st)
	}
	if _, err := s.Write([]byte("ls\n")); err != nil {
		t.Fatal(err)
	}
	c.brkErr = ErrUnsupported
	if err := s.Break(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Break = %v", err)
	}
	c.mu.Lock()
	if c.input.String() != "ls\n" || c.breaks != 1 {
		t.Fatalf("input %q breaks %d", c.input.String(), c.breaks)
	}
	c.mu.Unlock()

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
	done <- nil // satisfy cleanup
	ev := out.Events()
	if len(ev) != 2 || ev[0].Type != EventConnected || ev[1].Type != EventDisconnected || ev[1].Reason != "collector stopped" {
		t.Fatalf("events = %+v", ev)
	}
	if s.Status().State != StateStopped {
		t.Fatalf("state = %v", s.Status().State)
	}
}

func TestStatesAndBackoff(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		state State
	}{
		{"auth", ErrAuth, StateAuthFailed},
		{"hostkey", ErrHostKey, StateAuthFailed},
		{"hostkey changed", fmt.Errorf("%w: %w", ErrHostKey, ErrHostKeyChanged), StateHostKeyChanged},
		{"busy", ErrBusy, StateBusy},
		{"other", errors.New("connection refused"), StateBackoff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDialer{}
			d.push(dialResult{err: tt.err})
			s, _, _ := start(t, Config{Dialer: d, Output: &recorder{}, ReconnectMin: time.Hour, ReconnectMax: 2 * time.Hour})
			waitFor(t, "state", func() bool { return s.Status().State == tt.state })
			if !strings.Contains(s.Status().LastError, tt.err.Error()) {
				t.Fatalf("LastError = %q", s.Status().LastError)
			}
			// Reconnect skips the wait.
			d.push(dialResult{conn: newFakeConn()})
			s.Reconnect()
			waitFor(t, "up", func() bool { return s.Status().State == StateUp })
		})
	}
}

func TestBackoffGrowsAndResets(t *testing.T) {
	d := &fakeDialer{}
	min := 20 * time.Millisecond
	for range 4 {
		d.push(dialResult{err: errors.New("refused")})
	}
	s, _, _ := start(t, Config{Dialer: d, Output: &recorder{}, ReconnectMin: min, ReconnectMax: 60 * time.Millisecond, StableAfter: 50 * time.Millisecond})
	waitFor(t, "4 dials", func() bool { return d.Dials() == 4 })
	d.mu.Lock()
	gaps := []time.Duration{d.times[1].Sub(d.times[0]), d.times[2].Sub(d.times[1]), d.times[3].Sub(d.times[2])}
	d.mu.Unlock()
	// Jittered waits: [10,20], [20,40], [30,60] ms.
	lows := []time.Duration{10, 20, 30}
	for i, g := range gaps {
		if g < lows[i]*time.Millisecond {
			t.Errorf("gap %d = %v, want >= %vms", i, g, lows[i])
		}
	}

	// A stable session resets the backoff.
	c := newFakeConn()
	d.push(dialResult{conn: c})
	waitFor(t, "up", func() bool { return s.Status().State == StateUp })
	time.Sleep(60 * time.Millisecond)
	c.fail <- errors.New("EOF")
	waitFor(t, "backoff", func() bool { return s.Status().State == StateBackoff })
	t0 := time.Now()
	d.push(dialResult{conn: newFakeConn()})
	waitFor(t, "up again", func() bool { return s.Status().State == StateUp })
	if el := time.Since(t0); el > 45*time.Millisecond {
		t.Fatalf("reconnect after stable session took %v", el)
	}
}

func TestReconnectDropsSession(t *testing.T) {
	d := &fakeDialer{}
	c1, c2 := newFakeConn(), newFakeConn()
	d.push(dialResult{conn: c1})
	out := &recorder{}
	s, _, _ := start(t, Config{Dialer: d, Output: out, ReconnectMin: time.Hour})
	waitFor(t, "up", func() bool { return s.Status().State == StateUp })
	d.push(dialResult{conn: c2})
	s.Reconnect()
	waitFor(t, "second connect", func() bool { return s.Status().Connects == 2 })
	s.Reconnect() // drops c2; a pending signal coalesces
	s.Reconnect()
	waitFor(t, "c2 closed", func() bool {
		select {
		case <-c2.closed:
			return true
		default:
			return false
		}
	})
	ev := out.Events()
	if len(ev) < 3 || ev[1].Type != EventDisconnected || ev[1].Reason != "closed" {
		t.Fatalf("events = %+v", ev)
	}
}

func TestRunReturnsNilErrorAsEnded(t *testing.T) {
	d := &fakeDialer{}
	d.push(dialResult{conn: newFakeConn()})
	out := &recorder{}
	s, _, _ := start(t, Config{Dialer: d, Output: out, ReconnectMin: time.Hour})
	waitFor(t, "up", func() bool { return s.Status().State == StateUp })
	s.current().(*fakeConn).fail <- nil
	waitFor(t, "backoff", func() bool { return s.Status().State == StateBackoff })
	if ev := out.Events(); ev[len(ev)-1].Reason != "session ended" {
		t.Fatalf("events = %+v", ev)
	}
}

func TestCancelDuringAcquire(t *testing.T) {
	l := NewLimiter(func(string) Limit { return Limit{MaxSessions: 1} })
	rel, err := l.Acquire(context.Background(), "bmc1")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	d := &fakeDialer{}
	s, cancel, done := start(t, Config{BMC: "bmc1", Dialer: d, Output: &recorder{}, Limiter: l})
	waitFor(t, "connecting", func() bool { return s.Status().State == StateConnecting })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
	done <- nil
	if d.Dials() != 0 {
		t.Fatal("dialed while BMC full")
	}
}

func TestCancelDuringDial(t *testing.T) {
	d := &fakeDialer{}
	_, cancel, done := start(t, Config{Dialer: d, Output: &recorder{}})
	time.Sleep(5 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
	done <- nil
}

func TestCancelDuringBackoff(t *testing.T) {
	d := &fakeDialer{}
	d.push(dialResult{err: errors.New("refused")})
	s, cancel, done := start(t, Config{Dialer: d, Output: &recorder{}, ReconnectMin: time.Hour})
	waitFor(t, "backoff", func() bool { return s.Status().State == StateBackoff })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
	done <- nil
}

func TestJitter(t *testing.T) {
	if jitter(0) != 0 || jitter(1) != 1 {
		t.Fatal("small jitter")
	}
	for range 100 {
		if j := jitter(100); j < 50 || j > 100 {
			t.Fatalf("jitter(100) = %v", j)
		}
	}
}
