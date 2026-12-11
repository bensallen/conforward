package collector

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures a Supervisor.
type Config struct {
	// Name is the node name.
	Name string
	// BMC is the BMC endpoint, the key for Limiter.
	BMC string
	// Dialer opens sessions. Required.
	Dialer Dialer
	// Output receives console data and events. Required.
	Output Output
	// Limiter applies per-BMC limits. Optional.
	Limiter *Limiter
	// ReconnectMin and ReconnectMax bound the backoff. Defaults 1s and 5m.
	ReconnectMin time.Duration
	ReconnectMax time.Duration
	// StableAfter is how long a session must stay up before the backoff
	// resets to ReconnectMin. Default 30s.
	StableAfter time.Duration
}

// Status is a snapshot of a Supervisor.
type Status struct {
	State     State
	Since     time.Time
	LastError string
	Connects  uint64
	BytesIn   uint64
	LastData  time.Time
}

// Supervisor keeps one console connected and forwards its output.
type Supervisor struct {
	cfg Config
	now func() time.Time

	bytesIn  atomic.Uint64
	lastData atomic.Int64

	mu        sync.Mutex
	conn      Conn
	state     State
	since     time.Time
	lastErr   string
	connects  uint64
	reconnect chan struct{}
}

// New returns a Supervisor for cfg.
func New(cfg Config) (*Supervisor, error) {
	if cfg.Dialer == nil || cfg.Output == nil {
		return nil, errors.New("collector: Dialer and Output are required")
	}
	if cfg.ReconnectMin <= 0 {
		cfg.ReconnectMin = time.Second
	}
	if cfg.ReconnectMax < cfg.ReconnectMin {
		cfg.ReconnectMax = max(5*time.Minute, cfg.ReconnectMin)
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = 30 * time.Second
	}
	if cfg.Limiter == nil {
		cfg.Limiter = NewLimiter(nil)
	}
	return &Supervisor{
		cfg:       cfg,
		now:       time.Now,
		state:     StateStopped,
		since:     time.Now(),
		reconnect: make(chan struct{}, 1),
	}, nil
}

// Name returns the node name.
func (s *Supervisor) Name() string { return s.cfg.Name }

// Status returns the current status.
func (s *Supervisor) Status() Status {
	s.mu.Lock()
	st := Status{State: s.state, Since: s.since, LastError: s.lastErr, Connects: s.connects}
	s.mu.Unlock()
	st.BytesIn = s.bytesIn.Load()
	if ns := s.lastData.Load(); ns != 0 {
		st.LastData = time.Unix(0, ns)
	}
	return st
}

func (s *Supervisor) setState(st State, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != st {
		s.state, s.since = st, s.now()
	}
	if err != nil {
		s.lastErr = err.Error()
	}
}

// Write sends input to the console. It returns ErrNotConnected while no
// session is up.
func (s *Supervisor) Write(p []byte) (int, error) {
	c := s.current()
	if c == nil {
		return 0, ErrNotConnected
	}
	return c.Write(p)
}

// Break sends a serial break.
func (s *Supervisor) Break(ctx context.Context) error {
	c := s.current()
	if c == nil {
		return ErrNotConnected
	}
	return c.Break(ctx)
}

func (s *Supervisor) current() Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn
}

// Reconnect drops the current session, if any, and connects again without
// waiting for backoff.
func (s *Supervisor) Reconnect() {
	select {
	case s.reconnect <- struct{}{}:
	default:
	}
	if c := s.current(); c != nil {
		_ = c.Close()
	}
}

type outputWriter struct{ s *Supervisor }

func (w outputWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	t := w.s.now()
	w.s.bytesIn.Add(uint64(len(p)))
	w.s.lastData.Store(t.UnixNano())
	w.s.cfg.Output.Data(t, p)
	return len(p), nil
}

// Run connects and reconnects until ctx is done. It returns ctx.Err().
func (s *Supervisor) Run(ctx context.Context) error {
	backoff := s.cfg.ReconnectMin
	defer s.setState(StateStopped, nil)
	for {
		select {
		case <-s.reconnect:
		default:
		}
		s.setState(StateConnecting, nil)
		up, err := s.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if up >= s.cfg.StableAfter {
			backoff = s.cfg.ReconnectMin
		}
		wait := jitter(backoff)
		var timer <-chan time.Time
		switch {
		case errors.Is(err, ErrHostKeyChanged):
			s.setState(StateHostKeyChanged, err)
			wait = 0
		case errors.Is(err, ErrAuth), errors.Is(err, ErrHostKey):
			s.setState(StateAuthFailed, err)
			wait = s.cfg.ReconnectMax
		case errors.Is(err, ErrBusy):
			s.setState(StateBusy, err)
		default:
			s.setState(StateBackoff, err)
		}
		backoff = min(backoff*2, s.cfg.ReconnectMax)
		var t *time.Timer
		if wait > 0 {
			t = time.NewTimer(wait)
			timer = t.C
		}
		select {
		case <-ctx.Done():
			stop(t)
			return ctx.Err()
		case <-s.reconnect:
			stop(t)
			backoff = s.cfg.ReconnectMin
		case <-timer:
		}
	}
}

// session runs one connection attempt and reports how long it was up.
func (s *Supervisor) session(ctx context.Context) (time.Duration, error) {
	release, err := s.cfg.Limiter.Acquire(ctx, s.cfg.BMC)
	if err != nil {
		return 0, err
	}
	defer release()
	c, err := s.cfg.Dialer.Dial(ctx)
	if err != nil {
		return 0, err
	}
	start := s.now()
	s.mu.Lock()
	s.conn = c
	s.connects++
	s.mu.Unlock()
	s.setState(StateUp, nil)
	s.cfg.Output.Event(Event{Time: start, Type: EventConnected})

	err = c.Run(ctx, outputWriter{s})
	_ = c.Close()
	s.mu.Lock()
	s.conn = nil
	s.mu.Unlock()
	if err == nil {
		err = errors.New("session ended")
	}
	reason := err.Error()
	if ctx.Err() != nil {
		reason = "collector stopped"
	}
	s.cfg.Output.Event(Event{Time: s.now(), Type: EventDisconnected, Reason: reason})
	return s.now().Sub(start), fmt.Errorf("session: %w", err)
}

func stop(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

// jitter returns a random duration in [d/2, d].
func jitter(d time.Duration) time.Duration {
	if d <= 1 {
		return d
	}
	return d/2 + rand.N(d/2+1)
}
