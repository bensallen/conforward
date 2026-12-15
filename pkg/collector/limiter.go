package collector

import (
	"context"
	"sync"
	"time"
)

// Limit bounds sessions to one BMC endpoint.
type Limit struct {
	// MaxSessions caps concurrent sessions. Zero is unlimited.
	MaxSessions int
	// LoginInterval is the minimum time between login starts. Zero is no
	// pacing.
	LoginInterval time.Duration
}

// Limiter enforces per-BMC Limits across all consoles that share a BMC.
// Acquire reads the limits on each call, so a config reload applies to the
// next login.
type Limiter struct {
	limit func(bmc string) Limit
	now   func() time.Time

	mu   sync.Mutex
	bmcs map[string]*bmcState
}

type bmcState struct {
	inUse int
	next  time.Time
	wake  chan struct{}
}

// NewLimiter returns a Limiter that looks up limits with fn. A nil fn
// means no limits.
func NewLimiter(fn func(bmc string) Limit) *Limiter {
	if fn == nil {
		fn = func(string) Limit { return Limit{} }
	}
	return &Limiter{limit: fn, now: time.Now, bmcs: map[string]*bmcState{}}
}

// Acquire waits for a session slot and login turn on bmc. The caller must
// call the returned release once when the session ends.
func (l *Limiter) Acquire(ctx context.Context, bmc string) (release func(), err error) {
	for {
		lim := l.limit(bmc)
		l.mu.Lock()
		st := l.bmcs[bmc]
		if st == nil {
			st = &bmcState{wake: make(chan struct{})}
			l.bmcs[bmc] = st
		}
		if lim.MaxSessions <= 0 || st.inUse < lim.MaxSessions {
			st.inUse++
			var wait time.Duration
			if lim.LoginInterval > 0 {
				now := l.now()
				start := later(now, st.next)
				st.next = start.Add(lim.LoginInterval)
				wait = start.Sub(now)
			}
			l.mu.Unlock()
			rel := sync.OnceFunc(func() { l.release(bmc) })
			if err := sleep(ctx, wait); err != nil {
				rel()
				return nil, err
			}
			return rel, nil
		}
		wake := st.wake
		l.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (l *Limiter) release(bmc string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.bmcs[bmc]
	st.inUse--
	close(st.wake)
	st.wake = make(chan struct{})
	if st.inUse == 0 && !st.next.After(l.now()) {
		delete(l.bmcs, bmc)
	}
}

// InUse reports the sessions held on bmc.
func (l *Limiter) InUse(bmc string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st := l.bmcs[bmc]; st != nil {
		return st.inUse
	}
	return 0
}

// sleep waits for d or until ctx is done.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
