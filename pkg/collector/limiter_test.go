package collector

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestLimiterUnlimited(t *testing.T) {
	l := NewLimiter(nil)
	var rels []func()
	for range 100 {
		r, err := l.Acquire(context.Background(), "bmc1")
		if err != nil {
			t.Fatal(err)
		}
		rels = append(rels, r)
	}
	if l.InUse("bmc1") != 100 {
		t.Fatalf("InUse = %d", l.InUse("bmc1"))
	}
	for _, r := range rels {
		r()
		r() // idempotent
	}
	if l.InUse("bmc1") != 0 || len(l.bmcs) != 0 {
		t.Fatalf("InUse = %d, tracked %d", l.InUse("bmc1"), len(l.bmcs))
	}
}

func TestLimiterMaxSessions(t *testing.T) {
	l := NewLimiter(func(bmc string) Limit {
		if bmc == "chassis" {
			return Limit{MaxSessions: 2}
		}
		return Limit{}
	})
	ctx := context.Background()
	r1, _ := l.Acquire(ctx, "chassis")
	r2, _ := l.Acquire(ctx, "chassis")
	if _, err := l.Acquire(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	got := make(chan func(), 1)
	go func() {
		r, err := l.Acquire(ctx, "chassis")
		if err != nil {
			t.Error(err)
		}
		got <- r
	}()
	select {
	case <-got:
		t.Fatal("third session acquired over limit")
	case <-time.After(20 * time.Millisecond):
	}
	r1()
	r3 := <-got
	if l.InUse("chassis") != 2 {
		t.Fatalf("InUse = %d", l.InUse("chassis"))
	}
	r2()
	r3()

	cctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	ra, _ := l.Acquire(ctx, "chassis")
	rb, _ := l.Acquire(ctx, "chassis")
	if _, err := l.Acquire(cctx, "chassis"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	ra()
	rb()
}

func TestLimiterLoginInterval(t *testing.T) {
	const iv = 15 * time.Millisecond
	l := NewLimiter(func(string) Limit { return Limit{LoginInterval: iv} })
	var mu sync.Mutex
	var times []time.Time
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			r, err := l.Acquire(context.Background(), "bmc1")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			times = append(times, time.Now())
			mu.Unlock()
			r()
		})
	}
	wg.Wait()
	first, last := times[0], times[0]
	for _, tm := range times {
		if tm.Before(first) {
			first = tm
		}
		if tm.After(last) {
			last = tm
		}
	}
	if span := last.Sub(first); span < 3*iv-2*time.Millisecond {
		t.Fatalf("4 logins spanned %v, want >= %v", span, 3*iv)
	}

	// Cancel while waiting for a login turn releases the slot.
	l2 := NewLimiter(func(string) Limit { return Limit{LoginInterval: time.Hour} })
	r, _ := l2.Acquire(context.Background(), "b")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if _, err := l2.Acquire(ctx, "b"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if l2.InUse("b") != 1 {
		t.Fatalf("InUse = %d", l2.InUse("b"))
	}
	r()
	if l2.InUse("b") != 0 {
		t.Fatal("not released")
	}
}

func TestSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if err := sleep(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := sleep(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := sleep(ctx, 0); err == nil {
		t.Fatal("expected ctx error")
	}
}
