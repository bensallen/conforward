package main

import (
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	for _, ns := range []int64{0, 1, 7, 8, 15, 16, 17, 1000, 123456789, 1 << 40} {
		i := bucket(ns)
		lo, hi := lower(i), lower(i+1)
		if ns < lo || ns >= hi {
			t.Errorf("%d: bucket %d is [%d,%d)", ns, i, lo, hi)
		}
		if ns >= 8 && float64(hi-lo)/float64(lo) > 0.125 {
			t.Errorf("%d: bucket width %d over 12.5%%", ns, hi-lo)
		}
	}
}

func TestSummary(t *testing.T) {
	var h hist
	for i := 1; i <= 1000; i++ {
		h.add(time.Duration(i) * time.Microsecond)
	}
	s := h.summary()
	if s.N != 1000 || s.P50 < 440 || s.P50 > 500 || s.P99 < 870 || s.P99 > 990 || s.Max < 880 {
		t.Fatalf("%+v", s)
	}
}
