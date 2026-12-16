package main

import (
	"math"
	"math/bits"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

// hist is a log-linear latency histogram: 8 buckets per power of two of
// nanoseconds, so a percentile is within 12.5%. Safe for concurrent use.
type hist struct {
	b [64 * 8]atomic.Uint64
}

func bucket(ns int64) int {
	if ns < 8 {
		return int(max(ns, 0))
	}
	u := uint64(ns)
	l := bits.Len64(u) // >= 4
	return (l-3)*8 + int(u>>(l-4)&7)
}

// lower returns the smallest value in bucket i.
func lower(i int) int64 {
	if i < 8 {
		return int64(i)
	}
	l := i/8 + 3
	return int64(8|i%8) << (l - 4)
}

func (h *hist) add(d time.Duration) { h.b[bucket(int64(d))].Add(1) }

func (h *hist) reset() {
	for i := range h.b {
		h.b[i].Store(0)
	}
}

// summary is a set of percentiles in microseconds.
type summary struct {
	N    uint64  `json:"n"`
	P50  float64 `json:"p50_us"`
	P99  float64 `json:"p99_us"`
	P999 float64 `json:"p999_us"`
	Max  float64 `json:"max_us"`
}

func (h *hist) summary() summary {
	var counts [len(h.b)]uint64
	var n uint64
	for i := range h.b {
		counts[i] = h.b[i].Load()
		n += counts[i]
	}
	s := summary{N: n}
	if n == 0 {
		return s
	}
	pct := func(p float64) float64 {
		want := uint64(math.Ceil(p * float64(n)))
		var c uint64
		for i, k := range counts {
			c += k
			if c >= want {
				return float64(lower(i)) / 1e3
			}
		}
		return 0
	}
	s.P50, s.P99, s.P999, s.Max = pct(0.5), pct(0.99), pct(0.999), pct(1)
	return s
}

// runtimeHist summarizes the difference of two runtime/metrics
// histograms in microseconds.
func runtimeHist(a, b *metrics.Float64Histogram) summary {
	n := uint64(0)
	diff := make([]uint64, len(b.Counts))
	for i := range b.Counts {
		diff[i] = b.Counts[i]
		if a != nil {
			diff[i] -= a.Counts[i]
		}
		n += diff[i]
	}
	s := summary{N: n}
	if n == 0 {
		return s
	}
	pct := func(p float64) float64 {
		want := uint64(math.Ceil(p * float64(n)))
		var c uint64
		i := 0
		for i = range diff {
			c += diff[i]
			if c >= want {
				break
			}
		}
		v := b.Buckets[i+1]
		if math.IsInf(v, 1) {
			v = b.Buckets[i]
		}
		return v * 1e6
	}
	s.P50, s.P99, s.P999, s.Max = pct(0.5), pct(0.99), pct(0.999), pct(1)
	return s
}
