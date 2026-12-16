package ring

import (
	"bytes"
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkWrite(b *testing.B) {
	for _, n := range []int{16, 256, 4096} {
		b.Run(byteSize(n), func(b *testing.B) {
			r := New(64 << 10)
			p := bytes.Repeat([]byte("x"), n)
			now := time.Now()
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				// Spread writes 2ms apart so each is its own entry.
				r.Write(now.Add(time.Duration(i)*2*time.Millisecond), p)
			}
		})
	}
}

func BenchmarkWriteRead(b *testing.B) {
	r := New(64 << 10)
	c := r.Cursor(0)
	p := bytes.Repeat([]byte("x"), 256)
	now := time.Now()
	b.SetBytes(256)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		r.Write(now.Add(time.Duration(i)*2*time.Millisecond), p)
		if _, err := c.TryRead(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkFanout measures one writer with 8 blocking readers.
func BenchmarkFanout(b *testing.B) {
	r := New(256 << 10)
	ctx := context.Background()
	done := make(chan struct{})
	for range 8 {
		c := r.Cursor(0)
		go func() {
			defer func() { done <- struct{}{} }()
			for {
				if _, err := c.Read(ctx); err != nil {
					return
				}
			}
		}()
	}
	p := bytes.Repeat([]byte("x"), 256)
	b.SetBytes(256)
	for b.Loop() {
		r.Write(time.Now(), p)
	}
	r.Close()
	for range 8 {
		<-done
	}
}

// BenchmarkIdleMemory reports heap per ring: an idle ring with one
// cursor, and a ring that has seen one line of output.
func BenchmarkIdleMemory(b *testing.B) {
	for _, tc := range []struct {
		name  string
		write bool
	}{{"idle", false}, {"one line", true}} {
		b.Run(tc.name, func(b *testing.B) {
			const n = 10_000
			for b.Loop() {
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				rings := make([]*Ring, n)
				curs := make([]*Cursor, n)
				for i := range rings {
					rings[i] = New(64 << 10)
					curs[i] = rings[i].Cursor(0)
					if tc.write {
						rings[i].Write(time.Now(), []byte("login: \r\n"))
					}
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/n, "B/ring")
				runtime.KeepAlive(rings)
				runtime.KeepAlive(curs)
			}
		})
	}
}

func byteSize(n int) string {
	if n >= 1024 {
		return string(rune('0'+n/1024)) + "KiB"
	}
	return map[int]string{16: "16B", 256: "256B"}[n]
}

// BenchmarkWriteWatch measures Write with a watcher shaped like the
// feed's: "dirty" fails its CAS; "mark" queues and signals on every
// write; "feed" adds a reader that drains on each signal, as the feed's
// poll loop does.
func BenchmarkWriteWatch(b *testing.B) {
	for _, mode := range []string{"none", "dirty", "mark", "feed"} {
		b.Run(mode, func(b *testing.B) {
			r := New(64 << 10)
			var flag atomic.Bool
			var mu sync.Mutex
			var list []int
			wake := make(chan struct{}, 1)
			mark := func() {
				if !flag.CompareAndSwap(false, true) {
					return
				}
				mu.Lock()
				list = append(list, 1)
				mu.Unlock()
				select {
				case wake <- struct{}{}:
				default:
				}
			}
			done := make(chan struct{})
			switch mode {
			case "dirty":
				flag.Store(true)
				defer r.Watch(mark)()
			case "mark":
				defer r.Watch(func() {
					flag.Store(false)
					mark()
					mu.Lock()
					list = list[:0]
					mu.Unlock()
				})()
			case "feed":
				defer r.Watch(mark)()
				c := r.Cursor(0)
				go func() {
					defer close(done)
					for range wake {
						mu.Lock()
						list = list[:0]
						mu.Unlock()
						flag.Store(false)
						c.TryRead()
					}
				}()
			}
			p := bytes.Repeat([]byte("x"), 64)
			now := time.Now()
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				r.Write(now.Add(time.Duration(i)*2*time.Millisecond), p)
			}
			b.StopTimer()
			close(wake)
			if mode == "feed" {
				<-done
			}
		})
	}
}
