package ring

import (
	"bytes"
	"context"
	"runtime"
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
