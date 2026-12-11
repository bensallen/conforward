package file

import (
	"fmt"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/bmcmap"
	"github.com/bensallen/conforward/pkg/ring"
)

// bootLine returns console-like output.
func bootLine(i int) []byte {
	return fmt.Appendf(nil, "[%8.6f] systemd[1]: Started Session %d of User root.\r\n", float64(i)/1000, i)
}

// BenchmarkFlush writes one line per console per flush across many
// consoles, the common case for an idle-ish fleet. It reports the bytes
// on disk per line.
func BenchmarkFlush(b *testing.B) {
	for _, comp := range []string{"none", "zstd", "gzip"} {
		for _, n := range []int{1000, 10000} {
			b.Run(fmt.Sprintf("%s/%d", comp, n), func(b *testing.B) {
				root := b.TempDir()
				s, err := New(Config{Root: root, Path: bmcmap.MustCompile(defaultPath), Compress: comp, Timestamps: true, OpenFiles: 16384})
				if err != nil {
					b.Fatal(err)
				}
				defer s.Close()
				rings := make([]*ring.Ring, n)
				for i := range rings {
					rings[i] = ring.New(64 << 10)
					d, _ := bmcmap.NewData(fmt.Sprintf("node%05d", i), nil)
					_ = s.Add(d.Host, d, rings[i].Cursor(0))
				}
				lines := 0
				var raw int64
				for i := 0; b.Loop(); i++ {
					now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
					for _, r := range rings {
						l := bootLine(i)
						raw += int64(len(l))
						r.Write(now, l)
					}
					lines += n
					s.Flush()
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(lines), "ns/line")
				b.ReportMetric(float64(s.Stats().Bytes)/float64(lines), "disk-B/line")
				b.ReportMetric(float64(raw)/float64(lines), "raw-B/line")
			})
		}
	}
}

// BenchmarkBurst writes a boot's worth of output per flush to one console
// and reports the compression ratio for large frames.
func BenchmarkBurst(b *testing.B) {
	for _, comp := range []string{"zstd", "gzip"} {
		b.Run(comp, func(b *testing.B) {
			s, _ := New(Config{Root: b.TempDir(), Path: bmcmap.MustCompile(defaultPath), Compress: comp, Timestamps: true})
			defer s.Close()
			r := ring.New(1 << 20)
			d, _ := bmcmap.NewData("node00001", nil)
			_ = s.Add(d.Host, d, r.Cursor(0))
			var raw int64
			for i := 0; b.Loop(); i++ {
				now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
				for j := range 1000 {
					l := bootLine(i*1000 + j)
					raw += int64(len(l)) + 25 // + timestamp prefix
					r.Write(now.Add(time.Duration(j)*time.Millisecond), l)
				}
				s.Flush()
			}
			b.SetBytes(raw / int64(b.N))
			b.ReportMetric(float64(raw)/float64(s.Stats().Bytes), "ratio")
		})
	}
}


// BenchmarkQuietConsoles writes one line per console per second for 120
// simulated seconds and reports bytes on disk per line, with and without
// FlushMaxDelay.
func BenchmarkQuietConsoles(b *testing.B) {
	for _, delay := range []time.Duration{0, 30 * time.Second} {
		b.Run(delay.String(), func(b *testing.B) {
			const n = 1000
			for b.Loop() {
				now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
				s, _ := New(Config{Root: b.TempDir(), Path: bmcmap.MustCompile(defaultPath), Compress: "zstd", Timestamps: true,
					FlushMaxDelay: delay, Now: func() time.Time { return now }})
				rings := make([]*ring.Ring, n)
				for i := range rings {
					rings[i] = ring.New(64 << 10)
					d, _ := bmcmap.NewData(fmt.Sprintf("node%05d", i), nil)
					_ = s.Add(d.Host, d, rings[i].Cursor(0))
				}
				var raw int64
				for sec := range 120 {
					now = now.Add(time.Second)
					for _, r := range rings {
						l := bootLine(sec)
						raw += int64(len(l)) + 25
						r.Write(now, l)
					}
					s.Flush()
				}
				s.FlushAll()
				s.Close()
				b.ReportMetric(float64(raw)/float64(s.Stats().Bytes), "ratio")
			}
		})
	}
}
