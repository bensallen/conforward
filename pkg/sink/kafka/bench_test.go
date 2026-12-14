package kafka

import (
	"context"
	"fmt"
	"runtime"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/twmb/franz-go/pkg/kfake"
)

// BenchmarkCollect measures one collection pass over 10k consoles that
// each have one 80-byte line pending, against a broker that discards
// produced data.
func BenchmarkCollect(b *testing.B) {
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(64, topic), kfake.BlackholeProduce())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	s, err := New(Config{Brokers: c.ListenAddrs(), Topic: topic, Instance: "cf1", Linger: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close(10 * time.Second)
	const n = 10000
	rings := make([]*ring.Ring, n)
	for i := range rings {
		rings[i] = ring.New(64 << 10)
		_ = s.Add(fmt.Sprintf("node%05d", i), "ssh", rings[i].Cursor(0))
	}
	line := make([]byte, 80)
	b.ReportAllocs()
	b.SetBytes(n * int64(len(line)))
	for b.Loop() {
		now := time.Now()
		for _, r := range rings {
			r.Write(now, line)
		}
		s.Collect()
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/record")
}

// BenchmarkSustained runs collection passes back to back over 100k
// consoles, waiting for delivery each pass, so the heap is daemon-sized
// and garbage collection runs. It reports CPU per record, including GC
// work on other cores, which wall time does not show.
func BenchmarkSustained(b *testing.B) {
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(64, topic), kfake.BlackholeProduce())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	s, err := New(Config{Brokers: c.ListenAddrs(), Topic: topic, Instance: "cf1", Linger: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close(10 * time.Second)
	const n = 100000
	rings := make([]*ring.Ring, n)
	line := make([]byte, 80)
	for i := range rings {
		rings[i] = ring.New(64 << 10)
		rings[i].Write(time.Now(), line) // allocate the first 4 KiB, as a live console would
		_ = s.Add(fmt.Sprintf("node%06d", i), "ssh", rings[i].Cursor(-1))
	}
	ctx := context.Background()
	pass := func() {
		now := time.Now()
		for _, r := range rings {
			r.Write(now, line)
		}
		s.Collect()
		if err := s.cl.Flush(ctx); err != nil {
			b.Fatal(err)
		}
	}
	pass()
	runtime.GC()
	samples := []metrics.Sample{
		{Name: "/cpu/classes/gc/total:cpu-seconds"},
		{Name: "/cpu/classes/total:cpu-seconds"},
		{Name: "/cpu/classes/idle:cpu-seconds"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	read := func() (gc, cpu float64, cycles uint64) {
		metrics.Read(samples)
		return samples[0].Value.Float64(), samples[1].Value.Float64() - samples[2].Value.Float64(), samples[3].Value.Uint64()
	}
	gc0, cpu0, cy0 := read()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		pass()
	}
	b.StopTimer()
	gc1, cpu1, cy1 := read()
	recs := float64(b.N * n)
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/recs, "wall-ns/record")
	b.ReportMetric((cpu1-cpu0)*1e9/recs, "cpu-ns/record")
	b.ReportMetric((gc1-gc0)*1e9/recs, "gc-ns/record")
	b.ReportMetric(float64(cy1-cy0)/float64(b.N), "gc/op")
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	b.ReportMetric(float64(ms.HeapAlloc)/(1<<20), "heap-MB")
}
