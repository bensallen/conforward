package kafka

import (
	"fmt"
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
