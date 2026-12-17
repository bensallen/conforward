//go:build kafka

package history

// Integration test against the apache/kafka image (KRaft) in podman.
// Run with: go test -tags kafka ./pkg/history

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bensallen/conforward/internal/kafkatest"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sink/kafka"
)

// TestIntegration writes through the Kafka sink with the broker's default
// partitioner and reads back with SCRAM, so the Reader's partition choice
// matches a real broker.
func TestIntegration(t *testing.T) {
	b := kafkatest.Start(t)
	kafkatest.CreateTopic(t, b.Plain, topic, 4)
	s, err := kafka.New(kafka.Config{Brokers: []string{b.Plain}, Topic: topic, Instance: "cf1", Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	rings := map[string]*ring.Ring{}
	for i := range 16 {
		n := fmt.Sprintf("x1000c0s%db0n0", i)
		rings[n] = ring.New(1 << 20)
		if err := s.Add(n, "ssh", rings[n].Cursor(0)); err != nil {
			t.Fatal(err)
		}
	}
	for j := range 200 {
		for n, r := range rings {
			r.Write(t0.Add(time.Duration(j)*time.Second), fmt.Appendf(nil, "%s line %d\n", n, j))
		}
		if j%50 == 0 {
			s.Collect()
		}
	}
	s.Close(30 * time.Second)
	if st := s.Stats(); st.Failed != 0 {
		t.Fatalf("produce: %+v", st)
	}

	scram, err := kafka.Mechanism(kafka.Auth{Mechanism: "SCRAM-SHA-512", Username: "cf", Password: "cfpass"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{Brokers: []string{b.SASL}, Topic: topic, ClientID: "ro", SASL: scram, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for n := range rings {
		var recs []Record
		st, err := r.Scan(ctx, Query{Nodes: []string{n}, Since: t0.Add(100 * time.Second), Until: t0.Add(103 * time.Second), MaxBytes: 1 << 30},
			func(rec Record) error { recs = append(recs, rec); return nil })
		want := fmt.Sprintf("%s line 100\n%s line 101\n%s line 102\n", n, n, n)
		if err != nil || text(recs) != want || st.Partitions != 1 {
			t.Errorf("scan %s: %q %+v %v", n, text(recs), st, err)
		}
		out, _, err := r.Last(ctx, []Want{{Node: n, Lines: 2}}, 1<<30)
		if want := fmt.Sprintf("%s line 198\n%s line 199\n", n, n); err != nil || text(out[n]) != want {
			t.Errorf("last %s: %q %v", n, text(out[n]), err)
		}
	}
}
