//go:build kafka

package kafka

// Integration tests against the apache/kafka image (KRaft) in podman.
// Run with: go test -tags kafka ./pkg/sink/kafka

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bensallen/conforward/internal/kafkatest"
	"github.com/bensallen/conforward/pkg/ring"
)

func TestIntegration(t *testing.T) {
	b := kafkatest.Start(t)
	scram, err := Mechanism(Auth{Mechanism: "SCRAM-SHA-512", Username: "cf", Password: "cfpass"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cfg  Config
	}{
		{"plaintext", Config{Brokers: []string{b.Plain}}},
		{"scram", Config{Brokers: []string{b.SASL}, SASL: scram}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			topic := "conforward." + tt.name
			kafkatest.CreateTopic(t, b.Plain, topic, 4)
			cfg := tt.cfg
			cfg.Topic = topic
			cfg.Instance = "cf1"
			s, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			rings := map[string]*ring.Ring{}
			for _, n := range []string{"node01", "node02", "x1000c0s0b0n0"} {
				rings[n] = ring.New(64 << 10)
				if err := s.Add(n, "ssh", rings[n].Cursor(0)); err != nil {
					t.Fatal(err)
				}
			}
			var want bytes.Buffer
			for i := range 50 {
				for n, r := range rings {
					line := fmt.Sprintf("%s line %d\n", n, i)
					r.Write(t0.Add(time.Duration(i)*time.Second), []byte(line))
					if n == "node01" {
						want.WriteString(line)
					}
				}
				if i%10 == 0 {
					s.Collect()
				}
			}
			rings["node01"].Event(t0.Add(time.Minute), ring.Event{Type: "disconnected", Reason: "eof"})
			s.Close(30 * time.Second)
			if st := s.Stats(); st.Failed != 0 || st.Records == 0 {
				t.Fatalf("stats %+v", st)
			}

			// Cross-check with the Kafka console consumer: keys, headers,
			// and node01's bytes in order.
			out := b.CLI(t, "kafka-console-consumer.sh", "--bootstrap-server", b.Plain,
				"--topic", topic, "--from-beginning", "--timeout-ms", "10000",
				"--max-messages", strconv.FormatInt(s.Stats().Records, 10),
				"--property", "print.key=true", "--property", "print.headers=true",
				"--property", "key.separator=|", "--property", "headers.separator=,",
				"--property", "null.literal=")
			var got bytes.Buffer
			var sawEvent bool
			for _, l := range strings.Split(out, "\n") {
				// headers|key|value
				f := strings.SplitN(l, "|", 3)
				if len(f) != 3 || f[1] != "node01" {
					continue
				}
				if !strings.Contains(f[0], "instance:cf1") || !strings.Contains(f[0], "proto:ssh") || !strings.Contains(f[0], "ts:2026-12-14T") {
					t.Errorf("headers %q", f[0])
				}
				if strings.Contains(f[0], "event:disconnected") {
					sawEvent = strings.Contains(f[0], "reason:eof") && f[2] == ""
					continue
				}
				got.WriteString(f[2] + "\n")
			}
			if got.String() != want.String() {
				t.Errorf("node01 via console consumer:\n%s\nwant:\n%s", got.String(), want.String())
			}
			if !sawEvent {
				t.Error("disconnected event not seen")
			}
		})
	}
}
