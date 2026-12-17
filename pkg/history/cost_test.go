//go:build kafka

package history

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/bensallen/conforward/internal/kafkatest"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sink/kafka"
)

// TestCost measures what Last and Scan cost the frontend and the broker on
// a fleet of busy consoles and one quiet console. It runs when
// CONFORWARD_HISTORY_COST is the number of consoles:
//
//	CONFORWARD_HISTORY_COST=10000 go test -tags kafka -run TestCost -v ./pkg/history
func TestCost(t *testing.T) {
	consoles, _ := strconv.Atoi(os.Getenv("CONFORWARD_HISTORY_COST"))
	if consoles == 0 {
		t.Skip("CONFORWARD_HISTORY_COST not set")
	}
	rounds, perRound := 40, 5 // lines per console: rounds*perRound
	parts := int32(64)
	b := kafkatest.Start(t)
	kafkatest.CreateTopic(t, b.Plain, topic, parts)
	s, err := kafka.New(kafka.Config{Brokers: []string{b.Plain}, Topic: topic, Instance: "cf1", Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	// quiet writes 20 lines before the fleet starts, then nothing.
	quietRing := ring.New(1 << 20)
	if err := s.Add("quiet", "ssh", quietRing.Cursor(0)); err != nil {
		t.Fatal(err)
	}
	for j := range 20 {
		quietRing.Write(t0.Add(-time.Hour+time.Duration(j)*time.Second), fmt.Appendf(nil, "quiet line %d\n", j))
	}
	s.Collect()
	names := make([]string, consoles)
	rings := make([]*ring.Ring, consoles)
	for i := range consoles {
		names[i] = fmt.Sprintf("node%05d", i)
		rings[i] = ring.New(1 << 16)
		if err := s.Add(names[i], "ssh", rings[i].Cursor(0)); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	line := []byte("[  123.456789] systemd[1]: Started Session 42 of User root on this console.\n")
	for r := range rounds {
		for i, rg := range rings {
			for j := range perRound {
				rg.Write(t0.Add(time.Duration(r*perRound+j)*time.Second+time.Duration(i)), line)
			}
		}
		s.Collect()
	}
	s.Close(5 * time.Minute)
	st := s.Stats()
	if st.Failed != 0 {
		t.Fatalf("produce: %+v", st)
	}
	t.Logf("produced %d records, %d MiB, %d consoles x %d lines, %d partitions, in %v",
		st.Records, st.Bytes>>20, consoles, rounds*perRound, parts, time.Since(start).Round(time.Second))

	r, err := New(Config{Brokers: []string{b.Plain}, Topic: topic, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx := context.Background()
	// Warm up connections and metadata.
	r.Last(ctx, []Want{{Node: names[0], Lines: 1}}, 1<<30)

	measure := func(name string, fn func() (Stats, error)) {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		var u0, u1 syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &u0)
		b0 := b.CPU(t)
		t0 := time.Now()
		st, err := fn()
		wall := time.Since(t0)
		syscall.Getrusage(syscall.RUSAGE_SELF, &u1)
		runtime.ReadMemStats(&m1)
		// The broker accounts CPU in its cgroup after the response.
		time.Sleep(200 * time.Millisecond)
		b1 := b.CPU(t)
		cpu := time.Duration(syscall.TimevalToNsec(u1.Utime)+syscall.TimevalToNsec(u1.Stime)-
			syscall.TimevalToNsec(u0.Utime)-syscall.TimevalToNsec(u0.Stime)) * time.Nanosecond
		e := "ok"
		if err != nil {
			e = err.Error()
		}
		t.Logf("| %-34s | %8.1f | %8d | %3d | %8v | %8v | %8v | %7.1f | %s",
			name, float64(st.Bytes)/(1<<20), st.Records, st.Partitions, wall.Round(time.Millisecond),
			cpu.Round(time.Millisecond), (b1 - b0).Round(time.Millisecond), float64(m1.TotalAlloc-m0.TotalAlloc)/(1<<20), e)
	}
	t.Logf("| %-34s | %8s | %8s | %3s | %8s | %8s | %8s | %7s | %s", "query", "MiB read", "records", "prt", "wall", "fe cpu", "kafka cpu", "fe MiB", "result")
	const budget = 256 << 20
	for _, n := range []int{1, 10, 100, 1000, 10000} {
		if n > consoles {
			break
		}
		for _, lines := range []int{10, 100} {
			wants := make([]Want, n)
			for i := range wants {
				wants[i] = Want{Node: names[i*consoles/n], Lines: lines}
			}
			measure(fmt.Sprintf("tail -n %d, %d busy nodes", lines, n), func() (Stats, error) {
				_, st, err := r.Last(ctx, wants, budget)
				return st, err
			})
		}
	}
	measure("tail -n 10, quiet node", func() (Stats, error) {
		_, st, err := r.Last(ctx, []Want{{Node: "quiet", Lines: 10}}, budget)
		return st, err
	})
	measure("tail -n 10, never-seen node", func() (Stats, error) {
		_, st, err := r.Last(ctx, []Want{{Node: "absent", Lines: 10}}, budget)
		return st, err
	})
	all := t0.Add(time.Duration(rounds*perRound) * time.Second)
	for _, n := range []int{1, 100, consoles} {
		q := Query{Nodes: names[:n], Since: t0, Until: all, MaxBytes: budget}
		measure(fmt.Sprintf("grep, all time, %d nodes", n), func() (Stats, error) {
			return r.Scan(ctx, q, func(Record) error { return nil })
		})
	}
	q := Query{Nodes: names[:1], Since: all.Add(-10 * time.Second), Until: all, MaxBytes: budget}
	measure("grep, last 10s, 1 node", func() (Stats, error) {
		return r.Scan(ctx, q, func(Record) error { return nil })
	})
}
