package frontend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/wire"
)

// fakeHistory holds records by node. Scan filters by time. Last applies
// the epoch cut and history.Trim, as the Kafka reader does.
type fakeHistory struct {
	recs map[string][]history.Record
	err  error
	// block, when set, holds reads until closed.
	block chan struct{}

	mu      sync.Mutex
	queries []history.Query
	wants   [][]history.Want
	budgets []int64 // Last's maxBytes
}

func (f *fakeHistory) wait(ctx context.Context) {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
		}
	}
}

func (f *fakeHistory) Scan(ctx context.Context, q history.Query, fn func(history.Record) error) (history.Stats, error) {
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.mu.Unlock()
	f.wait(ctx)
	for _, n := range q.Nodes {
		for _, r := range f.recs[n] {
			if r.Time.Before(q.Since) || !r.Time.Before(q.Until) {
				continue
			}
			r.Node = n
			if err := fn(r); err != nil {
				return history.Stats{}, err
			}
		}
	}
	return history.Stats{Partitions: 1}, f.err
}

func (f *fakeHistory) Last(ctx context.Context, wants []history.Want, maxBytes int64) (map[string][]history.Record, history.Stats, error) {
	f.mu.Lock()
	f.wants = append(f.wants, wants)
	f.budgets = append(f.budgets, maxBytes)
	f.mu.Unlock()
	f.wait(ctx)
	out := map[string][]history.Record{}
	for _, w := range wants {
		var keep []history.Record
		for _, r := range f.recs[w.Node] {
			if w.Epoch != 0 && r.Epoch == w.Epoch {
				if r.Offset >= w.Before {
					continue
				}
				if end := r.Offset + int64(len(r.Data)); end > w.Before {
					r.Data = r.Data[:w.Before-r.Offset]
				}
			}
			r.Node = w.Node
			keep = append(keep, r)
		}
		out[w.Node] = history.Trim(keep, w.Lines, w.Bytes)
	}
	return out, history.Stats{}, f.err
}

// h0 is an hour ago, so grep's default range covers it.
var h0 = time.Now().UTC().Add(-time.Hour).Truncate(time.Minute)

// lines returns data records "prefix N\n" a minute apart, with offsets
// in epoch ep from 0.
func lines(ep int64, prefix string, n int) []history.Record {
	var out []history.Record
	var off int64
	for i := range n {
		d := []byte(prefix + " " + string(rune('a'+i)) + "\n")
		out = append(out, history.Record{Epoch: ep, Offset: off, Time: h0.Add(time.Duration(i) * time.Minute), Data: d})
		off += int64(len(d))
	}
	return out
}

func historyHarness(t *testing.T, fh *fakeHistory, mod func(*Config)) *harness {
	return newHarness(t, func(c *Config) {
		if fh != nil {
			c.History = fh
		}
		c.HistoryMaxReads, c.HistoryMaxReadsPerUser = 2, 1
		if mod != nil {
			mod(c)
		}
	})
}

func TestTailHistory(t *testing.T) {
	fh := &fakeHistory{recs: map[string][]history.Record{}}
	h := historyHarness(t, fh, nil)
	n1, n2 := h.console("node0001"), h.console("node0002")
	// node0001's ring holds offsets 0 to 11 of its epoch: "ring1 a\n" is
	// in both the ring and Kafka, so tail must not print it twice.
	ep1 := n1.r.Epoch()
	n1.write("ring1 a\nring1 b\n")
	fh.recs["node0001"] = append(lines(ep1-1, "old", 3), history.Record{Epoch: ep1, Offset: 0, Time: h0.Add(time.Hour), Data: []byte("ring1 a\n")})
	fh.recs["node0001"] = append(fh.recs["node0001"][:3:3], history.Record{Epoch: ep1 - 1, Time: h0.Add(30 * time.Minute), Event: &ring.Event{Type: "disconnected"}},
		fh.recs["node0001"][3])
	// node0002's ring holds enough: no history read.
	for range 12 {
		n2.write("full\n")
	}

	tests := []struct {
		name   string
		cmd    string
		stdout string
		stderr string
	}{
		{"ring and kafka", "tail -n 4 node0001", "old b\nold c\nring1 a\nring1 b\n", "node0001: disconnected"},
		{"ring only", "tail -n 2 node0001", "ring1 a\nring1 b\n", ""},
		{"bytes", "tail -c 20 node0001", "d c\nring1 a\nring1 b\n", "node0001: disconnected"},
		{"all", "tail -n 100 node0001", "old a\nold b\nold c\nring1 a\nring1 b\n", "node0001: disconnected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := h.run("alice", tt.cmd)
			if r.status != 0 || r.stdout != tt.stdout {
				t.Errorf("status %d stdout %q, want %q (stderr %q)", r.status, r.stdout, tt.stdout, r.stderr)
			}
			if !strings.Contains(r.stderr, tt.stderr) || (tt.stderr == "" && r.stderr != "") {
				t.Errorf("stderr %q, want %q", r.stderr, tt.stderr)
			}
		})
	}

	// node0003's ring holds its epoch from offset 0 and ends in a partial
	// line, which counts as a line: no history read.
	h.console("node0003").write("x\ny")
	fh.mu.Lock()
	fh.wants = nil
	fh.mu.Unlock()
	if r := h.run("alice", "tail -n 2 node0003"); r.stdout != "x\ny" {
		t.Errorf("partial line: %q", r.stdout)
	}
	if r := h.run("alice", "tail -n 3 node[0001-0002]"); r.stdout != "node0001: old c\nnode0001: ring1 a\nnode0001: ring1 b\nnode0002: full\nnode0002: full\nnode0002: full\n" {
		t.Errorf("multi: %q", r.stdout)
	}
	fh.mu.Lock()
	if len(fh.wants) != 1 || len(fh.wants[0]) != 1 || fh.wants[0][0].Node != "node0001" || fh.wants[0][0].Before != 0 || fh.wants[0][0].Epoch != ep1 {
		t.Errorf("wants %+v", fh.wants)
	}
	if fh.budgets[0] != 32<<20 {
		t.Errorf("tail budget %d", fh.budgets[0])
	}
	fh.mu.Unlock()

	t.Run("library records carry epochs", func(t *testing.T) {
		l, err := h.open(h.dial("alice"), wire.Tail{Nodes: "node0001", Lines: 4})
		if err != nil {
			t.Fatal(err)
		}
		if st := l.wait(); st != 0 {
			t.Fatalf("status %d", st)
		}
		var got []wire.Record
		for _, line := range strings.Split(strings.TrimSpace(l.out()), "\n") {
			var r wire.Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			got = append(got, r)
		}
		if len(got) != 4 || got[0].Epoch != ep1-1 || got[3].Epoch != ep1 || got[3].Offset != 0 || got[2].Event == nil {
			t.Errorf("records %+v", got)
		}
	})
}

func TestTailHistoryNotices(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		notice string
	}{
		{"limit", history.ErrLimit, "history scan limit reached"},
		{"failure", errors.New("broker down"), "history unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fh := &fakeHistory{recs: map[string][]history.Record{"node0001": lines(1, "old", 2)}, err: tt.err}
			h := historyHarness(t, fh, nil)
			h.console("node0001").write("new\n")
			r := h.run("alice", "tail node0001")
			if r.status != 0 || r.stdout != "old a\nold b\nnew\n" || !strings.Contains(r.stderr, tt.notice) {
				t.Errorf("status %d stdout %q stderr %q", r.status, r.stdout, r.stderr)
			}
		})
	}
	t.Run("disabled", func(t *testing.T) {
		h := historyHarness(t, nil, nil)
		h.console("node0001").write("new\n")
		if r := h.run("alice", "tail node0001"); r.stdout != "new\n" || r.stderr != "" {
			t.Errorf("stdout %q stderr %q", r.stdout, r.stderr)
		}
	})
}

func TestHistoryLimits(t *testing.T) {
	fh := &fakeHistory{recs: map[string][]history.Record{"node0001": lines(1, "old", 2)}, block: make(chan struct{})}
	h := historyHarness(t, fh, nil)
	h.console("node0001").write("new\n")
	l1 := h.start(h.dial("alice"), "tail node0001", false)
	waitFor(t, "first read", func() bool { fh.mu.Lock(); defer fh.mu.Unlock(); return len(fh.wants) == 1 })

	// alice is at her limit of 1: tail shows the ring, grep fails.
	if r := h.run("alice", "tail node0001"); r.stdout != "new\n" || !strings.Contains(r.stderr, "history busy") {
		t.Errorf("tail: stdout %q stderr %q", r.stdout, r.stderr)
	}
	if r := h.run("alice", "grep old node0001"); r.status != wire.ExitError || !strings.Contains(r.stderr, "too many history reads") {
		t.Errorf("grep: %+v", r)
	}
	// root takes the second server slot; bob then finds the server full.
	l2 := h.start(h.dial("root"), "grep old node0001", false)
	waitFor(t, "second read", func() bool { fh.mu.Lock(); defer fh.mu.Unlock(); return len(fh.queries) == 1 })
	if r := h.run("bob", "grep old node0001"); r.status != wire.ExitError {
		t.Errorf("server limit: %+v", r)
	}
	close(fh.block)
	if st := l1.wait(); st != 0 || l1.out() != "old a\nold b\nnew\n" {
		t.Errorf("first: %d %q", st, l1.out())
	}
	if st := l2.wait(); st != 0 || l2.out() != "old a\nold b\n" {
		t.Errorf("second: %d %q", st, l2.out())
	}
	h.srv.mu.Lock()
	defer h.srv.mu.Unlock()
	if h.srv.allReads != 0 || len(h.srv.reads) != 0 {
		t.Errorf("reads not released: %d %v", h.srv.allReads, h.srv.reads)
	}
}

func TestGrep(t *testing.T) {
	split := []history.Record{
		{Epoch: 5, Offset: 0, Time: h0, Data: []byte("boot: ker")},
		{Epoch: 5, Offset: 9, Time: h0.Add(time.Second), Data: []byte("nel panic\nok\npan")},
		{Epoch: 5, Offset: 25, Time: h0.Add(2 * time.Second), Event: &ring.Event{Type: "disconnected"}},
		{Epoch: 6, Offset: 0, Time: h0.Add(3 * time.Second), Data: []byte("ic again\n")},
		{Epoch: 6, Offset: 20, Time: h0.Add(4 * time.Second), Data: []byte("gap panic\ntail panic")},
	}
	fh := &fakeHistory{recs: map[string][]history.Record{
		"node0001": split,
		"node0002": lines(1, "panic", 3),
		"node0003": lines(1, "quiet", 3),
	}}
	h := historyHarness(t, fh, func(c *Config) { c.HistoryMaxReads, c.HistoryMaxReadsPerUser = 8, 8 })

	tests := []struct {
		name   string
		user   string
		cmd    string
		stdout string
		stderr string
		status int
	}{
		{"joins records", "alice", "grep panic node0001",
			"boot: kernel panic\ngap panic\ntail panic\n", "", 0},
		{"epoch break", "alice", "grep ^ic node0001", "ic again\n", "", 0},
		{"multi prefixed", "alice", "grep panic node[0001-0003]",
			"node0001: boot: kernel panic\nnode0001: gap panic\nnode0002: panic a\nnode0002: panic b\nnode0002: panic c\nnode0001: tail panic\n", "", 0},
		{"since", "alice", "grep --since " + h0.Add(time.Minute).Format(time.RFC3339) + " panic node0002", "panic b\npanic c\n", "", 0},
		{"until", "alice", "grep --until " + h0.Add(time.Minute).Format(time.RFC3339) + " panic node0002", "panic a\n", "", 0},
		{"ago", "alice", "grep --since 2h panic node0002", "panic a\npanic b\npanic c\n", "", 0},
		{"too old", "alice", "grep --until 2h panic node0002", "", "", 0},
		{"regexp", "alice", `grep panic\s[bc] node0002`, "panic b\npanic c\n", "", 0},
		{"no match", "alice", "grep xyz node0002", "", "", 0},
		{"denied", "eve", "grep panic node0001", "", "access denied", wire.ExitDenied},
		{"partly denied", "bob", "grep panic node0002,node0100", "node0002: panic a\nnode0002: panic b\nnode0002: panic c\n", "served by cf2", 0},
		{"bad pattern", "alice", "grep a( node0001", "", "pattern", wire.ExitUsage},
		{"bad time", "alice", "grep --since yesterday a node0001", "", "--since", wire.ExitUsage},
		{"reversed", "alice", "grep --since 1h --until 2h a node0001", "", "since must be before until", wire.ExitUsage},
		{"since in the future", "alice", "grep --since 2999-01-01 a node0001", "", "since must be before until", wire.ExitUsage},
		{"bad nodeset", "alice", "grep a node[0001", "", "left bracket", wire.ExitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := h.run(tt.user, tt.cmd)
			if r.status != tt.status || r.stdout != tt.stdout || !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("status %d stdout %q stderr %q, want %d %q %q", r.status, r.stdout, r.stderr, tt.status, tt.stdout, tt.stderr)
			}
		})
	}

	fh.mu.Lock()
	q := fh.queries[0]
	fh.mu.Unlock()
	if time.Since(q.Until) > time.Minute || q.Until.Sub(q.Since) != 24*time.Hour || q.MaxBytes != 256<<20 {
		t.Errorf("default range %+v", q)
	}

	t.Run("library", func(t *testing.T) {
		l, err := h.open(h.dial("alice"), wire.Grep{Pattern: "panic", Nodes: "node0001"})
		if err != nil {
			t.Fatal(err)
		}
		if st := l.wait(); st != 0 {
			t.Fatalf("status %d: %s", st, l.errs())
		}
		var got []wire.Record
		dec := json.NewDecoder(strings.NewReader(l.out()))
		for dec.More() {
			var r wire.Record
			if err := dec.Decode(&r); err != nil {
				t.Fatal(err)
			}
			got = append(got, r)
		}
		want := []struct {
			off, ep int64
			data    string
		}{{0, 5, "boot: kernel panic\n"}, {20, 6, "gap panic\n"}, {30, 6, "tail panic\n"}}
		if len(got) != len(want) {
			t.Fatalf("records %+v", got)
		}
		for i, w := range want {
			if got[i].Offset != w.off || got[i].Epoch != w.ep || string(got[i].Data) != w.data || got[i].Node != "node0001" {
				t.Errorf("record %d: %+v, want %+v", i, got[i], w)
			}
		}
	})
}

func TestGrepErrors(t *testing.T) {
	tests := []struct {
		name   string
		fh     *fakeHistory
		stderr string
	}{
		{"disabled", nil, "history is not enabled"},
		{"limit", &fakeHistory{err: history.ErrLimit}, "scan limit reached"},
		{"failure", &fakeHistory{err: errors.New("broker down")}, "history unavailable: broker down"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := historyHarness(t, tt.fh, nil)
			if r := h.run("alice", "grep a node0001"); r.status != wire.ExitError || !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("%+v", r)
			}
		})
	}
}

// TestGrepCanceled checks that grep ends quietly when the client leaves
// during the scan.
func TestGrepCanceled(t *testing.T) {
	fh := &fakeHistory{recs: map[string][]history.Record{"node0001": lines(1, "a", 2)}, block: make(chan struct{})}
	h := historyHarness(t, fh, nil)
	l := h.start(h.dial("alice"), "grep a node0001", false)
	waitFor(t, "scan", func() bool { fh.mu.Lock(); defer fh.mu.Unlock(); return len(fh.queries) == 1 })
	l.detach()
	close(fh.block)
	waitFor(t, "read released", func() bool { h.srv.mu.Lock(); defer h.srv.mu.Unlock(); return h.srv.allReads == 0 })
}

func TestLineBuf(t *testing.T) {
	var got []string
	emit := func(lb *lineBuf, line []byte) error {
		got = append(got, string(line))
		return nil
	}
	lb := &lineBuf{}
	long := bytes.Repeat([]byte("x"), maxGrepLine+10)
	if err := lb.add(history.Record{Data: long}, emit); err != nil {
		t.Fatal(err)
	}
	lb.add(history.Record{Offset: int64(len(long)), Data: []byte("y\n")}, emit)
	if len(got) != 2 || len(got[0]) != maxGrepLine+1 || got[1] != strings.Repeat("x", 10)+"y\n" {
		t.Errorf("long line split: %d lines, lens %v", len(got), func() []int {
			var n []int
			for _, g := range got {
				n = append(n, len(g))
			}
			return n
		}())
	}
	stop := errors.New("stop")
	fail := func(*lineBuf, []byte) error { return stop }
	tests := []struct {
		name string
		buf  string
		rec  history.Record
	}{
		{"gap", "ab", history.Record{Offset: 9, Data: []byte("c")}},
		{"line", "", history.Record{Data: []byte("c\n")}},
		{"long", "", history.Record{Data: long}},
	}
	for _, tt := range tests {
		lb := &lineBuf{buf: []byte(tt.buf)}
		if err := lb.add(tt.rec, fail); err != stop {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
