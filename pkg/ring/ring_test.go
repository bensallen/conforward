package ring

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Unix(1_700_000_000, 0)

func at(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

// text renders a batch as data with events in brackets.
func text(b Batch) string {
	var sb strings.Builder
	for _, e := range b.Entries {
		if e.Event != nil {
			sb.WriteString("[" + e.Event.Type + "]")
			continue
		}
		sb.Write(e.Data)
	}
	return sb.String()
}

func drain(t *testing.T, c *Cursor) (string, int64) {
	t.Helper()
	var sb strings.Builder
	var lost int64
	for {
		b, err := c.TryRead()
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if len(b.Entries) == 0 && b.Lost == 0 {
			return sb.String(), lost
		}
		sb.WriteString(text(b))
		lost += b.Lost
	}
}

func TestWriteRead(t *testing.T) {
	tests := []struct {
		name   string
		size   int
		ops    func(r *Ring)
		back   int
		want   string
		lost   int64
		before bool // create the cursor before ops
	}{
		{"new output only", 64, func(r *Ring) { r.Write(at(0), []byte("abc")) }, 0, "abc", 0, true},
		{"empty write", 64, func(r *Ring) { r.Write(at(0), nil) }, 0, "", 0, true},
		{"events interleaved", 64, func(r *Ring) {
			r.Event(at(0), Event{Type: "connected"})
			r.Write(at(1), []byte("boot\n"))
			r.Event(at(2), Event{Type: "disconnected", Reason: "EOF"})
		}, 0, "[connected]boot\n[disconnected]", 0, true},
		{"scrollback", 64, func(r *Ring) { r.Write(at(0), []byte("0123456789")) }, 4, "6789", 0, false},
		{"scrollback all", 64, func(r *Ring) { r.Write(at(0), []byte("0123456789")) }, -1, "0123456789", 0, false},
		{"scrollback more than held", 8, func(r *Ring) { r.Write(at(0), []byte("0123456789")) }, 100, "23456789", 0, false},
		{"scrollback includes later events", 64, func(r *Ring) {
			r.Event(at(0), Event{Type: "a"})
			r.Write(at(1), []byte("0123"))
			r.Event(at(2), Event{Type: "b"})
			r.Write(at(3), []byte("45"))
		}, 3, "3[b]45", 0, false},
		{"scrollback of 0 skips old events", 64, func(r *Ring) { r.Event(at(0), Event{Type: "a"}) }, 0, "", 0, false},
		{"overflow loses oldest", 8, func(r *Ring) {
			r.Write(at(0), []byte("abcd"))
			r.Write(at(10), []byte("efgh"))
			r.Write(at(20), []byte("ijkl"))
		}, 0, "efghijkl", 4, true},
		{"write larger than ring", 4, func(r *Ring) { r.Write(at(0), []byte("0123456789")) }, 0, "6789", 6, true},
		{"overflow drops old events", 4, func(r *Ring) {
			r.Write(at(0), []byte("ab"))
			r.Event(at(1), Event{Type: "x"})
			r.Write(at(2), []byte("cdef"))
		}, 0, "[x]cdef", 2, true},
		{"overflow drops events before the oldest byte", 4, func(r *Ring) {
			r.Write(at(0), []byte("ab"))
			r.Event(at(1), Event{Type: "x"})
			r.Write(at(2), []byte("cdefg"))
		}, 0, "defg", 3, true},
		{"after close", 64, func(r *Ring) {
			r.Write(at(0), []byte("a"))
			r.Close()
			r.Write(at(1), []byte("b"))
			r.Event(at(2), Event{Type: "x"})
		}, 0, "a", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := New(tt.size)
			var c *Cursor
			if tt.before {
				c = r.Cursor(0)
			}
			tt.ops(r)
			if !tt.before {
				c = r.Cursor(tt.back)
			}
			got, lost := drain(t, c)
			if got != tt.want || lost != tt.lost {
				t.Fatalf("got %q lost %d, want %q lost %d", got, lost, tt.want, tt.lost)
			}
		})
	}
}

func TestNewMinimum(t *testing.T) {
	r := New(0)
	c := r.Cursor(0)
	r.Write(at(0), []byte("ab"))
	if got, lost := drain(t, c); got != "b" || lost != 1 {
		t.Fatalf("got %q lost %d", got, lost)
	}
}

func TestEpoch(t *testing.T) {
	a, b := New(0), New(0)
	if a.Epoch() == 0 || a.Cursor(0).Epoch() != a.Epoch() {
		t.Fatalf("epoch %d", a.Epoch())
	}
	b.SetEpoch(a.Epoch())
	if b.Cursor(0).Epoch() != a.Epoch() {
		t.Errorf("SetEpoch: %d, want %d", b.Epoch(), a.Epoch())
	}
}

func TestEntryMetadata(t *testing.T) {
	r := New(64)
	c := r.Cursor(0)
	r.Write(at(0), []byte("ab"))
	r.Write(at(0).Add(500*time.Microsecond), []byte("cd")) // merged
	r.Write(at(5), []byte("ef"))                           // new entry
	r.Write(at(4), []byte("gh"))                           // clock went back: new entry
	r.Event(at(6), Event{Type: "disconnected", Reason: "EOF"})
	b, err := c.TryRead()
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		off  int64
		t    time.Time
		data string
		ev   string
	}{
		{0, at(0), "abcd", ""},
		{4, at(5), "ef", ""},
		{6, at(4), "gh", ""},
		{8, at(6), "", "disconnected"},
	}
	if len(b.Entries) != len(want) {
		t.Fatalf("entries = %+v", b.Entries)
	}
	for i, w := range want {
		e := b.Entries[i]
		if e.Offset != w.off || !e.Time.Equal(w.t) || string(e.Data) != w.data {
			t.Errorf("entry %d = %+v, want %+v", i, e, w)
		}
		if (e.Event == nil) != (w.ev == "") || e.Event != nil && e.Event.Type != w.ev {
			t.Errorf("entry %d event = %+v", i, e.Event)
		}
	}
	if b.Entries[3].Event.Reason != "EOF" {
		t.Fatal("reason")
	}
	if c.Offset() != 8 {
		t.Fatalf("Offset = %d", c.Offset())
	}
	st := r.Stats()
	if st.Head != 8 || st.Tail != 0 || st.Entries != 4 || st.Buffer != 64 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestLazyGrowth(t *testing.T) {
	r := New(64 << 10)
	if r.Stats().Buffer != 0 {
		t.Fatal("allocated before first write")
	}
	c := r.Cursor(-1)
	r.Write(at(0), []byte("x"))
	if r.Stats().Buffer != minBuffer {
		t.Fatalf("buffer = %d", r.Stats().Buffer)
	}
	// Wrap the small buffer, then grow it: data must survive the copy.
	r.Write(at(10), bytes.Repeat([]byte("a"), minBuffer-100))
	r.Write(at(20), bytes.Repeat([]byte("b"), 50))
	_, _ = c.TryRead()
	r.Write(at(30), bytes.Repeat([]byte("c"), minBuffer))
	if r.Stats().Buffer != 2*minBuffer {
		t.Fatalf("buffer = %d", r.Stats().Buffer)
	}
	all := r.Cursor(-1)
	got, _ := drain(t, all)
	want := "x" + strings.Repeat("a", minBuffer-100) + strings.Repeat("b", 50) + strings.Repeat("c", minBuffer)
	if got != want {
		t.Fatalf("after growth: len %d, want %d", len(got), len(want))
	}
	// One big write grows straight to the cap.
	r2 := New(20 << 10)
	r2.Write(at(0), bytes.Repeat([]byte("z"), 18<<10))
	if r2.Stats().Buffer != 20<<10 {
		t.Fatalf("buffer = %d", r2.Stats().Buffer)
	}
	// Grow a wrapped buffer.
	r3 := New(3 * minBuffer)
	r3.Write(at(0), bytes.Repeat([]byte("1"), minBuffer))
	r3.Write(at(10), bytes.Repeat([]byte("2"), minBuffer))
	r3.Write(at(20), bytes.Repeat([]byte("3"), 2*minBuffer))
	got, _ = drain(t, r3.Cursor(-1))
	if got != strings.Repeat("2", minBuffer)+strings.Repeat("3", 2*minBuffer) {
		t.Fatalf("wrapped growth: %q...", got[:16])
	}
}

func TestEntryLimit(t *testing.T) {
	r := New(1024) // 64 entries
	c := r.Cursor(0)
	for i := range 100 {
		r.Write(at(i*10), []byte{byte('a' + i%26)})
	}
	if st := r.Stats(); st.Entries != 64 || st.Tail != 36 {
		t.Fatalf("stats = %+v", st)
	}
	got, lost := drain(t, c)
	if len(got) != 64 || lost != 36 {
		t.Fatalf("got %d bytes lost %d", len(got), lost)
	}
	// Events count against the limit too.
	r2 := New(1024)
	for i := range 70 {
		r2.Event(at(i), Event{Type: "e"})
	}
	if r2.Stats().Entries != 64 {
		t.Fatalf("entries = %d", r2.Stats().Entries)
	}
}

func TestMaxBatch(t *testing.T) {
	r := New(256 << 10)
	c := r.Cursor(0)
	r.Write(at(0), bytes.Repeat([]byte("a"), maxBatch+10))
	r.Event(at(1), Event{Type: "x"})
	b, _ := c.TryRead()
	if len(b.Entries) != 1 || len(b.Entries[0].Data) != maxBatch {
		t.Fatalf("first batch: %d entries", len(b.Entries))
	}
	b, _ = c.TryRead()
	if text(b) != strings.Repeat("a", 10)+"[x]" {
		t.Fatalf("second batch %q", text(b))
	}
	// A full batch followed by an event and more data.
	r.Write(at(10), bytes.Repeat([]byte("b"), maxBatch))
	r.Event(at(11), Event{Type: "y"})
	r.Write(at(12), []byte("c"))
	b, _ = c.TryRead()
	if text(b) != strings.Repeat("b", maxBatch)+"[y]" {
		t.Fatalf("third batch len %d", len(text(b)))
	}
	b, _ = c.TryRead()
	if text(b) != "c" {
		t.Fatalf("fourth batch %q", text(b))
	}
}

func TestBlockingRead(t *testing.T) {
	r := New(64)
	c := r.Cursor(0)
	got := make(chan string, 1)
	go func() {
		b, err := c.Read(context.Background())
		if err != nil {
			t.Error(err)
		}
		got <- text(b)
	}()
	time.Sleep(10 * time.Millisecond)
	r.Write(at(0), []byte("hi"))
	if s := <-got; s != "hi" {
		t.Fatalf("got %q", s)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.Read(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := c.Read(context.Background())
		done <- err
	}()
	time.Sleep(5 * time.Millisecond)
	r.Close()
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v", err)
	}
	// Buffered data is still returned after Close.
	r2 := New(64)
	c2 := r2.Cursor(0)
	r2.Write(at(0), []byte("x"))
	r2.Close()
	if b, err := c2.Read(context.Background()); err != nil || text(b) != "x" {
		t.Fatalf("got %q, %v", text(b), err)
	}
	if _, err := c2.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v", err)
	}
}

// TestModel compares random operations against a simple reference: every
// byte ever written, in order. A cursor's output plus its losses must
// equal the full stream from its start.
func TestModel(t *testing.T) {
	for seed := range uint64(50) {
		rng := rand.New(rand.NewPCG(seed, 1))
		size := 1 + rng.IntN(300)
		r := New(size)
		var all []byte
		type cur struct {
			c     *Cursor
			start int64
			got   []byte
			lost  int64
		}
		var curs []*cur
		ms := 0
		for range 500 {
			switch op := rng.IntN(10); {
			case op < 6:
				p := make([]byte, rng.IntN(size+size/2+1))
				for i := range p {
					p[i] = byte('a' + rng.IntN(26))
				}
				ms += rng.IntN(3)
				r.Write(at(ms), p)
				all = append(all, p...)
			case op < 7:
				r.Event(at(ms), Event{Type: "e"})
			case op < 8:
				c := r.Cursor(rng.IntN(size*2) - 1)
				curs = append(curs, &cur{c: c, start: c.Offset()})
			default:
				for _, c := range curs {
					if rng.IntN(2) == 0 {
						continue
					}
					b, _ := c.c.TryRead()
					c.lost += b.Lost
					for _, e := range b.Entries {
						if e.Event != nil {
							continue
						}
						if e.Offset != c.start+int64(len(c.got))+c.lost {
							t.Fatalf("seed %d: entry offset %d, want %d", seed, e.Offset, c.start+int64(len(c.got))+c.lost)
						}
						c.got = append(c.got, e.Data...)
					}
				}
			}
			st := r.Stats()
			if st.Head != int64(len(all)) || st.Head-st.Tail > int64(size) || st.Buffer > size {
				t.Fatalf("seed %d: stats %+v size %d", seed, st, size)
			}
		}
		for _, c := range curs {
			for {
				b, _ := c.c.TryRead()
				if len(b.Entries) == 0 && b.Lost == 0 {
					break
				}
				c.lost += b.Lost
				for _, e := range b.Entries {
					c.got = append(c.got, e.Data...)
				}
			}
			if int64(len(c.got))+c.lost != int64(len(all))-c.start {
				t.Fatalf("seed %d: got %d + lost %d != %d", seed, len(c.got), c.lost, int64(len(all))-c.start)
			}
			// Output is the tail of the stream with gaps; the last bytes
			// always match.
			n := min(len(c.got), size)
			if !bytes.Equal(c.got[len(c.got)-n:], all[len(all)-n:]) {
				t.Fatalf("seed %d: tail mismatch", seed)
			}
		}
	}
}

func TestConcurrent(t *testing.T) {
	r := New(4096)
	const total = 200_000
	var wg sync.WaitGroup
	for range 4 {
		c := r.Cursor(0)
		wg.Go(func() {
			var n int64
			for {
				b, err := c.Read(context.Background())
				if errors.Is(err, io.EOF) {
					break
				}
				n += b.Lost
				for _, e := range b.Entries {
					n += int64(len(e.Data))
				}
			}
			if n != total {
				t.Errorf("reader saw %d bytes, want %d", n, total)
			}
		})
	}
	p := bytes.Repeat([]byte("x"), 100)
	for range total / 100 {
		r.Write(time.Now(), p)
	}
	r.Close()
	wg.Wait()
}

func TestPending(t *testing.T) {
	r := New(8)
	c := r.Cursor(0)
	if _, _, ok := c.Pending(); ok {
		t.Fatal("pending on empty ring")
	}
	r.Event(at(1), Event{Type: "connected"})
	if n, ts, ok := c.Pending(); !ok || n != 0 || !ts.Equal(at(1)) {
		t.Fatalf("event: %d %v %v", n, ts, ok)
	}
	r.Write(at(5), []byte("abc"))
	if n, ts, ok := c.Pending(); !ok || n != 3 || !ts.Equal(at(1)) {
		t.Fatalf("data: %d %v %v", n, ts, ok)
	}
	_, _ = c.TryRead()
	if _, _, ok := c.Pending(); ok {
		t.Fatal("pending after read")
	}
	// Bytes lost to a slow reader count as pending.
	r.Write(at(6), []byte("0123456789"))
	if n, ts, ok := c.Pending(); !ok || n != 10 || !ts.Equal(at(6)) {
		t.Fatalf("lost: %d %v %v", n, ts, ok)
	}
}

func TestWatch(t *testing.T) {
	r := New(1024)
	now := time.Now()
	var n, other int
	r.Watch(func() { n++ })
	stopOther := r.Watch(func() { other++ })
	steps := []struct {
		name   string
		f      func()
		change bool
	}{
		{"empty write", func() { r.Write(now, nil) }, false},
		{"write", func() { r.Write(now, []byte("a")) }, true},
		{"merged write", func() { r.Write(now, []byte("b")) }, true},
		{"event", func() { r.Event(now, Event{Type: "x"}) }, true},
		{"skip", func() { r.Skip(100) }, true},
		{"skip back", func() { r.Skip(1) }, false},
		{"read", func() { r.Cursor(-1).TryRead() }, false},
		{"stop other", func() { stopOther(); stopOther() }, false},
		{"close", r.Close, true},
		{"write after close", func() { r.Write(now, []byte("c")) }, false},
	}
	for _, s := range steps {
		v := n
		s.f()
		if got := n != v; got != s.change {
			t.Errorf("%s: changed = %v, want %v", s.name, got, s.change)
		}
	}
	if other != 4 {
		t.Errorf("stopped watcher ran %d times, want 4", other)
	}
	if w := r.Stats().Watchers; w != 1 {
		t.Errorf("watchers %d, want 1", w)
	}
}

func TestSkip(t *testing.T) {
	r := New(1024)
	now := time.Now()
	c := r.Cursor(0)
	r.Write(now, []byte("abc"))
	r.Event(now, Event{Type: "x"})
	r.Skip(2) // not past head
	if st := r.Stats(); st.Head != 3 || st.Tail != 0 {
		t.Fatalf("stats %+v", st)
	}
	r.Skip(10)
	r.Write(now, []byte("de"))
	b, err := c.TryRead()
	if err != nil {
		t.Fatal(err)
	}
	if b.Lost != 10 || len(b.Entries) != 1 || b.Entries[0].Offset != 10 || string(b.Entries[0].Data) != "de" {
		t.Fatalf("batch %+v", b)
	}
	if st := r.Stats(); st.Head != 12 || st.Tail != 10 {
		t.Fatalf("stats %+v", st)
	}
	r.Close()
	r.Skip(100)
	if r.Stats().Head != 12 {
		t.Fatal("skip after close")
	}
}

// FuzzRing runs operations decoded from the input against a Ring and
// checks a cursor against every byte written. Console output from a BMC
// has any size and timing; the Ring must keep its invariants for all.
func FuzzRing(f *testing.F) {
	f.Add(uint16(64), []byte{0, 10, 1, 2, 0, 200, 3, 5, 4, 0, 255})
	f.Add(uint16(1), []byte{0, 3, 0, 3, 2, 0})
	f.Add(uint16(1000), []byte{3, 50, 0, 40, 1, 4, 2})
	f.Fuzz(func(t *testing.T, size uint16, ops []byte) {
		r := New(int(size%4096) + 1)
		c := r.Cursor(0)
		var notified int
		stop := r.Watch(func() { notified++ })
		var all []byte
		var got []byte
		var lost int64
		ms := 0
		read := func() {
			b, _ := c.TryRead()
			lost += b.Lost
			for _, e := range b.Entries {
				if e.Event == nil {
					if want := int64(len(got)) + lost; e.Offset != want {
						t.Fatalf("offset %d, want %d", e.Offset, want)
					}
					got = append(got, e.Data...)
				}
			}
		}
		for len(ops) >= 2 {
			op, arg := ops[0]%6, int(ops[1])
			ops = ops[2:]
			before := notified
			changed := true
			switch op {
			case 0:
				p := bytes.Repeat([]byte{byte(arg)}, arg*arg%(r.max*2+1))
				ms += arg % 3
				r.Write(at(ms), p)
				all = append(all, p...)
				changed = len(p) > 0
			case 1:
				r.Event(at(ms), Event{Type: "e", Reason: string(rune(arg))})
			case 2:
				read()
				changed = false
			case 3:
				head := r.Stats().Head
				r.Skip(head + int64(arg))
				all = append(all, make([]byte, arg)...)
				changed = arg > 0
			case 4:
				stop()
				changed = false
			case 5:
				r.Cursor(arg - 128).TryRead()
				changed = false
			}
			if st := r.Stats(); st.Head != int64(len(all)) || st.Head < st.Tail || st.Head-st.Tail > int64(r.max) || st.Buffer > r.max {
				t.Fatalf("stats %+v max %d", st, r.max)
			}
			if !changed && notified != before {
				t.Fatalf("op %d notified without a change", op)
			}
		}
		for {
			n := len(got) + int(lost)
			read()
			if len(got)+int(lost) == n {
				break
			}
		}
		if int64(len(got))+lost != int64(len(all)) {
			t.Fatalf("got %d + lost %d != written %d", len(got), lost, len(all))
		}
	})
}
