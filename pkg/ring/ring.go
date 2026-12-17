// Package ring is a per-console buffer of timestamped output and events.
//
// One writer (the collector) appends. Any number of Cursors (sinks, live
// viewers) read at their own pace. The writer never blocks. A cursor that
// falls behind the oldest retained byte skips ahead and reports how many
// bytes it lost.
//
// Bytes have absolute offsets that grow for the life of the Ring. The
// Ring's epoch, its creation time by default, names that offset space:
// offsets compare only within one epoch. The buffer starts at 4 KiB and doubles up to the configured size, so quiet
// consoles use little memory.
package ring

import (
	"context"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	minBuffer = 4 << 10
	// mergeWindow merges writes this close in time into one entry.
	mergeWindow = time.Millisecond
	// maxBatch caps the bytes returned by one read.
	maxBatch = 64 << 10
)

// Event is a marker in the stream, such as a connect or disconnect.
type Event struct {
	Type   string
	Reason string
}

// Entry is console output or an event.
type Entry struct {
	// Offset is the absolute offset of Data's first byte, or for an event,
	// of the next byte to be written after it.
	Offset int64
	Time   time.Time
	// Data is nil for events. It is only valid until the next read.
	Data []byte
	// Event is non-nil for events.
	Event *Event
}

// Batch is the result of one read.
type Batch struct {
	Entries []Entry
	// Lost is the number of bytes skipped because the cursor fell behind.
	Lost int64
}

type entry struct {
	off int64
	n   int64 // bytes; 0 for events
	t   int64 // unix ns
	seq int64 // event sequence number; -1 for data
	ev  *Event
}

func (e *entry) end() int64 { return e.off + e.n }

// Ring is a console output buffer. It is safe for concurrent use.
type Ring struct {
	max        int
	maxEntries int
	epoch      atomic.Int64

	mu      sync.Mutex
	buf     []byte
	head    int64 // offset of the next byte
	tail    int64 // oldest retained byte
	entries []entry
	first   int // index of the oldest live entry in entries
	nextEv  int64
	wake    chan struct{}
	closed  bool
	watch   []*func()
}

// New returns a Ring that retains up to size bytes and up to size/16
// entries (at least 64). Past the entry limit, the Ring drops the oldest
// output before the byte buffer is full.
func New(size int) *Ring {
	if size < 1 {
		size = 1
	}
	r := &Ring{max: size, maxEntries: max(64, size/16)}
	r.epoch.Store(time.Now().UnixNano())
	return r
}

// Epoch returns the Ring's epoch.
func (r *Ring) Epoch() int64 { return r.epoch.Load() }

// SetEpoch sets the Ring's epoch. Mirrors of another Ring use it to take
// that Ring's epoch.
func (r *Ring) SetEpoch(e int64) { r.epoch.Store(e) }

func (r *Ring) live() []entry { return r.entries[r.first:] }

// Write appends console output received at t. It never blocks. p is
// copied.
func (r *Ring) Write(t time.Time, p []byte) {
	if len(p) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if len(p) > r.max {
		skip := len(p) - r.max
		r.evict(r.head + int64(skip))
		r.head += int64(skip)
		p = p[skip:]
	}
	r.reserve(len(p))
	r.copyIn(p)
	ns := t.UnixNano()
	live := r.live()
	if n := len(live); n > 0 {
		last := &live[n-1]
		if last.ev == nil && last.end() == r.head && ns-last.t < int64(mergeWindow) && ns >= last.t {
			last.n += int64(len(p))
			r.head += int64(len(p))
			r.wakeLocked()
			return
		}
	}
	r.push(entry{off: r.head, n: int64(len(p)), t: ns, seq: -1})
	r.head += int64(len(p))
	r.wakeLocked()
}

// Event appends an event at t.
func (r *Ring) Event(t time.Time, ev Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.push(entry{off: r.head, t: t.UnixNano(), seq: r.nextEv, ev: &ev})
	r.nextEv++
	r.wakeLocked()
}

// Skip moves the next write offset to off and drops all retained output.
// It does nothing when off is not past the newest byte. Mirrors of
// another Ring use it to keep that Ring's offsets across a gap.
func (r *Ring) Skip(off int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || off <= r.head {
		return
	}
	r.evict(off)
	r.head = off
	r.wakeLocked()
}

// Close wakes readers. Reads return what is buffered, then io.EOF.
func (r *Ring) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.wakeLocked()
}

// Watch runs f after each write, event, skip and Close, until stop is
// called. f runs with the Ring's lock held: it must not block or call
// the Ring.
func (r *Ring) Watch(f func()) (stop func()) {
	p := &f
	r.mu.Lock()
	defer r.mu.Unlock()
	r.watch = append(r.watch, p)
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if i := slices.Index(r.watch, p); i >= 0 {
			r.watch = slices.Delete(r.watch, i, i+1)
		}
	}
}

func (r *Ring) wakeLocked() {
	for _, f := range r.watch {
		(*f)()
	}
	if r.wake != nil {
		close(r.wake)
		r.wake = nil
	}
}

// reserve makes room for n more bytes, growing the buffer or evicting the
// oldest bytes.
func (r *Ring) reserve(n int) {
	need := int(r.head-r.tail) + n
	if need > len(r.buf) && len(r.buf) < r.max {
		size := max(len(r.buf), min(minBuffer, r.max))
		for size < need && size < r.max {
			size *= 2
		}
		size = min(size, r.max)
		nb := make([]byte, size)
		for o := r.tail; o < r.head; {
			si, di := int(o%int64(len(r.buf))), int(o%int64(size))
			n := copy(nb[di:], r.buf[si:min(len(r.buf), si+int(r.head-o))])
			o += int64(n)
		}
		r.buf = nb
	}
	if need > len(r.buf) {
		r.evict(r.head + int64(n) - int64(len(r.buf)))
	}
}

// evict drops bytes before off, which must be past the tail, and the
// entries before it.
func (r *Ring) evict(off int64) {
	r.tail = off
	live := r.live()
	i := 0
	for i < len(live) && (live[i].ev == nil && live[i].end() <= off || live[i].ev != nil && live[i].off < off) {
		i++
	}
	if i < len(live) && live[i].ev == nil && live[i].off < off {
		live[i].n -= off - live[i].off
		live[i].off = off
	}
	r.drop(i)
}

func (r *Ring) drop(n int) {
	for i := r.first; i < r.first+n; i++ {
		r.entries[i] = entry{}
	}
	r.first += n
	if r.first == len(r.entries) {
		r.entries, r.first = r.entries[:0], 0
	} else if r.first > len(r.entries)/2 {
		k := copy(r.entries, r.entries[r.first:])
		clear(r.entries[k:])
		r.entries, r.first = r.entries[:k], 0
	}
}

func (r *Ring) push(e entry) {
	if live := r.live(); len(live) >= r.maxEntries {
		if live[0].ev == nil {
			r.evict(live[0].end())
		} else {
			r.drop(1)
		}
	}
	r.entries = append(r.entries, e)
}

func (r *Ring) copyIn(p []byte) {
	size := int64(len(r.buf))
	i := int(r.head % size)
	n := copy(r.buf[i:], p)
	copy(r.buf, p[n:])
}

func (r *Ring) copyOut(dst []byte, off int64) {
	size := int64(len(r.buf))
	i := int(off % size)
	n := copy(dst, r.buf[i:])
	copy(dst[n:], r.buf)
}

// Stats is a snapshot of a Ring.
type Stats struct {
	// Head is the total bytes written. Tail is the oldest retained offset.
	Head, Tail int64
	// Buffer is the allocated buffer size.
	Buffer  int
	Entries int
	// Watchers is the number of functions set with Watch.
	Watchers int
}

// Stats returns a snapshot.
func (r *Ring) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Stats{Head: r.head, Tail: r.tail, Buffer: len(r.buf), Entries: len(r.live()), Watchers: len(r.watch)}
}

// Cursor reads a Ring from a position.
type Cursor struct {
	r   *Ring
	off int64 // next byte to read
	ev  int64 // next event sequence to read

	buf     []byte
	entries []Entry
}

// Cursor returns a cursor that starts back bytes before the newest byte.
// back 0 reads only new output and events. A negative back starts at the
// oldest retained byte. Otherwise events at or after the start are
// included.
func (r *Ring) Cursor(back int) *Cursor {
	r.mu.Lock()
	defer r.mu.Unlock()
	start := r.tail
	if back >= 0 {
		start = max(r.tail, r.head-int64(back))
	}
	c := &Cursor{r: r, off: start, ev: r.nextEv}
	if back == 0 {
		return c
	}
	for _, e := range r.live() {
		if e.ev != nil && e.off >= start {
			c.ev = e.seq
			break
		}
	}
	return c
}

// Offset returns the absolute offset of the next byte the cursor reads.
func (c *Cursor) Offset() int64 { return c.off }

// Epoch returns the Ring's epoch.
func (c *Cursor) Epoch() int64 { return c.r.Epoch() }

func (c *Cursor) unread(e *entry) bool {
	if e.ev != nil {
		return e.seq >= c.ev
	}
	return e.end() > c.off
}

// firstUnread returns the index of the first entry in live the cursor has
// not read. r.mu is held.
func (c *Cursor) firstUnread(live []entry) int {
	lo, hi := 0, len(live)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if c.unread(&live[m]) {
			hi = m
		} else {
			lo = m + 1
		}
	}
	return lo
}

// Pending reports what a read would return without reading it: the unread
// bytes, including any lost, and the time of the oldest unread entry. ok is
// false when there is nothing to read. Retained bytes always have an entry,
// so unread bytes imply an unread entry.
func (c *Cursor) Pending() (n int64, oldest time.Time, ok bool) {
	r := c.r
	r.mu.Lock()
	defer r.mu.Unlock()
	live := r.live()
	if i := c.firstUnread(live); i < len(live) {
		return r.head - c.off, time.Unix(0, live[i].t), true
	}
	return 0, time.Time{}, false
}

// Read waits for output or events after the cursor and returns them. It
// returns io.EOF once the Ring is closed and drained, or ctx's error.
func (c *Cursor) Read(ctx context.Context) (Batch, error) {
	for {
		b, wake, err := c.read()
		if wake == nil {
			return b, err
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return Batch{}, ctx.Err()
		}
	}
}

// TryRead returns what is available without waiting. It returns io.EOF
// once the Ring is closed and drained.
func (c *Cursor) TryRead() (Batch, error) {
	b, _, err := c.read()
	return b, err
}

// read returns a batch, or a channel to wait on when there is nothing to
// read.
func (c *Cursor) read() (Batch, chan struct{}, error) {
	r := c.r
	r.mu.Lock()
	defer r.mu.Unlock()
	var b Batch
	if c.off < r.tail {
		b.Lost = r.tail - c.off
		c.off = r.tail
	}
	live := r.live()
	lo := c.firstUnread(live)
	c.entries = c.entries[:0]
	// Drop a buffer the last read mostly left unused. A follower
	// that read a large backlog once must not keep it.
	if cap(c.buf) > minBuffer && len(c.buf) < cap(c.buf)/4 {
		c.buf = nil
	}
	c.buf = c.buf[:0]
	for i := lo; i < len(live); i++ {
		e := &live[i]
		if e.ev != nil {
			c.entries = append(c.entries, Entry{Offset: e.off, Time: time.Unix(0, e.t), Event: e.ev})
			c.ev = e.seq + 1
			continue
		}
		from := max(e.off, c.off)
		n := min(e.end()-from, int64(maxBatch-len(c.buf)))
		if n <= 0 {
			break
		}
		start := len(c.buf)
		c.buf = growLen(c.buf, int(n))
		r.copyOut(c.buf[start:], from)
		c.entries = append(c.entries, Entry{Offset: from, Time: time.Unix(0, e.t), Data: c.buf[start:len(c.buf):len(c.buf)]})
		c.off = from + n
		if from+n < e.end() {
			break
		}
	}
	b.Entries = c.entries
	if len(b.Entries) > 0 || b.Lost > 0 {
		return b, nil, nil
	}
	if r.closed {
		return b, nil, io.EOF
	}
	if r.wake == nil {
		r.wake = make(chan struct{})
	}
	return b, r.wake, nil
}

// growLen extends b by n bytes. Slices taken from b before a reallocation
// keep pointing at the old array, which still holds their bytes.
func growLen(b []byte, n int) []byte {
	if cap(b)-len(b) < n {
		nb := make([]byte, len(b), max(2*cap(b), len(b)+n, 512))
		copy(nb, b)
		b = nb
	}
	return b[:len(b)+n]
}
