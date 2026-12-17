package feed

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/ring"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeConsole struct {
	r *ring.Ring

	mu         sync.Mutex
	in         strings.Builder
	breaks     int
	reconnects int
}

func (f *fakeConsole) Ring() *ring.Ring { return f.r }
func (f *fakeConsole) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.in.Write(p)
}
func (f *fakeConsole) Break(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.breaks++
	return nil
}
func (f *fakeConsole) Status() collector.Status {
	return collector.Status{State: collector.StateUp, BytesIn: uint64(f.r.Stats().Head)}
}
func (f *fakeConsole) Reconnect() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconnects++
}

type fakeBackend struct {
	mu       sync.Mutex
	names    []string
	consoles map[string]*fakeConsole
	rekeys   []string
}

func newBackend(names ...string) *fakeBackend {
	b := &fakeBackend{consoles: map[string]*fakeConsole{}}
	for _, n := range names {
		b.add(n)
	}
	return b
}

func (b *fakeBackend) add(n string) *fakeConsole {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := &fakeConsole{r: ring.New(64 << 10)}
	b.consoles[n] = c
	b.names = append(append([]string(nil), b.names...), n)
	return c
}

func (b *fakeBackend) remove(n string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.consoles[n].r.Close()
	delete(b.consoles, n)
	var names []string
	for _, x := range b.names {
		if x != n {
			names = append(names, x)
		}
	}
	b.names = names
}

func (b *fakeBackend) Names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.names
}

func (b *fakeBackend) Console(n string) Console {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, ok := b.consoles[n]; ok {
		return c
	}
	return nil
}

func (b *fakeBackend) Rekey(n string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.consoles[n]; !ok {
		return errors.New("not collected")
	}
	b.rekeys = append(b.rekeys, n)
	return nil
}

// pair runs a Server for b on a Unix socket and a Client connected to it.
func pair(t *testing.T, b Backend) *Client {
	t.Helper()
	cl, _ := pairServer(t, b)
	return cl
}

func pairServer(t *testing.T, b Backend) (*Client, *Server) {
	t.Helper()
	path := t.TempDir() + "/feed.sock"
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(ServerConfig{Backend: b, Interval: time.Millisecond, Logger: quiet})
	var wg sync.WaitGroup
	wg.Go(func() { srv.Serve(ctx, ln) })
	cl := NewClient(ClientConfig{Logger: quiet, Dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}})
	wg.Go(func() { cl.Run(ctx) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	select {
	case <-cl.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("client not ready")
	}
	return cl, srv
}

func TestMirror(t *testing.T) {
	b := newBackend("n1", "n2")
	b.consoles["n1"].r.Write(time.Now(), []byte("before\n"))
	cl := pair(t, b)
	if got := cl.Names(); len(got) != 2 || !cl.Collects("n1") || cl.Collects("n3") {
		t.Fatalf("names %v", got)
	}
	if cl.Console("n3") != nil {
		t.Fatal("console for unknown node")
	}
	m := cl.Console("n1")
	if cl.Console("n1") != m {
		t.Fatal("second Console returned a new mirror")
	}
	r := m.Ring()
	if st := r.Stats(); st.Head != 7 {
		t.Fatalf("mirror head %d after sync, want 7", st.Head)
	}
	if r.Epoch() != b.consoles["n1"].r.Epoch() || r.Cursor(0).Epoch() != r.Epoch() {
		t.Fatalf("mirror epoch %d, want %d", r.Epoch(), b.consoles["n1"].r.Epoch())
	}
	cur := r.Cursor(-1)
	t0 := time.Unix(100, 5)
	b.consoles["n1"].r.Write(t0, []byte("after\n"))
	b.consoles["n1"].r.Event(t0, ring.Event{Type: "disconnected", Reason: "eof"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got []ring.Entry
	for len(got) < 3 {
		b, err := cur.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range b.Entries {
			e.Data = append([]byte(nil), e.Data...)
			got = append(got, e)
		}
	}
	if string(got[0].Data) != "before\n" || got[1].Offset != 7 || string(got[1].Data) != "after\n" || !got[1].Time.Equal(t0) ||
		got[2].Event == nil || got[2].Event.Reason != "eof" || got[2].Offset != 13 {
		t.Fatalf("entries %+v", got)
	}
}

func TestCalls(t *testing.T) {
	b := newBackend("n1")
	cl := pair(t, b)
	m := cl.Console("n1")
	in := strings.Repeat("x", maxInput+10)
	if n, err := m.Write([]byte(in)); err != nil || n != len(in) {
		t.Fatalf("write %d %v", n, err)
	}
	if err := m.Break(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.Reconnect()
	b.consoles["n1"].r.Write(time.Now(), []byte("abc"))
	if st := m.Status(); st.State != collector.StateUp || st.BytesIn != 3 {
		t.Fatalf("status %+v", st)
	}
	if err := cl.Rekey("n1"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Rekey("n2"); err == nil || err.Error() != "not collected" {
		t.Fatalf("rekey n2: %v", err)
	}
	f := b.consoles["n1"]
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.in.String() != in || f.breaks != 1 || f.reconnects != 1 || len(b.rekeys) != 1 {
		t.Fatalf("console %d %d %d %v", f.in.Len(), f.breaks, f.reconnects, b.rekeys)
	}
}

func TestRemoveAndAdd(t *testing.T) {
	b := newBackend("n1")
	cl := pair(t, b)
	cur := cl.Console("n1").Ring().Cursor(0)
	b.add("n2")
	b.remove("n1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := cur.Read(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("read after remove: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !cl.Collects("n2") || cl.Collects("n1") {
		if time.Now().After(deadline) {
			t.Fatalf("names %v", cl.Names())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// subCount returns the subscriptions on all of srv's connections.
func subCount(t *testing.T, srv *Server) int {
	t.Helper()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	n := 0
	for c := range srv.conns {
		c.mu.Lock()
		n += len(c.subs)
		c.mu.Unlock()
	}
	return n
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestReap(t *testing.T) {
	b := newBackend("n1")
	b.consoles["n1"].r.Write(time.Now(), []byte("old\n"))
	cl, srv := pairServer(t, b)
	m := cl.Console("n1")
	r1 := m.Ring()
	r2 := m.Ring()
	if r1 != r2 || subCount(t, srv) != 1 {
		t.Fatalf("second Ring: same ring %v, subs %d", r1 == r2, subCount(t, srv))
	}
	m.Release()
	cl.reap(time.Now().Add(time.Hour)) // one reference left
	if subCount(t, srv) != 1 {
		t.Fatal("reaped a mirror in use")
	}
	m.Release()
	m.Release()                         // extra release is ignored
	cl.reap(time.Now().Add(-time.Hour)) // idle, but not long enough
	if subCount(t, srv) != 1 {
		t.Fatal("reaped a mirror before idleTTL")
	}
	cl.reap(time.Now().Add(time.Hour))
	waitFor(t, "unsubscribe", func() bool { return subCount(t, srv) == 0 })

	// The old ring stops; a new Ring call subscribes again with the
	// retained output.
	b.consoles["n1"].r.Write(time.Now(), []byte("new\n"))
	r3 := m.Ring()
	defer m.Release()
	if r3 == r1 {
		t.Fatal("Ring after reap returned the old ring")
	}
	if st := r3.Stats(); st.Head != 8 || st.Tail != 0 {
		t.Fatalf("resubscribed mirror %+v", st)
	}
	if st := r1.Stats(); st.Head != 4 {
		t.Fatalf("old mirror got data: %+v", st)
	}
}

func TestRingClosed(t *testing.T) {
	cl := NewClient(ClientConfig{Logger: quiet})
	cl.handle(tNames, []byte(`["n1"]`))
	m := cl.Console("n1")
	r := m.Ring() // not connected
	defer m.Release()
	if _, err := r.Cursor(0).TryRead(); !errors.Is(err, io.EOF) {
		t.Fatalf("ring of unconnected client: %v", err)
	}
	cl.reap(time.Now()) // not connected: no-op
}

// TestWakeRace writes from many goroutines while the feed runs, and
// checks the mirror ends with every byte. A write that lands between
// taking the dirty list and clearing a flag must not be lost.
func TestWakeRace(t *testing.T) {
	const writers, writes = 8, 2000
	names := make([]string, writers)
	for i := range names {
		names[i] = string(rune('a' + i))
	}
	b := newBackend(names...)
	cl, _ := pairServer(t, b)
	rings := make([]*ring.Ring, writers)
	for i, n := range names {
		m := cl.Console(n)
		rings[i] = m.Ring()
		defer m.Release()
	}
	var wg sync.WaitGroup
	for i, n := range names {
		r := b.consoles[n].r
		wg.Go(func() {
			for range writes {
				r.Write(time.Now(), []byte{byte('a' + i)})
				if i%2 == 0 {
					time.Sleep(time.Duration(i) * time.Microsecond)
				}
			}
		})
	}
	wg.Wait()
	for i, r := range rings {
		waitFor(t, names[i], func() bool { return r.Stats().Head == writes })
	}
}

// TestCarry subscribes to more retained output than maxPending while the
// frontend does not read. The server must stop at the cap, then send
// every console's output once the frontend reads.
func TestCarry(t *testing.T) {
	const n, size = 100, 64 << 10
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("node%04d", i)
	}
	b := newBackend(names...)
	for _, name := range names {
		b.consoles[name].r.Write(time.Now(), bytes.Repeat([]byte{'x'}, size))
	}
	srv := NewServer(ServerConfig{Backend: b, Interval: time.Millisecond, Logger: quiet})
	a, z := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.ServeConn(ctx, a)
	go func() {
		var req []byte
		for i := range names {
			req = appendSub(req, uint32(i), names[i])
		}
		z.Write(req)
	}()
	waitFor(t, "pending output to fill", func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		for c := range srv.conns {
			c.mu.Lock()
			full := len(c.pend) >= maxPending
			c.mu.Unlock()
			return full
		}
		return false
	})
	got := make(map[uint32]int)
	synced := 0
	br := bufio.NewReader(z)
	var buf []byte
	for synced < n {
		z.SetReadDeadline(time.Now().Add(5 * time.Second))
		typ, p, err := readFrame(br, buf, maxClientFrame)
		if err != nil {
			t.Fatalf("after %d synced: %v", synced, err)
		}
		buf = p
		switch typ {
		case tData:
			e, err := decodeEntry(typ, p)
			if err != nil {
				t.Fatal(err)
			}
			if int(e.off) != got[e.id] {
				t.Fatalf("id %d: offset %d, want %d", e.id, e.off, got[e.id])
			}
			got[e.id] += len(e.data)
		case tSynced:
			synced++
		}
	}
	for i := range n {
		if got[uint32(i)] != size {
			t.Fatalf("id %d: got %d bytes, want %d", i, got[uint32(i)], size)
		}
	}
}
