package feed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/ring"
)

// fakeCollector is the collector end of a Client connection, driven by
// the test.
type fakeCollector struct {
	t  *testing.T
	nc net.Conn
	br *bufio.Reader
}

// connect returns a Client whose Dial hands out the client end of a
// pipe for each collector sent on conns.
func connect(t *testing.T, cfg ClientConfig) (*Client, chan *fakeCollector, context.CancelFunc) {
	t.Helper()
	conns := make(chan *fakeCollector, 4)
	cfg.Logger = quiet
	cfg.Dial = func(ctx context.Context) (net.Conn, error) {
		a, z := net.Pipe()
		select {
		case conns <- &fakeCollector{t: t, nc: z, br: bufio.NewReader(z)}:
			return a, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	cl := NewClient(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cl.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return cl, conns, cancel
}

func (f *fakeCollector) send(b []byte) {
	f.t.Helper()
	if _, err := f.nc.Write(b); err != nil {
		f.t.Fatalf("send: %v", err)
	}
}

// next reads the next frame from the client.
func (f *fakeCollector) next() (byte, []byte) {
	f.t.Helper()
	f.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	typ, p, err := readFrame(f.br, nil, maxServerFrame)
	if err != nil {
		f.t.Fatalf("read: %v", err)
	}
	return typ, p
}

func (f *fakeCollector) nextCall() call {
	f.t.Helper()
	typ, p := f.next()
	var cl call
	if typ != tCall || json.Unmarshal(p, &cl) != nil {
		f.t.Fatalf("frame %d %q, want call", typ, p)
	}
	return cl
}

func (f *fakeCollector) reply(r reply) {
	f.t.Helper()
	j, _ := json.Marshal(r)
	f.send(appendJSON(nil, tReply, j))
}

func names(n ...string) []byte {
	j, _ := json.Marshal(n)
	return appendJSON(nil, tNames, j)
}

func TestDefaults(t *testing.T) {
	cl := NewClient(ClientConfig{})
	if cl.log != slog.Default() || cl.cfg.Scrollback != 64<<10 || cl.cfg.IdleTimeout != 30*time.Second {
		t.Fatalf("client defaults %+v", cl.cfg)
	}
	srv := NewServer(ServerConfig{})
	if srv.log != slog.Default() || srv.cfg.Interval != time.Millisecond {
		t.Fatalf("server defaults %+v", srv.cfg)
	}
}

// TestRedial checks the backoff, the reset after a long session, and
// that a failed connection fails pending calls and closes mirrors.
func TestRedial(t *testing.T) {
	defer func(a, b time.Duration) { redialMin, redialMax = a, b }(redialMin, redialMax)
	redialMin, redialMax = time.Millisecond, 20*time.Millisecond
	cl, conns, _ := connect(t, ClientConfig{})
	f := <-conns
	f.send(names("n1"))
	<-cl.Ready()
	m := cl.Console("n1")
	go func() {
		typ, p := f.next()
		id, _, _ := decodeSub(p)
		if typ != tSub {
			t.Errorf("frame %d", typ)
		}
		f.send(appendID(nil, tSynced, id, 0))
	}()
	r := m.Ring()
	errc := make(chan error, 1)
	go func() { errc <- cl.Rekey("n1") }()
	f.nextCall()
	f.nc.Close()
	if err := <-errc; err == nil || err.Error() != ErrNotConnected.Error() {
		t.Fatalf("pending call: %v", err)
	}
	if _, err := r.Cursor(0).TryRead(); !errors.Is(err, io.EOF) {
		t.Fatalf("mirror after disconnect: %v", err)
	}
	if cl.Collects("n1") {
		t.Fatal("names kept after disconnect")
	}
	if cl.Console("n1") != nil {
		t.Fatal("console after disconnect")
	}
	// Backoff doubles to redialMax; each dial fails at once.
	for range 6 {
		(<-conns).nc.Close()
	}
	// A session longer than redialMax resets the backoff.
	f = <-conns
	time.Sleep(2 * redialMax)
	f.nc.Close()
	start := time.Now()
	f = <-conns
	if d := time.Since(start); d > redialMax {
		t.Fatalf("redial after a long session took %v", d)
	}
	f.send(names("n2"))
	waitFor(t, "names after redial", func() bool { return cl.Collects("n2") })
}

// TestDialError covers a failing Dial and cancel during the backoff.
func TestDialError(t *testing.T) {
	defer func(a time.Duration) { redialMin = a }(redialMin)
	redialMin = time.Hour
	dialed := make(chan struct{}, 1)
	cl := NewClient(ClientConfig{Logger: quiet, Dial: func(context.Context) (net.Conn, error) {
		dialed <- struct{}{}
		return nil, errors.New("refused")
	}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cl.Run(ctx); close(done) }()
	<-dialed
	cancel()
	<-done
}

// TestClientBadFrames checks that each malformed frame ends the session.
func TestClientBadFrames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"short data", append(appendFrame(nil, tData, 3), 1, 2, 3)},
		{"short synced", append(appendFrame(nil, tSynced, 3), 1, 2, 3)},
		{"short epoch", append(appendFrame(nil, tEpoch, 3), 1, 2, 3)},
		{"short gone", append(appendFrame(nil, tGone, 3), 1, 2, 3)},
		{"bad names", appendJSON(nil, tNames, []byte("{"))},
		{"bad reply", appendJSON(nil, tReply, []byte("{"))},
		{"unknown type", appendJSON(nil, 99, nil)},
		{"too large", []byte{0xff, 0xff, 0xff, 0xff, tData}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl, conns, _ := connect(t, ClientConfig{})
			f := <-conns
			f.send(names("n1"))
			<-cl.Ready()
			go f.nc.Write(tc.frame)
			f.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.Copy(io.Discard, f.nc); err != nil {
				t.Fatalf("client did not close: %v", err)
			}
		})
	}
}

// TestApply checks how a mirror applies entries: duplicates and overlaps
// with what it has, gaps, and events behind its head.
func TestApply(t *testing.T) {
	ms := &msub{r: ring.New(1024), synced: make(chan struct{})}
	cur := ms.r.Cursor(0)
	read := func() (string, int64) {
		b, _ := cur.TryRead()
		var got []string
		for _, e := range b.Entries {
			if e.Event != nil {
				got = append(got, e.Event.Type)
			} else {
				got = append(got, string(e.Data))
			}
		}
		return strings.Join(got, ","), b.Lost
	}
	ms.apply(tData, entry{off: 0, data: []byte("abc")})
	ms.apply(tData, entry{off: 0, data: []byte("ab")})   // duplicate
	ms.apply(tData, entry{off: 1, data: []byte("bcde")}) // overlap
	ms.apply(tEvent, entry{off: 2, typ: "x"})            // behind head
	if got, lost := read(); got != "abcde" || lost != 0 {
		t.Fatalf("entries %q lost %d", got, lost)
	}
	ms.apply(tData, entry{off: 10, data: []byte("z")}) // gap
	ms.apply(tEvent, entry{off: 11, typ: "e", reason: "r"})
	if got, lost := read(); got != "z,e" || lost != 5 {
		t.Fatalf("entries %q lost %d", got, lost)
	}
}

// TestClientFrames covers frames for unknown ids, a negative synced
// head, a reply nobody waits for, and gone for a subscribed mirror.
func TestClientFrames(t *testing.T) {
	defer func(d time.Duration) { syncTimeout = d }(syncTimeout)
	syncTimeout = 10 * time.Millisecond
	cl, conns, _ := connect(t, ClientConfig{})
	f := <-conns
	f.send(names("n1"))
	<-cl.Ready()
	f.send(appendData(nil, 9, 0, 0, []byte("x")))
	f.send(appendID(nil, tSynced, 9, 0))
	f.send(appendID(nil, tGone, 9))
	f.reply(reply{Seq: 1234})
	m := cl.Console("n1")
	go func() {
		_, p := f.next()
		id, _, _ := decodeSub(p)
		f.send(appendData(nil, id, 0, 0, []byte("hi")))
		f.send(appendID(nil, tGone, id))
	}()
	r := m.Ring() // returns after syncTimeout: no synced frame
	defer m.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cur := r.Cursor(-1)
	var data []byte
	for {
		b, err := cur.Read(ctx)
		for _, e := range b.Entries {
			data = append(data, e.Data...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if string(data) != "hi" {
		t.Fatalf("data %q", data)
	}
	if cl.Console("n1") == m {
		t.Fatal("gone mirror still returned")
	}
}

// TestNextIDWrap checks that subscription ids skip 0 when they wrap.
func TestNextIDWrap(t *testing.T) {
	cl, conns, _ := connect(t, ClientConfig{})
	f := <-conns
	f.send(names("n1"))
	<-cl.Ready()
	cl.mu.Lock()
	cl.nextID = ^uint32(0)
	cl.mu.Unlock()
	m := cl.Console("n1")
	go func() {
		_, p := f.next()
		id, _, _ := decodeSub(p)
		if id != 1 {
			t.Errorf("id %d after wrap, want 1", id)
		}
		f.send(appendID(nil, tSynced, id, 0))
	}()
	m.Ring()
	m.Release()
}

// TestCallErrors covers a call that times out, input that fails part
// way, a failing status, and a failing reconnect.
func TestCallErrors(t *testing.T) {
	cl, conns, _ := connect(t, ClientConfig{})
	f := <-conns
	f.send(names("n1"))
	<-cl.Ready()
	m := cl.Console("n1")

	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- m.Break(ctx) }()
	f.nextCall()
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call: %v", err)
	}
	cl.mu.Lock()
	pending := len(cl.calls)
	cl.mu.Unlock()
	if pending != 0 {
		t.Fatalf("%d calls left after cancel", pending)
	}

	type wres struct {
		n   int
		err error
	}
	wc := make(chan wres, 1)
	go func() {
		n, err := m.Write(bytes.Repeat([]byte("x"), maxInput+1))
		wc <- wres{n, err}
	}()
	c1 := f.nextCall()
	f.reply(reply{Seq: c1.Seq, N: maxInput})
	c2 := f.nextCall()
	f.reply(reply{Seq: c2.Seq, Err: "console down"})
	if r := <-wc; r.n != maxInput || r.err == nil || r.err.Error() != "console down" {
		t.Fatalf("write %d %v", r.n, r.err)
	}

	sc := make(chan collector.Status, 1)
	go func() { sc <- m.Status() }()
	c := f.nextCall()
	f.reply(reply{Seq: c.Seq, Err: "busy"})
	if st := <-sc; st.LastError != "feed: busy" {
		t.Fatalf("status %+v", st)
	}
	if st := m.Status(); st.LastError != "feed: busy" { // cached
		t.Fatalf("cached status %+v", st)
	}
	cl.statusMu.Lock()
	cl.statusAt = time.Time{}
	cl.statusMu.Unlock()
	go func() { sc <- m.Status() }()
	c = f.nextCall()
	f.reply(reply{Seq: c.Seq, Statuses: map[string]collector.Status{"n2": {}}})
	if st := <-sc; st.LastError != "feed: not collected" {
		t.Fatalf("status of missing node %+v", st)
	}

	done := make(chan struct{})
	go func() { m.Reconnect(); close(done) }()
	c = f.nextCall()
	f.reply(reply{Seq: c.Seq, Err: "no"})
	<-done
}

// TestCallWriteError checks a call when the connection write fails.
func TestCallWriteError(t *testing.T) {
	cl, conns, _ := connect(t, ClientConfig{})
	f := <-conns
	f.send(names("n1"))
	<-cl.Ready()
	cl.mu.Lock()
	cl.out = bufio.NewWriter(failWriter{})
	cl.mu.Unlock()
	if err := cl.Rekey("n1"); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("rekey: %v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken") }

// TestReaper runs the reaper on a short IdleTimeout.
func TestReaper(t *testing.T) {
	b := newBackend("n1")
	path := t.TempDir() + "/feed.sock"
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(ServerConfig{Backend: b, Logger: quiet})
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Go(func() { srv.Serve(ctx, ln) })
	cl := NewClient(ClientConfig{Logger: quiet, IdleTimeout: 20 * time.Millisecond,
		Dial: func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", path) }})
	wg.Go(func() { cl.Run(ctx) })
	<-cl.Ready()
	m := cl.Console("n1")
	m.Ring()
	m.Release()
	waitFor(t, "reap", func() bool { return subCount(t, srv) == 0 })
}

// TestServerWriterFails closes the frontend end after the first frame.
// The server must return.
func TestServerWriterFails(t *testing.T) {
	b := newBackend("n1")
	srv := NewServer(ServerConfig{Backend: b, Logger: quiet})
	a, z := net.Pipe()
	done := make(chan struct{})
	go func() { srv.ServeConn(context.Background(), a); close(done) }()
	readFrame(bufio.NewReader(z), nil, maxClientFrame)
	z.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not return")
	}
}

// TestServerBadFrames checks that each malformed frame from a frontend
// ends the connection.
func TestServerBadFrames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"short sub", append(appendFrame(nil, tSub, 4), 0, 0, 0, 1)},
		{"short unsub", append(appendFrame(nil, tUnsub, 2), 0, 1)},
		{"bad call", appendJSON(nil, tCall, []byte("{"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(ServerConfig{Backend: newBackend("n1"), Logger: quiet})
			a, z := net.Pipe()
			done := make(chan struct{})
			go func() { srv.ServeConn(context.Background(), a); close(done) }()
			go io.Copy(io.Discard, z)
			z.Write(tc.frame)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("server did not close")
			}
			z.Close()
		})
	}
}

// TestServerCalls covers input that is too large, and a context that
// ends while the call limit is full.
func TestServerCalls(t *testing.T) {
	b := newBackend("n1")
	srv := NewServer(ServerConfig{Backend: b, Logger: quiet})
	a, z := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.ServeConn(ctx, a); close(done) }()
	br := bufio.NewReader(z)
	go func() {
		j, _ := json.Marshal(call{Seq: 1, Op: opInput, Node: "n1", Data: make([]byte, maxInput+1)})
		z.Write(appendJSON(nil, tCall, j))
	}()
	for {
		z.SetReadDeadline(time.Now().Add(5 * time.Second))
		typ, p, err := readFrame(br, nil, maxClientFrame)
		if err != nil {
			t.Fatal(err)
		}
		if typ != tReply {
			continue
		}
		var r reply
		json.Unmarshal(p, &r)
		if r.Err != "input too large" {
			t.Fatalf("reply %+v", r)
		}
		break
	}
	// Fill the call limit with calls the frontend never reads replies
	// for, then cancel while the reader waits for a slot.
	srv.cfg.Backend = blockBackend{b}
	go func() {
		for i := range maxCalls + 1 {
			j, _ := json.Marshal(call{Seq: uint64(i), Op: opBreak, Node: "n1"})
			if _, err := z.Write(appendJSON(nil, tCall, j)); err != nil {
				return
			}
		}
	}()
	waitFor(t, "call limit", func() bool { return blocked.Load() == maxCalls })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not return")
	}
	z.Close()
}

var blocked atomic.Int32

// blockBackend's consoles block Break until the call's context ends.
type blockBackend struct{ *fakeBackend }

func (b blockBackend) Console(n string) Console {
	if c := b.fakeBackend.Console(n); c != nil {
		return blockConsole{c.(*fakeConsole)}
	}
	return nil
}

type blockConsole struct{ *fakeConsole }

func (blockConsole) Break(ctx context.Context) error {
	blocked.Add(1)
	defer blocked.Add(-1)
	<-ctx.Done()
	return ctx.Err()
}

func TestDecodeErrors(t *testing.T) {
	data := appendData(nil, 1, 2, 3, nil)[5:]
	ev := appendEvent(nil, 1, 2, 3, "type", "")[5:]
	neg := append([]byte(nil), data...)
	neg[4] = 0x80
	for _, tc := range []struct {
		name string
		typ  byte
		p    []byte
	}{
		{"short", tData, data[:19]},
		{"negative offset", tData, neg},
		{"event without type length", tEvent, data},
		{"event type too long", tEvent, ev[:len(ev)-1]},
	} {
		if _, err := decodeEntry(tc.typ, tc.p); err == nil {
			t.Errorf("%s: no error", tc.name)
		}
	}
	if _, _, err := decodeSynced(appendID(nil, tSynced, 1, -1)[5:]); err == nil {
		t.Error("negative synced head: no error")
	}
}

func TestNotConnected(t *testing.T) {
	cl := NewClient(ClientConfig{Logger: quiet})
	if err := cl.Rekey("n1"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("rekey: %v", err)
	}
}

// TestSyncTimeout checks that Ring returns when the collector never
// sends synced.
func TestSyncTimeout(t *testing.T) {
	defer func(d time.Duration) { syncTimeout = d }(syncTimeout)
	syncTimeout = 10 * time.Millisecond
	cl, conns, _ := connect(t, ClientConfig{})
	f := <-conns
	f.send(names("n1"))
	<-cl.Ready()
	go f.next()
	m := cl.Console("n1")
	m.Ring()
	m.Release()
}

type failListener struct{ net.Listener }

func (failListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }
func (failListener) Close() error              { return nil }

func TestServeAcceptError(t *testing.T) {
	srv := NewServer(ServerConfig{Backend: newBackend(), Logger: quiet})
	if err := srv.Serve(context.Background(), failListener{}); err == nil || err.Error() != "accept failed" {
		t.Fatalf("Serve = %v", err)
	}
}

// TestSconnUnits covers sconn branches that need exact timing: a wake
// already pending, a gone sub in a pass, a cancelled sleep, a failing
// write, and dropping an oversized output buffer.
func TestSconnUnits(t *testing.T) {
	c := newSconn(nil, nil)
	c.wake <- struct{}{}
	s := &sub{}
	c.mark(s) // wake already pending: no block
	if c.dirty.Load() != s {
		t.Fatal("mark did not push")
	}
	if left := c.readSubs([]*sub{{gone: true}}); left != nil {
		t.Fatalf("gone sub left %v", left)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sleepCtx(ctx, time.Hour)

	a, z := net.Pipe()
	c = newSconn(nil, a)
	done := make(chan struct{})
	go func() { c.writer(context.Background()); close(done) }()
	const big = 2*maxPending + 1
	go c.queue(func(b []byte) []byte { return b }) // empty pass
	c.queue(func(b []byte) []byte { return append(b, make([]byte, big)...) })
	if n, err := io.CopyN(io.Discard, z, big); n != big {
		t.Fatalf("read %d of %d: %v", n, big, err)
	}
	z.Close()
	c.queue(func(b []byte) []byte { return append(b, 1) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not return after a write error")
	}
}
