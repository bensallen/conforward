package feed

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/ring"
)

const statusTTL = time.Second

// Variables for tests.
var (
	syncTimeout = 5 * time.Second
	redialMin   = 100 * time.Millisecond
	redialMax   = 5 * time.Second
)

// ErrNotConnected is returned by calls while the collector is not
// connected.
var ErrNotConnected = errors.New("feed: collector not connected")

// ClientConfig configures a Client.
type ClientConfig struct {
	// Dial connects to the collector.
	Dial func(ctx context.Context) (net.Conn, error)
	// Scrollback is the size of each mirror ring. Defaults to 64 KiB.
	Scrollback int
	// IdleTimeout is how long a mirror without users stays subscribed.
	// Defaults to 30s.
	IdleTimeout time.Duration
	Logger      *slog.Logger
}

// Client mirrors a collector's consoles for a frontend. It redials the
// collector after a failure. A failure closes every mirror, because a
// restarted collector starts its offsets again.
type Client struct {
	cfg ClientConfig
	log *slog.Logger

	mu     sync.Mutex
	nc     net.Conn // nil while not connected
	out    *bufio.Writer
	names  []string
	set    map[string]bool
	byNode map[string]*Mirror
	byID   map[uint32]*msub
	nextID uint32
	seq    uint64
	calls  map[uint64]chan reply
	ready  chan struct{} // closed after the first names frame

	statusMu  sync.Mutex
	statuses  map[string]collector.Status
	statusAt  time.Time
	statusErr error
}

// NewClient returns a Client. Call Run to connect.
func NewClient(cfg ClientConfig) *Client {
	if cfg.Scrollback <= 0 {
		cfg.Scrollback = 64 << 10
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Client{cfg: cfg, log: cfg.Logger, set: map[string]bool{}, byNode: map[string]*Mirror{},
		byID: map[uint32]*msub{}, calls: map[uint64]chan reply{}, ready: make(chan struct{})}
}

// Ready is closed once the Client knows the collector's consoles.
func (c *Client) Ready() <-chan struct{} { return c.ready }

// Run connects and serves until ctx is done.
func (c *Client) Run(ctx context.Context) {
	wait := redialMin
	for ctx.Err() == nil {
		nc, err := c.cfg.Dial(ctx)
		if err == nil {
			start := time.Now()
			err = c.serve(ctx, nc)
			if time.Since(start) > redialMax {
				wait = redialMin
			}
		}
		if ctx.Err() != nil {
			return
		}
		c.log.Warn("feed: collector connection failed", "err", err, "retry", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, redialMax)
	}
}

func (c *Client) serve(ctx context.Context, nc net.Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { nc.Close() })
	c.mu.Lock()
	c.nc, c.out = nc, bufio.NewWriterSize(nc, 4<<10)
	c.mu.Unlock()
	defer c.disconnect()
	go c.reaper(ctx)
	br := bufio.NewReaderSize(nc, 256<<10)
	var buf []byte
	for {
		typ, p, err := readFrame(br, buf, maxClientFrame)
		if err != nil {
			return err
		}
		buf = p
		if err := c.handle(typ, p); err != nil {
			return err
		}
	}
}

func (c *Client) disconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nc, c.out = nil, nil
	for seq, ch := range c.calls {
		ch <- reply{Seq: seq, Err: ErrNotConnected.Error()}
		delete(c.calls, seq)
	}
	for _, m := range c.byNode {
		m.closeLocked()
	}
	c.byID, c.byNode = map[uint32]*msub{}, map[string]*Mirror{}
	c.names, c.set = nil, map[string]bool{}
}

func (c *Client) handle(typ byte, p []byte) error {
	switch typ {
	case tData, tEvent:
		e, err := decodeEntry(typ, p)
		if err != nil {
			return err
		}
		c.mu.Lock()
		ms := c.byID[e.id]
		c.mu.Unlock()
		if ms != nil {
			ms.apply(typ, e)
		}
	case tEpoch:
		id, epoch, err := decodeIDValue(p)
		if err != nil {
			return err
		}
		c.mu.Lock()
		ms := c.byID[id]
		c.mu.Unlock()
		if ms != nil {
			ms.r.SetEpoch(epoch)
		}
	case tSynced:
		id, head, err := decodeSynced(p)
		if err != nil {
			return err
		}
		c.mu.Lock()
		ms := c.byID[id]
		c.mu.Unlock()
		if ms != nil && head >= 0 {
			ms.done()
		}
	case tGone:
		id, err := decodeID(p)
		if err != nil {
			return err
		}
		c.mu.Lock()
		if ms := c.byID[id]; ms != nil {
			delete(c.byNode, ms.m.node)
			ms.m.closeLocked()
		}
		c.mu.Unlock()
	case tNames:
		var names []string
		if err := json.Unmarshal(p, &names); err != nil {
			return errFrame
		}
		set := make(map[string]bool, len(names))
		for _, n := range names {
			set[n] = true
		}
		c.mu.Lock()
		c.names, c.set = names, set
		select {
		case <-c.ready:
		default:
			close(c.ready)
		}
		c.mu.Unlock()
	case tReply:
		var r reply
		if err := json.Unmarshal(p, &r); err != nil {
			return errFrame
		}
		c.mu.Lock()
		ch := c.calls[r.Seq]
		delete(c.calls, r.Seq)
		c.mu.Unlock()
		if ch != nil {
			ch <- r
		}
	default:
		return errFrame
	}
	return nil
}

// reaper unsubscribes mirrors that have had no users for IdleTimeout.
func (c *Client) reaper(ctx context.Context) {
	ttl := c.cfg.IdleTimeout
	t := time.NewTicker(ttl / 4)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.reap(time.Now().Add(-ttl))
	}
}

// reap unsubscribes mirrors idle since before cutoff and drops their
// rings.
func (c *Client) reap(cutoff time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.out == nil {
		return
	}
	for _, m := range c.byNode {
		if m.sub == nil || m.refs > 0 || m.idle.After(cutoff) {
			continue
		}
		delete(c.byID, m.sub.id)
		c.out.Write(appendID(nil, tUnsub, m.sub.id))
		m.sub.done()
		m.sub = nil
	}
	c.out.Flush()
}

// Names returns the collector's consoles. The caller must not modify it.
func (c *Client) Names() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.names
}

// Collects reports whether the collector has node.
func (c *Client) Collects(node string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.set[node]
}

// Console returns node's mirror, or nil when the collector does not have
// node. The mirror subscribes on its first Ring call, so status queries
// do not subscribe.
func (c *Client) Console(node string) *Mirror {
	c.mu.Lock()
	if !c.set[node] {
		c.mu.Unlock()
		return nil
	}
	m := c.byNode[node]
	if m == nil {
		m = &Mirror{c: c, node: node}
		c.byNode[node] = m
	}
	c.mu.Unlock()
	return m
}

func (c *Client) call(ctx context.Context, cl call) (reply, error) {
	ch := make(chan reply, 1)
	c.mu.Lock()
	if c.out == nil {
		c.mu.Unlock()
		return reply{}, ErrNotConnected
	}
	c.seq++
	cl.Seq = c.seq
	c.calls[cl.Seq] = ch
	j, _ := json.Marshal(cl)
	c.out.Write(appendJSON(nil, tCall, j))
	err := c.out.Flush()
	c.mu.Unlock()
	if err != nil {
		return reply{}, err
	}
	select {
	case r := <-ch:
		if r.Err != "" {
			return r, errors.New(r.Err)
		}
		return r, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.calls, cl.Seq)
		c.mu.Unlock()
		return reply{}, ctx.Err()
	}
}

// Rekey asks the collector to forget node's learned host key.
func (c *Client) Rekey(node string) error {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	_, err := c.call(ctx, call{Op: opRekey, Node: node})
	return err
}

// Mirror is a frontend copy of one collector console. It implements the
// frontend's Console interface. Each Ring call takes a reference and
// each Release drops one. After IdleTimeout without references, the Client
// unsubscribes and drops the mirror ring. The next Ring call subscribes
// again.
type Mirror struct {
	c    *Client
	node string

	// Guarded by c.mu.
	sub    *msub // nil while not subscribed
	refs   int
	idle   time.Time // when refs last reached 0
	closed bool
}

// msub is one subscription of a mirror.
type msub struct {
	id     uint32
	m      *Mirror
	r      *ring.Ring
	synced chan struct{}
	once   sync.Once
}

func (ms *msub) done() { ms.once.Do(func() { close(ms.synced) }) }

func (ms *msub) apply(typ byte, e entry) {
	head := ms.r.Stats().Head
	if typ == tEvent {
		if e.off < head {
			return
		}
		ms.r.Skip(e.off)
		ms.r.Event(time.Unix(0, e.t), ring.Event{Type: e.typ, Reason: e.reason})
		return
	}
	end := e.off + int64(len(e.data))
	if end <= head {
		return
	}
	if e.off < head {
		e.data = e.data[head-e.off:]
		e.off = head
	}
	ms.r.Skip(e.off)
	ms.r.Write(time.Unix(0, e.t), e.data)
}

// closeLocked closes the mirror for good. c.mu is held.
func (m *Mirror) closeLocked() {
	m.closed = true
	if m.sub != nil {
		delete(m.c.byID, m.sub.id)
		m.sub.done()
		m.sub.r.Close()
	}
}

// Ring takes a reference and returns the mirror ring. It subscribes when
// needed and waits until the ring holds the output the collector
// retained at subscribe time, for up to 5s. A closed mirror returns a
// closed ring.
func (m *Mirror) Ring() *ring.Ring {
	c := m.c
	c.mu.Lock()
	m.refs++
	ms := m.sub
	if ms == nil {
		ms = &msub{m: m, r: ring.New(c.cfg.Scrollback), synced: make(chan struct{})}
		switch {
		case m.closed || c.out == nil:
			ms.r.Close()
			ms.done()
		default:
			c.nextID++
			if c.nextID == 0 {
				c.nextID = 1
			}
			ms.id = c.nextID
			c.byID[ms.id] = ms
			m.sub = ms
			c.out.Write(appendSub(nil, ms.id, m.node))
			c.out.Flush()
		}
	}
	c.mu.Unlock()
	t := time.NewTimer(syncTimeout)
	defer t.Stop()
	select {
	case <-ms.synced:
	case <-t.C:
	}
	return ms.r
}

// Release drops a reference taken by Ring.
func (m *Mirror) Release() {
	m.c.mu.Lock()
	defer m.c.mu.Unlock()
	if m.refs > 0 {
		m.refs--
		if m.refs == 0 {
			m.idle = time.Now()
		}
	}
}

// Write sends input to the console.
func (m *Mirror) Write(p []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	var n int
	for len(p) > 0 {
		k := min(len(p), maxInput)
		r, err := m.c.call(ctx, call{Op: opInput, Node: m.node, Data: p[:k]})
		n += r.N
		if err != nil {
			return n, err
		}
		p = p[k:]
	}
	return n, nil
}

// Break sends a serial break.
func (m *Mirror) Break(ctx context.Context) error {
	_, err := m.c.call(ctx, call{Op: opBreak, Node: m.node})
	return err
}

// Status returns the console's status from a snapshot of all consoles
// that is at most statusTTL old. On failure it returns a status with
// LastError set.
func (m *Mirror) Status() collector.Status {
	all, err := m.c.statusAll()
	st, ok := all[m.node]
	if err != nil || !ok {
		if err == nil {
			err = errors.New("not collected")
		}
		st.LastError = fmt.Sprintf("feed: %v", err)
	}
	return st
}

// statusAll returns every console's status. One call per statusTTL
// reaches the collector; concurrent callers share it.
func (c *Client) statusAll() (map[string]collector.Status, error) {
	c.statusMu.Lock()
	defer c.statusMu.Unlock()
	if time.Since(c.statusAt) < statusTTL {
		return c.statuses, c.statusErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	r, err := c.call(ctx, call{Op: opStatus})
	c.statuses, c.statusErr, c.statusAt = r.Statuses, err, time.Now()
	return c.statuses, err
}

// Reconnect asks the collector to reconnect the console.
func (m *Mirror) Reconnect() {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	if _, err := m.c.call(ctx, call{Op: opReconnect, Node: m.node}); err != nil {
		m.c.log.Warn("feed: reconnect failed", "node", m.node, "err", err)
	}
}

var _ io.Writer = (*Mirror)(nil)
