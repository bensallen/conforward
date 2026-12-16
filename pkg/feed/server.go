package feed

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/ring"
)

const (
	// maxPending caps output queued for one frontend. Past it, the server
	// stops reading cursors until the frontend catches up.
	maxPending = 4 << 20
	// maxSubs caps subscriptions on one connection.
	maxSubs = 1 << 20
	// namesInterval is how often the server checks for added or removed
	// consoles.
	namesInterval = time.Second
	callTimeout   = 10 * time.Second
	// maxCalls caps calls running at once on one connection.
	maxCalls = 64
)

// Console is one collected console.
type Console interface {
	Ring() *ring.Ring
	Write(p []byte) (int, error)
	Break(ctx context.Context) error
	Status() collector.Status
	Reconnect()
}

// Backend is the collector's view of its consoles.
type Backend interface {
	// Names returns the collected nodes. The server does not modify it.
	Names() []string
	// Console returns a collected console, or nil.
	Console(node string) Console
	Rekey(node string) error
}

// ServerConfig configures a Server.
type ServerConfig struct {
	Backend Backend
	// Interval is how often the server reads subscribed rings. Defaults
	// to 5ms.
	Interval time.Duration
	Logger   *slog.Logger
}

// Server serves consoles to frontends.
type Server struct {
	cfg ServerConfig
	log *slog.Logger
}

// NewServer returns a Server.
func NewServer(cfg ServerConfig) *Server {
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Millisecond
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Server{cfg: cfg, log: cfg.Logger}
}

// Serve accepts frontends on ln until ctx is done or ln fails. It closes
// ln and every connection before it returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { ln.Close() })
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Go(func() { s.ServeConn(ctx, nc) })
	}
}

// ServeConn serves one frontend until ctx is done or the connection
// fails. It closes nc.
func (s *Server) ServeConn(ctx context.Context, nc net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { nc.Close() })
	c := &sconn{s: s, nc: nc, kick: make(chan struct{}, 1), calls: make(chan struct{}, maxCalls), subs: map[uint32]*sub{}}
	var wg sync.WaitGroup
	wg.Go(func() { c.writer(ctx); cancel() })
	wg.Go(func() { c.poll(ctx) })
	err := c.reader(ctx)
	cancel()
	wg.Wait()
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		s.log.Warn("feed connection failed", "remote", nc.RemoteAddr(), "err", err)
	}
}

type sconn struct {
	s     *Server
	nc    net.Conn
	kick  chan struct{}
	calls chan struct{}

	mu   sync.Mutex
	pend []byte
	subs map[uint32]*sub
	list []*sub // subs, for poll; rebuilt when nil
	next int    // poll only
}

type sub struct {
	id     uint32
	node   string
	r      *ring.Ring
	cur    *ring.Cursor
	ver    uint64
	head   int64 // collector head at subscribe
	synced bool
	gone   bool
}

// queueLocked appends to the pending output and wakes the writer. c.mu
// is held.
func (c *sconn) queueLocked(f func([]byte) []byte) {
	c.pend = f(c.pend)
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *sconn) queue(f func([]byte) []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queueLocked(f)
}

func (c *sconn) writer(ctx context.Context) {
	var spare []byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.kick:
		}
		c.mu.Lock()
		b := c.pend
		c.pend = spare[:0]
		c.mu.Unlock()
		if len(b) == 0 {
			spare = b
			continue
		}
		if _, err := c.nc.Write(b); err != nil {
			return
		}
		if cap(b) > 2*maxPending {
			b = nil
		}
		spare = b
	}
}

func (c *sconn) reader(ctx context.Context) error {
	br := bufio.NewReaderSize(c.nc, 64<<10)
	var buf []byte
	for {
		typ, p, err := readFrame(br, buf, maxServerFrame)
		if err != nil {
			return err
		}
		buf = p
		switch typ {
		case tSub:
			id, node, err := decodeSub(p)
			if err != nil {
				return err
			}
			c.subscribe(id, node)
		case tUnsub:
			id, err := decodeID(p)
			if err != nil {
				return err
			}
			c.mu.Lock()
			if _, ok := c.subs[id]; ok {
				delete(c.subs, id)
				c.list = nil
			}
			c.mu.Unlock()
		case tCall:
			var cl call
			if err := json.Unmarshal(p, &cl); err != nil {
				return errFrame
			}
			select {
			case c.calls <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			go func() {
				defer func() { <-c.calls }()
				c.call(ctx, cl)
			}()
		default:
			return errFrame
		}
	}
}

func (c *sconn) subscribe(id uint32, node string) {
	con := c.s.cfg.Backend.Console(node)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := c.subs[id]; dup || len(c.subs) >= maxSubs || con == nil {
		c.queueLocked(func(b []byte) []byte { return appendID(b, tGone, id) })
		return
	}
	r := con.Ring()
	c.subs[id] = &sub{id: id, node: node, r: r, cur: r.Cursor(-1), ver: r.Version() - 1, head: r.Stats().Head}
	c.list = nil
}

// poll reads changed rings every interval and checks for added or
// removed consoles every namesInterval.
func (c *sconn) poll(ctx context.Context) {
	t := time.NewTicker(c.s.cfg.Interval)
	defer t.Stop()
	var names []string
	var lastNames time.Time
	for {
		if now := time.Now(); now.Sub(lastNames) >= namesInterval {
			lastNames = now
			if n := c.s.cfg.Backend.Names(); !slices.Equal(n, names) {
				names = n
				j, _ := json.Marshal(n)
				c.queue(func(b []byte) []byte { return appendJSON(b, tNames, j) })
			}
		}
		c.readSubs()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *sconn) readSubs() {
	c.mu.Lock()
	if c.list == nil {
		c.list = make([]*sub, 0, len(c.subs))
		for _, s := range c.subs {
			c.list = append(c.list, s)
		}
	}
	list := c.list
	c.mu.Unlock()
	// Start where the last pass stopped, so a full buffer does not
	// starve the consoles late in the list.
	for k := range list {
		i := (c.next + k) % len(list)
		s := list[i]
		if s.gone {
			continue
		}
		v := s.r.Version()
		if v == s.ver && s.synced {
			continue
		}
		s.ver = v
		if !c.drain(s) {
			c.next = i
			return
		}
	}
}

// drain sends a sub's unread entries. It returns false when the pending
// output is full.
func (c *sconn) drain(s *sub) bool {
	for {
		c.mu.Lock()
		full := len(c.pend) >= maxPending
		_, live := c.subs[s.id]
		c.mu.Unlock()
		if full {
			s.ver-- // read again next pass
			return false
		}
		if !live {
			return true
		}
		b, err := s.cur.TryRead()
		c.mu.Lock()
		if _, live := c.subs[s.id]; !live {
			c.mu.Unlock()
			return true
		}
		for _, e := range b.Entries {
			if e.Event != nil {
				c.pend = appendEvent(c.pend, s.id, e.Offset, e.Time.UnixNano(), e.Event.Type, e.Event.Reason)
			} else {
				c.pend = appendData(c.pend, s.id, e.Offset, e.Time.UnixNano(), e.Data)
			}
		}
		if !s.synced && s.cur.Offset() >= s.head {
			s.synced = true
			c.pend = appendID(c.pend, tSynced, s.id, s.head)
		}
		if errors.Is(err, io.EOF) {
			s.gone = true
			c.pend = appendID(c.pend, tGone, s.id)
		}
		c.queueLocked(func(b []byte) []byte { return b })
		c.mu.Unlock()
		if len(b.Entries) == 0 || s.gone {
			return true
		}
	}
}

func (c *sconn) call(ctx context.Context, cl call) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	r := reply{Seq: cl.Seq}
	con := c.s.cfg.Backend.Console(cl.Node)
	var err error
	switch {
	case cl.Op == opStatus:
		names := c.s.cfg.Backend.Names()
		r.Statuses = make(map[string]collector.Status, len(names))
		for _, n := range names {
			if con := c.s.cfg.Backend.Console(n); con != nil {
				r.Statuses[n] = con.Status()
			}
		}
	case cl.Op == opRekey:
		err = c.s.cfg.Backend.Rekey(cl.Node)
	case con == nil:
		err = errors.New("not collected")
	case cl.Op == opInput:
		if len(cl.Data) > maxInput {
			err = errors.New("input too large")
			break
		}
		r.N, err = con.Write(cl.Data)
	case cl.Op == opBreak:
		err = con.Break(ctx)
	case cl.Op == opReconnect:
		con.Reconnect()
	default:
		err = errors.New("unknown op")
	}
	if err != nil {
		r.Err = err.Error()
	}
	j, _ := json.Marshal(r)
	c.queue(func(b []byte) []byte { return appendJSON(b, tReply, j) })
}
