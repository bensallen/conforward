package frontend

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/wire"
)

const defaultTailLines = 10

// expand expands a user's nodeset expression.
func (c *conn) expand(expr string) ([]string, error) {
	nodes, err := c.srv.cfg.Backend.Expand(expr)
	if err != nil {
		return nil, fail(wire.ExitUsage, "%v", err)
	}
	return nodes, nil
}

// split sorts nodes into this instance's consoles the user may read,
// nodes other instances own (by owner), and nodes denied or not
// collected.
type split struct {
	local    []string
	consoles map[string]Console
	remote   map[string][]string
	denied   []string
	missing  []string
}

func (c *conn) split(nodes []string) split {
	p := c.srv.policy.Load()
	sp := split{consoles: map[string]Console{}, remote: map[string][]string{}}
	for _, n := range nodes {
		if p.Access(c.id, n) == authz.None {
			sp.denied = append(sp.denied, n)
			continue
		}
		switch loc := c.srv.cfg.Backend.Locate(n); {
		case loc.Console != nil:
			sp.local = append(sp.local, n)
			sp.consoles[n] = loc.Console
		case loc.Owner != "":
			sp.remote[loc.Owner] = append(sp.remote[loc.Owner], n)
		default:
			sp.missing = append(sp.missing, n)
		}
	}
	return sp
}

// report sends events for nodes that this instance does not serve. It
// returns the exit error when it serves none.
func (sp *split) report(ctx context.Context, st *stream) error {
	owners := make([]string, 0, len(sp.remote))
	for o := range sp.remote {
		owners = append(owners, o)
	}
	slices.Sort(owners)
	for _, o := range owners {
		set := nodeset.New(sp.remote[o]...).String()
		st.event(ctx, wire.Event{Type: wire.EventRedirect, Owner: o, Nodes: set, Node: set})
	}
	if len(sp.denied) > 0 {
		st.event(ctx, wire.Event{Type: wire.EventDenied, Nodes: nodeset.New(sp.denied...).String(),
			Message: nodeset.New(sp.denied...).String() + ": access denied"})
	}
	if len(sp.missing) > 0 {
		st.event(ctx, wire.Event{Type: wire.EventNotice, Nodes: nodeset.New(sp.missing...).String(),
			Message: nodeset.New(sp.missing...).String() + ": not collected"})
	}
	switch {
	case len(sp.local) > 0:
		return nil
	case len(sp.remote) > 0:
		return fail(wire.ExitRedirect, "")
	case len(sp.denied) > 0:
		return fail(wire.ExitDenied, "")
	}
	return fail(wire.ExitError, "")
}

// tail prints recent output of each console, then follows them. Output
// older than the ring comes from history when the ring holds less than
// asked.
func (c *conn) tail(ctx context.Context, st *stream, t wire.Tail) (err error) {
	nodes, err := c.expand(t.Nodes)
	if err != nil {
		return err
	}
	sp := c.split(nodes)
	c.auditDenied("tail", sp.denied)
	if err := sp.report(ctx, st); err != nil {
		return err
	}
	if t.Follow && len(sp.local) > wire.MaxFollow {
		return fail(wire.ExitUsage, "tail -f: %d consoles, at most %d", len(sp.local), wire.MaxFollow)
	}
	if t.Lines == 0 && t.Bytes == 0 {
		t.Lines = defaultTailLines
	}
	if c.srv.Auditing(AuditAccess) {
		c.audit(AuditAccess, "tail", "expr", t.Nodes, "nodes", nodeset.New(sp.local...).String(),
			"lines", t.Lines, "bytes", t.Bytes, "follow", t.Follow)
	}
	if t.Follow {
		var f *follow
		ctx, f = c.srv.watch(ctx, c, sp.local)
		st.closeAfter(ctx)
		defer c.srv.unwatch(f)
		defer func() {
			if e := f.err.Load(); e != nil && err == nil {
				err = e
			}
		}()
	}
	prefix := len(nodes) > 1
	var wg sync.WaitGroup
	var releases []func()
	defer func() {
		wg.Wait()
		for _, f := range releases {
			f()
		}
	}()
	type pending struct {
		w    *tailWriter
		cur  *ring.Cursor
		recs []history.Record
	}
	all := make([]pending, 0, len(sp.local))
	var wants []history.Want
	for _, n := range sp.local {
		r, release := consoleRing(sp.consoles[n])
		releases = append(releases, release)
		back := -1
		if t.Lines == 0 {
			back = t.Bytes
		}
		cur := r.Cursor(back)
		recs, full := snapshot(cur, r.Stats().Head, t)
		all = append(all, pending{w: &tailWriter{st: st, node: n, prefix: prefix}, cur: cur, recs: recs})
		if !full {
			before := cur.Offset()
			for _, rec := range recs {
				if rec.Event == nil {
					before = rec.Offset
					break
				}
			}
			wants = append(wants, history.Want{Node: n, Epoch: cur.Epoch(), Before: before, Lines: t.Lines, Bytes: t.Bytes})
		}
	}
	older := c.last(ctx, st, wants)
	for _, p := range all {
		recs := p.recs
		if h := older[p.w.node]; len(h) > 0 {
			recs = history.Trim(append(h, recs...), t.Lines, t.Bytes)
		}
		if p.w.write(ctx, recs) != nil {
			return nil
		}
		if !t.Follow {
			p.w.flush()
			continue
		}
		wg.Go(func() { p.w.follow(ctx, p.cur) })
	}
	if t.Follow {
		<-ctx.Done()
	}
	return nil
}

// tailWriter writes one console's output for tail and grep: raw for one
// node, "node: " prefixed lines for several, or wire.Records on library
// channels.
type tailWriter struct {
	st      *stream
	node    string
	prefix  bool
	partial []byte
	buf     bytes.Buffer
	enc     *json.Encoder // writes to buf
}

// record writes r as one JSON line on stdout.
func (w *tailWriter) record(r wire.Record) error {
	if w.enc == nil {
		w.enc = json.NewEncoder(&w.buf)
	}
	w.buf.Reset()
	w.enc.Encode(r) // wire types always marshal
	_, err := w.st.Write(w.buf.Bytes())
	return err
}

// snapshot reads the retained output up to head and returns its tail as
// t asks. full is false when the ring holds less than t asks.
func snapshot(cur *ring.Cursor, head int64, t wire.Tail) (recs []history.Record, full bool) {
	var data []byte
	epoch := cur.Epoch()
	start := cur.Offset()
	for {
		b, _ := cur.TryRead()
		if len(b.Entries) == 0 {
			break
		}
		for _, e := range b.Entries {
			recs = append(recs, history.Record{Epoch: epoch, Offset: e.Offset, Time: e.Time, Data: bytes.Clone(e.Data), Event: e.Event})
			data = append(data, e.Data...)
		}
		if cur.Offset() >= head {
			break
		}
	}
	if t.Lines == 0 {
		return history.Trim(recs, t.Lines, t.Bytes), len(data) >= t.Bytes
	}
	// The ring holds enough lines when a newline precedes the first one,
	// or when it holds the epoch from its first byte and the line count
	// is reached.
	full = history.LastLines(data, t.Lines) > 0
	if !full && start == 0 {
		n := bytes.Count(data, []byte{'\n'})
		if len(data) > 0 && data[len(data)-1] != '\n' {
			n++
		}
		full = n >= t.Lines
	}
	return history.Trim(recs, t.Lines, t.Bytes), full
}

// write writes records.
func (w *tailWriter) write(ctx context.Context, recs []history.Record) error {
	for _, r := range recs {
		if r.Event != nil {
			w.event(ctx, r.Time, r.Event)
			continue
		}
		if err := w.data(r.Epoch, r.Offset, r.Time, r.Data); err != nil {
			return err
		}
	}
	return nil
}

func (w *tailWriter) follow(ctx context.Context, cur *ring.Cursor) {
	epoch := cur.Epoch()
	for {
		b, err := cur.Read(ctx)
		if err != nil {
			w.flush()
			return
		}
		if b.Lost > 0 {
			w.st.event(ctx, wire.Event{Type: wire.EventLost, Node: w.node, Lost: b.Lost})
		}
		for _, e := range b.Entries {
			if e.Event != nil {
				w.event(ctx, e.Time, e.Event)
				continue
			}
			if w.data(epoch, e.Offset, e.Time, e.Data) != nil {
				return
			}
		}
	}
}

func (w *tailWriter) event(ctx context.Context, t time.Time, ev *ring.Event) {
	e := wire.Event{Time: t, Type: ev.Type, Node: w.node, Message: ev.Reason}
	if w.st.lib {
		w.record(wire.Record{Node: w.node, Time: t, Event: &e})
		return
	}
	w.st.event(ctx, e)
}

func (w *tailWriter) data(epoch, off int64, t time.Time, p []byte) error {
	switch {
	case w.st.lib:
		return w.record(wire.Record{Node: w.node, Time: t, Epoch: epoch, Offset: off, Data: p})
	case !w.prefix:
		_, err := w.st.Write(p)
		return err
	}
	var out []byte
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.partial = append(w.partial, p...)
			break
		}
		out = append(out, w.node...)
		out = append(out, ": "...)
		out = append(out, w.partial...)
		out = append(out, p[:i+1]...)
		w.partial, p = w.partial[:0], p[i+1:]
	}
	if len(out) == 0 {
		return nil
	}
	_, err := w.st.Write(out)
	return err
}

// flush writes a pending partial line.
func (w *tailWriter) flush() {
	if w.prefix && !w.st.lib && len(w.partial) > 0 {
		w.data(0, 0, time.Time{}, []byte{'\n'})
	}
}

// nodes reports the status of each node the user may access.
func (c *conn) nodes(ctx context.Context, st *stream, n wire.Nodes) error {
	b := c.srv.cfg.Backend
	var names []string
	if n.Nodes == "" {
		names = b.Names()
	} else {
		var err error
		if names, err = c.expand(n.Nodes); err != nil {
			return err
		}
	}
	p := c.srv.policy.Load()
	admin := p.Admin(c.id)
	sessions := c.srv.sessionCounts()
	c.audit(AuditAll, "nodes", "expr", n.Nodes)
	for _, name := range names {
		if ctx.Err() != nil {
			return nil
		}
		if !admin && p.Access(c.id, name) == authz.None {
			continue
		}
		ns := wire.NodeStatus{Name: name, State: wire.StateNotCollected}
		switch loc := b.Locate(name); {
		case loc.Console != nil:
			s := loc.Console.Status()
			ns.State, ns.Since, ns.LastError = string(s.State), s.Since, s.LastError
			ns.Connects, ns.BytesIn, ns.LastData = s.Connects, s.BytesIn, s.LastData
			ns.Sessions = sessions[name]
		case loc.Owner != "":
			ns.State, ns.Owner = wire.StateRemote, loc.Owner
		}
		if err := st.json(ns); err != nil {
			return nil
		}
	}
	return nil
}

func (s *Server) sessionCounts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]int, len(s.consoles))
	for n, a := range s.consoles {
		m[n] = len(a.all)
	}
	return m
}

// status reports this instance's consoles by state.
func (c *conn) status(st *stream) error {
	c.audit(AuditAll, "status")
	b := c.srv.cfg.Backend
	info := b.Info()
	is := wire.InstanceStatus{Instance: info.Instance, Fingerprint: info.Fingerprint, Version: info.Version,
		States: map[string]int{}}
	for _, n := range b.Names() {
		if loc := b.Locate(n); loc.Console != nil {
			is.Consoles++
			is.States[string(loc.Console.Status().State)]++
		}
	}
	for _, v := range c.srv.sessionCounts() {
		is.Sessions += v
	}
	return st.json(is)
}

// who lists attached sessions. Admin only.
func (c *conn) who(st *stream, w wire.Who) error {
	if err := c.requireAdmin("who"); err != nil {
		return err
	}
	c.audit(AuditAll, "who", "expr", w.Nodes)
	var want map[string]bool
	if w.Nodes != "" {
		nodes, err := c.expand(w.Nodes)
		if err != nil {
			return err
		}
		want = make(map[string]bool, len(nodes))
		for _, n := range nodes {
			want[n] = true
		}
	}
	s := c.srv
	s.mu.Lock()
	var out []wire.Session
	for n, a := range s.consoles {
		if want != nil && !want[n] {
			continue
		}
		for ss := range a.all {
			out = append(out, wire.Session{Node: n, User: ss.c.id.User, Mode: ss.mode(),
				Writer: a.writer == ss, Since: ss.since, Remote: ss.c.remote})
		}
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b wire.Session) int {
		if c := nodeset.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		return a.Since.Compare(b.Since)
	})
	for _, x := range out {
		if err := st.json(x); err != nil {
			return nil
		}
	}
	return nil
}

func (c *conn) requireAdmin(cmd string) error {
	if !c.srv.policy.Load().Admin(c.id) {
		c.audit(AuditAccess, "denied", "command", cmd)
		return fail(wire.ExitDenied, "%s: admin access required", cmd)
	}
	return nil
}

// admin runs fn on each node this instance collects, and reports other
// instances' nodes with their owner. Admin only. args are extra audit
// record attributes.
func (c *conn) admin(ctx context.Context, st *stream, cmd, expr string, args []any, fn func(string, Location) wire.Result) error {
	if err := c.requireAdmin(cmd); err != nil {
		return err
	}
	nodes, err := c.expand(expr)
	if err != nil {
		return err
	}
	if c.srv.Auditing(AuditBasic) {
		c.audit(AuditBasic, cmd, append(args, "expr", expr, "nodes", nodeset.New(nodes...).String())...)
	}
	for _, n := range nodes {
		if ctx.Err() != nil {
			return nil
		}
		var r wire.Result
		switch loc := c.srv.cfg.Backend.Locate(n); {
		case loc.Console != nil:
			r = fn(n, loc)
		case loc.Owner != "":
			r = wire.Result{Node: n, Owner: loc.Owner}
		default:
			r = wire.Result{Node: n, Error: "not collected"}
		}
		if err := st.json(r); err != nil {
			return nil
		}
	}
	return nil
}
