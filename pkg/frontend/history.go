package frontend

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/wire"
)

// defaultGrepRange is the grep time range when the user gives no since.
const defaultGrepRange = 24 * time.Hour

// maxGrepLine caps a line grep matches. A longer line is matched and
// printed in pieces.
const maxGrepLine = 64 << 10

// acquireRead counts a history read against the server and per-user
// limits. It returns false when either is reached.
func (c *conn) acquireRead() (release func(), ok bool) {
	s := c.srv
	user := c.id.User
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.allReads >= s.cfg.HistoryMaxReads || s.reads[user] >= s.cfg.HistoryMaxReadsPerUser {
		return nil, false
	}
	s.allReads++
	s.reads[user]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.allReads--
		if s.reads[user]--; s.reads[user] == 0 {
			delete(s.reads, user)
		}
	}, true
}

// last reads the output older than the ring that tail needs. It reports
// a notice, not an error, when history is busy, fails or is cut short,
// because tail still prints what the rings hold.
func (c *conn) last(ctx context.Context, st *stream, wants []history.Want) map[string][]history.Record {
	h := c.srv.cfg.History
	if h == nil || len(wants) == 0 {
		return nil
	}
	release, ok := c.acquireRead()
	if !ok {
		st.event(ctx, wire.Event{Type: wire.EventNotice, Message: "history busy: showing buffered output only"})
		return nil
	}
	defer release()
	start := time.Now()
	out, stats, err := h.Last(ctx, wants, c.srv.cfg.HistoryMaxTailBytes)
	c.logRead("tail", len(wants), stats, start, err)
	switch {
	case errors.Is(err, history.ErrLimit):
		st.event(ctx, wire.Event{Type: wire.EventNotice, Message: "history scan limit reached: older output is incomplete"})
	case err != nil && ctx.Err() == nil:
		st.event(ctx, wire.Event{Type: wire.EventNotice, Message: "history unavailable: showing buffered output only"})
	}
	return out
}

func (c *conn) logRead(cmd string, nodes int, st history.Stats, start time.Time, err error) {
	c.srv.log.Info("history read", "user", c.id.User, "command", cmd, "nodes", nodes, "partitions", st.Partitions,
		"bytes", st.Bytes, "records", st.Records, "duration", time.Since(start), "err", err, "remote", c.remote)
}

// grep prints the lines of past output that match a pattern. A line is
// the bytes between newlines of one node, across records. Lines print
// in Kafka order per partition.
func (c *conn) grep(ctx context.Context, st *stream, g wire.Grep) error {
	h := c.srv.cfg.History
	if h == nil {
		return fail(wire.ExitError, "grep: history is not enabled")
	}
	re := regexp.MustCompile(g.Pattern) // checked by wire
	nodes, err := c.expand(g.Nodes)
	if err != nil {
		return err
	}
	sp := c.split(nodes)
	c.auditDenied("grep", sp.denied)
	if err := sp.report(ctx, st); err != nil {
		return err
	}
	until := g.Until
	if until.IsZero() {
		until = c.srv.now()
	}
	since := g.Since
	if since.IsZero() {
		since = until.Add(-defaultGrepRange)
	}
	if !since.Before(until) {
		return fail(wire.ExitUsage, "grep: since must be before until")
	}
	release, ok := c.acquireRead()
	if !ok {
		return fail(wire.ExitError, "grep: too many history reads; try again later")
	}
	defer release()
	if c.srv.Auditing(AuditAccess) {
		c.audit(AuditAccess, "grep", "expr", g.Nodes, "nodes", nodeset.New(sp.local...).String(),
			"pattern", g.Pattern, "since", since, "until", until)
	}
	lines := map[string]*lineBuf{}
	prefix := len(nodes) > 1
	var werr error // a write error: the client is gone
	emit := func(lb *lineBuf, line []byte) error {
		if !re.Match(line) {
			return nil
		}
		werr = lb.w.data(lb.epoch, lb.off, lb.t, line)
		return werr
	}
	start := time.Now()
	stats, err := h.Scan(ctx, history.Query{Nodes: sp.local, Since: since, Until: until, MaxBytes: c.srv.cfg.HistoryMaxBytes},
		func(r history.Record) error {
			lb := lines[r.Node]
			if lb == nil {
				lb = &lineBuf{w: &tailWriter{st: st, node: r.Node, prefix: prefix}}
				lines[r.Node] = lb
			}
			if r.Event != nil {
				return nil
			}
			return lb.add(r, emit)
		})
	c.logRead("grep", len(sp.local), stats, start, err)
	if ctx.Err() != nil || werr != nil {
		return nil
	}
	for _, n := range slices.Sorted(maps.Keys(lines)) {
		if lb := lines[n]; len(lb.buf) > 0 && werr == nil {
			lb.end(emit)
		}
	}
	switch {
	case errors.Is(err, history.ErrLimit):
		return fail(wire.ExitError, "grep: scan limit reached after %d bytes; narrow --since/--until or the nodeset", stats.Bytes)
	case err != nil:
		return fail(wire.ExitError, "grep: history unavailable: %v", err)
	}
	return nil
}

// lineBuf joins one node's records into lines.
type lineBuf struct {
	w     *tailWriter
	buf   []byte
	epoch int64
	off   int64 // offset of buf's first byte
	t     time.Time
}

func (lb *lineBuf) add(r history.Record, emit func(*lineBuf, []byte) error) error {
	if len(lb.buf) > 0 && (r.Epoch != lb.epoch || r.Offset != lb.off+int64(len(lb.buf))) {
		// A gap or a collector restart ends the partial line.
		if err := lb.end(emit); err != nil {
			return err
		}
	}
	off, d := r.Offset, r.Data
	for len(d) > 0 {
		if len(lb.buf) == 0 {
			lb.epoch, lb.off, lb.t = r.Epoch, off, r.Time
		}
		n := bytes.IndexByte(d, '\n') + 1
		if n == 0 {
			n = len(d)
		}
		n = min(n, maxGrepLine-len(lb.buf))
		lb.buf = append(lb.buf, d[:n]...)
		off, d = off+int64(n), d[n:]
		switch {
		case lb.buf[len(lb.buf)-1] == '\n':
			err := emit(lb, lb.buf)
			lb.buf = lb.buf[:0]
			if err != nil {
				return err
			}
		case len(lb.buf) == maxGrepLine:
			if err := lb.end(emit); err != nil {
				return err
			}
		}
	}
	return nil
}

// end emits the partial line with a newline.
func (lb *lineBuf) end(emit func(*lineBuf, []byte) error) error {
	err := emit(lb, append(lb.buf, '\n'))
	lb.buf = lb.buf[:0]
	return err
}
