package frontend

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/wire"
)

// session is one user attached to one console.
type session struct {
	c       *conn
	node    string
	console Console
	want    wire.Mode
	replay  int
	since   time.Time

	st     *stream
	ctx    context.Context
	cancel context.CancelFunc
	rw     atomic.Bool
	in     atomic.Int64 // input bytes, for the audit log

	mu      sync.Mutex
	stopErr *exitErr
}

// prepareAttach checks access and finds the console. Errors are *exitErr.
func (c *conn) prepareAttach(a wire.Attach) (*session, error) {
	acc := c.srv.policy.Load().Access(c.id, a.Node)
	if acc == authz.None || (a.Mode == wire.ModeRW && acc < authz.RW) {
		c.audit(AuditAccess, "denied", "command", "attach", "nodes", a.Node, "mode", a.Mode)
		return nil, fail(wire.ExitDenied, "%s: access denied", a.Node)
	}
	loc := c.srv.cfg.Backend.Locate(a.Node)
	if loc.Console == nil {
		if loc.Owner != "" {
			e := fail(wire.ExitRedirect, "%s is served by %s", a.Node, loc.Owner)
			e.redirect = &wire.Redirect{Node: a.Node, Owner: loc.Owner}
			return nil, e
		}
		return nil, fail(wire.ExitError, "%s is not collected", a.Node)
	}
	return &session{c: c, node: a.Node, console: loc.Console, want: a.Mode, replay: a.Replay}, nil
}

// register attaches the session, choosing ro or rw, and announces it.
func (ss *session) register(ctx context.Context, st *stream) {
	s := ss.c.srv
	ss.st = st
	ss.ctx, ss.cancel = context.WithCancel(ctx)
	st.closeAfter(ss.ctx)
	ss.since = s.now()
	rw := ss.want != wire.ModeRO && s.policy.Load().Access(ss.c.id, ss.node) == authz.RW

	s.mu.Lock()
	a := s.consoles[ss.node]
	if a == nil {
		a = &attached{all: map[*session]struct{}{}}
		s.consoles[ss.node] = a
	}
	a.all[ss] = struct{}{}
	busy := rw && s.cfg.RWExclusive && a.writer != nil
	writer := ""
	if busy {
		writer = a.writer.c.id.User
	} else if rw {
		s.setWriterLocked(a, ss, true)
	}
	s.broadcastLocked(a, ss, ss.c.id.User+" attached ("+string(ss.mode())+")")
	s.mu.Unlock()

	st.event(ss.ctx, wire.Event{Type: wire.EventMode, Node: ss.node, Message: string(ss.mode())})
	if busy {
		st.event(ss.ctx, wire.Event{Type: wire.EventNotice, Node: ss.node,
			Message: ss.node + ": " + writer + " is writing; attached read-only, take over to write"})
	}
	if ss.c.srv.Auditing(AuditBasic) {
		want := string(ss.want)
		if ss.want == wire.ModeAuto {
			want = "auto"
		}
		ss.c.audit(AuditBasic, "attach", "node", ss.node, "mode", ss.mode(), "requested", want)
	}
}

func (ss *session) mode() wire.Mode {
	if ss.rw.Load() {
		return wire.ModeRW
	}
	return wire.ModeRO
}

// setWriterLocked turns ss's rw on or off. s.mu is held.
func (s *Server) setWriterLocked(a *attached, ss *session, on bool) {
	ss.rw.Store(on)
	switch {
	case on && s.cfg.RWExclusive:
		a.writer = ss
	case !on && a.writer == ss:
		a.writer = nil
	}
}

// broadcastLocked sends a notice to every session on a except from.
func (s *Server) broadcastLocked(a *attached, from *session, msg string) {
	for o := range a.all {
		if o != from && o.st != nil {
			o.st.tryEvent(wire.Event{Type: wire.EventNotice, Node: o.node, Message: o.node + ": " + msg})
		}
	}
}

func (ss *session) unregister() {
	s := ss.c.srv
	s.mu.Lock()
	if a := s.consoles[ss.node]; a != nil {
		delete(a.all, ss)
		s.setWriterLocked(a, ss, false)
		s.broadcastLocked(a, ss, ss.c.id.User+" detached")
		if len(a.all) == 0 {
			delete(s.consoles, ss.node)
		}
	}
	s.mu.Unlock()
	ss.c.audit(AuditBasic, "detach", "node", ss.node, "duration", s.since(ss.since), "bytes_in", ss.in.Load())
}

// stop ends the session with an exit status.
func (ss *session) stop(code int, format string, a ...any) {
	ss.mu.Lock()
	if ss.stopErr == nil {
		ss.stopErr = fail(code, format, a...)
	}
	ss.mu.Unlock()
	ss.cancel()
}

func (ss *session) notice(msg string) {
	ss.st.tryEvent(wire.Event{Type: wire.EventNotice, Node: ss.node, Message: ss.node + ": " + msg})
}

// run copies console output to the client and client input to the
// console until the channel closes, the session is stopped, or the
// console is removed.
func (ss *session) run() error {
	defer ss.unregister()
	defer ss.cancel()
	r, release := consoleRing(ss.console)
	defer release()
	head := r.Stats().Head
	cur := r.Cursor(ss.replay)
	go ss.input()
	replaying := ss.replay > 0 && cur.Offset() < head
	if ss.replay > 0 && !replaying {
		ss.st.event(ss.ctx, wire.Event{Type: wire.EventReplayEnd, Node: ss.node})
	}
	for {
		b, err := cur.Read(ss.ctx)
		if err != nil {
			ss.mu.Lock()
			stopErr := ss.stopErr
			ss.mu.Unlock()
			switch {
			case stopErr != nil:
				return stopErr
			case errors.Is(err, io.EOF):
				return fail(wire.ExitError, "%s: console removed", ss.node)
			}
			return nil
		}
		if err := ss.output(b); err != nil {
			return nil
		}
		if replaying && cur.Offset() >= head {
			replaying = false
			ss.st.event(ss.ctx, wire.Event{Type: wire.EventReplayEnd, Node: ss.node})
		}
	}
}

func (ss *session) output(b ring.Batch) error {
	if b.Lost > 0 {
		ss.st.event(ss.ctx, wire.Event{Type: wire.EventLost, Node: ss.node, Lost: b.Lost})
	}
	for _, e := range b.Entries {
		if e.Event != nil {
			ss.st.event(ss.ctx, wire.Event{Time: e.Time, Type: e.Event.Type, Node: ss.node, Message: e.Event.Reason})
			continue
		}
		if _, err := ss.st.Write(e.Data); err != nil {
			return err
		}
	}
	return nil
}

// input forwards client input while the session is rw. Read-only
// sessions discard it, with one notice.
func (ss *session) input() {
	buf := make([]byte, 4096)
	warned := false
	for {
		n, err := ss.st.ch.Read(buf)
		if n > 0 && ss.ctx.Err() == nil {
			if ss.rw.Load() {
				ss.in.Add(int64(n))
				if _, werr := ss.console.Write(buf[:n]); werr != nil {
					ss.notice("input not sent: " + werr.Error())
				}
			} else if !warned {
				warned = true
				ss.notice("read-only, input ignored")
			}
		}
		if err != nil {
			return
		}
	}
}

// sendBreak sends a serial break. It needs rw.
func (ss *session) sendBreak(ctx context.Context) error {
	if !ss.rw.Load() {
		ss.c.audit(AuditAccess, "denied", "command", "break", "nodes", ss.node)
		ss.notice("read-only, break ignored")
		return errors.New("read-only")
	}
	ctx, cancel := context.WithTimeout(ctx, breakTimeout)
	defer cancel()
	err := ss.console.Break(ctx)
	ss.c.audit(AuditBasic, "break", "node", ss.node, "err", err)
	if err != nil {
		ss.notice("break failed: " + err.Error())
	}
	return err
}

// setMode switches between ro and rw. Under rw_exclusive, rw fails while
// another session writes. takeover overrides this.
func (ss *session) setMode(m wire.Mode) error {
	return ss.changeMode(m, false)
}

// takeover makes the session the writer, demoting any other writer.
func (ss *session) takeover() error {
	return ss.changeMode(wire.ModeRW, true)
}

func (ss *session) changeMode(m wire.Mode, force bool) error {
	s := ss.c.srv
	if m != wire.ModeRO && m != wire.ModeRW {
		return errors.New("bad mode")
	}
	if m == wire.ModeRW && s.policy.Load().Access(ss.c.id, ss.node) < authz.RW {
		ss.c.audit(AuditAccess, "denied", "command", "mode", "nodes", ss.node, "mode", m)
		ss.notice("rw access denied")
		return errors.New("denied")
	}
	demoted := ""
	s.mu.Lock()
	a := s.consoles[ss.node]
	if a == nil || ss.ctx.Err() != nil {
		s.mu.Unlock()
		return errors.New("detached")
	}
	if m == wire.ModeRW && a.writer != nil && a.writer != ss {
		if !force {
			s.mu.Unlock()
			ss.notice(a.writer.c.id.User + " is writing; take over to write")
			return errors.New("busy")
		}
		old := a.writer
		demoted = old.c.id.User
		s.setWriterLocked(a, old, false)
		old.notice("taken over by " + ss.c.id.User + "; now read-only")
		old.st.tryEvent(wire.Event{Type: wire.EventMode, Node: old.node, Message: string(wire.ModeRO)})
	}
	s.setWriterLocked(a, ss, m == wire.ModeRW)
	s.broadcastLocked(a, ss, ss.c.id.User+" is now "+string(m))
	s.mu.Unlock()
	ss.st.event(ss.ctx, wire.Event{Type: wire.EventMode, Node: ss.node, Message: string(m)})
	if force {
		ss.c.audit(AuditBasic, "takeover", "node", ss.node, "from", demoted)
	} else {
		ss.c.audit(AuditBasic, "mode", "node", ss.node, "mode", m)
	}
	return nil
}

// kick stops sessions on node, or only user's when user is set, and
// returns how many.
func (s *Server) kick(node, user, by string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	if a := s.consoles[node]; a != nil {
		for ss := range a.all {
			if user == "" || ss.c.id.User == user {
				ss.stop(wire.ExitKicked, "%s: detached by %s", node, by)
				n++
			}
		}
	}
	return n
}
