package frontend

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/internal/termline"
	"github.com/bensallen/conforward/pkg/wire"
)

const (
	eventQueue = 64
	// maxBatch is the largest output buffer a stream keeps for reuse.
	maxBatch = 4 << 20
	// drainTimeout bounds waiting for queued events to reach a client
	// that has stopped reading.
	drainTimeout = 5 * time.Second
)

// stream is a channel's output side. x/crypto channels must not be
// written from several goroutines at once. Stdout writes go through
// Write, and stderr is written only by the event goroutine. Stock PTY
// streams serialize the actual writes to preserve notice line boundaries.
type stream struct {
	ch  ssh.Channel
	lib bool // JSON events for the library; text for stock ssh
	pty bool
	now func() time.Time
	// drain bounds waiting for a client that stopped reading.
	drain time.Duration

	// Write batches concurrent writes: each write joins the pending
	// batch, and one writer at a time writes a batch to ch.
	outMu    sync.Mutex
	outCond  sync.Cond
	pend     []byte
	spare    []byte
	batch    uint64 // id of pend
	written  uint64 // id of the last batch written
	flushing bool
	outErr   error

	events chan wire.Event
	quit   chan struct{} // closed by exit; events is never closed
	done   chan struct{} // closed when writeEvents returns
	exited chan struct{} // closed when exit returns
	once   sync.Once

	writeMu sync.Mutex
	line    termline.Tracker
}

func (c *conn) newStream(ch ssh.Channel, lib, pty bool) *stream {
	st := &stream{ch: ch, lib: lib, pty: pty, now: c.srv.now, drain: c.srv.drainTimeout, events: make(chan wire.Event, eventQueue),
		quit: make(chan struct{}), done: make(chan struct{}), exited: make(chan struct{}), batch: 1}
	st.outCond.L = &st.outMu
	go st.writeEvents()
	return st
}

// Write returns after p is written to the channel. Writers that arrive
// during a channel write join the next batch.
func (st *stream) Write(p []byte) (int, error) {
	st.outMu.Lock()
	defer st.outMu.Unlock()
	st.pend = append(st.pend, p...)
	id := st.batch
	for st.written < id && st.outErr == nil {
		if st.flushing {
			st.outCond.Wait()
			continue
		}
		b := st.pend
		st.pend, st.spare = st.spare[:0], nil
		st.batch++
		st.flushing = true
		st.outMu.Unlock()
		var err error
		if !st.lib && st.pty {
			st.writeMu.Lock()
			var n int
			n, err = st.ch.Write(b)
			if n > 0 {
				st.line.Write(b[:n])
			}
			st.writeMu.Unlock()
		} else {
			_, err = st.ch.Write(b)
		}
		st.outMu.Lock()
		st.flushing = false
		st.written++
		if err != nil {
			st.outErr = err
		}
		if cap(b) <= maxBatch {
			st.spare = b
		}
		st.outCond.Broadcast()
	}
	if st.outErr != nil {
		return 0, st.outErr
	}
	return len(p), nil
}

// json writes v as one JSON line on stdout.
func (st *stream) json(v any) error {
	b, _ := json.Marshal(v) // wire types always marshal
	_, err := st.Write(append(b, '\n'))
	return err
}

// event queues e for stderr, waiting while the queue is full.
func (st *stream) event(ctx context.Context, e wire.Event) {
	if e.Time.IsZero() {
		e.Time = st.now()
	}
	select {
	case st.events <- e:
	case <-ctx.Done():
	case <-st.quit:
	case <-st.done:
	}
}

// tryEvent queues e for stderr, dropping it if the queue is full. It is
// for callers that must not block, such as other sessions.
func (st *stream) tryEvent(e wire.Event) {
	if e.Time.IsZero() {
		e.Time = st.now()
	}
	select {
	case <-st.quit:
	case st.events <- e:
	default:
	}
}

// writeEvents writes queued events to stderr. After quit it writes what
// is still queued and returns.
func (st *stream) writeEvents() {
	defer close(st.done)
	stderr := st.ch.Stderr()
	for {
		var e wire.Event
		select {
		case e = <-st.events:
		case <-st.quit:
			select {
			case e = <-st.events:
			default:
				return
			}
		}
		if !st.lib && st.pty {
			if err := st.notice(stderr, e); err != nil {
				return
			}
			continue
		}
		if _, err := io.WriteString(stderr, st.format(e)); err != nil {
			return
		}
	}
}

// notice writes one stock PTY event without sharing a console line. It is
// called only for stock PTY streams, so both the prefix and format use CRLF.
func (st *stream) notice(stderr io.Writer, e wire.Event) error {
	text := st.format(e)
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if !st.line.Fresh() {
		const nl = "\r\n"
		if n, _ := io.WriteString(stderr, nl); n > 0 {
			st.line.Write([]byte(nl)[:n])
		}
	}
	n, err := io.WriteString(stderr, text)
	if n > 0 {
		st.line.Write([]byte(text)[:n])
	}
	return err
}

func (st *stream) format(e wire.Event) string {
	if st.lib {
		b, _ := json.Marshal(e)
		return string(b) + "\n"
	}
	nl := "\n"
	if st.pty {
		nl = "\r\n"
	}
	return "[conforward] " + e.Text() + nl
}

// exit flushes queued events, reports the exit status, and closes the
// channel. err is nil, an *exitErr, or another error (status 1).
func (st *stream) exit(err error) {
	st.once.Do(func() {
		code := wire.ExitOK
		if err != nil {
			e, ok := err.(*exitErr)
			if !ok {
				e = fail(wire.ExitError, "%v", err)
			}
			code = e.code
			if e.msg != "" {
				select {
				case st.events <- wire.Event{Time: st.now(), Type: wire.EventError, Message: e.msg}:
				case <-st.done:
				case <-time.After(st.drain):
				}
			}
		}
		close(st.quit)
		select {
		case <-st.done:
		case <-time.After(st.drain):
		}
		st.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
		st.ch.Close()
		close(st.exited)
	})
}

// closeAfter closes the channel if exit has not finished st.drain after
// ctx is done. A write to a client that stopped reading blocks
// until the channel closes, so this is how a kick reaches a stalled
// client.
func (st *stream) closeAfter(ctx context.Context) {
	context.AfterFunc(ctx, func() {
		t := time.NewTimer(st.drain)
		defer t.Stop()
		select {
		case <-st.exited:
		case <-t.C:
			st.ch.Close()
		}
	})
}
