package frontend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/wire"
)

const (
	eventQueue = 64
	// drainTimeout bounds waiting for queued events to reach a client
	// that has stopped reading.
	drainTimeout = 5 * time.Second
)

// stream is a channel's output side. x/crypto channels must not be
// written from several goroutines at once, so stdout writes hold outMu
// and stderr is written only by the event goroutine.
type stream struct {
	ch  ssh.Channel
	lib bool // JSON events for the library; text for stock ssh
	pty bool
	now func() time.Time
	// drain bounds waiting for a client that stopped reading.
	drain time.Duration

	outMu  sync.Mutex
	events chan wire.Event
	quit   chan struct{} // closed by exit; events is never closed
	done   chan struct{} // closed when writeEvents returns
	exited chan struct{} // closed when exit returns
	once   sync.Once
}

func (c *conn) newStream(ch ssh.Channel, lib, pty bool) *stream {
	st := &stream{ch: ch, lib: lib, pty: pty, now: c.srv.now, drain: c.srv.drainTimeout, events: make(chan wire.Event, eventQueue),
		quit: make(chan struct{}), done: make(chan struct{}), exited: make(chan struct{})}
	go st.writeEvents()
	return st
}

func (st *stream) Write(p []byte) (int, error) {
	st.outMu.Lock()
	defer st.outMu.Unlock()
	return st.ch.Write(p)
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
		if _, err := io.WriteString(stderr, st.format(e)); err != nil {
			return
		}
	}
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
	var msg string
	switch e.Type {
	case wire.EventError, wire.EventNotice:
		msg = e.Message
	case wire.EventRedirect:
		msg = fmt.Sprintf("%s is served by %s", e.Node, e.Owner)
	case wire.EventLost:
		msg = fmt.Sprintf("%s: %d bytes lost (output too slow)", e.Node, e.Lost)
	case wire.EventReplayEnd:
		msg = fmt.Sprintf("%s: end of replay", e.Node)
	default:
		msg = e.Node + ": " + e.Type
		if e.Message != "" {
			msg += " (" + e.Message + ")"
		}
	}
	// Messages can carry BMC or user text. Keep each on one line.
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	return "[conforward] " + msg + nl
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
