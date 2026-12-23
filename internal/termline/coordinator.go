package termline

import (
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// QueueLimit is the number of notices that wait for an incomplete terminal
// operation. New notices are dropped when the queue is full.
const QueueLimit = 16

// Coordinator serializes console output and notices on one display. Message
// strings use LF. The raw callback is evaluated when each notice is written.
type Coordinator struct {
	output  io.Writer
	notices io.Writer
	raw     func() bool

	mu      sync.Mutex
	tracker Tracker
	queue   []string
	err     error
	dropped uint64
	closed  atomic.Bool
}

// New creates a coordinator. Output and notices must name the same display.
func New(output, notices io.Writer, raw func() bool) *Coordinator {
	if raw == nil {
		raw = func() bool { return false }
	}
	return &Coordinator{output: output, notices: notices, raw: raw}
}

// Write writes console bytes, tracks the successful count, and flushes any
// notices that were waiting for a terminal operation to complete.
func (c *Coordinator) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.unlock()
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := write(c.output, p)
	if n > 0 {
		c.tracker.Write(p[:n])
	}
	c.flushLocked()
	return n, err
}

// Message writes a notice on a fresh line when possible. It queues the notice
// while a terminal operation is incomplete or earlier notices are pending.
func (c *Coordinator) Message(s string) error {
	c.mu.Lock()
	defer c.unlock()
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	if c.err != nil {
		return c.err
	}
	if c.tracker.Busy() || len(c.queue) > 0 {
		if len(c.queue) >= QueueLimit {
			c.dropped++
			return nil
		}
		c.queue = append(c.queue, s)
		return nil
	}
	return c.writeMessageLocked(s)
}

// Close prevents pending notices from being written. It does not wait for a
// blocked terminal write. The active operation releases queued storage when
// it returns.
func (c *Coordinator) Close() {
	c.closed.Store(true)
	if c.mu.TryLock() {
		c.queue = nil
		c.mu.Unlock()
	}
}

func (c *Coordinator) unlock() {
	if c.closed.Load() {
		c.queue = nil
	}
	c.mu.Unlock()
}

func (c *Coordinator) flushLocked() {
	if c.closed.Load() {
		c.queue = nil
		return
	}
	for len(c.queue) > 0 && !c.tracker.Busy() && c.err == nil {
		s := c.queue[0]
		c.queue[0] = ""
		c.queue = c.queue[1:]
		if err := c.writeMessageLocked(s); err != nil {
			return
		}
	}
}

func (c *Coordinator) writeMessageLocked(s string) error {
	if c.closed.Load() {
		c.queue = nil
		return io.ErrClosedPipe
	}
	if c.err != nil {
		return c.err
	}
	nl := "\n"
	if c.raw() {
		nl = "\r\n"
	}
	prefix := ""
	if !c.tracker.Fresh() {
		prefix = nl
	}
	rendered := prefix + strings.ReplaceAll(s, "\n", nl)
	n, err := write(c.notices, []byte(rendered))
	if n > 0 {
		c.tracker.Write([]byte(rendered[:n]))
	}
	if err != nil {
		c.err = err
		c.queue = nil
	}
	return err
}

func write(w io.Writer, p []byte) (int, error) {
	n, err := w.Write(p)
	if n < 0 || n > len(p) {
		return 0, errors.New("termline: invalid write count")
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}
