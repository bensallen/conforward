// Package console provides an in-memory serial console that stands in for the
// managed host's UART behind a mock BMC.
//
// Output written to a Console (the host side) fans out to every Attachment
// (the BMC side). Input written to an Attachment is recorded and optionally
// echoed back to all attachments, like a TTY in cooked mode. Each attachment
// buffers a bounded amount of output; on overflow the oldest bytes are
// dropped, mimicking a serial overrun.
//
// Attachment satisfies go-ipmi's hal.ConsoleConn without importing it.
package console

import (
	"context"
	"errors"
	"io"
	"sync"
)

// ErrClosed is returned by operations on a closed Console or Attachment.
var ErrClosed = errors.New("console: closed")

const (
	DefaultBufferSize = 64 << 10
	DefaultInputSize  = 64 << 10
)

// Option configures a Console.
type Option func(*Console)

// WithEcho echoes input back to all attachments.
func WithEcho(echo bool) Option { return func(c *Console) { c.echo = echo } }

// WithBufferSize sets the per-attachment output buffer cap in bytes.
func WithBufferSize(n int) Option { return func(c *Console) { c.bufSize = n } }

// WithInputSize sets how many trailing input bytes are retained for Input.
func WithInputSize(n int) Option { return func(c *Console) { c.inputSize = n } }

// WithInputHandler registers fn to be called, outside any lock, with every
// input write. fn may write to the Console to script responses.
func WithInputHandler(fn func(c *Console, p []byte)) Option {
	return func(c *Console) { c.onInput = fn }
}

// Console is a fan-out serial console. The zero value is not usable; use New.
type Console struct {
	mu        sync.Mutex
	atts      map[*Attachment]struct{}
	echo      bool
	bufSize   int
	inputSize int
	input     []byte
	breaks    int
	closed    bool
	onInput   func(*Console, []byte)
}

// New returns a Console.
func New(opts ...Option) *Console {
	c := &Console{
		atts:      make(map[*Attachment]struct{}),
		bufSize:   DefaultBufferSize,
		inputSize: DefaultInputSize,
	}
	for _, o := range opts {
		o(c)
	}
	if c.bufSize <= 0 {
		c.bufSize = DefaultBufferSize
	}
	if c.inputSize <= 0 {
		c.inputSize = DefaultInputSize
	}
	return c
}

// Write emits host output to every attachment.
func (c *Console) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, ErrClosed
	}
	c.broadcastLocked(p)
	return len(p), nil
}

func (c *Console) broadcastLocked(p []byte) {
	for a := range c.atts {
		a.push(p)
	}
}

// Attach returns a new attachment that receives output written after this call.
func (c *Console) Attach() (*Attachment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	a := &Attachment{
		c:     c,
		ready: make(chan struct{}, 1),
		done:  make(chan struct{}),
	}
	c.atts[a] = struct{}{}
	return a, nil
}

// Attachments reports the number of open attachments.
func (c *Console) Attachments() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.atts)
}

// Input returns a copy of the most recent input bytes.
func (c *Console) Input() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.input...)
}

// Breaks reports how many serial BREAKs were received.
func (c *Console) Breaks() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.breaks
}

// Close detaches all attachments; their reads return io.EOF once drained.
func (c *Console) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	for a := range c.atts {
		a.markClosed()
	}
	clear(c.atts)
	return nil
}

func (c *Console) handleInput(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, ErrClosed
	}
	c.input = append(c.input, p...)
	if over := len(c.input) - c.inputSize; over > 0 {
		c.input = append(c.input[:0], c.input[over:]...)
	}
	if c.echo {
		c.broadcastLocked(p)
	}
	fn := c.onInput
	c.mu.Unlock()
	if fn != nil {
		fn(c, p)
	}
	return len(p), nil
}

func (c *Console) sendBreak() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	c.breaks++
	return nil
}

func (c *Console) detach(a *Attachment) {
	c.mu.Lock()
	delete(c.atts, a)
	c.mu.Unlock()
	a.markClosed()
}

// Attachment is one BMC-side view of the console.
type Attachment struct {
	c       *Console
	mu      sync.Mutex
	buf     []byte
	dropped int
	closed  bool
	ready   chan struct{}
	done    chan struct{}
}

func (a *Attachment) push(p []byte) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.buf = append(a.buf, p...)
	if over := len(a.buf) - a.c.bufSize; over > 0 {
		a.buf = append(a.buf[:0], a.buf[over:]...)
		a.dropped += over
	}
	a.mu.Unlock()
	select {
	case a.ready <- struct{}{}:
	default:
	}
}

func (a *Attachment) markClosed() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		a.closed = true
		close(a.done)
	}
}

// take copies buffered output into p. It reports whether the attachment is
// closed so callers can tell an empty buffer from end of stream.
func (a *Attachment) take(p []byte) (n int, closed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n = copy(p, a.buf)
	if n == len(a.buf) {
		a.buf = a.buf[:0]
	} else {
		a.buf = a.buf[n:]
	}
	return n, a.closed
}

// Read blocks until output is available or the attachment is closed.
func (a *Attachment) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n, closed := a.take(p)
		if n > 0 {
			return n, nil
		}
		if closed {
			return 0, io.EOF
		}
		select {
		case <-a.ready:
		case <-a.done:
		}
	}
}

// ReadAvailable copies pending output into p without blocking.
func (a *Attachment) ReadAvailable(p []byte) (int, error) {
	n, closed := a.take(p)
	if n == 0 && closed {
		return 0, ErrClosed
	}
	return n, nil
}

// Write sends input toward the host.
func (a *Attachment) Write(p []byte) (int, error) {
	if a.isClosed() {
		return 0, ErrClosed
	}
	return a.c.handleInput(p)
}

// SendBreak records a serial BREAK on the console.
func (a *Attachment) SendBreak(context.Context) error {
	if a.isClosed() {
		return ErrClosed
	}
	return a.c.sendBreak()
}

// Dropped reports output bytes discarded due to buffer overflow.
func (a *Attachment) Dropped() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dropped
}

// Close detaches from the console. Buffered output can still be read.
func (a *Attachment) Close() error {
	a.c.detach(a)
	return nil
}

func (a *Attachment) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}
