package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/wire"
)

// AttachOptions configures Attach.
type AttachOptions struct {
	// Mode is ro, rw, or wire.ModeAuto for the most the policy allows.
	Mode wire.Mode
	// Replay is how many bytes of scrollback to send first.
	Replay int
	// Events receives service events, from one goroutine. Events and
	// output share the SSH channel window, so a slow Events stalls
	// output.
	Events func(wire.Event)
}

// RedirectError is a node whose owner redirected the request again. The
// client follows one redirect only.
type RedirectError struct {
	Node  string
	Owner string
}

func (e *RedirectError) Error() string { return fmt.Sprintf("%s is served by %s", e.Node, e.Owner) }

// Session is an attached console. Read returns console output and Write
// sends input. Input is discarded while the session is read-only.
type Session struct {
	// Node is the attached node.
	Node string
	// Addr is the instance that serves the console.
	Addr string

	k *call

	mu     sync.Mutex
	mode   wire.Mode
	closed bool
}

// Attach attaches to node's console. It follows a redirect to the
// instance that collects node.
func (c *Client) Attach(ctx context.Context, node string, opt AttachOptions) (*Session, error) {
	s := &Session{Node: node}
	events := func(e wire.Event) {
		if e.Type == wire.EventMode && (e.Message == string(wire.ModeRO) || e.Message == string(wire.ModeRW)) {
			s.mu.Lock()
			s.mode = wire.Mode(e.Message)
			s.mu.Unlock()
		}
		if opt.Events != nil {
			opt.Events(e)
		}
	}
	cmd := wire.Attach{Node: node, Mode: opt.Mode, Replay: opt.Replay}
	addr := c.addr
	k, err := c.open(ctx, addr, cmd, events)
	var oe *ssh.OpenChannelError
	if errors.As(err, &oe) {
		if r, ok := parseRedirect(oe.Message, node); ok {
			addr = r.Owner
			k, err = c.open(ctx, addr, cmd, events)
			if errors.As(err, &oe) {
				if r, ok := parseRedirect(oe.Message, node); ok {
					return nil, &RedirectError{Node: node, Owner: r.Owner}
				}
			}
		}
	}
	if err != nil {
		return nil, rejectErr(err)
	}
	s.Addr, s.k = addr, k
	return s, nil
}

// Read reads console output.
func (s *Session) Read(p []byte) (int, error) { return s.k.ch.Read(p) }

// Write sends console input.
func (s *Session) Write(p []byte) (int, error) { return s.k.ch.Write(p) }

// Close detaches.
func (s *Session) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.k.ch.Close()
}

// Wait waits for the session to end. It returns nil after Close or a
// normal end, and an *ExitError with the reason otherwise, for example
// wire.ExitKicked.
func (s *Session) Wait() error {
	<-s.k.done
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed && s.k.status < 0 {
		return nil
	}
	return s.k.wait(context.Background())
}

// Mode returns the session's mode, from the latest mode event. It is
// empty until the server reports one.
func (s *Session) Mode() wire.Mode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mode
}

// breakMs is the break length sent. The BMC chooses the real length.
const breakMs = 500

// ErrRefused is returned when the server refuses a session request. The
// server sends an event with the reason.
var ErrRefused = errors.New("client: request refused")

// Break sends a serial break. It needs rw.
func (s *Session) Break(ctx context.Context) error {
	return s.request(ctx, "break", ssh.Marshal(struct{ Ms uint32 }{breakMs}))
}

// SetMode switches between ro and rw. Under rw_exclusive, rw fails while
// another session writes.
func (s *Session) SetMode(ctx context.Context, m wire.Mode) error {
	return s.request(ctx, wire.ReqMode, modePayload(m))
}

// Takeover makes the session the console's writer and demotes the
// current writer.
func (s *Session) Takeover(ctx context.Context) error {
	return s.request(ctx, wire.ReqTakeover, nil)
}

func modePayload(m wire.Mode) []byte {
	b, _ := json.Marshal(wire.ModeRequest{Mode: m})
	return b
}

func (s *Session) request(ctx context.Context, name string, payload []byte) error {
	res := make(chan error, 1)
	go func() {
		ok, err := s.k.ch.SendRequest(name, true, payload)
		if err == nil && !ok {
			err = ErrRefused
		}
		res <- err
	}()
	select {
	case err := <-res:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
