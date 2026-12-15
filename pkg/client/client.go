// Package client is the Go client for the conforward SSH frontend.
//
// A Client holds one SSH connection to the instance it dialed. When that
// instance names another instance as a node's owner, the client dials the
// owner with the same Config and sends the request there. It follows one
// hop only. Owner connections are kept for the life of the Client.
//
// Server text (node names, messages, console data) is untrusted. Callers
// that print it to a terminal must sanitize it.
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/wire"
)

const (
	defaultTimeout = 10 * time.Second
	// maxLine caps one JSON line from the server. A tail record holds at
	// most one 64 KiB ring batch, base64 encoded.
	maxLine = 1 << 20
)

// Config configures a Client.
type Config struct {
	// User is the SSH user name. Required.
	User string
	// Auth lists the SSH authentication methods. Required.
	Auth []ssh.AuthMethod
	// HostKeyCallback checks server host keys. Required. Redirects reach
	// other instances only through this check.
	HostKeyCallback ssh.HostKeyCallback
	// Timeout bounds the TCP connect and SSH handshake. Defaults to 10s.
	Timeout time.Duration
}

// Client is a connection to a conforward instance, and to the instances
// it redirects to. It is safe for concurrent use.
type Client struct {
	cfg  Config
	addr string

	mu     sync.Mutex
	conns  map[string]*conn
	closed bool
}

type conn struct {
	ready chan struct{}
	sc    *ssh.Client
	err   error
}

// ErrClosed is returned for requests on a closed Client.
var ErrClosed = errors.New("client: closed")

// Dial connects to the instance at addr (host:port).
func Dial(ctx context.Context, addr string, cfg Config) (*Client, error) {
	if cfg.User == "" || len(cfg.Auth) == 0 || cfg.HostKeyCallback == nil {
		return nil, errors.New("client: User, Auth, and HostKeyCallback are required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	c := &Client{cfg: cfg, addr: addr, conns: map[string]*conn{}}
	if _, err := c.conn(ctx, addr); err != nil {
		return nil, err
	}
	return c, nil
}

// Addr returns the address the Client dialed.
func (c *Client) Addr() string { return c.addr }

// Close closes every connection.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	conns := c.conns
	c.conns = map[string]*conn{}
	c.mu.Unlock()
	var errs []error
	for _, cn := range conns {
		<-cn.ready
		if cn.sc != nil {
			errs = append(errs, cn.sc.Close())
		}
	}
	return errors.Join(errs...)
}

// conn returns the connection to addr, dialing it once. A failed dial is
// not cached.
func (c *Client) conn(ctx context.Context, addr string) (*ssh.Client, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	cn, ok := c.conns[addr]
	if !ok {
		cn = &conn{ready: make(chan struct{})}
		c.conns[addr] = cn
		c.mu.Unlock()
		cn.sc, cn.err = c.dial(ctx, addr)
		close(cn.ready)
		if cn.err != nil {
			c.forget(addr, cn)
		}
		return cn.sc, cn.err
	}
	c.mu.Unlock()
	select {
	case <-cn.ready:
		return cn.sc, cn.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// forget drops addr's connection if it is still cn.
func (c *Client) forget(addr string, cn *conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conns[addr] == cn {
		delete(c.conns, addr)
	}
}

func (c *Client) dial(ctx context.Context, addr string) (*ssh.Client, error) {
	d := net.Dialer{Timeout: c.cfg.Timeout}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	nc.SetDeadline(time.Now().Add(c.cfg.Timeout))
	stop := context.AfterFunc(ctx, func() { nc.SetDeadline(time.Unix(1, 0)) })
	sc, chans, reqs, err := ssh.NewClientConn(nc, addr, &ssh.ClientConfig{
		User:            c.cfg.User,
		Auth:            c.cfg.Auth,
		HostKeyCallback: c.cfg.HostKeyCallback,
	})
	if !stop() || err != nil {
		nc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s: %w", addr, err)
	}
	nc.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), nil
}

// ExitError is a command that ended with a non-zero exit status.
type ExitError struct {
	// Status is one of the wire.Exit constants.
	Status int
	// Message is the server's error message, if it sent one.
	Message string
}

func (e *ExitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit status %d", e.Status)
}

// RejectError is a channel open that the server refused, for example
// because access is denied or the request is invalid.
type RejectError struct {
	Message string
}

func (e *RejectError) Error() string { return e.Message }

// call is one open library channel.
type call struct {
	ch     ssh.Channel
	done   chan struct{} // closed when requests and stderr are drained
	status int           // -1 until exit-status arrives
	errMsg string        // the last error event
}

// open opens cmd's channel on addr. events receives the stderr events
// except error events, from one goroutine. It may be nil.
func (c *Client) open(ctx context.Context, addr string, cmd wire.Command, events func(wire.Event)) (*call, error) {
	sc, err := c.conn(ctx, addr)
	if err != nil {
		return nil, err
	}
	ch, reqs, err := sc.OpenChannel(cmd.Channel(), wire.Encode(cmd))
	if err != nil {
		var oe *ssh.OpenChannelError
		if errors.As(err, &oe) {
			return nil, oe
		}
		// The connection is gone. Dial again next time.
		c.mu.Lock()
		if cn := c.conns[addr]; cn != nil && cn.sc == sc {
			delete(c.conns, addr)
		}
		c.mu.Unlock()
		sc.Close()
		return nil, fmt.Errorf("%s: %w", addr, err)
	}
	k := &call{ch: ch, done: make(chan struct{}), status: -1}
	var wg sync.WaitGroup
	wg.Go(func() {
		for r := range reqs {
			if r.Type == "exit-status" {
				if s, ok := exitStatus(r.Payload); ok {
					k.status = s
				}
			}
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	})
	wg.Go(func() {
		err := scanLines(ch.Stderr(), func(b []byte) error {
			var e wire.Event
			if json.Unmarshal(b, &e) != nil {
				return nil
			}
			if e.Type == wire.EventError {
				k.errMsg = e.Message
			} else if events != nil {
				events(e)
			}
			return nil
		})
		if err != nil {
			ch.Close()
		}
	})
	go func() {
		wg.Wait()
		close(k.done)
	}()
	return k, nil
}

// closeOn closes the channel when ctx is done. Call the returned
// function to stop.
func (k *call) closeOn(ctx context.Context) func() bool {
	return context.AfterFunc(ctx, func() { k.ch.Close() })
}

// wait waits for the channel to close and returns its exit status as an
// error.
func (k *call) wait(ctx context.Context) error {
	<-k.done
	switch {
	case k.status == wire.ExitOK:
		return nil
	case k.status > 0:
		return &ExitError{Status: k.status, Message: k.errMsg}
	case ctx.Err() != nil:
		return ctx.Err()
	}
	return errors.New("channel closed without exit status")
}

func exitStatus(p []byte) (int, bool) {
	var s struct{ Status uint32 }
	if ssh.Unmarshal(p, &s) != nil {
		return 0, false
	}
	return int(min(s.Status, 255)), true
}

// scanLines calls fn for each line of r. Lines over maxLine fail.
func scanLines(r io.Reader, fn func([]byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		if b := bytes.TrimSpace(sc.Bytes()); len(b) > 0 {
			if err := fn(b); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// lines runs cmd on addr and decodes each stdout line as a T.
func lines[T any](ctx context.Context, c *Client, addr string, cmd wire.Command) ([]T, error) {
	k, err := c.open(ctx, addr, cmd, nil)
	if err != nil {
		return nil, rejectErr(err)
	}
	defer k.closeOn(ctx)()
	var out []T
	err = scanLines(k.ch, func(b []byte) error {
		var v T
		if err := json.Unmarshal(b, &v); err != nil {
			return fmt.Errorf("%s: bad reply: %w", addr, err)
		}
		out = append(out, v)
		return nil
	})
	if err != nil {
		k.ch.Close()
		<-k.done
		return nil, err
	}
	if err := k.wait(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// rejectErr converts a channel rejection to a RejectError.
func rejectErr(err error) error {
	var oe *ssh.OpenChannelError
	if errors.As(err, &oe) {
		return &RejectError{Message: oe.Message}
	}
	return err
}

// parseRedirect decodes a rejection reason that redirects node.
func parseRedirect(msg, node string) (wire.Redirect, bool) {
	rest, ok := strings.CutPrefix(msg, wire.RedirectPrefix)
	if !ok {
		return wire.Redirect{}, false
	}
	var r wire.Redirect
	if json.Unmarshal([]byte(rest), &r) != nil || r.Node != node || !validOwner(r.Owner) {
		return wire.Redirect{}, false
	}
	return r, true
}

// validOwner reports whether s is a printable host:port.
func validOwner(s string) bool {
	if len(s) > 512 || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsGraphic(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	host, port, err := net.SplitHostPort(s)
	return err == nil && host != "" && port != ""
}
