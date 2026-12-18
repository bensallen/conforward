// Package sshcon is the SSH console collector. It logs in to a BMC's SSH
// console endpoint (such as OpenBMC's obmc-console on port 2200) and streams
// the host console.
package sshcon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/bensallen/conforward/pkg/collector"
)

// Config configures a Dialer.
type Config struct {
	// Addr is host:port of the BMC SSH endpoint.
	Addr string
	// User is the login name.
	User string
	// Password returns the password, or nil for none. Dial calls it on each
	// connect, so credential changes apply on the next connect.
	Password func() ([]byte, error)
	// Signers returns public key signers, or nil for none. Called on each
	// dial.
	Signers func() ([]ssh.Signer, error)
	// HostKeyCallback verifies the BMC host key. Required.
	HostKeyCallback ssh.HostKeyCallback
	// Command is run instead of a shell when set, for devices that need
	// one to reach the console.
	Command string
	// NoPTY skips the PTY request.
	NoPTY bool
	// Timeout bounds the TCP connect and SSH handshake. Default 15s.
	Timeout time.Duration
	// KeepaliveInterval is the time between keepalive requests. Default
	// 30s. Negative disables keepalives.
	KeepaliveInterval time.Duration
	// KeepaliveMax is how many keepalive intervals may pass without a
	// reply before Run drops the connection. Default 3.
	KeepaliveMax int
	// BreakDuration is the break length sent in RFC 4335 requests. Default
	// 300ms.
	BreakDuration time.Duration
}

// Dialer opens SSH console sessions.
type Dialer struct {
	cfg  Config
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New returns a Dialer for cfg.
func New(cfg Config) (*Dialer, error) {
	if cfg.Addr == "" || cfg.User == "" {
		return nil, errors.New("sshcon: Addr and User are required")
	}
	if cfg.HostKeyCallback == nil {
		return nil, errors.New("sshcon: HostKeyCallback is required")
	}
	if cfg.Password == nil && cfg.Signers == nil {
		return nil, errors.New("sshcon: Password or Signers is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.KeepaliveInterval == 0 {
		cfg.KeepaliveInterval = 30 * time.Second
	}
	if cfg.KeepaliveMax <= 0 {
		cfg.KeepaliveMax = 3
	}
	if cfg.BreakDuration <= 0 {
		cfg.BreakDuration = 300 * time.Millisecond
	}
	return &Dialer{cfg: cfg, dial: (&net.Dialer{}).DialContext}, nil
}

type hostKeyError struct{ err error }

func (e *hostKeyError) Error() string { return e.err.Error() }
func (e *hostKeyError) Unwrap() []error {
	return []error{collector.ErrHostKey, e.err}
}

func (d *Dialer) clientConfig() (*ssh.ClientConfig, error) {
	var methods []ssh.AuthMethod
	if d.cfg.Signers != nil {
		signers, err := d.cfg.Signers()
		if err != nil {
			return nil, fmt.Errorf("sshcon: keys: %w", err)
		}
		if len(signers) > 0 {
			methods = append(methods, ssh.PublicKeys(signers...))
		}
	}
	if d.cfg.Password != nil {
		pw, err := d.cfg.Password()
		if err != nil {
			return nil, fmt.Errorf("sshcon: password: %w", err)
		}
		if pw != nil {
			p := string(pw)
			methods = append(methods, ssh.Password(p),
				ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
					ans := make([]string, len(qs))
					for i := range ans {
						ans[i] = p
					}
					return ans, nil
				}))
		}
	}
	hk := d.cfg.HostKeyCallback
	return &ssh.ClientConfig{
		User: d.cfg.User,
		Auth: methods,
		HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
			if err := hk(host, remote, key); err != nil {
				return &hostKeyError{err}
			}
			return nil
		},
		Timeout: d.cfg.Timeout,
	}, nil
}

// classify maps SSH errors onto collector errors.
func classify(err error) error {
	var hke *hostKeyError
	var oce *ssh.OpenChannelError
	switch {
	case errors.As(err, &hke):
		return err
	case strings.Contains(err.Error(), "unable to authenticate"):
		return fmt.Errorf("%w: %w", collector.ErrAuth, err)
	case errors.As(err, &oce) && oce.Reason == ssh.ResourceShortage:
		return fmt.Errorf("%w: %w", collector.ErrBusy, err)
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
		// Closed before login finished. A BMC at its session limit drops
		// the connection this way.
		return fmt.Errorf("%w: connection closed during login: %w", collector.ErrBusy, err)
	}
	return err
}

// Dial connects, logs in, and starts the console session.
func (d *Dialer) Dial(ctx context.Context) (collector.Conn, error) {
	cc, err := d.clientConfig()
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, d.cfg.Timeout)
	defer cancel()
	nc, err := d.dial(dctx, "tcp", d.cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("sshcon: %w", err)
	}
	stop := context.AfterFunc(dctx, func() { _ = nc.Close() })
	sc, chans, reqs, err := ssh.NewClientConn(nc, d.cfg.Addr, cc)
	if !stop() {
		if err == nil {
			_ = sc.Close()
		}
		_ = nc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("sshcon: login to %s timed out", d.cfg.Addr)
	}
	if err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("sshcon: %w", classify(err))
	}
	client := newClient(sc, chans, reqs)
	c, err := d.start(client)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("sshcon: %w", classify(err))
	}
	return c, nil
}

// newClient omits ssh.NewClient's forwarding and close watcher goroutines.
// Console sessions only need outgoing channels and replies to global requests.
func newClient(sc ssh.Conn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) *ssh.Client {
	c := &ssh.Client{Conn: sc}
	go func() {
		for chans != nil || reqs != nil {
			select {
			case ch, ok := <-chans:
				if !ok {
					chans = nil
					continue
				}
				_ = ch.Reject(ssh.UnknownChannelType, "console client accepts no channels")
			case r, ok := <-reqs:
				if !ok {
					reqs = nil
					continue
				}
				_ = r.Reply(false, nil)
			}
		}
	}()
	return c
}

func (d *Dialer) start(client *ssh.Client) (*conn, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	// The pipe calls only fail when called twice or after Start.
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if !d.cfg.NoPTY {
		if err := sess.RequestPty("vt100", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
			return nil, err
		}
	}
	if d.cfg.Command != "" {
		err = sess.Start(d.cfg.Command)
	} else {
		err = sess.Shell()
	}
	if err != nil {
		return nil, err
	}
	return &conn{d: d, client: client, sess: sess, stdin: stdin, stdout: stdout, done: make(chan struct{})}, nil
}

type conn struct {
	d      *Dialer
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader

	once sync.Once
	done chan struct{}
}

var errKeepalive = errors.New("keepalive timeout")

// Run copies console output to w until the session ends.
func (c *conn) Run(ctx context.Context, w io.Writer) error {
	errc := make(chan error, 2)
	go func() {
		// A console read is usually small. Do not allocate io.Copy's 32 KiB
		// buffer per connection at fleet scale.
		_, err := io.CopyBuffer(w, c.stdout, make([]byte, 8<<10))
		if err == nil {
			err = io.EOF
		}
		errc <- err
	}()
	if c.d.cfg.KeepaliveInterval > 0 {
		go func() { errc <- c.keepalive() }()
	}
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = c.Close()
	if errors.Is(err, io.EOF) {
		return errors.New("EOF from BMC")
	}
	return err
}

// keepalive returns errKeepalive after KeepaliveMax intervals without a
// reply, or nil when the connection closes.
func (c *conn) keepalive() error {
	iv := c.d.cfg.KeepaliveInterval
	replies := make(chan struct{}, 1)
	t := time.NewTicker(iv)
	defer t.Stop()
	missed := 0
	inflight := false
	for {
		select {
		case <-c.done:
			return nil
		case <-replies:
			inflight, missed = false, 0
		case <-t.C:
			if inflight {
				missed++
				if missed >= c.d.cfg.KeepaliveMax {
					return errKeepalive
				}
				continue
			}
			inflight = true
			go func() {
				// Any reply, including failure, proves the BMC is alive.
				if _, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
					select {
					case replies <- struct{}{}:
					default:
					}
				}
			}()
		}
	}
}

// Write sends input to the console.
func (c *conn) Write(p []byte) (int, error) { return c.stdin.Write(p) }

// Break sends an RFC 4335 break request.
func (c *conn) Break(context.Context) error {
	ms := uint32(c.d.cfg.BreakDuration / time.Millisecond)
	ok, err := c.sess.SendRequest("break", true, ssh.Marshal(struct{ Ms uint32 }{ms}))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("sshcon: break: %w", collector.ErrUnsupported)
	}
	return nil
}

// Close ends the session.
func (c *conn) Close() error {
	c.once.Do(func() {
		close(c.done)
		_ = c.client.Close()
	})
	return nil
}

// KnownHosts returns a host key callback that checks OpenSSH known_hosts
// files, including @cert-authority and @revoked lines.
func KnownHosts(files ...string) (ssh.HostKeyCallback, error) {
	cb, err := knownhosts.New(files...)
	if err != nil {
		return nil, fmt.Errorf("sshcon: known_hosts: %w", err)
	}
	return cb, nil
}

// KeyFile returns a Signers func that reads an unencrypted private key
// file on each call.
func KeyFile(path string) func() ([]ssh.Signer, error) {
	return func() ([]ssh.Signer, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return []ssh.Signer{s}, nil
	}
}

// Agent returns a Signers func backed by the ssh-agent at sock (or
// $SSH_AUTH_SOCK when empty). All calls share one agent connection, and
// the func redials it after a failure.
func Agent(sock string) func() ([]ssh.Signer, error) {
	var mu sync.Mutex
	var ag agent.ExtendedAgent
	var nc net.Conn
	return func() ([]ssh.Signer, error) {
		mu.Lock()
		defer mu.Unlock()
		for attempt := 0; ; attempt++ {
			if ag == nil {
				path := sock
				if path == "" {
					path = os.Getenv("SSH_AUTH_SOCK")
				}
				if path == "" {
					return nil, errors.New("SSH_AUTH_SOCK is not set")
				}
				c, err := net.Dial("unix", path)
				if err != nil {
					return nil, err
				}
				nc, ag = c, agent.NewClient(c)
			}
			s, err := ag.Signers()
			if err == nil {
				return s, nil
			}
			_ = nc.Close()
			ag, nc = nil, nil
			if attempt > 0 {
				return nil, err
			}
		}
	}
}

// Signers combines Signers funcs, skipping nil ones.
func Signers(fns ...func() ([]ssh.Signer, error)) func() ([]ssh.Signer, error) {
	var use []func() ([]ssh.Signer, error)
	for _, f := range fns {
		if f != nil {
			use = append(use, f)
		}
	}
	if len(use) == 0 {
		return nil
	}
	return func() ([]ssh.Signer, error) {
		var out []ssh.Signer
		for _, f := range use {
			s, err := f()
			if err != nil {
				return nil, err
			}
			out = append(out, s...)
		}
		return out, nil
	}
}
