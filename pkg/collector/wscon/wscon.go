// Package wscon is the OpenBMC bmcweb websocket console collector
// (wss://BMC/console0). It authenticates with a TLS client certificate,
// HTTP Basic auth, or both.
package wscon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/bensallen/conforward/pkg/collector"
)

// bmcweb close reasons that mean the console is in use.
var busyReasons = []string{"Max sessions are already connected"}

// Config configures a Dialer.
type Config struct {
	// URL is the console URL, e.g. wss://bmc1/console0.
	URL string
	// User and Password enable Basic auth when Password is set. Password
	// is called on each dial.
	User     string
	Password func() ([]byte, error)
	// ClientCert returns the mTLS client certificate. Called on each TLS
	// handshake.
	ClientCert func() (*tls.Certificate, error)
	// RootCAs verifies the BMC certificate. Nil uses the system pool.
	RootCAs *x509.CertPool
	// PinSHA256 is the base64 SHA-256 of the BMC certificate's
	// SubjectPublicKeyInfo. When set it replaces chain and name checks.
	PinSHA256 string
	// InsecureSkipVerify disables BMC certificate checks.
	InsecureSkipVerify bool
	// Timeout bounds the connect, TLS handshake, and upgrade. Default 15s.
	Timeout time.Duration
	// PingInterval is the time between pings. Default 30s. Negative
	// disables pings.
	PingInterval time.Duration
	// Settle is how long Dial waits after the upgrade for bmcweb to close
	// a session over its limit. Default 250ms. Negative disables.
	Settle time.Duration
}

// Dialer opens websocket console sessions.
type Dialer struct {
	cfg    Config
	client *http.Client
	pin    []byte
}

// New returns a Dialer for cfg.
func New(cfg Config) (*Dialer, error) {
	if !strings.HasPrefix(cfg.URL, "wss://") && !strings.HasPrefix(cfg.URL, "ws://") {
		return nil, errors.New("wscon: URL must be ws:// or wss://")
	}
	if cfg.Password == nil && cfg.ClientCert == nil {
		return nil, errors.New("wscon: Password or ClientCert is required")
	}
	if cfg.Password != nil && cfg.User == "" {
		return nil, errors.New("wscon: User is required with Password")
	}
	d := &Dialer{cfg: cfg}
	if cfg.PinSHA256 != "" {
		pin, err := base64.StdEncoding.DecodeString(cfg.PinSHA256)
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("wscon: PinSHA256 must be base64 of a SHA-256")
		}
		d.pin = pin
	}
	if d.cfg.Timeout <= 0 {
		d.cfg.Timeout = 15 * time.Second
	}
	if d.cfg.PingInterval == 0 {
		d.cfg.PingInterval = 30 * time.Second
	}
	if d.cfg.Settle == 0 {
		d.cfg.Settle = 250 * time.Millisecond
	}
	tc := &tls.Config{
		RootCAs:    cfg.RootCAs,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// Each dialer owns one console. Cache one TLS session so reconnects
		// can resume without keeping memory for unrelated endpoints.
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
	}
	if cfg.InsecureSkipVerify || d.pin != nil {
		tc.InsecureSkipVerify = true
	}
	if d.pin != nil {
		tc.VerifyConnection = d.verifyPin
	}
	if cfg.ClientCert != nil {
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cfg.ClientCert()
		}
	}
	d.client = &http.Client{Transport: &http.Transport{
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: d.cfg.Timeout,
		DisableKeepAlives:   true,
	}}
	return d, nil
}

type pinError struct{ got string }

func (e *pinError) Error() string { return "certificate does not match pin_sha256 (got " + e.got + ")" }

func (d *Dialer) verifyPin(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return &pinError{got: "no certificate"}
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(sum[:], d.pin) != 1 {
		return &pinError{got: base64.StdEncoding.EncodeToString(sum[:])}
	}
	return nil
}

// classify maps dial errors onto collector errors.
func classify(err error, resp *http.Response) error {
	var cve *tls.CertificateVerificationError
	var pe *pinError
	switch {
	case errors.As(err, &cve), errors.As(err, &pe):
		return fmt.Errorf("%w: %w", collector.ErrHostKey, err)
	case resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden):
		return fmt.Errorf("%w: HTTP %s", collector.ErrAuth, resp.Status)
	case strings.Contains(err.Error(), "remote error: tls: certificate required"),
		strings.Contains(err.Error(), "remote error: tls: bad certificate"),
		strings.Contains(err.Error(), "remote error: tls: unknown certificate authority"):
		// bmcweb with RespondToUnauthenticatedClients=false rejects the
		// handshake when no valid client certificate is sent.
		return fmt.Errorf("%w: %w", collector.ErrAuth, err)
	}
	return err
}

// Dial connects and upgrades to the console websocket.
func (d *Dialer) Dial(ctx context.Context) (collector.Conn, error) {
	h := http.Header{}
	if d.cfg.Password != nil {
		pw, err := d.cfg.Password()
		if err != nil {
			return nil, fmt.Errorf("wscon: password: %w", err)
		}
		req := http.Request{Header: h}
		req.SetBasicAuth(d.cfg.User, string(pw))
	}
	dctx, cancel := context.WithTimeout(ctx, d.cfg.Timeout)
	defer cancel()
	ws, resp, err := websocket.Dial(dctx, d.cfg.URL, &websocket.DialOptions{
		HTTPClient: d.client,
		HTTPHeader: h,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("wscon: %w", classify(err, resp))
	}
	ws.SetReadLimit(1 << 20)
	cctx, ccancel := context.WithCancel(context.Background())
	c := &conn{d: d, ws: ws, ctx: cctx, cancel: ccancel, frames: make(chan []byte, 1), ended: make(chan struct{})}
	go c.read()
	if d.cfg.Settle > 0 {
		t := time.NewTimer(d.cfg.Settle)
		defer t.Stop()
		select {
		case <-c.ended:
			if errors.Is(c.err, collector.ErrBusy) {
				_ = c.Close()
				return nil, fmt.Errorf("wscon: %w", c.err)
			}
		case <-t.C:
		case <-ctx.Done():
			_ = c.Close()
			return nil, ctx.Err()
		}
	}
	return c, nil
}

type conn struct {
	d      *Dialer
	ws     *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once

	// read sends frames until the websocket ends, then sets err and
	// closes frames and ended.
	frames chan []byte
	ended  chan struct{}
	err    error
}

var errPing = errors.New("ping timeout")

// Run copies console frames to w until the websocket closes.
func (c *conn) Run(ctx context.Context, w io.Writer) error {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	pingErr := make(chan error, 1)
	if iv := c.d.cfg.PingInterval; iv > 0 {
		go c.ping(iv, pingErr)
	}
	err := c.copy(w)
	_ = c.Close()
	select {
	case perr := <-pingErr:
		return perr
	default:
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c *conn) copy(w io.Writer) error {
	for p := range c.frames {
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return c.err
}

// ping fails the connection when a ping is not answered within iv.
// coder/websocket only sees pongs while a Read is pending, which read
// guarantees.
func (c *conn) ping(iv time.Duration, errc chan<- error) {
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(c.ctx, iv)
			err := c.ws.Ping(pctx)
			cancel()
			if err != nil && c.ctx.Err() == nil {
				errc <- errPing
				_ = c.ws.CloseNow()
				return
			}
		}
	}
}

func (c *conn) read() {
	defer close(c.ended)
	defer close(c.frames)
	for {
		// CloseNow unblocks this read, so installing a context callback for
		// every console frame would only add work.
		_, p, err := c.ws.Read(context.Background())
		if err != nil {
			c.err = readError(err, c.ctx.Err() != nil)
			return
		}
		select {
		case c.frames <- p:
		case <-c.ctx.Done():
			c.err = errors.New("closed")
			return
		}
	}
}

func readError(err error, closed bool) error {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		for _, r := range busyReasons {
			if ce.Reason == r {
				return fmt.Errorf("%w: %s", collector.ErrBusy, ce.Reason)
			}
		}
		if ce.Reason != "" {
			return fmt.Errorf("BMC closed console: %s", ce.Reason)
		}
		return fmt.Errorf("BMC closed console (status %d)", ce.Code)
	}
	if closed {
		return errors.New("closed")
	}
	return err
}

// Write sends input as a binary frame.
func (c *conn) Write(p []byte) (int, error) {
	if err := c.ws.Write(c.ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Break is not available: bmcweb's console websocket has no break signal.
func (c *conn) Break(context.Context) error {
	return fmt.Errorf("wscon: break: %w", collector.ErrUnsupported)
}

// Close ends the websocket.
func (c *conn) Close() error {
	c.once.Do(func() {
		c.cancel()
		_ = c.ws.CloseNow()
	})
	return nil
}
