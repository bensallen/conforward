// Package ipmisol is the IPMI v2.0 (lanplus) Serial-over-LAN console
// collector, built on go-ipmi.
package ipmisol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bougou/go-ipmi/pkg/client"
	"github.com/bougou/go-ipmi/pkg/command/transport"
	"github.com/bougou/go-ipmi/pkg/types"

	"github.com/bensallen/conforward/pkg/collector"
)

// AutoCipherSuite negotiates the cipher suite with the BMC.
const AutoCipherSuite = -1

// Config configures a Dialer.
type Config struct {
	// Host and Port of the BMC. Port defaults to 623.
	Host string
	Port int
	// User is the IPMI user name.
	User string
	// Password returns the password. Called on each dial.
	Password func() ([]byte, error)
	// CipherSuite is a suite ID or AutoCipherSuite.
	CipherSuite int
	// Steal deactivates a SOL payload held by another session and retries
	// once, as FreeIPMI does by default.
	Steal bool
	// Timeout bounds session setup and payload activation. Default 15s.
	Timeout time.Duration
	// PacketTimeout is the per-request UDP timeout. Default 2s.
	PacketTimeout time.Duration
}

// Dialer opens SOL sessions.
type Dialer struct {
	cfg Config
}

// New returns a Dialer for cfg.
func New(cfg Config) (*Dialer, error) {
	if cfg.Host == "" || cfg.User == "" || cfg.Password == nil {
		return nil, errors.New("ipmisol: Host, User and Password are required")
	}
	if cfg.CipherSuite != AutoCipherSuite && (cfg.CipherSuite < 0 || cfg.CipherSuite > 255) {
		return nil, fmt.Errorf("ipmisol: invalid cipher suite %d", cfg.CipherSuite)
	}
	if cfg.Port == 0 {
		cfg.Port = 623
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.PacketTimeout <= 0 {
		cfg.PacketTimeout = 2 * time.Second
	}
	return &Dialer{cfg: cfg}, nil
}

// Addr returns host:port of the BMC.
func (d *Dialer) Addr() string { return net.JoinHostPort(d.cfg.Host, strconv.Itoa(d.cfg.Port)) }

// Connect20 flattens the per-suite errors with %v, so classify matches
// go-ipmi's error text rather than unwrapping.
var (
	authErrors = []string{
		client.ErrRAKPAuthentication.Error(),
		types.NewRmcpStatusError(types.RmcpStatusCodeUnauthorizedName).Error(),
		types.NewRmcpStatusError(types.RmcpStatusCodeUnauthorizedRoleOfPriLevel).Error(),
		types.NewRmcpStatusError(types.RmcpStatusCodeInvalidRole).Error(),
	}
	busyErrors = []string{
		types.NewRmcpStatusError(types.RmcpStatusCodeNoResToCreateSess).Error(),
		types.NewRmcpStatusError(types.RmcpStatusCodeNoResToCreateSessAtRole).Error(),
	}
)

// classify maps go-ipmi errors onto collector errors.
func classify(err error) error {
	msg := err.Error()
	for _, s := range authErrors {
		if strings.Contains(msg, s) {
			return fmt.Errorf("%w: %w", collector.ErrAuth, err)
		}
	}
	for _, s := range busyErrors {
		if strings.Contains(msg, s) {
			return fmt.Errorf("%w: %w", collector.ErrBusy, err)
		}
	}
	return err
}

func isActive(err error) bool {
	re, ok := types.IsResponseError(err)
	return ok && re.CompletionCode() == types.CodeActivatePayloadAlreadyActive
}

func activationLimit(err error) bool {
	re, ok := types.IsResponseError(err)
	return ok && re.CompletionCode() == types.CodeActivatePayloadActivationLimitReached
}

// Dial opens a session and activates the SOL payload.
func (d *Dialer) Dial(ctx context.Context) (collector.Conn, error) {
	pw, err := d.cfg.Password()
	if err != nil {
		return nil, fmt.Errorf("ipmisol: password: %w", err)
	}
	c, err := client.NewClient(d.cfg.Host, d.cfg.Port, d.cfg.User, string(pw))
	if err != nil {
		return nil, fmt.Errorf("ipmisol: %w", err)
	}
	c.WithTimeout(d.cfg.PacketTimeout)
	if d.cfg.CipherSuite != AutoCipherSuite {
		c.WithCipherSuiteID(types.CipherSuiteID(d.cfg.CipherSuite))
	}
	c.WithMaxPrivilegeLevel(types.PrivilegeLevelAdministrator)

	sctx, cancel := context.WithTimeout(ctx, d.cfg.Timeout)
	defer cancel()
	fail := func(err error) (collector.Conn, error) {
		_ = c.Close(context.WithoutCancel(sctx))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("ipmisol: %s: %w", d.Addr(), classify(err))
	}
	if err := c.Connect(sctx); err != nil {
		return fail(err)
	}
	if err := d.activate(sctx, c); err != nil {
		return fail(err)
	}
	pr, pw2 := io.Pipe()
	return &conn{c: c, in: pr, inW: pw2, done: make(chan struct{})}, nil
}

type payloader interface {
	ActivatePayload(context.Context, *transport.ActivatePayloadRequest) (*transport.ActivatePayloadResponse, error)
	DeactivatePayload(context.Context, *transport.DeactivatePayloadRequest) (*transport.DeactivatePayloadResponse, error)
}

func (d *Dialer) activate(ctx context.Context, c payloader) error {
	req := &transport.ActivatePayloadRequest{
		PayloadType: types.PayloadTypeSOL, PayloadInstance: 1,
		EnableEncryption: true, EnableAuthentication: true,
	}
	_, err := c.ActivatePayload(ctx, req)
	if isActive(err) && d.cfg.Steal {
		if _, derr := c.DeactivatePayload(ctx, &transport.DeactivatePayloadRequest{
			PayloadType: types.PayloadTypeSOL, PayloadInstance: 1,
		}); derr != nil {
			return fmt.Errorf("steal SOL: %w", derr)
		}
		_, err = c.ActivatePayload(ctx, req)
	}
	switch {
	case err == nil:
		return nil
	case isActive(err), activationLimit(err):
		return fmt.Errorf("%w: SOL payload in use: %w", collector.ErrBusy, err)
	}
	return fmt.Errorf("activate SOL: %w", err)
}

type conn struct {
	c    *client.Client
	in   *io.PipeReader
	inW  *io.PipeWriter
	once sync.Once
	done chan struct{}
}

// Run streams SOL output to w until the payload or session ends.
func (c *conn) Run(ctx context.Context, w io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	err := c.c.SOLStream(ctx, c.in, w)
	select {
	case <-c.done:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("closed")
	default:
	}
	_ = c.Close()
	if err == nil || errors.Is(err, net.ErrClosed) {
		// go-ipmi closes the client when its session keepalive fails.
		return errors.New("IPMI session lost")
	}
	return err
}

// Write sends input to the host console.
func (c *conn) Write(p []byte) (int, error) { return c.inW.Write(p) }

// Break is not available: go-ipmi's SOLStream has no way to set the SOL
// break control bit.
func (c *conn) Break(context.Context) error {
	return fmt.Errorf("ipmisol: break: %w", collector.ErrUnsupported)
}

// Close deactivates the SOL payload and ends the IPMI session.
func (c *conn) Close() error {
	c.once.Do(func() {
		close(c.done)
		_ = c.inW.CloseWithError(net.ErrClosed)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = c.c.DeactivatePayload(ctx, &transport.DeactivatePayloadRequest{
			PayloadType: types.PayloadTypeSOL, PayloadInstance: 1,
		})
		_ = c.c.Close(ctx)
	})
	return nil
}
