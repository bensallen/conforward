// Package frontend is the SSH server users attach to consoles through.
//
// Stock ssh clients use "session" channels with an exec command string.
// The client library opens one channel per console or command, typed by
// name (attach@conforward.github.io, nodes@conforward.github.io, ...)
// with the command as JSON in the open payload. Both parse into the same
// wire.Command values and run the same handlers.
//
// The server checks authorization each time a channel opens. It looks up
// the user's groups once, when the connection authenticates.
package frontend

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/user"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sshauth"
	"github.com/bensallen/conforward/pkg/wire"
)

const (
	handshakeTimeout  = 30 * time.Second
	keepaliveInterval = 60 * time.Second
	maxHandshakes     = 128
)

// Console is one collected console.
type Console interface {
	Ring() *ring.Ring
	// Write sends input to the host.
	Write(p []byte) (int, error)
	Break(ctx context.Context) error
	Status() collector.Status
	Reconnect()
}

// Releaser is an optional Console method. The server calls Release once
// for each Ring call, when it stops reading that ring.
type Releaser interface {
	Release()
}

// consoleRing returns c's ring and the function that releases it.
func consoleRing(c Console) (*ring.Ring, func()) {
	r := c.Ring()
	if rel, ok := c.(Releaser); ok {
		return r, rel.Release
	}
	return r, func() {}
}

// Location is where a node is collected. Both fields are empty when no
// instance collects it.
type Location struct {
	// Console is set when this instance collects the node.
	Console Console
	// Owner is the shard member that collects it otherwise.
	Owner string
}

// Backend is the daemon side of the frontend.
type Backend interface {
	// Expand expands a nodeset expression from a user, including @groups.
	// It must bound the result size, since the expression is untrusted.
	Expand(expr string) ([]string, error)
	// Names returns the nodes this instance collects.
	Names() []string
	// Locate reports where node is collected.
	Locate(node string) Location
	// Rekey forgets node's learned BMC host key and reconnects it.
	Rekey(node string) error
	// Info describes this instance for the status command.
	Info() Info
}

// Info describes an instance.
type Info struct {
	Instance    string `json:"instance,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Version     string `json:"version,omitempty"`
}

// Config configures a Server.
type Config struct {
	HostKey ssh.Signer
	// Auth authenticates public keys and stores an sshauth.Identity.
	Auth func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error)
	// Groups returns a user's groups. Defaults to NSS lookup through
	// os/user. The server calls it once per connection.
	Groups  func(user string) ([]string, error)
	Backend Backend
	Policy  *authz.Policy
	// RWExclusive allows one writer per console. Others observe.
	RWExclusive        bool
	MaxChannelsPerConn int
	MaxChannelsPerUser int
	// MaxHandshakes caps connections not yet authenticated. The server
	// drops connections over the cap. Default 128.
	MaxHandshakes int
	// History serves grep, and tail output older than the ring. Nil
	// disables both.
	History History
	// HistoryMaxBytes caps the Kafka bytes one grep reads, and
	// HistoryMaxTailBytes the Kafka bytes one tail reads.
	// HistoryMaxReads caps history requests at once, and
	// HistoryMaxReadsPerUser caps them per user. Defaults 256 MiB,
	// 32 MiB, 4, 2.
	HistoryMaxBytes        int64
	HistoryMaxTailBytes    int64
	HistoryMaxReads        int
	HistoryMaxReadsPerUser int
	// AuditLevel selects the audit records. The server writes them to
	// Logger with the attribute log=audit.
	AuditLevel AuditLevel
	Logger     *slog.Logger
}

// History reads past console output. *history.Reader implements it.
type History interface {
	Scan(ctx context.Context, q history.Query, fn func(history.Record) error) (history.Stats, error)
	Last(ctx context.Context, wants []history.Want, maxBytes int64) (map[string][]history.Record, history.Stats, error)
}

// Server serves SSH connections. Create it with New.
type Server struct {
	cfg    Config
	ssh    *ssh.ServerConfig
	log    *slog.Logger
	policy atomic.Pointer[authz.Policy]

	auditLog   *slog.Logger
	auditLevel atomic.Int32
	now        func() time.Time

	handshakeTimeout  time.Duration
	keepaliveInterval time.Duration
	drainTimeout      time.Duration

	handshakes chan struct{}

	mu       sync.Mutex
	consoles map[string]*attached // by node
	follows  map[*follow]struct{} // tail -f
	channels map[string]int       // open channels by user
	reads    map[string]int       // history reads by user
	allReads int
}

// follow is a running tail -f, stopped when the user loses access to any
// of its nodes.
type follow struct {
	c      *conn
	nodes  []string
	cancel context.CancelFunc
	err    atomic.Pointer[exitErr]
}

func (s *Server) watch(ctx context.Context, c *conn, nodes []string) (context.Context, *follow) {
	ctx, cancel := context.WithCancel(ctx)
	f := &follow{c: c, nodes: nodes, cancel: cancel}
	s.mu.Lock()
	s.follows[f] = struct{}{}
	s.mu.Unlock()
	return ctx, f
}

func (s *Server) unwatch(f *follow) {
	s.mu.Lock()
	delete(s.follows, f)
	s.mu.Unlock()
	f.cancel()
}

// attached is the set of sessions on one console.
type attached struct {
	all    map[*session]struct{}
	writer *session // with RWExclusive
}

// New returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.HostKey == nil || cfg.Auth == nil || cfg.Backend == nil || cfg.Policy == nil {
		return nil, errors.New("frontend: HostKey, Auth, Backend, and Policy are required")
	}
	if cfg.Groups == nil {
		cfg.Groups = LookupGroups
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxChannelsPerConn <= 0 {
		cfg.MaxChannelsPerConn = 64
	}
	if cfg.MaxChannelsPerUser <= 0 {
		cfg.MaxChannelsPerUser = 256
	}
	if cfg.MaxHandshakes <= 0 {
		cfg.MaxHandshakes = maxHandshakes
	}
	if cfg.HistoryMaxBytes <= 0 {
		cfg.HistoryMaxBytes = 256 << 20
	}
	if cfg.HistoryMaxTailBytes <= 0 {
		cfg.HistoryMaxTailBytes = 32 << 20
	}
	if cfg.HistoryMaxReads <= 0 {
		cfg.HistoryMaxReads = 4
	}
	if cfg.HistoryMaxReadsPerUser <= 0 {
		cfg.HistoryMaxReadsPerUser = 2
	}
	s := &Server{
		cfg:               cfg,
		log:               cfg.Logger,
		auditLog:          cfg.Logger.With("log", "audit"),
		now:               time.Now,
		handshakeTimeout:  handshakeTimeout,
		keepaliveInterval: keepaliveInterval,
		drainTimeout:      drainTimeout,
		handshakes:        make(chan struct{}, cfg.MaxHandshakes),
		consoles:          map[string]*attached{},
		follows:           map[*follow]struct{}{},
		channels:          map[string]int{},
		reads:             map[string]int{},
	}
	s.policy.Store(cfg.Policy)
	s.SetAuditLevel(cfg.AuditLevel)
	s.ssh = &ssh.ServerConfig{
		PublicKeyCallback: cfg.Auth,
		ServerVersion:     "SSH-2.0-conforward",
	}
	s.ssh.AddHostKey(cfg.HostKey)
	return s, nil
}

// Serve accepts connections on ln until ctx is done or ln fails. It
// closes ln and every connection before returning.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case s.handshakes <- struct{}{}:
		default:
			s.log.Warn("too many ssh handshakes in progress", "remote", nc.RemoteAddr())
			nc.Close()
			continue
		}
		wg.Go(func() { s.serveConn(ctx, nc) })
	}
}

// SetPolicy replaces the policy. Attached sessions that lost access are
// closed, and writers that lost RW become observers.
func (s *Server) SetPolicy(p *authz.Policy) {
	s.policy.Store(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.consoles {
		for ss := range a.all {
			acc := p.Access(ss.c.id, ss.node)
			switch {
			case acc == authz.None:
				ss.stop(wire.ExitDenied, "access to %s revoked", ss.node)
			case acc < authz.RW && ss.rw.Load():
				s.setWriterLocked(a, ss, false)
				ss.notice("access is now read-only")
			}
		}
	}
	for f := range s.follows {
		for _, n := range f.nodes {
			if p.Access(f.c.id, n) == authz.None {
				f.err.CompareAndSwap(nil, fail(wire.ExitDenied, "access to %s revoked", n))
				f.cancel()
				break
			}
		}
	}
}

// conn is an authenticated connection.
type conn struct {
	srv    *Server
	sc     *ssh.ServerConn
	ident  *sshauth.Identity
	id     authz.Identity
	remote string
	cid    string

	mu       sync.Mutex
	channels int
}

func (s *Server) serveConn(ctx context.Context, nc net.Conn) {
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	nc.SetDeadline(s.now().Add(s.handshakeTimeout))
	var at authAttempts
	sc, chans, reqs, err := ssh.NewServerConn(nc, s.sshConfig(&at))
	<-s.handshakes
	if err != nil {
		s.log.Debug("ssh handshake failed", "remote", nc.RemoteAddr(), "err", err)
		if at.count > 0 {
			s.audit(AuditAccess, "login_failed", "user", at.user, "remote", nc.RemoteAddr().String(),
				"attempts", at.count, "refused", at.refused, "err", at.err)
		}
		return
	}
	defer sc.Close()
	nc.SetDeadline(time.Time{})
	ident := sshauth.FromPermissions(sc.Permissions)
	if ident == nil {
		s.log.Error("authenticated connection has no identity", "remote", nc.RemoteAddr())
		return
	}
	c := &conn{srv: s, sc: sc, ident: ident, remote: nc.RemoteAddr().String(), cid: connID(sc.SessionID())}
	c.id = authz.Identity{User: ident.User, Groups: s.groups(ident)}
	start := s.now()
	c.audit(AuditAccess, "login", "method", ident.Method, "fingerprint", at.accepted,
		"key_id", ident.KeyID, "serial", ident.Serial, "groups", c.id.Groups,
		"failed_attempts", at.count, "refused", at.refused)
	defer func() { c.audit(AuditAccess, "logout", "duration", s.since(start)) }()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go ssh.DiscardRequests(reqs)
	go c.keepalive(ctx)

	var wg sync.WaitGroup
	defer wg.Wait()
	for nch := range chans {
		release, ok := c.reserve(nch)
		if !ok {
			continue
		}
		wg.Go(func() {
			defer release()
			c.channel(ctx, nch)
		})
	}
}

// since returns the time since t, rounded for records.
func (s *Server) since(t time.Time) time.Duration { return s.now().Sub(t).Round(time.Millisecond) }

// groups returns the NSS groups and certificate groups, deduplicated.
func (s *Server) groups(ident *sshauth.Identity) []string {
	g, err := s.cfg.Groups(ident.User)
	if err != nil {
		s.log.Info("group lookup failed", "user", ident.User, "err", err)
	}
	g = append(g, ident.CertGroups...)
	slices.Sort(g)
	return slices.Compact(g)
}

// keepalive closes the connection when the client stops answering.
func (c *conn) keepalive(ctx context.Context) {
	t := time.NewTicker(c.srv.keepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// SendRequest returns an error once the connection closes, which
		// also cancels ctx.
		done := make(chan struct{})
		go func() {
			c.sc.SendRequest("keepalive@openssh.com", true, nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * c.srv.keepaliveInterval):
			c.srv.log.Info("ssh keepalive timeout", "user", c.id.User, "remote", c.remote)
			c.sc.Close()
			return
		}
	}
}

// reserve counts a channel against the per-connection and per-user
// limits, rejecting it when either is reached.
func (c *conn) reserve(nch ssh.NewChannel) (release func(), ok bool) {
	s := c.srv
	s.mu.Lock()
	c.mu.Lock()
	full := c.channels >= s.cfg.MaxChannelsPerConn || s.channels[c.id.User] >= s.cfg.MaxChannelsPerUser
	if !full {
		c.channels++
		s.channels[c.id.User]++
	}
	c.mu.Unlock()
	s.mu.Unlock()
	if full {
		nch.Reject(ssh.ResourceShortage, "too many channels")
		return nil, false
	}
	return func() {
		s.mu.Lock()
		c.mu.Lock()
		c.channels--
		if s.channels[c.id.User]--; s.channels[c.id.User] == 0 {
			delete(s.channels, c.id.User)
		}
		c.mu.Unlock()
		s.mu.Unlock()
	}, true
}

// os/user lookups, replaced in tests.
var (
	lookupUser    = user.Lookup
	groupIDs      = (*user.User).GroupIds
	lookupGroupID = user.LookupGroupId
)

// LookupGroups returns the names of user's groups through os/user.
func LookupGroups(name string) ([]string, error) {
	u, err := lookupUser(name)
	if err != nil {
		return nil, err
	}
	ids, err := groupIDs(u)
	if err != nil {
		return nil, err
	}
	var out []string
	var errs []error
	for _, id := range ids {
		g, err := lookupGroupID(id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, g.Name)
	}
	return out, errors.Join(errs...)
}

// exitErr ends a command with an exit status and message. A redirect
// rejects a library channel with wire.RedirectPrefix.
type exitErr struct {
	code     int
	msg      string
	redirect *wire.Redirect
}

func (e *exitErr) Error() string { return e.msg }

func fail(code int, format string, a ...any) *exitErr {
	return &exitErr{code: code, msg: fmt.Sprintf(format, a...)}
}
