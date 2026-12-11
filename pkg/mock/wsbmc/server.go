// Package wsbmc implements a mock OpenBMC bmcweb websocket console.
//
// It mirrors bmcweb's obmc_console handler: wss:// on /console0 (console ID
// "default") and /console/<id>. Clients authenticate with HTTP Basic auth or
// a TLS client certificate (mTLS) before the upgrade. Console output is sent
// as binary frames; text or binary input goes to the host. Like bmcweb, the
// session limit and unknown console IDs are reported by closing the websocket
// after the upgrade rather than with an HTTP error.
package wsbmc

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/pki"
)

// DefaultConsoleID is the console served at /console0.
const DefaultConsoleID = "default"

// DefaultMaxSessions matches bmcweb's limit across all consoles.
const DefaultMaxSessions = 32

// DefaultPingInterval matches Boost.Beast's suggested server keep-alive
// (half of the 300s idle timeout).
const DefaultPingInterval = 150 * time.Second

// Close reasons sent by bmcweb.
const (
	ReasonMaxSessions    = "Max sessions are already connected"
	ReasonUnknownConsole = "getDbusObject() for consoles failed."
	ReasonHostPortError  = "Error in reading to host port"
)

// CertMapping selects how a client certificate maps to a user name, matching
// Redfish's CertificateMappingAttribute.
type CertMapping string

const (
	CommonName        CertMapping = "CommonName"
	UserPrincipalName CertMapping = "UserPrincipalName"
	// Whole is accepted in config but, as in bmcweb, maps no user.
	Whole CertMapping = "Whole"
)

// Config configures a Server.
type Config struct {
	// Console is served at /console0 and /console/default. Required.
	Console *console.Console
	// Consoles are additional consoles served at /console/<id>.
	Consoles map[string]*console.Console
	// Passwords maps user names to passwords. A user must be listed here to
	// log in by either method. Empty passwords disable Basic auth for that
	// user.
	Passwords map[string]string
	// NoConsolePrivilege lists users lacking OpenBMCHostConsole; they get 403.
	NoConsolePrivilege []string
	// DisableBasicAuth turns Basic auth off entirely.
	DisableBasicAuth bool
	// ClientCAs enables mTLS. Client certificates must chain to it and allow
	// client authentication.
	ClientCAs *x509.CertPool
	// CertMapping defaults to CommonName.
	CertMapping CertMapping
	// Hostname is the BMC's hostname, used for UserPrincipalName matching.
	Hostname string
	// TLSStrict rejects TLS handshakes without a valid client certificate
	// (RespondToUnauthenticatedClients=false).
	TLSStrict bool
	// Certificate is the server certificate. A self-signed one is generated
	// when empty.
	Certificate tls.Certificate
	// MaxSessions limits concurrent websocket sessions. Zero means
	// DefaultMaxSessions; negative is unlimited.
	MaxSessions int
	// PingInterval between server pings. Zero means DefaultPingInterval;
	// negative disables pings.
	PingInterval time.Duration
	// AuthDelay is slept before answering each authenticated request.
	AuthDelay time.Duration
}

// Server is a mock bmcweb console server.
type Server struct {
	cfg  Config
	http *http.Server
	tls  *tls.Config

	mu       sync.Mutex
	conns    map[*websocket.Conn]struct{}
	sessions int
	auths    int
	closed   bool
	wg       sync.WaitGroup
}

var selfSigned = pki.SelfSigned

// New returns a Server for cfg.
func New(cfg Config) (*Server, error) {
	if cfg.Console == nil {
		return nil, errors.New("wsbmc: Console is required")
	}
	switch cfg.CertMapping {
	case "":
		cfg.CertMapping = CommonName
	case CommonName, UserPrincipalName, Whole:
	default:
		return nil, fmt.Errorf("wsbmc: unknown CertMapping %q", cfg.CertMapping)
	}
	if cfg.TLSStrict && cfg.ClientCAs == nil {
		return nil, errors.New("wsbmc: TLSStrict requires ClientCAs")
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = DefaultPingInterval
	}
	if len(cfg.Certificate.Certificate) == 0 {
		c, err := selfSigned(cfg.Hostname)
		if err != nil {
			return nil, fmt.Errorf("wsbmc: certificate: %w", err)
		}
		cfg.Certificate = c
	}
	s := &Server{cfg: cfg, conns: make(map[*websocket.Conn]struct{})}
	s.tls = &tls.Config{
		Certificates: []tls.Certificate{cfg.Certificate},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	if cfg.ClientCAs != nil {
		// Non-strict mode accepts any certificate at the handshake and
		// verifies it per request, so other auth methods still work.
		s.tls.ClientAuth = tls.RequestClientCert
		if cfg.TLSStrict {
			s.tls.ClientAuth = tls.RequireAndVerifyClientCert
			s.tls.ClientCAs = cfg.ClientCAs
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/console0", s.handle)
	mux.HandleFunc("/console0/", s.handle)
	mux.HandleFunc("/console/{id}", s.handle)
	mux.HandleFunc("/console/{id}/", s.handle)
	s.http = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          discardLog,
	}
	return s, nil
}

// Certificate returns the server's leaf certificate.
func (s *Server) Certificate() *x509.Certificate { return s.cfg.Certificate.Leaf }

// Serve accepts TLS connections on l until l is closed or Close is called.
func (s *Server) Serve(l net.Listener) error {
	if s.isClosed() {
		return net.ErrClosed
	}
	err := s.http.Serve(tls.NewListener(l, s.tls))
	if errors.Is(err, http.ErrServerClosed) {
		return net.ErrClosed
	}
	return err
}

func (s *Server) consoleFor(r *http.Request) (*console.Console, bool) {
	id := r.PathValue("id")
	if id == "" || id == DefaultConsoleID {
		return s.cfg.Console, true
	}
	c, ok := s.cfg.Consoles[id]
	return c, ok
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticate(r)
	if !ok {
		if !s.cfg.DisableBasicAuth {
			w.Header().Set("WWW-Authenticate", "Basic")
		}
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if slices.Contains(s.cfg.NoConsolePrivilege, user) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	if !s.track(conn) {
		_ = conn.CloseNow()
		return
	}
	defer s.untrack(conn)
	if !s.acquireSession() {
		_ = conn.Close(websocket.StatusNormalClosure, ReasonMaxSessions)
		return
	}
	defer s.releaseSession()
	con, ok := s.consoleFor(r)
	if !ok {
		_ = conn.Close(websocket.StatusNormalClosure, ReasonUnknownConsole)
		return
	}
	att, err := con.Attach()
	if err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, ReasonHostPortError)
		return
	}
	s.session(conn, att)
}

func (s *Server) session(conn *websocket.Conn, att *console.Attachment) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer att.Close()
	go func() {
		defer cancel()
		for {
			_, p, err := conn.Read(ctx)
			if err != nil {
				return
			}
			// A closed console ends the session from the output side.
			_, _ = att.Write(p)
		}
	}()
	if s.cfg.PingInterval > 0 {
		go func() {
			t := time.NewTicker(s.cfg.PingInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if conn.Ping(ctx) != nil {
						cancel()
						return
					}
				}
			}
		}()
	}
	go func() {
		<-ctx.Done()
		_ = att.Close()
	}()
	buf := make([]byte, 4096)
	for {
		n, err := att.Read(buf)
		if err != nil {
			reason := ReasonHostPortError
			if ctx.Err() != nil {
				reason = ""
			}
			_ = conn.Close(websocket.StatusNormalClosure, reason)
			return
		}
		if conn.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
			_ = conn.CloseNow()
			return
		}
	}
}

// authenticate tries mTLS first, then Basic auth, as bmcweb does.
func (s *Server) authenticate(r *http.Request) (string, bool) {
	s.mu.Lock()
	s.auths++
	s.mu.Unlock()
	if s.cfg.AuthDelay > 0 {
		time.Sleep(s.cfg.AuthDelay)
	}
	if u := s.certUser(r.TLS); u != "" {
		if _, ok := s.cfg.Passwords[u]; ok {
			return u, true
		}
	}
	if s.cfg.DisableBasicAuth {
		return "", false
	}
	u, pw, ok := r.BasicAuth()
	if !ok {
		return "", false
	}
	want, ok := s.cfg.Passwords[u]
	if !ok || want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(pw)) != 1 {
		return "", false
	}
	return u, true
}

func (s *Server) certUser(cs *tls.ConnectionState) string {
	if s.cfg.ClientCAs == nil || cs == nil || len(cs.PeerCertificates) == 0 {
		return ""
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         s.cfg.ClientCAs,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return ""
	}
	switch s.cfg.CertMapping {
	case CommonName:
		return leaf.Subject.CommonName
	case UserPrincipalName:
		for _, upn := range pki.UPNs(leaf) {
			if at := strings.IndexByte(upn, '@'); at >= 0 && UPNMatch(upn, s.cfg.Hostname) {
				return upn[:at]
			}
		}
	}
	return ""
}

// UPNMatch reports whether the domain of upn (user@domain) matches hostname
// the way bmcweb does: an exact case-insensitive match, or a match of the
// domain against the trailing labels of hostname with at least one dot.
func UPNMatch(upn, hostname string) bool {
	at := strings.IndexByte(upn, '@')
	if at < 0 {
		return false
	}
	domain := upn[at+1:]
	if domain == "" {
		return false
	}
	if strings.EqualFold(domain, hostname) {
		return true
	}
	d := strings.Split(domain, ".")
	h := strings.Split(hostname, ".")
	if len(d) < 2 || len(d) > len(h) {
		return false
	}
	for i := 1; i <= len(d); i++ {
		if !strings.EqualFold(d[len(d)-i], h[len(h)-i]) {
			return false
		}
	}
	return true
}

func (s *Server) track(c *websocket.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(c *websocket.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	s.wg.Done()
}

func (s *Server) acquireSession() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.MaxSessions > 0 && s.sessions >= s.cfg.MaxSessions {
		return false
	}
	s.sessions++
	return true
}

func (s *Server) releaseSession() {
	s.mu.Lock()
	s.sessions--
	s.mu.Unlock()
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Sessions reports the number of active console sessions.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

// AuthAttempts reports the number of requests that went through
// authentication.
func (s *Server) AuthAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auths
}

// DropConnections closes every websocket connection but keeps serving, to
// simulate a BMC reboot or network blip.
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.CloseNow()
	}
}

// Close stops all listeners and connections and waits for handlers to exit.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	for c := range s.conns {
		_ = c.CloseNow()
	}
	s.mu.Unlock()
	_ = s.http.Close()
	s.wg.Wait()
	return nil
}

var discardLog = log.New(io.Discard, "", 0)
