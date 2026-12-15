// Package sshbmc implements a mock OpenBMC SSH console endpoint.
//
// It mirrors obmc-console's SSH frontend (port 2200 on OpenBMC): any session,
// with or without a PTY, shell or exec, is attached directly to the host
// serial console. Password and public key authentication are supported.
//
// With Config.Consoles, the login name selects the console instead, like
// multi-node BMCs where "ssh n0@bmc" and "ssh n1@bmc" reach different hosts.
package sshbmc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/console"
)

// Config configures a Server.
type Config struct {
	// Console is the host serial console sessions attach to.
	Console *console.Console
	// Consoles maps login names to consoles. A user found here gets that
	// console. Other users get Console, or are refused when Console is nil.
	// One of Console or Consoles is required.
	Consoles map[string]*console.Console
	// Passwords maps user names to passwords.
	Passwords map[string]string
	// AuthorizedKeys maps user names to accepted public keys.
	AuthorizedKeys map[string][]ssh.PublicKey
	// HostKey is the server host key. A random ed25519 key is used when nil.
	HostKey ssh.Signer
	// AuthDelay is slept before answering each authentication attempt.
	AuthDelay time.Duration
	// MaxSessions limits concurrent console sessions. Zero is unlimited.
	MaxSessions int
}

// Server is a mock SSH console server.
type Server struct {
	cfg    Config
	sshCfg *ssh.ServerConfig

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	sessions int
	auths    int
	closed   bool
	ls       map[net.Listener]struct{}
	wg       sync.WaitGroup
}

var randReader io.Reader = rand.Reader

// NewHostKey returns a random ed25519 signer.
func NewHostKey() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// New returns a Server for cfg.
func New(cfg Config) (*Server, error) {
	if cfg.Console == nil && len(cfg.Consoles) == 0 {
		return nil, errors.New("sshbmc: Console or Consoles is required")
	}
	if cfg.HostKey == nil {
		k, err := NewHostKey()
		if err != nil {
			return nil, fmt.Errorf("sshbmc: host key: %w", err)
		}
		cfg.HostKey = k
	}
	s := &Server{
		cfg:   cfg,
		conns: make(map[net.Conn]struct{}),
		ls:    make(map[net.Listener]struct{}),
	}
	sc := &ssh.ServerConfig{ServerVersion: "SSH-2.0-dropbear_2022.83"}
	if len(cfg.Passwords) > 0 {
		sc.PasswordCallback = s.checkPassword
	}
	if len(cfg.AuthorizedKeys) > 0 {
		sc.PublicKeyCallback = s.checkKey
	}
	if sc.PasswordCallback == nil && sc.PublicKeyCallback == nil {
		sc.NoClientAuth = true
	}
	sc.AddHostKey(cfg.HostKey)
	s.sshCfg = sc
	return s, nil
}

// HostKey returns the server's public host key.
func (s *Server) HostKey() ssh.PublicKey { return s.cfg.HostKey.PublicKey() }

func (s *Server) checkPassword(md ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
	s.authAttempt()
	want, ok := s.cfg.Passwords[md.User()]
	if ok && subtle.ConstantTimeCompare([]byte(want), pw) == 1 {
		return nil, nil
	}
	return nil, errors.New("invalid credentials")
}

func (s *Server) checkKey(md ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	s.authAttempt()
	kb := key.Marshal()
	for _, k := range s.cfg.AuthorizedKeys[md.User()] {
		if subtle.ConstantTimeCompare(k.Marshal(), kb) == 1 {
			return nil, nil
		}
	}
	return nil, errors.New("unauthorized key")
}

func (s *Server) authAttempt() {
	s.mu.Lock()
	s.auths++
	s.mu.Unlock()
	if s.cfg.AuthDelay > 0 {
		time.Sleep(s.cfg.AuthDelay)
	}
}

// Serve accepts connections on l until l is closed or Close is called.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.ls[l] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.ls, l)
		s.mu.Unlock()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if s.isClosed() {
				return net.ErrClosed
			}
			return err
		}
		if !s.track(c) {
			_ = c.Close()
			return net.ErrClosed
		}
		s.wg.Go(func() { s.handleConn(c) })
	}
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) handleConn(c net.Conn) {
	defer s.untrack(c)
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, s.sshCfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	con := s.consoleFor(sc.User())
	var wg sync.WaitGroup
	defer wg.Wait()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		if con == nil {
			_ = nc.Reject(ssh.Prohibited, "no console for user")
			continue
		}
		if !s.acquireSession() {
			_ = nc.Reject(ssh.ResourceShortage, "too many sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			s.releaseSession()
			continue
		}
		wg.Go(func() {
			defer s.releaseSession()
			s.handleSession(con, ch, creqs)
		})
	}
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

func (s *Server) consoleFor(user string) *console.Console {
	if c, ok := s.cfg.Consoles[user]; ok {
		return c
	}
	return s.cfg.Console
}

func (s *Server) handleSession(con *console.Console, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	started := false
	var att *console.Attachment
	for req := range reqs {
		switch req.Type {
		case "pty-req", "window-change", "env":
			_ = req.Reply(true, nil)
		case "shell", "exec":
			if started {
				_ = req.Reply(false, nil)
				continue
			}
			a, err := con.Attach()
			if err != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			started = true
			att = a
			go func() {
				_, _ = io.Copy(ch, att)
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = ch.Close()
			}()
			// Client EOF on stdin does not end the session. The
			// attachment closes when the channel does.
			go func() { _, _ = io.Copy(att, ch) }()
		case "break":
			if att != nil {
				_ = att.SendBreak(context.Background())
			}
			_ = req.Reply(att != nil, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
	if att != nil {
		_ = att.Close()
	}
}

// Sessions reports the number of active console sessions.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

// AuthAttempts reports the number of authentication attempts seen.
func (s *Server) AuthAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auths
}

// DropConnections closes every client connection but keeps serving, to
// simulate a BMC reboot or network blip.
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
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
	for l := range s.ls {
		_ = l.Close()
	}
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}
