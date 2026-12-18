package frontend

import (
	"context"
	"fmt"
	"log/slog"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/nodeset"
)

// AuditLevel selects the audit records the server writes. Each level
// includes the levels below it.
type AuditLevel int32

const (
	// AuditOff writes no audit records.
	AuditOff AuditLevel = iota
	// AuditBasic records console sessions (attach, detach, mode, break)
	// and the admin commands that change state (reconnect, kick, rekey).
	AuditBasic
	// AuditAccess adds logins, failed logins, logouts, denied requests,
	// tail, and grep.
	AuditAccess
	// AuditAll adds the read-only commands: nodes, status, and who.
	AuditAll
)

var auditLevels = [...]string{"off", "basic", "access", "all"}

func (l AuditLevel) String() string {
	if l < 0 || int(l) >= len(auditLevels) {
		return fmt.Sprintf("AuditLevel(%d)", int32(l))
	}
	return auditLevels[l]
}

// ParseAuditLevel returns the level named s.
func ParseAuditLevel(s string) (AuditLevel, error) {
	for i, n := range auditLevels {
		if s == n {
			return AuditLevel(i), nil
		}
	}
	return AuditOff, fmt.Errorf("audit level %q: want off, basic, access, or all", s)
}

// SetAuditLevel replaces the audit level.
func (s *Server) SetAuditLevel(l AuditLevel) { s.auditLevel.Store(int32(l)) }

// Auditing reports whether the server writes records of level l.
func (s *Server) Auditing(l AuditLevel) bool { return AuditLevel(s.auditLevel.Load()) >= l }

// audit writes an audit record when level l is enabled. The record
// message is the event name.
func (s *Server) audit(l AuditLevel, event string, args ...any) {
	if s.Auditing(l) {
		s.auditLog.Log(context.Background(), slog.LevelInfo, event, args...)
	}
}

// audit writes an audit record with the connection's user, remote
// address, and connection ID.
func (c *conn) audit(l AuditLevel, event string, args ...any) {
	if c.srv.Auditing(l) {
		c.srv.audit(l, event, append([]any{"user", c.id.User, "remote", c.remote, "conn", c.cid}, args...)...)
	}
}

// auditDenied records the nodes of a command the user may not access.
func (c *conn) auditDenied(cmd string, nodes []string) {
	if len(nodes) > 0 && c.srv.Auditing(AuditAccess) {
		c.audit(AuditAccess, "denied", "command", cmd, "nodes", nodeset.New(nodes...).String())
	}
}

// maxFailedKeys caps the key fingerprints in a failed login record.
const maxFailedKeys = 8

// authAttempts collects one connection's failed authentication attempts.
// The SSH handshake goroutine is its only user.
type authAttempts struct {
	user  string
	count int
	keys  []string
	err   error
}

// sshConfig returns the server config for one connection, with
// callbacks that record failed attempts in at.
func (s *Server) sshConfig(at *authAttempts) *ssh.ServerConfig {
	cfg := *s.ssh
	cfg.PublicKeyCallback = func(cm ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		p, err := s.cfg.Auth(cm, key)
		if err != nil && len(at.keys) < maxFailedKeys {
			at.keys = append(at.keys, ssh.FingerprintSHA256(key))
		}
		return p, err
	}
	// Clients send the "none" method first to list the methods.
	cfg.AuthLogCallback = func(cm ssh.ConnMetadata, method string, err error) {
		if err != nil && method != "none" {
			at.user, at.err = cm.User(), err
			at.count++
		}
	}
	return &cfg
}

// connID returns a short connection ID from the SSH session ID.
func connID(sessionID []byte) string {
	return fmt.Sprintf("%x", sessionID[:min(len(sessionID), 8)])
}
