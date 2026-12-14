package sshauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type meta struct {
	user string
	addr net.Addr
}

func (m meta) User() string          { return m.user }
func (m meta) SessionID() []byte     { return []byte("sid") }
func (m meta) ClientVersion() []byte { return []byte("SSH-2.0-test") }
func (m meta) ServerVersion() []byte { return []byte("SSH-2.0-test") }
func (m meta) RemoteAddr() net.Addr  { return m.addr }
func (m meta) LocalAddr() net.Addr   { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222} }

func conn(user, ip string) meta {
	return meta{user, &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func authLine(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func writeFile(t *testing.T, path, s string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newCert(t *testing.T, ca ssh.Signer, key ssh.PublicKey, mod func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{
		Key:             key,
		Serial:          42,
		CertType:        ssh.UserCert,
		KeyId:           "alice@example",
		ValidPrincipals: []string{"alice"},
		ValidBefore:     ssh.CertTimeInfinity,
		Permissions: ssh.Permissions{Extensions: map[string]string{
			"permit-pty":    "",
			GroupsExtension: "ops, admins,,",
		}},
	}
	if mod != nil {
		mod(c)
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNew(t *testing.T) {
	dir := t.TempDir()
	ca := newSigner(t)
	good := writeFile(t, filepath.Join(dir, "ca.pub"), "# CAs\n"+authLine(ca.PublicKey())+"\n", 0o644)
	opts := writeFile(t, filepath.Join(dir, "opts.pub"), "cert-authority "+authLine(ca.PublicKey())+"\n", 0o644)
	empty := writeFile(t, filepath.Join(dir, "empty.pub"), "# none\n", 0o644)
	tests := []struct {
		name string
		cfg  Config
		err  string
	}{
		{"ca", Config{TrustedUserCAKeys: good}, ""},
		{"file", Config{AuthorizedKeysFile: "/x/%u"}, ""},
		{"command", Config{AuthorizedKeysCommand: "/usr/bin/sss_ssh_authorizedkeys %u"}, ""},
		{"none", Config{}, "no key source"},
		{"relative command", Config{AuthorizedKeysCommand: "sss_ssh_authorizedkeys %u"}, "must be absolute"},
		{"missing ca", Config{TrustedUserCAKeys: filepath.Join(dir, "nope")}, "no such file"},
		{"ca options", Config{TrustedUserCAKeys: opts}, "has options"},
		{"no cas", Config{TrustedUserCAKeys: empty}, "no CA keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := New(tt.cfg)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.log == nil {
				t.Error("no default logger")
			}
		})
	}
}

func TestCert(t *testing.T) {
	dir := t.TempDir()
	ca, other := newSigner(t), newSigner(t)
	user := newSigner(t)
	caFile := writeFile(t, filepath.Join(dir, "ca.pub"), authLine(other.PublicKey())+"\n"+authLine(ca.PublicKey())+"\n", 0o644)
	a, err := New(Config{TrustedUserCAKeys: caFile, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	keysOnly, err := New(Config{AuthorizedKeysFile: filepath.Join(dir, "%u"), Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	stranger := newSigner(t)
	tests := []struct {
		name string
		a    *Authenticator
		cert *ssh.Certificate
		ip   string
		want *Identity
		err  string
	}{
		{"ok", a, newCert(t, ca, user.PublicKey(), nil), "192.0.2.1",
			&Identity{User: "alice", Method: "cert", Fingerprint: ssh.FingerprintSHA256(user.PublicKey()),
				KeyID: "alice@example", Serial: 42, CertGroups: []string{"ops", "admins"}, PTY: true}, ""},
		{"no pty no groups", a, newCert(t, ca, user.PublicKey(), func(c *ssh.Certificate) { c.Extensions = nil }), "192.0.2.1",
			&Identity{User: "alice", Method: "cert", Fingerprint: ssh.FingerprintSHA256(user.PublicKey()),
				KeyID: "alice@example", Serial: 42}, ""},
		{"source address ok", a, newCert(t, ca, user.PublicKey(), func(c *ssh.Certificate) {
			c.CriticalOptions = map[string]string{"source-address": "192.0.2.0/24"}
		}), "192.0.2.1", &Identity{User: "alice", Method: "cert", Fingerprint: ssh.FingerprintSHA256(user.PublicKey()),
			KeyID: "alice@example", Serial: 42, CertGroups: []string{"ops", "admins"}, PTY: true}, ""},
		{"force-command refused", a, newCert(t, ca, user.PublicKey(), func(c *ssh.Certificate) {
			c.CriticalOptions = map[string]string{"force-command": "ro node01"}
		}), "192.0.2.1", nil, "unsupported critical option"},
		{"wrong principal", a, newCert(t, ca, user.PublicKey(), func(c *ssh.Certificate) { c.ValidPrincipals = []string{"bob"} }), "192.0.2.1", nil, "not in the set of valid principals"},
		{"expired", a, newCert(t, ca, user.PublicKey(), func(c *ssh.Certificate) { c.ValidBefore = 1 }), "192.0.2.1", nil, "expired"},
		{"host cert", a, newCert(t, ca, user.PublicKey(), func(c *ssh.Certificate) { c.CertType = ssh.HostCert }), "192.0.2.1", nil, "cert has type 2"},
		{"untrusted ca", a, newCert(t, stranger, user.PublicKey(), nil), "192.0.2.1", nil, "unrecognized authority"},
		{"certs not accepted", keysOnly, newCert(t, ca, user.PublicKey(), nil), "192.0.2.1", nil, "certificates not accepted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := tt.a.Authenticate(conn("alice", tt.ip), tt.cert)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, want := p.CriticalOptions["source-address"], tt.cert.CriticalOptions["source-address"]; got != want {
				t.Errorf("source-address = %q, want %q (enforced by the ssh server)", got, want)
			}
			got := FromPermissions(p)
			if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", tt.want) {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestKey(t *testing.T) {
	dir := t.TempDir()
	k1, k2, k3, k4, k5, k6 := newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	unlisted := newSigner(t)
	writeFile(t, filepath.Join(dir, "alice"), strings.Join([]string{
		"# comment",
		"garbage line",
		authLine(k1.PublicKey()),
		`no-pty,no-touch-required ` + authLine(k2.PublicKey()),
		`from="10.0.0.0/8" ` + authLine(k3.PublicKey()),
		`command="ro node01" ` + authLine(k4.PublicKey()),
		`expiry-time="20260101Z" ` + authLine(k5.PublicKey()),
		// A later, usable line for a key whose first line is not usable.
		`from="192.0.2.0/24" ` + authLine(k3.PublicKey()),
		"trailing garbage",
	}, "\n")+"\n", 0o644)
	writeFile(t, filepath.Join(dir, "big"), strings.Repeat("#", maxKeysSize+1), 0o644)
	if err := os.Mkdir(filepath.Join(dir, "isdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := writeFile(t, filepath.Join(dir, "keys.sh"), `#!/bin/sh
case "$1" in
alice) echo "`+authLine(k6.PublicKey())+`" ;;
fail) echo nope >&2; exit 1 ;;
big) head -c 1100000 /dev/zero | tr '\0' '#' ;;
esac
`, 0o755)
	a, err := New(Config{
		AuthorizedKeysFile:    filepath.Join(dir, "%u"),
		AuthorizedKeysCommand: script + " %u",
		Logger:                quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC) }

	tests := []struct {
		name    string
		user    string
		key     ssh.PublicKey
		ip      string
		pty     bool
		noTouch bool
		err     string
	}{
		{"plain", "alice", k1.PublicKey(), "192.0.2.1", true, false, ""},
		{"no-pty no-touch", "alice", k2.PublicKey(), "192.0.2.1", false, true, ""},
		{"from first line", "alice", k3.PublicKey(), "10.1.1.1", true, false, ""},
		{"from later line", "alice", k3.PublicKey(), "192.0.2.1", true, false, ""},
		{"from refused", "alice", k3.PublicKey(), "198.51.100.1", false, false, "key not authorized"},
		{"command option", "alice", k4.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"expired", "alice", k5.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"from command", "alice", k6.PublicKey(), "192.0.2.1", true, false, ""},
		{"unlisted", "alice", unlisted.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"no file", "bob", k1.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"command fails", "fail", k1.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"too big", "big", k1.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"unreadable", "isdir", k1.PublicKey(), "192.0.2.1", false, false, "key not authorized"},
		{"bad user", "../alice", k1.PublicKey(), "192.0.2.1", false, false, "invalid user name"},
		{"dash user", "-alice", k1.PublicKey(), "192.0.2.1", false, false, "invalid user name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := a.Authenticate(conn(tt.user, tt.ip), tt.key)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			id := FromPermissions(p)
			if id.User != tt.user || id.Method != "key" || id.PTY != tt.pty || id.Fingerprint != ssh.FingerprintSHA256(tt.key) {
				t.Errorf("identity %+v", id)
			}
			if _, ok := p.Extensions["no-touch-required"]; ok != tt.noTouch {
				t.Errorf("no-touch-required = %v", ok)
			}
		})
	}

	if _, err := a.Authenticate(meta{"alice", strAddr("pipe")}, k1.PublicKey()); err == nil {
		t.Error("bad remote address accepted")
	}
	if FromPermissions(nil) != nil || FromPermissions(&ssh.Permissions{}) != nil {
		t.Error("FromPermissions on empty")
	}
}

func TestExpand(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/home/%u/.ssh/authorized_keys", "/home/alice/.ssh/authorized_keys"},
		{"100%%", "100%"},
		{"%x%", "%x%"},
		{"%u%u", "alicealice"},
	}
	for _, tt := range tests {
		if got := expand(tt.in, "alice"); got != tt.want {
			t.Errorf("expand(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
