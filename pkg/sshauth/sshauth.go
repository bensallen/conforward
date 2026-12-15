// Package sshauth authenticates SSH users by public key for an
// x/crypto/ssh server: user certificates signed by trusted CAs, and keys
// from an authorized_keys file or command, with the authorized_keys
// options in Options enforced.
package sshauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// GroupsExtension is the certificate extension listing the user's groups,
// comma-separated.
const GroupsExtension = "groups@conforward.github.io"

const (
	commandTimeout = 10 * time.Second
	maxKeysSize    = 1 << 20
)

// Config configures an Authenticator. At least one source is required.
type Config struct {
	// TrustedUserCAKeys is a file of CA public keys, one per line, in
	// authorized_keys format without options.
	TrustedUserCAKeys string
	// AuthorizedKeysFile is a path to an authorized_keys file, where %u
	// is replaced by the user name and %% by %. Authenticate reads it on
	// every attempt, so edits apply immediately.
	AuthorizedKeysFile string
	// AuthorizedKeysCommand is an absolute command path and arguments,
	// split on spaces, with the same tokens. It prints authorized_keys
	// lines, such as sss_ssh_authorizedkeys %u.
	AuthorizedKeysCommand string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// Identity is an authenticated user, stored in ssh.Permissions.
type Identity struct {
	User string
	// Method is "cert" or "key".
	Method string
	// Fingerprint is the SHA256 fingerprint of the user's key.
	Fingerprint string
	// KeyID and Serial identify a certificate.
	KeyID  string
	Serial uint64
	// CertGroups are the groups from GroupsExtension.
	CertGroups []string
	// PTY reports whether the user may allocate a pty.
	PTY bool
}

type identityKey struct{}

// Permissions returns ssh.Permissions holding id, for servers that
// authenticate users another way.
func Permissions(id *Identity) *ssh.Permissions {
	return &ssh.Permissions{ExtraData: map[any]any{identityKey{}: id}}
}

// FromPermissions returns the Identity stored by Authenticate, or nil.
func FromPermissions(p *ssh.Permissions) *Identity {
	if p == nil {
		return nil
	}
	id, _ := p.ExtraData[identityKey{}].(*Identity)
	return id
}

// Authenticator checks public keys. It is safe for concurrent use.
type Authenticator struct {
	cfg  Config
	cas  [][]byte // marshaled CA keys
	log  *slog.Logger
	now  func() time.Time
	loc  *time.Location
	argv []string
}

// New returns an Authenticator, reading the CA keys file now.
func New(cfg Config) (*Authenticator, error) {
	a := &Authenticator{cfg: cfg, log: cfg.Logger, now: time.Now, loc: time.Local}
	if a.log == nil {
		a.log = slog.Default()
	}
	if cfg.TrustedUserCAKeys == "" && cfg.AuthorizedKeysFile == "" && cfg.AuthorizedKeysCommand == "" {
		return nil, errors.New("sshauth: no key source configured")
	}
	if cfg.AuthorizedKeysCommand != "" {
		a.argv = strings.Fields(cfg.AuthorizedKeysCommand)
		if !filepath.IsAbs(a.argv[0]) {
			return nil, fmt.Errorf("sshauth: authorized_keys_command %s: path must be absolute", a.argv[0])
		}
	}
	if cfg.TrustedUserCAKeys != "" {
		b, err := os.ReadFile(cfg.TrustedUserCAKeys)
		if err != nil {
			return nil, fmt.Errorf("sshauth: %w", err)
		}
		for rest := b; len(rest) > 0; {
			k, _, opts, r, err := ssh.ParseAuthorizedKey(rest)
			if err != nil {
				break
			}
			rest = r
			if len(opts) > 0 {
				return nil, fmt.Errorf("sshauth: %s: CA key %s has options", cfg.TrustedUserCAKeys, ssh.FingerprintSHA256(k))
			}
			a.cas = append(a.cas, k.Marshal())
		}
		if len(a.cas) == 0 {
			return nil, fmt.Errorf("sshauth: %s: no CA keys", cfg.TrustedUserCAKeys)
		}
	}
	return a, nil
}

// validUser accepts names safe to put in a path or argument: no slashes,
// no leading dot or dash.
var validUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,255}$`)

// Authenticate implements ssh.ServerConfig.PublicKeyCallback.
func (a *Authenticator) Authenticate(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	user := conn.User()
	if !validUser.MatchString(user) {
		return nil, fmt.Errorf("invalid user name %q", user)
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		return a.cert(conn, cert)
	}
	return a.key(conn, key)
}

func (a *Authenticator) cert(conn ssh.ConnMetadata, cert *ssh.Certificate) (*ssh.Permissions, error) {
	if len(a.cas) == 0 {
		return nil, errors.New("certificates not accepted")
	}
	c := &ssh.CertChecker{
		Clock: a.now,
		IsUserAuthority: func(k ssh.PublicKey) bool {
			m := k.Marshal()
			for _, ca := range a.cas {
				if bytes.Equal(ca, m) {
					return true
				}
			}
			return false
		},
	}
	p, err := c.Authenticate(conn, cert)
	if err != nil {
		return nil, err
	}
	id := &Identity{
		User:        conn.User(),
		Method:      "cert",
		Fingerprint: ssh.FingerprintSHA256(cert.Key),
		KeyID:       cert.KeyId,
		Serial:      cert.Serial,
	}
	_, id.PTY = cert.Extensions["permit-pty"]
	if g := cert.Extensions[GroupsExtension]; g != "" {
		for x := range strings.SplitSeq(g, ",") {
			if x = strings.TrimSpace(x); x != "" {
				id.CertGroups = append(id.CertGroups, x)
			}
		}
	}
	p.ExtraData = map[any]any{identityKey{}: id}
	return p, nil
}

func (a *Authenticator) key(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	addr, err := remoteAddr(conn.RemoteAddr())
	if err != nil {
		return nil, err
	}
	want := key.Marshal()
	var sources []func() ([]byte, string, error)
	if a.cfg.AuthorizedKeysFile != "" {
		sources = append(sources, func() ([]byte, string, error) {
			path := expand(a.cfg.AuthorizedKeysFile, conn.User())
			b, err := readLimited(path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
			return b, path, err
		})
	}
	if a.argv != nil {
		sources = append(sources, func() ([]byte, string, error) { return a.command(conn.User()) })
	}
	for _, src := range sources {
		b, from, err := src()
		if err != nil {
			a.log.Warn("authorized keys unavailable", "source", from, "err", err)
			continue
		}
		for line := 1; len(b) > 0; line++ {
			k, _, opts, rest, err := ssh.ParseAuthorizedKey(b)
			if err != nil {
				break
			}
			b = rest
			if !bytes.Equal(k.Marshal(), want) {
				continue
			}
			o, err := ParseOptions(opts, a.loc)
			if err != nil {
				a.log.Warn("authorized key not usable", "source", from, "user", conn.User(), "fingerprint", ssh.FingerprintSHA256(k), "err", err)
				continue
			}
			if err := o.Allows(addr, a.now()); err != nil {
				a.log.Info("authorized key refused", "source", from, "user", conn.User(), "fingerprint", ssh.FingerprintSHA256(k), "err", err)
				continue
			}
			p := Permissions(&Identity{
				User:        conn.User(),
				Method:      "key",
				Fingerprint: ssh.FingerprintSHA256(k),
				PTY:         o.PTY,
			})
			if o.NoTouch {
				p.Extensions = map[string]string{"no-touch-required": ""}
			}
			return p, nil
		}
	}
	return nil, errors.New("key not authorized")
}

func (a *Authenticator) command(user string) ([]byte, string, error) {
	argv := make([]string, len(a.argv))
	for i, s := range a.argv {
		argv[i] = expand(s, user)
	}
	name := strings.Join(argv, " ")
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var out limitedBuffer
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, name, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if out.over {
		return nil, name, fmt.Errorf("output over %d bytes", maxKeysSize)
	}
	return out.buf.Bytes(), name, nil
}

// limitedBuffer keeps the buffer unexported so io.Copy cannot bypass Write
// through bytes.Buffer's ReadFrom.
type limitedBuffer struct {
	buf  bytes.Buffer
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxKeysSize {
		b.over = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeysSize+1))
	if err == nil && len(b) > maxKeysSize {
		err = fmt.Errorf("over %d bytes", maxKeysSize)
	}
	return b, err
}

// expand replaces %u with user and %% with %.
func expand(s, user string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) {
			switch s[i+1] {
			case 'u':
				b.WriteString(user)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
