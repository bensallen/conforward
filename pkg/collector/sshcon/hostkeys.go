package sshcon

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/bensallen/conforward/pkg/collector"
)

// HostKeyCheck selects how BMC host keys are verified.
type HostKeyCheck string

// Host key check modes.
const (
	// Strict accepts only keys in the operator's known_hosts.
	Strict HostKeyCheck = "strict"
	// TOFU also accepts keys learned on first use and records them in
	// the TOFU file.
	TOFU HostKeyCheck = "tofu"
	// Off accepts any key.
	Off HostKeyCheck = "off"
)

// HostKeys verifies host keys against operator-managed known_hosts files,
// which it never writes, and one TOFU file of learned keys. A key is
// learned only for a host in neither. HostKeys is safe for concurrent use.
// Share one per TOFU file across consoles.
type HostKeys struct {
	tofuFile string
	log      *slog.Logger

	mu      sync.Mutex
	known   map[string]ssh.HostKeyCallback // by known_hosts path
	learned map[string]ssh.PublicKey       // by knownhosts.Normalize(addr)
}

// NewHostKeys loads tofuFile, which may not exist yet. tofuFile may be
// empty when no console uses TOFU. log may be nil.
func NewHostKeys(tofuFile string, log *slog.Logger) (*HostKeys, error) {
	if log == nil {
		log = slog.Default()
	}
	h := &HostKeys{tofuFile: tofuFile, log: log}
	return h, h.Reload()
}

// Reload rereads the TOFU file and drops cached known_hosts files so the
// next check reads them again.
func (h *HostKeys) Reload() error {
	learned := map[string]ssh.PublicKey{}
	if h.tofuFile != "" {
		b, err := os.ReadFile(h.tofuFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sshcon: tofu file: %w", err)
		}
		for len(b) > 0 {
			var hosts []string
			var key ssh.PublicKey
			_, hosts, key, _, b, err = ssh.ParseKnownHosts(b)
			if err != nil {
				return fmt.Errorf("sshcon: tofu file %s: %w", h.tofuFile, err)
			}
			for _, host := range hosts {
				learned[host] = key
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.learned = learned
	h.known = map[string]ssh.HostKeyCallback{}
	return nil
}

func (h *HostKeys) knownHosts(path string) (ssh.HostKeyCallback, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cb, ok := h.known[path]; ok {
		return cb, nil
	}
	cb, err := KnownHosts(path)
	if err != nil {
		return nil, err
	}
	h.known[path] = cb
	return cb, nil
}

// Callback returns a host key callback for one console. knownHosts may be
// empty in TOFU and Off modes.
func (h *HostKeys) Callback(mode HostKeyCheck, knownHosts string) (ssh.HostKeyCallback, error) {
	switch mode {
	case Off:
		return ssh.InsecureIgnoreHostKey(), nil
	case Strict:
		if knownHosts == "" {
			return nil, errors.New("sshcon: strict host key checking needs known_hosts")
		}
	case TOFU:
		if h.tofuFile == "" {
			return nil, errors.New("sshcon: tofu host key checking needs a tofu file")
		}
	default:
		return nil, fmt.Errorf("sshcon: unknown host key check %q", mode)
	}
	if knownHosts != "" {
		if _, err := h.knownHosts(knownHosts); err != nil {
			return nil, err
		}
	}
	return func(addr string, remote net.Addr, key ssh.PublicKey) error {
		return h.check(mode, knownHosts, addr, remote, key)
	}, nil
}

func (h *HostKeys) check(mode HostKeyCheck, knownHosts, addr string, remote net.Addr, key ssh.PublicKey) error {
	if knownHosts != "" {
		cb, err := h.knownHosts(knownHosts)
		if err != nil {
			return err
		}
		err = cb(addr, remote, key)
		var ke *knownhosts.KeyError
		switch {
		case err == nil:
			return nil
		case !errors.As(err, &ke):
			return err
		case len(ke.Want) > 0:
			return changed(ke.Want[0].Key, key)
		}
	}
	if mode == Strict {
		return fmt.Errorf("%s is not in %s", addr, knownHosts)
	}
	host := knownhosts.Normalize(addr)
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.learned[host]; ok {
		if bytes.Equal(old.Marshal(), key.Marshal()) {
			return nil
		}
		return changed(old, key)
	}
	if err := h.appendLocked(knownhosts.Line([]string{host}, key) + "\n"); err != nil {
		return err
	}
	h.learned[host] = key
	h.log.Info("ssh: learned host key", "host", host, "key", ssh.FingerprintSHA256(key), "file", h.tofuFile)
	return nil
}

func changed(old, key ssh.PublicKey) error {
	return fmt.Errorf("%w: %s → %s", collector.ErrHostKeyChanged, ssh.FingerprintSHA256(old), ssh.FingerprintSHA256(key))
}

func (h *HostKeys) appendLocked(line string) error {
	if err := os.MkdirAll(filepath.Dir(h.tofuFile), 0o700); err != nil {
		return fmt.Errorf("sshcon: tofu file: %w", err)
	}
	f, err := os.OpenFile(h.tofuFile, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("sshcon: tofu file: %w", err)
	}
	_, err = f.WriteString(line)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("sshcon: tofu file: %w", err)
	}
	return nil
}

// Forget removes learned keys for addrs (host:port) so the next connect
// learns them again. It returns how many were removed.
func (h *HostKeys) Forget(addrs ...string) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	keep := maps.Clone(h.learned)
	for _, a := range addrs {
		delete(keep, knownhosts.Normalize(a))
	}
	n := len(h.learned) - len(keep)
	if n == 0 {
		return 0, nil
	}
	var b bytes.Buffer
	for host, key := range keep {
		b.WriteString(knownhosts.Line([]string{host}, key) + "\n")
	}
	tmp := h.tofuFile + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		return 0, fmt.Errorf("sshcon: tofu file: %w", err)
	}
	if err := os.Rename(tmp, h.tofuFile); err != nil {
		return 0, fmt.Errorf("sshcon: tofu file: %w", err)
	}
	h.learned = keep
	h.log.Info("ssh: forgot host keys", "count", n, "file", h.tofuFile)
	return n, nil
}
