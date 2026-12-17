package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// HostKeyCallback checks host keys against the known_hosts files, as
// StrictHostKeyChecking says:
//
//   - yes: unknown keys fail.
//   - ask: unknown keys ask p. An accepted key is added to the first
//     UserKnownHostsFile. BatchMode makes ask act as yes.
//   - accept-new: unknown keys are added without asking.
//   - no: unknown keys are accepted and not added.
//
// A changed or revoked key always fails. HostKeyAlias replaces the host
// name of the configured host, not of other hosts the callback checks.
// The callback is safe for concurrent use, and asks one question at a
// time.
func (c *Config) HostKeyCallback(p Prompter) ssh.HostKeyCallback {
	h := &hostKeys{c: c, p: p, accepted: map[string]string{}}
	return h.check
}

type hostKeys struct {
	c *Config
	p Prompter

	mu       sync.Mutex
	accepted map[string]string // normalized address -> marshaled key
}

func (h *hostKeys) files() []string {
	var out []string
	for _, f := range append(append([]string{}, h.c.UserKnownHostsFiles...), h.c.GlobalKnownHostsFiles...) {
		if _, err := os.Stat(f); err == nil {
			out = append(out, f)
		}
	}
	return out
}

func (h *hostKeys) check(hostname string, remote net.Addr, key ssh.PublicKey) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.c.HostKeyAlias != "" && hostname == h.c.Addr() {
		_, port, _ := net.SplitHostPort(hostname)
		hostname = net.JoinHostPort(h.c.HostKeyAlias, port)
	}
	name := knownhosts.Normalize(hostname)
	if k, ok := h.accepted[name]; ok && k == string(key.Marshal()) {
		return nil
	}
	var err error
	if files := h.files(); len(files) > 0 {
		var cb ssh.HostKeyCallback
		if cb, err = knownhosts.New(files...); err != nil {
			return fmt.Errorf("sshconfig: %w", err)
		}
		err = cb(hostname, remote, key)
	} else {
		err = &knownhosts.KeyError{}
	}
	var ke *knownhosts.KeyError
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &ke):
		return fmt.Errorf("host key for %s: %w", name, err)
	case len(ke.Want) > 0:
		return changedError(name, key, ke)
	}
	fp := ssh.FingerprintSHA256(key)
	mode := h.c.StrictHostKeyChecking
	if mode == "ask" && (h.c.BatchMode || h.p == nil) {
		mode = "yes"
	}
	switch mode {
	case "no":
		h.accepted[name] = string(key.Marshal())
		return nil
	case "yes":
		return fmt.Errorf("no %s host key is known for %s (%s); add it to known_hosts", key.Type(), name, fp)
	case "ask":
		msg := fmt.Sprintf("The authenticity of host '%s' can't be established.\n%s key fingerprint is %s.\n"+
			"Are you sure you want to continue connecting (yes/no/[fingerprint])? ", name, keyName(key), fp)
		for {
			ans, err := h.p.Line(msg)
			if err != nil {
				return fmt.Errorf("host key for %s: %w", name, err)
			}
			ans = strings.TrimSpace(ans)
			if strings.EqualFold(ans, "yes") || ans == fp {
				break
			}
			if strings.EqualFold(ans, "no") || strings.HasPrefix(ans, "SHA256:") {
				return fmt.Errorf("host key for %s: verification failed", name)
			}
			msg = "Please type 'yes', 'no' or the fingerprint: "
		}
	}
	h.accepted[name] = string(key.Marshal())
	return h.add(name, key)
}

// add appends a line for name to the first UserKnownHostsFile.
func (h *hostKeys) add(name string, key ssh.PublicKey) error {
	if len(h.c.UserKnownHostsFiles) == 0 {
		return nil
	}
	f := h.c.UserKnownHostsFiles[0]
	if h.c.HashKnownHosts {
		name = knownhosts.HashHostname(name)
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("sshconfig: %w", err)
	}
	fd, err := os.OpenFile(f, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err == nil {
		_, err = fmt.Fprintln(fd, knownhosts.Line([]string{name}, key))
		err = errors.Join(err, fd.Close())
	}
	if err != nil {
		return fmt.Errorf("sshconfig: %w", err)
	}
	return nil
}

func keyName(k ssh.PublicKey) string {
	t := strings.TrimPrefix(k.Type(), "ssh-")
	if i := strings.IndexByte(t, '-'); i > 0 && strings.HasPrefix(t, "ecdsa") {
		t = t[:i]
	}
	return strings.ToUpper(t)
}

func changedError(name string, key ssh.PublicKey, ke *knownhosts.KeyError) error {
	var b strings.Builder
	fmt.Fprintf(&b, "host key for %s has changed: got %s %s", name, key.Type(), ssh.FingerprintSHA256(key))
	for _, w := range ke.Want {
		fmt.Fprintf(&b, "; known %s %s at %s:%d", w.Key.Type(), ssh.FingerprintSHA256(w.Key), w.Filename, w.Line)
	}
	return errors.New(b.String())
}
