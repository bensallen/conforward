package sshcon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/sshbmc"
)

var remote = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2200}

func TestHostKeys(t *testing.T) {
	dir := t.TempDir()
	k1, k2, k3 := newSigner(t).PublicKey(), newSigner(t).PublicKey(), newSigner(t).PublicKey()
	kh := filepath.Join(dir, "known_hosts")
	_ = os.WriteFile(kh, []byte(knownhosts.Line([]string{"[bmc1]:2200"}, k1)+"\n"), 0o600)
	tofu := filepath.Join(dir, "state", "known_hosts.tofu")

	tests := []struct {
		name    string
		mode    HostKeyCheck
		kh      string
		addr    string
		key     ssh.PublicKey
		want    error
		wantMsg string
	}{
		{"strict known", Strict, kh, "bmc1:2200", k1, nil, ""},
		{"strict changed", Strict, kh, "bmc1:2200", k2, collector.ErrHostKeyChanged, "→"},
		{"strict unknown", Strict, kh, "bmc2:2200", k2, nil, "is not in"},
		{"tofu known_hosts wins", TOFU, kh, "bmc1:2200", k2, collector.ErrHostKeyChanged, ""},
		{"tofu learns", TOFU, kh, "bmc2:2200", k2, nil, ""},
		{"tofu learned", TOFU, kh, "bmc2:2200", k2, nil, ""},
		{"tofu learned changed", TOFU, "", "bmc2:2200", k3, collector.ErrHostKeyChanged, ssh.FingerprintSHA256(k2) + " → " + ssh.FingerprintSHA256(k3)},
		{"tofu default port", TOFU, "", "bmc3:22", k3, nil, ""},
		{"off", Off, "", "bmc1:2200", k3, nil, ""},
	}
	var logs bytes.Buffer
	h, err := NewHostKeys(tofu, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cb, err := h.Callback(tt.mode, tt.kh)
			if err != nil {
				t.Fatal(err)
			}
			err = cb(tt.addr, remote, tt.key)
			switch {
			case tt.want == nil && tt.wantMsg == "" && err != nil:
				t.Fatalf("err = %v", err)
			case tt.want != nil && !errors.Is(err, tt.want):
				t.Fatalf("err = %v, want %v", err, tt.want)
			case tt.wantMsg != "" && (err == nil || !strings.Contains(err.Error(), tt.wantMsg)):
				t.Fatalf("err = %v, want %q", err, tt.wantMsg)
			}
		})
	}
	if !strings.Contains(logs.String(), "learned host key") {
		t.Fatalf("logs: %s", logs.String())
	}
	b, _ := os.ReadFile(tofu)
	if got := string(b); got != knownhosts.Line([]string{"[bmc2]:2200"}, k2)+"\n"+knownhosts.Line([]string{"bmc3"}, k3)+"\n" {
		t.Fatalf("tofu file:\n%s", got)
	}
	// The operator's file is never written.
	if b, _ := os.ReadFile(kh); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("known_hosts changed:\n%s", b)
	}

	// A new instance reads what was learned.
	h2, err := NewHostKeys(tofu, nil)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := h2.Callback(TOFU, "")
	if err := cb("bmc2:2200", remote, k3); !errors.Is(err, collector.ErrHostKeyChanged) {
		t.Fatalf("reloaded: %v", err)
	}

	// Forget lets the next connect learn a new key.
	if n, err := h2.Forget("bmc2:2200", "bmc9:2200"); n != 1 || err != nil {
		t.Fatalf("Forget = %d, %v", n, err)
	}
	if n, err := h2.Forget("bmc9:2200"); n != 0 || err != nil {
		t.Fatalf("Forget none = %d, %v", n, err)
	}
	if err := cb("bmc2:2200", remote, k3); err != nil {
		t.Fatalf("after forget: %v", err)
	}
	b, _ = os.ReadFile(tofu)
	if !strings.Contains(string(b), knownhosts.Line([]string{"[bmc2]:2200"}, k3)) || !strings.Contains(string(b), "bmc3 ") {
		t.Fatalf("tofu file after forget:\n%s", b)
	}
}

func TestHostKeysReload(t *testing.T) {
	dir := t.TempDir()
	k1, k2 := newSigner(t).PublicKey(), newSigner(t).PublicKey()
	kh := filepath.Join(dir, "known_hosts")
	_ = os.WriteFile(kh, []byte(knownhosts.Line([]string{"bmc1"}, k1)+"\n"), 0o600)
	h, _ := NewHostKeys("", nil)
	cb, err := h.Callback(Strict, kh)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("bmc1:22", remote, k1); err != nil {
		t.Fatal(err)
	}
	// The operator updates known_hosts; a reload picks it up.
	_ = os.WriteFile(kh, []byte(knownhosts.Line([]string{"bmc1"}, k2)+"\n"), 0o600)
	if err := cb("bmc1:22", remote, k2); err == nil {
		t.Fatal("cached file should still have the old key")
	}
	if err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if err := cb("bmc1:22", remote, k2); err != nil {
		t.Fatalf("after reload: %v", err)
	}
	// known_hosts removed after the callback was made.
	_ = os.Remove(kh)
	_ = h.Reload()
	if err := cb("bmc1:22", remote, k2); err == nil || !strings.Contains(err.Error(), "known_hosts") {
		t.Fatalf("missing file: %v", err)
	}
}

func TestHostKeysErrors(t *testing.T) {
	dir := t.TempDir()
	key := newSigner(t).PublicKey()
	h, _ := NewHostKeys("", nil)
	for _, tc := range []struct {
		mode HostKeyCheck
		kh   string
		want string
	}{
		{Strict, "", "needs known_hosts"},
		{TOFU, "", "needs a tofu file"},
		{"maybe", "", "unknown host key check"},
		{Strict, filepath.Join(dir, "nope"), "known_hosts"},
	} {
		if _, err := h.Callback(tc.mode, tc.kh); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %q: err = %v, want %q", tc.mode, tc.kh, err, tc.want)
		}
	}

	// Revoked keys are rejected as is, not treated as changed.
	kh := filepath.Join(dir, "kh")
	_ = os.WriteFile(kh, []byte("@revoked "+knownhosts.Line([]string{"bmc1"}, key)+"\n"), 0o600)
	cb, _ := h.Callback(Strict, kh)
	var re *knownhosts.RevokedError
	if err := cb("bmc1:22", remote, key); !errors.As(err, &re) {
		t.Fatalf("revoked: %v", err)
	}

	bad := filepath.Join(dir, "bad")
	_ = os.WriteFile(bad, []byte("junk\n"), 0o600)
	if _, err := NewHostKeys(bad, nil); err == nil {
		t.Fatal("bad tofu file")
	}
	if _, err := NewHostKeys(dir, nil); err == nil {
		t.Fatal("tofu file is a directory")
	}

	// Unwritable TOFU file: the key is not learned.
	blocker := filepath.Join(dir, "blocker")
	_ = os.WriteFile(blocker, nil, 0o600)
	h2, _ := NewHostKeys(filepath.Join(blocker, "tofu"), nil)
	cb2, _ := h2.Callback(TOFU, "")
	if err := cb2("bmc1:22", remote, key); err == nil {
		t.Fatal("learn into unwritable dir")
	}
	ro := filepath.Join(dir, "ro")
	_ = os.Mkdir(ro, 0o500)
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	h3, _ := NewHostKeys(filepath.Join(ro, "tofu"), nil)
	cb3, _ := h3.Callback(TOFU, "")
	if err := cb3("bmc1:22", remote, key); err == nil {
		t.Fatal("learn into read-only dir")
	}
	// Forget can't replace the file.
	tofu := filepath.Join(dir, "rw", "tofu")
	h4, _ := NewHostKeys(tofu, nil)
	cb4, _ := h4.Callback(TOFU, "")
	_ = cb4("bmc1:22", remote, key)
	_ = os.Chmod(filepath.Dir(tofu), 0o500)
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(tofu), 0o700) })
	if _, err := h4.Forget("bmc1:22"); err == nil {
		t.Fatal("forget in read-only dir")
	}
	if err := cb4("bmc1:22", remote, newSigner(t).PublicKey()); !errors.Is(err, collector.ErrHostKeyChanged) {
		t.Fatalf("failed forget dropped the key: %v", err)
	}
	_ = cb4("bmc2:22", remote, key)
	_ = os.Chmod(filepath.Dir(tofu), 0o700)
	target := filepath.Join(dir, "nonempty")
	_ = os.MkdirAll(filepath.Join(target, "x"), 0o700)
	h4.tofuFile = target
	if _, err := h4.Forget("bmc2:22"); err == nil {
		t.Fatal("rename onto a directory")
	}
	// Writes that fail after open.
	h5 := &HostKeys{tofuFile: "/dev/full", log: slog.Default(), learned: map[string]ssh.PublicKey{}, known: map[string]ssh.HostKeyCallback{}}
	cb5, _ := h5.Callback(TOFU, "")
	if err := cb5("bmc1:22", remote, key); err == nil {
		t.Fatal("write to /dev/full")
	}
}

func TestTOFUWithMock(t *testing.T) {
	con := console.New()
	srv, addr := serve(t, sshbmc.Config{Console: con, Passwords: map[string]string{"root": "pw"}})
	h, _ := NewHostKeys(filepath.Join(t.TempDir(), "tofu"), nil)
	cb, _ := h.Callback(TOFU, "")
	d, _ := New(Config{Addr: addr, User: "root", Password: pw("pw"), HostKeyCallback: cb})
	c, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	// The BMC is reinstalled with a new key.
	_ = srv.Close()
	srv2, err := sshbmc.New(sshbmc.Config{Console: con, Passwords: map[string]string{"root": "pw"}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skip("port reuse:", err)
	}
	go func() { _ = srv2.Serve(ln) }()
	t.Cleanup(func() { _ = srv2.Close() })
	_, err = d.Dial(context.Background())
	if !errors.Is(err, collector.ErrHostKeyChanged) || !errors.Is(err, collector.ErrHostKey) {
		t.Fatalf("err = %v", err)
	}
	if _, err := h.Forget(addr); err != nil {
		t.Fatal(err)
	}
	c, err = d.Dial(context.Background())
	if err != nil {
		t.Fatalf("after forget: %v", err)
	}
	_ = c.Close()
}
