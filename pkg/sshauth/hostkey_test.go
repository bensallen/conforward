package sshauth

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestLoadOrCreateHostKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "ssh_host_ed25519_key")

	k1, created, err := LoadOrCreateHostKey(path)
	if err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	if k1.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("type %s", k1.PublicKey().Type())
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", fi.Mode(), err)
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil || !bytes.Equal(pub, ssh.MarshalAuthorizedKey(k1.PublicKey())) {
		t.Fatalf("pub %q err %v", pub, err)
	}

	k2, created, err := LoadOrCreateHostKey(path)
	if err != nil || created {
		t.Fatalf("load: created=%v err=%v", created, err)
	}
	if !bytes.Equal(k1.PublicKey().Marshal(), k2.PublicKey().Marshal()) {
		t.Error("reloaded key differs")
	}

	open := writeFile(t, filepath.Join(dir, "open"), "x", 0o644)
	bad := writeFile(t, filepath.Join(dir, "bad"), "not a key", 0o600)
	if err := os.Mkdir(filepath.Join(dir, "isdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	pubDir := filepath.Join(dir, "pubdir")
	if err := os.Mkdir(pubDir+".pub", 0o700); err != nil {
		t.Fatal(err)
	}
	file := writeFile(t, filepath.Join(dir, "file"), "", 0o600)
	tests := []struct {
		path string
		err  string
	}{
		{open, "accessible by others"},
		{bad, "no key found"},
		{filepath.Join(dir, "isdir"), "is a directory"},
		{filepath.Join(file, "key"), "not a directory"},
		{filepath.Join(file, "sub", "key"), "not a directory"},
		{dangling, "file exists"},
		{pubDir, "is a directory"},
	}
	if os.Geteuid() != 0 {
		tests = append(tests, struct{ path, err string }{filepath.Join(ro, "key"), "permission denied"},
			struct{ path, err string }{filepath.Join(ro, "sub", "key"), "permission denied"})
	}
	for _, tt := range tests {
		if _, _, err := LoadOrCreateHostKey(tt.path); err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: err = %v, want %q", tt.path, err, tt.err)
		}
	}
}
