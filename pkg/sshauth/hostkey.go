package sshauth

import (
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// LoadOrCreateHostKey reads an OpenSSH private key from path. If path
// does not exist, it writes a new ed25519 key there (mode 0600) and its
// public key to path.pub. created reports whether it did. An existing key
// readable by group or others is refused, as sshd does.
func LoadOrCreateHostKey(path string) (key ssh.Signer, created bool, err error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		key, err = createHostKey(path)
		return key, err == nil, err
	}
	if err != nil {
		return nil, false, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, false, fmt.Errorf("host key %s: mode %#o is accessible by others", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	key, err = ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, false, fmt.Errorf("host key %s: %w", path, err)
	}
	return key, false, nil
}

func createHostKey(path string) (ssh.Signer, error) {
	// None of these fail for ed25519; crypto/rand panics rather than
	// returning an error.
	_, priv, _ := ed25519.GenerateKey(nil)
	block, _ := ssh.MarshalPrivateKey(priv, "conforward host key")
	signer, _ := ssh.NewSignerFromKey(priv)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// Write a temporary file and hard link it into place, so the key is
	// never seen half-written and two instances sharing a path can't both
	// create it.
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	os.Remove(tmp)
	if err := os.WriteFile(tmp, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	err := os.Link(tmp, path)
	os.Remove(tmp)
	if err != nil {
		return nil, err
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	if err := os.WriteFile(path+".pub", pub, 0o644); err != nil {
		return nil, err
	}
	return signer, nil
}
