package sshconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestHostKeyCallback(t *testing.T) {
	key := pub(t, newKey(t))
	other := pub(t, newKey(t))
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
	const addr = "fe1:2222"
	tests := []struct {
		name string
		// known is the user known_hosts content. "-" means no file.
		known   string
		global  string
		strict  string
		batch   bool
		hash    bool
		alias   string
		p       *prompter
		noP     bool
		wantErr string
		// wantAdded is a substring of the added known_hosts line, or ""
		// when nothing is added.
		wantAdded string
		asked     int
	}{
		{name: "known", known: knownhosts.Line([]string{addr}, key), strict: "yes"},
		{name: "known global", known: "-", global: knownhosts.Line([]string{addr}, key), strict: "yes"},
		{name: "unknown strict", known: "-", strict: "yes", wantErr: "no ssh-ed25519 host key is known for [fe1]:2222 (SHA256:"},
		{name: "unknown empty file", known: "", strict: "yes", wantErr: "no ssh-ed25519 host key"},
		{name: "changed", known: knownhosts.Line([]string{addr}, other), strict: "no", wantErr: "has changed"},
		{name: "revoked", known: "@revoked * " + string(ssh.MarshalAuthorizedKey(key)), strict: "no", wantErr: "revoked"},
		{name: "bad file", known: "junk\n", strict: "no", wantErr: "no valid entries"},
		{name: "no", known: "-", strict: "no"},
		{name: "accept-new", known: "-", strict: "accept-new", wantAdded: "[fe1]:2222 ssh-ed25519"},
		{name: "accept-new hashed", known: "-", strict: "accept-new", hash: true, wantAdded: "|1|"},
		{name: "ask yes", known: "-", strict: "ask", p: &prompter{lines: []string{"maybe", "YES"}}, wantAdded: "[fe1]:2222", asked: 2},
		{name: "ask fingerprint", known: "-", strict: "ask", p: &prompter{lines: []string{ssh.FingerprintSHA256(key)}}, wantAdded: "[fe1]:2222", asked: 1},
		{name: "ask wrong fingerprint", known: "-", strict: "ask", p: &prompter{lines: []string{"SHA256:x"}}, wantErr: "verification failed", asked: 1},
		{name: "ask no", known: "-", strict: "ask", p: &prompter{lines: []string{"no"}}, wantErr: "verification failed", asked: 1},
		{name: "ask error", known: "-", strict: "ask", p: &prompter{err: errors.New("eof")}, wantErr: "eof", asked: 1},
		{name: "ask batch", known: "-", strict: "ask", batch: true, p: &prompter{}, wantErr: "no ssh-ed25519 host key"},
		{name: "ask no prompter", known: "-", strict: "ask", noP: true, wantErr: "no ssh-ed25519 host key"},
		{name: "alias", known: knownhosts.Line([]string{"fe-alias:2222"}, key), strict: "yes", alias: "fe-alias"},
		{name: "alias add", known: "-", strict: "accept-new", alias: "fe-alias", wantAdded: "[fe-alias]:2222"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			user := filepath.Join(dir, "sub", "known_hosts")
			if tt.known != "-" {
				os.MkdirAll(filepath.Dir(user), 0o700)
				os.WriteFile(user, []byte(tt.known+"\n"), 0o600)
			}
			global := filepath.Join(dir, "global")
			if tt.global != "" {
				os.WriteFile(global, []byte(tt.global+"\n"), 0o600)
			}
			c := &Config{HostName: "fe1", Port: 2222, StrictHostKeyChecking: tt.strict, BatchMode: tt.batch, HashKnownHosts: tt.hash,
				HostKeyAlias: tt.alias, UserKnownHostsFiles: []string{user}, GlobalKnownHostsFiles: []string{global}}
			var p Prompter
			if tt.p != nil {
				p = tt.p
			} else if !tt.noP {
				p = &prompter{}
			}
			cb := c.HostKeyCallback(p)
			err := cb(addr, remote, key)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tt.p != nil && len(tt.p.asked) != tt.asked {
				t.Errorf("asked %q", tt.p.asked)
			}
			b, _ := os.ReadFile(user)
			added := strings.TrimPrefix(string(b), tt.known+"\n")
			if tt.known == "-" {
				added = string(b)
			}
			switch {
			case tt.wantAdded == "" && added != "":
				t.Errorf("added %q", added)
			case tt.wantAdded != "" && !strings.Contains(added, tt.wantAdded):
				t.Errorf("added %q, want %q", added, tt.wantAdded)
			}
			if err != nil {
				return
			}
			// A second check passes without asking: from the file, or
			// from the accepted keys.
			n := 0
			if tt.p != nil {
				n = len(tt.p.asked)
			}
			if err := cb(addr, remote, key); err != nil {
				t.Fatal(err)
			}
			if tt.p != nil && len(tt.p.asked) != n {
				t.Error("asked again")
			}
			if tt.wantAdded != "" {
				// The file verifies the key for a new callback.
				c.StrictHostKeyChecking = "yes"
				if err := c.HostKeyCallback(nil)(addr, remote, key); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestHostKeyAliasOtherHost(t *testing.T) {
	key := pub(t, newKey(t))
	dir := t.TempDir()
	kh := filepath.Join(dir, "kh")
	os.WriteFile(kh, []byte(knownhosts.Line([]string{"fe2:2222"}, key)+"\n"), 0o600)
	c := &Config{HostName: "fe1", Port: 2222, StrictHostKeyChecking: "yes", HostKeyAlias: "alias", UserKnownHostsFiles: []string{kh}}
	// A redirect target is checked under its own name.
	if err := c.HostKeyCallback(nil)("fe2:2222", &net.TCPAddr{}, key); err != nil {
		t.Fatal(err)
	}
}

func TestHostKeyCA(t *testing.T) {
	ca, _ := ssh.NewSignerFromKey(newKey(t))
	hostKey := pub(t, newKey(t))
	cert := &ssh.Certificate{Key: hostKey, CertType: ssh.HostCert, ValidPrincipals: []string{"fe1"}, ValidBefore: ssh.CertTimeInfinity}
	cert.SignCert(rand.Reader, ca)
	kh := filepath.Join(t.TempDir(), "kh")
	os.WriteFile(kh, []byte("@cert-authority * "+string(ssh.MarshalAuthorizedKey(ca.PublicKey()))), 0o600)
	c := &Config{HostName: "fe1", Port: 22, StrictHostKeyChecking: "yes", UserKnownHostsFiles: []string{kh}}
	if err := c.HostKeyCallback(nil)("fe1:22", &net.TCPAddr{}, cert); err != nil {
		t.Fatal(err)
	}
}

func TestHostKeyAddErrors(t *testing.T) {
	key := pub(t, newKey(t))
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	os.WriteFile(file, nil, 0o600)
	ro := filepath.Join(dir, "ro")
	os.Mkdir(ro, 0o500)
	tests := []struct {
		name  string
		files []string
		want  string
	}{
		{"no user file", nil, ""},
		{"parent is file", []string{filepath.Join(file, "kh")}, "not a directory"},
		{"file is dir", []string{dir}, "is a directory"},
		{"read-only dir", []string{filepath.Join(ro, "kh")}, "permission denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{HostName: "h", Port: 22, StrictHostKeyChecking: "accept-new", UserKnownHostsFiles: tt.files}
			err := c.HostKeyCallback(nil)("h:22", &net.TCPAddr{}, key)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err %v, want %q", err, tt.want)
			}
		})
	}
}

func TestKeyName(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tt := range []struct {
		k    ssh.PublicKey
		want string
	}{
		{pub(t, newKey(t)), "ED25519"},
		{pub(t, ec), "ECDSA"},
		{pub(t, legacyRSA), "RSA"},
	} {
		if got := keyName(tt.k); got != tt.want {
			t.Errorf("%s: %s", tt.k.Type(), got)
		}
	}
}

// TestHostKeyConcurrent checks that concurrent unknown keys ask one at
// a time and add one line.
func TestHostKeyConcurrent(t *testing.T) {
	key := pub(t, newKey(t))
	kh := filepath.Join(t.TempDir(), "kh")
	p := &prompter{lines: []string{"yes"}}
	cb := (&Config{HostName: "h", Port: 22, StrictHostKeyChecking: "ask", UserKnownHostsFiles: []string{kh}}).HostKeyCallback(p)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := cb("h:22", &net.TCPAddr{}, key); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	b, _ := os.ReadFile(kh)
	if strings.Count(string(b), "\n") != 1 || len(p.asked) != 1 {
		t.Errorf("file %q, asked %d", b, len(p.asked))
	}
}
