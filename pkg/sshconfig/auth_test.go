package sshconfig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// prompter answers prompts from a list.
type prompter struct {
	passwords []string
	lines     []string
	err       error
	asked     []string
}

func (p *prompter) Password(msg string) ([]byte, error) {
	p.asked = append(p.asked, msg)
	if p.err != nil {
		return nil, p.err
	}
	if len(p.passwords) == 0 {
		return nil, ErrNoPrompt
	}
	pw := p.passwords[0]
	p.passwords = p.passwords[1:]
	return []byte(pw), nil
}

func (p *prompter) Line(msg string) (string, error) {
	p.asked = append(p.asked, msg)
	if p.err != nil {
		return "", p.err
	}
	if len(p.lines) == 0 {
		return "", ErrNoPrompt
	}
	l := p.lines[0]
	p.lines = p.lines[1:]
	return l, nil
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(t *testing.T, k any) ssh.PublicKey {
	t.Helper()
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey()
}

// writeKey writes a private key file, encrypted when pass is set, and
// its .pub when withPub is set.
func writeKey(t *testing.T, path string, k any, pass string, withPub bool) {
	t.Helper()
	var b *pem.Block
	var err error
	if pass != "" {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte(pass))
	} else {
		b, err = ssh.MarshalPrivateKey(k, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(b), 0o600); err != nil {
		t.Fatal(err)
	}
	if withPub {
		os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(pub(t, k)), 0o644)
	}
}

// legacyRSA is an RSA key for legacy encrypted PEM files, which hold no
// public key.
var legacyRSA, _ = rsa.GenerateKey(rand.Reader, 2048)

func writeLegacy(t *testing.T, path, pass string) {
	t.Helper()
	blk, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(legacyRSA), []byte(pass), x509.PEMCipherAES128) //nolint:staticcheck
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, pem.EncodeToMemory(blk), 0o600)
}

func writeCert(t *testing.T, path string, k any, principal string) {
	t.Helper()
	ca, _ := ssh.NewSignerFromKey(newKey(t))
	cert := &ssh.Certificate{Key: pub(t, k), CertType: ssh.UserCert, ValidPrincipals: []string{principal},
		ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, ssh.MarshalAuthorizedKey(cert), 0o644)
}

// startAgent serves a keyring with keys on a Unix socket.
func startAgent(t *testing.T, keys ...any) string {
	t.Helper()
	kr := agent.NewKeyring()
	for _, k := range keys {
		if err := kr.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	sock := filepath.Join(t.TempDir(), "agent")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				agent.ServeAgent(kr, c)
			}()
		}
	}()
	return sock
}

// desc describes signers as "cert:<principal>" or "key", with a key index.
func desc(t *testing.T, ss []ssh.Signer, keys ...any) string {
	t.Helper()
	var out []string
	for _, s := range ss {
		p := s.PublicKey()
		prefix := "key"
		if c, ok := asCert(p); ok {
			prefix, p = "cert:"+c.ValidPrincipals[0], c.Key
		}
		idx := "?"
		for i, k := range keys {
			if string(pub(t, k).Marshal()) == string(p.Marshal()) {
				idx = string(rune('0' + i))
			}
		}
		out = append(out, prefix+idx)
	}
	return strings.Join(out, " ")
}

func TestKeys(t *testing.T) {
	k0, k1, k2 := newKey(t), newKey(t), newKey(t)
	rsaKey := legacyRSA
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tests := []struct {
		name string
		// setup writes files into dir and returns the config and prompter.
		setup   func(t *testing.T, dir string) (*Config, Prompter)
		want    string
		wantErr string
		keys    []any
	}{
		{"agent then files", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/id0", k0, "", true)
			writeKey(t, dir+"/id1", k1, "", false)
			return &Config{IdentityAgent: startAgent(t, k0, k2), IdentityFiles: []string{dir + "/id0", dir + "/id1", dir + "/missing"}}, nil
		}, "key0 key2 key1", "", []any{k0, k1, k2}},
		{"identities only", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/id0", k0, "", true)
			return &Config{IdentitiesOnly: true, IdentityAgent: startAgent(t, k0, k2), IdentityFiles: []string{dir + "/id0"}}, nil
		}, "key0", "", []any{k0, k1, k2}},
		{"certs", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/id0", k0, "", false)
			writeCert(t, dir+"/id0-cert.pub", k0, "auto")
			writeCert(t, dir+"/extra.pub", k1, "extra")
			return &Config{IdentityAgent: startAgent(t, k1), IdentityFiles: []string{dir + "/id0"}, CertificateFiles: []string{dir + "/extra.pub", dir + "/nocert"}}, nil
		}, "cert:extra1 key1 cert:auto0 key0", "", []any{k0, k1}},
		{"identities only with cert pub", func(t *testing.T, dir string) (*Config, Prompter) {
			writeCert(t, dir+"/id1-cert.pub", k1, "c")
			return &Config{IdentitiesOnly: true, IdentityAgent: startAgent(t, k0, k1), IdentityFiles: []string{dir + "/id1"}}, nil
		}, "cert:c1 key1", "", []any{k0, k1}},
		{"agent cert", func(t *testing.T, dir string) (*Config, Prompter) {
			ca, _ := ssh.NewSignerFromKey(newKey(t))
			cert := &ssh.Certificate{Key: pub(t, k0), CertType: ssh.UserCert, ValidPrincipals: []string{"ag"}, ValidBefore: ssh.CertTimeInfinity}
			cert.SignCert(rand.Reader, ca)
			kr := agent.NewKeyring()
			kr.Add(agent.AddedKey{PrivateKey: k0, Certificate: cert})
			sock := filepath.Join(dir, "a")
			ln, _ := net.Listen("unix", sock)
			t.Cleanup(func() { ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go agent.ServeAgent(kr, c)
				}
			}()
			writeKey(t, dir+"/id0", k0, "", true)
			return &Config{IdentitiesOnly: true, IdentityAgent: sock, IdentityFiles: []string{dir + "/id0"}}, nil
		}, "cert:ag0 key0", "", []any{k0}},
		{"rsa and ecdsa files", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/rsa", rsaKey, "", false)
			writeKey(t, dir+"/ec", ecKey, "", false)
			return &Config{IdentityFiles: []string{dir + "/rsa", dir + "/ec"}}, nil
		}, "key0 key1", "", []any{rsaKey, ecKey}},
		{"no agent socket", func(t *testing.T, dir string) (*Config, Prompter) {
			return &Config{IdentityAgent: dir + "/none"}, nil
		}, "", "", nil},
		{"encrypted with pub is lazy", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/enc", k0, "pw", true)
			return &Config{IdentityFiles: []string{dir + "/enc"}}, &prompter{}
		}, "key0", "", []any{k0}},
		{"encrypted without pub asks now", func(t *testing.T, dir string) (*Config, Prompter) {
			writeLegacy(t, dir+"/enc", "pw")
			return &Config{IdentityFiles: []string{dir + "/enc"}}, &prompter{passwords: []string{"bad", "pw"}}
		}, "key0", "", []any{legacyRSA}},
		{"encrypted skipped", func(t *testing.T, dir string) (*Config, Prompter) {
			writeLegacy(t, dir+"/enc", "pw")
			return &Config{IdentityFiles: []string{dir + "/enc"}}, &prompter{passwords: []string{""}}
		}, "", "", nil},
		{"encrypted batch", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/enc", k0, "pw", true)
			return &Config{BatchMode: true, IdentityFiles: []string{dir + "/enc"}}, &prompter{}
		}, "", "", nil},
		{"encrypted no prompter", func(t *testing.T, dir string) (*Config, Prompter) {
			writeKey(t, dir+"/enc", k0, "pw", true)
			return &Config{IdentityFiles: []string{dir + "/enc"}}, nil
		}, "", "", nil},
		{"encrypted wrong three times", func(t *testing.T, dir string) (*Config, Prompter) {
			writeLegacy(t, dir+"/enc", "pw")
			return &Config{IdentityFiles: []string{dir + "/enc"}}, &prompter{passwords: []string{"a", "b", "c"}}
		}, "", "incorrect passphrase", nil},
		{"prompt error", func(t *testing.T, dir string) (*Config, Prompter) {
			writeLegacy(t, dir+"/enc", "pw")
			return &Config{IdentityFiles: []string{dir + "/enc"}}, &prompter{err: errors.New("tty gone")}
		}, "", "tty gone", nil},
		{"bad key", func(t *testing.T, dir string) (*Config, Prompter) {
			os.WriteFile(dir+"/bad", []byte("junk"), 0o600)
			return &Config{IdentityFiles: []string{dir + "/bad"}}, nil
		}, "", "bad", nil},
		{"key is dir", func(t *testing.T, dir string) (*Config, Prompter) {
			os.Mkdir(dir+"/d", 0o700)
			return &Config{IdentityFiles: []string{dir + "/d"}}, nil
		}, "", "is a directory", nil},
		{"key too big", func(t *testing.T, dir string) (*Config, Prompter) {
			os.WriteFile(dir+"/big", make([]byte, maxKeyFile+1), 0o600)
			return &Config{IdentityFiles: []string{dir + "/big"}}, nil
		}, "", "over", nil},
		{"bad cert", func(t *testing.T, dir string) (*Config, Prompter) {
			os.WriteFile(dir+"/c", []byte("junk"), 0o600)
			return &Config{CertificateFiles: []string{dir + "/c"}}, nil
		}, "", "sshconfig: ", nil},
		{"cert is dir", func(t *testing.T, dir string) (*Config, Prompter) {
			os.Mkdir(dir+"/c", 0o700)
			return &Config{CertificateFiles: []string{dir + "/c"}}, nil
		}, "", "is a directory", nil},
		{"cert not cert", func(t *testing.T, dir string) (*Config, Prompter) {
			os.WriteFile(dir+"/c", ssh.MarshalAuthorizedKey(pub(t, k0)), 0o600)
			return &Config{CertificateFiles: []string{dir + "/c"}}, nil
		}, "", "not a certificate", nil},
		{"agent fails", func(t *testing.T, dir string) (*Config, Prompter) {
			sock := filepath.Join(dir, "a")
			ln, _ := net.Listen("unix", sock)
			t.Cleanup(func() { ln.Close() })
			go func() {
				c, err := ln.Accept()
				if err == nil {
					c.Close()
				}
			}()
			return &Config{IdentityAgent: sock}, nil
		}, "", "agent", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, p := tt.setup(t, t.TempDir())
			k, err := c.Keys(p)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			if got := desc(t, k.Signers, tt.keys...); got != tt.want {
				t.Errorf("signers %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLazySigner(t *testing.T) {
	k0, k1 := newKey(t), newKey(t)
	dir := t.TempDir()
	writeKey(t, dir+"/enc", k0, "pw", true)
	tests := []struct {
		name      string
		pub       any // written as the .pub file
		passwords []string
		wantErr   string
	}{
		{"ok after retry", k0, []string{"x", "pw"}, ""},
		{"skipped", k0, []string{""}, "key skipped"},
		{"wrong pub", k1, []string{"pw"}, "does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "enc")
			b, _ := os.ReadFile(dir + "/enc")
			os.WriteFile(p, b, 0o600)
			// The OpenSSH format holds the public key unencrypted, so a
			// mismatching .pub needs a format without it.
			if tt.wantErr == "does not match" {
				writeLegacy(t, p, "pw")
			}
			os.WriteFile(p+".pub", ssh.MarshalAuthorizedKey(pub(t, tt.pub)), 0o644)
			pr := &prompter{passwords: tt.passwords}
			k, err := (&Config{IdentityFiles: []string{p}}).Keys(pr)
			if err != nil {
				t.Fatal(err)
			}
			if len(pr.asked) != 0 {
				t.Fatal("asked before signing")
			}
			s := k.Signers[0]
			_, err = s.Sign(rand.Reader, []byte("data"))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// A second signature does not ask again.
			n := len(pr.asked)
			sig, err := s.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, []byte("d2"), ssh.KeyAlgoED25519)
			if err != nil || len(pr.asked) != n {
				t.Fatal(err, pr.asked)
			}
			if err := s.PublicKey().Verify([]byte("d2"), sig); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestKeysAuth checks that the signers authenticate to an SSH server,
// including a lazy encrypted key that the server accepts second.
func TestKeysAuth(t *testing.T) {
	k0, k1 := newKey(t), newKey(t)
	dir := t.TempDir()
	writeKey(t, dir+"/a", k0, "", false)
	writeKey(t, dir+"/b", k1, "pw", true)
	pr := &prompter{passwords: []string{"pw"}}
	keys, err := (&Config{IdentityFiles: []string{dir + "/a", dir + "/b"}}).Keys(pr)
	if err != nil {
		t.Fatal(err)
	}
	want := string(pub(t, k1).Marshal())
	srv := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == want {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	hk, _ := ssh.NewSignerFromKey(newKey(t))
	srv.AddHostKey(hk)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ssh.NewServerConn(c, srv)
	}()
	nc, _ := net.Dial("tcp", ln.Addr().String())
	nc.SetDeadline(time.Now().Add(10 * time.Second))
	_, _, _, err = ssh.NewClientConn(nc, ln.Addr().String(), &ssh.ClientConfig{
		User: "u", Auth: []ssh.AuthMethod{ssh.PublicKeys(keys.Signers...)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pr.asked) != 1 {
		t.Errorf("asked %q", pr.asked)
	}
}

// badKey is a public key whose wire form does not parse.
type badKey struct{ ssh.PublicKey }

func (badKey) Marshal() []byte { return []byte{0xff} }

func TestAsCert(t *testing.T) {
	if _, ok := asCert(badKey{}); ok {
		t.Error("bad key is a cert")
	}
}

func TestKeysDuplicate(t *testing.T) {
	k0 := newKey(t)
	dir := t.TempDir()
	writeKey(t, dir+"/id", k0, "", false)
	k, err := (&Config{IdentityFiles: []string{dir + "/id", dir + "/id"}}).Keys(nil)
	if err != nil || len(k.Signers) != 1 {
		t.Fatal(err, len(k.Signers))
	}
}

func TestDecryptUnsupported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	blk, err := x509.EncryptPEMBlock(rand.Reader, "DSA PRIVATE KEY", []byte("not a key"), []byte("pw"), x509.PEMCipherAES128) //nolint:staticcheck
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, pem.EncodeToMemory(blk), 0o600)
	_, err = (&Config{IdentityFiles: []string{p}}).Keys(&prompter{passwords: []string{"pw"}})
	if err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Fatal(err)
	}
}
