package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/pki"
)

func writeKeys(t *testing.T) (authKeys, hostKey string) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	authKeys = filepath.Join(dir, "authorized_keys")
	_ = os.WriteFile(authKeys, ssh.MarshalAuthorizedKey(sp), 0o600)
	blk, _ := ssh.MarshalPrivateKey(priv, "")
	hostKey = filepath.Join(dir, "host_key")
	_ = os.WriteFile(hostKey, pem.EncodeToMemory(blk), 0o600)
	return authKeys, hostKey
}

func writeTLS(t *testing.T) (cert, key, ca string) {
	t.Helper()
	dir := t.TempDir()
	c, err := pki.SelfSigned("mockbmc")
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := pki.KeyPEM(c)
	cert, key, ca = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(cert, pki.CertPEM(c), 0o600)
	_ = os.WriteFile(key, kp, 0o600)
	_ = os.WriteFile(ca, pki.CertPEM(c), 0o600)
	return cert, key, ca
}

func TestFleetConfig(t *testing.T) {
	authKeys, hostKey := writeKeys(t)
	tlsCert, tlsKey, clientCA := writeTLS(t)
	junk := filepath.Join(t.TempDir(), "junk")
	_ = os.WriteFile(junk, []byte("not a key\n"), 0o600)
	missing := filepath.Join(t.TempDir(), "missing")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"defaults", nil, ""},
		{"full", []string{"--authorized-keys", authKeys, "--host-key", hostKey, "--cipher-suites", "3,17", "--protocols", "SSH", "--interval", "0"}, ""},
		{"bad ip", []string{"--base-ip", "x"}, "--base-ip"},
		{"bad suite", []string{"--cipher-suites", "300"}, "out of range"},
		{"missing auth keys", []string{"--authorized-keys", missing}, "no such file"},
		{"junk auth keys", []string{"--authorized-keys", junk}, "no keys"},
		{"missing host key", []string{"--host-key", missing}, "no such file"},
		{"junk host key", []string{"--host-key", junk}, "--host-key"},
		{"tls", []string{"--tls-cert", tlsCert, "--tls-key", tlsKey, "--client-ca", clientCA, "--tls-strict"}, ""},
		{"tls cert without key", []string{"--tls-cert", tlsCert}, "--tls-cert/--tls-key"},
		{"missing client ca", []string{"--client-ca", missing}, "no such file"},
		{"junk client ca", []string{"--client-ca", junk}, "no certificates"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, err := parseFlags(tt.args, &bytes.Buffer{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = o.fleetConfig()
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
		err  bool
	}{
		{"serves", []string{"-n", "r[1-2]", "--base-ip", "127.5.0.1", "--ssh-port", "0", "--ipmi-port", "0", "--protocols", "ssh"}, "r2 ssh=127.5.0.2:", false},
		{"ipmi only", []string{"-n", "q1", "--base-ip", "127.5.1.1", "--ipmi-port", "0", "--protocols", "ipmi"}, "q1 ssh=- ipmi=127.5.1.1:", false},
		{"websocket only", []string{"-n", "w1", "--base-ip", "127.5.2.1", "--ws-port", "0", "--protocols", "websocket"}, "tls spki sha256: ", false},
		{"bad flag", []string{"--nope"}, "", true},
		{"bad config", []string{"--base-ip", "x"}, "", true},
		{"bad fleet", []string{"-n", "n[1-"}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			var out bytes.Buffer
			err := run(ctx, tt.args, &out, &bytes.Buffer{})
			if tt.err != (err != nil) {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Fatalf("output %q missing %q", out.String(), tt.want)
			}
		})
	}
}

func TestHelpers(t *testing.T) {
	tests := []struct {
		in, want string
	}{{"", "-"}, {"x", "x"}}
	for _, tt := range tests {
		if got := orDash(tt.in); got != tt.want {
			t.Errorf("orDash(%q) = %q", tt.in, got)
		}
	}
	codes := []struct {
		err  error
		want int
	}{{pflag.ErrHelp, 0}, {os.ErrNotExist, 1}}
	for _, tt := range codes {
		if got := exitCode(tt.err); got != tt.want {
			t.Errorf("exitCode(%v) = %d", tt.err, got)
		}
	}
}
