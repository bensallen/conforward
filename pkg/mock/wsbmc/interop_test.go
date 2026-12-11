package wsbmc

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/pki"
)

// websocatPath returns $WEBSOCAT or websocat from PATH, skipping when absent.
func websocatPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("WEBSOCAT"); p != "" {
		return p
	}
	p, err := exec.LookPath("websocat")
	if err != nil {
		t.Skip("websocat not installed")
	}
	return p
}

// writePKCS12 writes c as a passwordless PKCS#12 file using openssl.
func writePKCS12(t *testing.T, dir, name string, c tls.Certificate) string {
	t.Helper()
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	key, err := pki.KeyPEM(c)
	if err != nil {
		t.Fatal(err)
	}
	crt, kf, out := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"), filepath.Join(dir, name+".p12")
	_ = os.WriteFile(crt, pki.CertPEM(c), 0o600)
	_ = os.WriteFile(kf, key, 0o600)
	cmd := exec.Command(openssl, "pkcs12", "-export", "-passout", "pass:", "-inkey", kf, "-in", crt, "-out", out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v: %s", err, b)
	}
	return out
}

func TestInteropWebsocat(t *testing.T) {
	ws := websocatPath(t)
	dir := t.TempDir()
	ca, _ := pki.NewCA("client ca")
	other, _ := pki.NewCA("other ca")
	rootCert, _ := ca.Client("root")
	foreignCert, _ := other.Client("root")
	rootP12 := writePKCS12(t, dir, "root", rootCert)
	foreignP12 := writePKCS12(t, dir, "foreign", foreignCert)

	tests := []struct {
		name   string
		strict bool
		args   []string
		path   string
		ok     bool
	}{
		{"basic auth", false, []string{"--basic-auth", "root:0penBmc"}, "/console0", true},
		{"basic auth named console", false, []string{"--basic-auth", "root:0penBmc"}, "/console/default", true},
		{"bad password", false, []string{"--basic-auth", "root:nope"}, "/console0", false},
		{"mtls", false, []string{"--client-pkcs12-der", rootP12, "--client-pkcs12-passwd", ""}, "/console0", true},
		{"mtls foreign ca", false, []string{"--client-pkcs12-der", foreignP12, "--client-pkcs12-passwd", ""}, "/console0", false},
		{"strict mtls", true, []string{"--client-pkcs12-der", rootP12, "--client-pkcs12-passwd", ""}, "/console0", true},
		{"strict basic rejected", true, []string{"--basic-auth", "root:0penBmc"}, "/console0", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			con := console.New(console.WithEcho(true))
			srv, err := New(Config{
				Console:   con,
				Passwords: map[string]string{"root": "0penBmc"},
				ClientCAs: ca.Pool(),
				TLSStrict: tt.strict,
			})
			if err != nil {
				t.Fatal(err)
			}
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			go func() { _ = srv.Serve(ln) }()
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			args := append([]string{"-k", "-b"}, tt.args...)
			args = append(args, "wss://"+ln.Addr().String()+tt.path)
			cmd := exec.CommandContext(ctx, ws, args...)
			stdinR, stdinW, _ := os.Pipe()
			defer stdinW.Close()
			cmd.Stdin = stdinR
			var out, errb syncBuf
			cmd.Stdout, cmd.Stderr = &out, &errb
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = stdinR.Close()
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()

			if !tt.ok {
				select {
				case err := <-exited:
					if err == nil && strings.Contains(out.String(), "x") {
						t.Fatalf("unexpected success: %q", out.String())
					}
				case <-time.After(5 * time.Second):
					t.Fatal("websocat did not fail")
				}
				if con.Attachments() != 0 {
					t.Fatal("console attached")
				}
				return
			}
			deadline := time.Now().Add(5 * time.Second)
			for con.Attachments() == 0 {
				if time.Now().After(deadline) {
					t.Fatalf("not attached; stderr: %s", errb.String())
				}
				time.Sleep(5 * time.Millisecond)
			}
			_, _ = con.Write([]byte("host says hi\r\n"))
			_, _ = stdinW.Write([]byte("typed\n"))
			for !strings.Contains(out.String(), "host says hi") || !bytes.Contains(con.Input(), []byte("typed\n")) {
				if time.Now().After(deadline) {
					t.Fatalf("out=%q input=%q stderr=%s", out.String(), con.Input(), errb.String())
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Echo of the typed input proves the round trip.
			for !strings.Contains(out.String(), "typed") {
				if time.Now().After(deadline) {
					t.Fatalf("no echo: %q", out.String())
				}
				time.Sleep(5 * time.Millisecond)
			}
			_ = cmd.Process.Kill()
			<-exited
		})
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
