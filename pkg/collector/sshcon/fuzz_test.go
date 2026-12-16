package sshcon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

// pipeDialer returns a Dialer whose connections reach bmc over a
// buffered loopback socket. net.Pipe deadlocks the SSH version exchange.
func pipeDialer(t *testing.T, bmc func(net.Conn)) *Dialer {
	t.Helper()
	d, err := New(Config{Addr: "bmc1:22", User: "u", Password: pw("p"),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: time.Second, KeepaliveInterval: -1})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "bmc"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	d.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		go func() {
			if c, err := l.Accept(); err == nil {
				bmc(c)
			}
		}()
		return (&net.Dialer{}).DialContext(ctx, "unix", l.Addr().String())
	}
	return d
}

// runSession dials and runs until the BMC ends the session. It returns
// the bytes Run wrote.
func runSession(t *testing.T, d *Dialer) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Dial(ctx)
	if err != nil {
		return 0
	}
	var w countWriter
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, &w) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	return w.n
}

// FuzzPreauth sends arbitrary bytes in place of the BMC's SSH version
// and key exchange. Dial must fail without a panic or hang.
func FuzzPreauth(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x0c\x0a\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("banner line\r\nSSH-1.99-x\r\n"))
	f.Add([]byte("\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, in []byte) {
		d := pipeDialer(t, func(c net.Conn) {
			defer c.Close()
			go io.Copy(io.Discard, c)
			c.Write(in)
		})
		runSession(t, d)
	})
}

// FuzzSession runs an authenticated SSH server that answers the session
// with ops decoded from the input: data, stderr, requests, EOF and
// close. Run must end without a panic and write only the data sent.
func FuzzSession(f *testing.F) {
	f.Add([]byte{0, 5, 'h', 'e', 'l', 'l', 'o', 4})
	f.Add([]byte{1, 3, 'e', 'r', 'r', 0, 2, 'o', 'k', 3})
	f.Add([]byte{2, 4, 0, 0, 0, 1, 0, 1, 'x', 4})
	f.Add([]byte{5, 0, 0, 1, 'a'})
	f.Add([]byte{3, 0, 1, 'z'})
	hostKey := newSigner(f)
	f.Fuzz(func(t *testing.T, ops []byte) {
		sent := 0
		for i := 0; i+1 < len(ops); {
			if op := ops[i] % 6; op == 0 {
				n := min(int(ops[i+1]), len(ops)-i-2)
				sent += n
				i += 2 + n
			} else {
				i += 2 + min(int(ops[i+1]), len(ops)-i-2)
			}
		}
		d := pipeDialer(t, func(c net.Conn) { fuzzServer(c, hostKey, ops) })
		if n := runSession(t, d); n > sent {
			t.Fatalf("wrote %d bytes, BMC sent %d", n, sent)
		}
	})
}

// fuzzServer accepts any login and one session channel. After the shell
// starts it runs ops:
// each is a type byte, a length byte and that many argument bytes.
func fuzzServer(c net.Conn, hostKey ssh.Signer, ops []byte) {
	defer c.Close()
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostKey)
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	nc, ok := <-chans
	if !ok {
		return
	}
	go func() {
		for nc := range chans {
			nc.Reject(ssh.Prohibited, "one session")
		}
	}()
	ch, creqs, err := nc.Accept()
	if err != nil {
		return
	}
	started := make(chan struct{})
	var once sync.Once
	go func() {
		for r := range creqs {
			r.Reply(true, nil)
			if r.Type == "shell" || r.Type == "exec" {
				once.Do(func() { close(started) })
			}
		}
	}()
	go io.Copy(io.Discard, ch)
	select {
	case <-started:
	case <-time.After(time.Second):
		return
	}
	for i := 0; i+1 < len(ops); {
		op, n := ops[i]%6, min(int(ops[i+1]), len(ops)-i-2)
		arg := ops[i+2 : i+2+n]
		i += 2 + n
		switch op {
		case 0:
			ch.Write(arg)
		case 1:
			ch.Stderr().Write(arg)
		case 2:
			ch.SendRequest("exit-status", false, arg)
		case 3:
			ch.CloseWrite()
		case 4:
			ch.Close()
			return
		case 5:
			sc.SendRequest("keepalive@openssh.com", true, arg)
		}
	}
	ch.Close()
}

// FuzzTOFUFile loads arbitrary bytes as the TOFU file. Reload must not
// panic, and a file it accepts must check its own keys.
func FuzzTOFUFile(f *testing.F) {
	f.Add([]byte("bmc1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0/7HJqk5Vgw4f0pOG6RUGzNfZQ4oVZ2q9hY0Kf1S4\n"))
	f.Add([]byte("[bmc1]:2222,bmc2 ssh-ed25519 AAAA\n# comment\n\n"))
	f.Add([]byte("@cert-authority * ssh-rsa AAAA\n"))
	f.Add([]byte("|1|abc=|def= ssh-ed25519 AAAA\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		path := filepath.Join(t.TempDir(), "tofu")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := NewHostKeys(path, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			return
		}
		cb, err := h.Callback(TOFU, "")
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		learned := make(map[string]ssh.PublicKey, len(h.learned))
		for k, v := range h.learned {
			learned[k] = v
		}
		h.mu.Unlock()
		for host, key := range learned {
			if err := cb(host, nil, key); err != nil {
				t.Fatalf("%s: own key rejected: %v", host, err)
			}
		}
	})
}

func TestFuzzServer(t *testing.T) {
	hostKey := newSigner(t)
	ops := []byte{1, 3, 'e', 'r', 'r', 0, 5, 'h', 'e', 'l', 'l', 'o', 5, 0, 4, 0}
	d := pipeDialer(t, func(c net.Conn) { fuzzServer(c, hostKey, ops) })
	if n := runSession(t, d); n != 5 {
		t.Fatalf("wrote %d bytes, want 5", n)
	}
}
