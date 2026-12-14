package sshauth

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not installed", name)
	}
	return p
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// serve accepts SSH connections and answers each exec request with the
// identity as text.
func serve(t *testing.T, a *Authenticator, host ssh.Signer) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: a.Authenticate}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						return
					}
					for r := range creqs {
						if r.Type != "exec" {
							r.Reply(false, nil)
							continue
						}
						r.Reply(true, nil)
						id := FromPermissions(sc.Permissions)
						fmt.Fprintf(ch, "%s %s %s %v %v\n", id.User, id.Method, id.KeyID, id.CertGroups, id.PTY)
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						ch.Close()
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestInteropOpenSSH(t *testing.T) {
	sshBin, keygen := lookPath(t, "ssh"), lookPath(t, "ssh-keygen")
	dir := t.TempDir()

	host, created, err := LoadOrCreateHostKey(filepath.Join(dir, "host_key"))
	if err != nil || !created {
		t.Fatal(created, err)
	}
	// ssh-keygen must read the generated host key and agree on its public half.
	if got := run(t, keygen, "-y", "-f", filepath.Join(dir, "host_key")); !strings.HasPrefix(got, authLine(host.PublicKey())) {
		t.Errorf("ssh-keygen -y = %q", got)
	}

	for _, n := range []string{"ca", "user", "other", "third"} {
		run(t, keygen, "-q", "-t", "ed25519", "-N", "", "-C", n, "-f", filepath.Join(dir, n))
	}
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	sign := func(out string, args ...string) {
		if err := os.WriteFile(filepath.Join(dir, out+".pub"), []byte(read("user.pub")), 0o644); err != nil {
			t.Fatal(err)
		}
		args = append([]string{"-q", "-s", filepath.Join(dir, "ca"), "-I", "alice@example"}, args...)
		run(t, keygen, append(args, filepath.Join(dir, out+".pub"))...)
	}
	sign("good", "-n", "alice", "-z", "7", "-O", "extension:"+GroupsExtension+"=ops,admins", "-O", "permit-pty")
	sign("wrongname", "-n", "bob")
	sign("expired", "-n", "alice", "-V", "20200101:20200102")
	sign("forced", "-n", "alice", "-O", "force-command=ro node01")
	sign("srcok", "-n", "alice", "-O", "clear", "-O", "source-address=127.0.0.0/8")
	sign("srcbad", "-n", "alice", "-O", "source-address=192.0.2.0/24")

	writeFile(t, filepath.Join(dir, "ca_keys"), read("ca.pub")+"\n", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "keys", "alice"), `no-pty,from="127.0.0.1" `+read("other.pub")+"\n", 0o644)
	writeFile(t, filepath.Join(dir, "keys", "carol"), `from="192.0.2.0/24" `+read("user.pub")+"\n", 0o644)
	writeFile(t, filepath.Join(dir, "keys", "dave"), `command="ro node01" `+read("user.pub")+"\n", 0o644)

	a, err := New(Config{
		TrustedUserCAKeys:  filepath.Join(dir, "ca_keys"),
		AuthorizedKeysFile: filepath.Join(dir, "keys", "%u"),
		Logger:             quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, a, host)
	hostPort, port, _ := net.SplitHostPort(addr)
	writeFile(t, filepath.Join(dir, "known_hosts"), fmt.Sprintf("[%s]:%s %s\n", hostPort, port, authLine(host.PublicKey())), 0o644)

	tests := []struct {
		name string
		user string
		cert string // certificate file, or "" for the plain key
		key  string
		want string // output, or "" for refused
	}{
		{"cert", "alice", "good", "user", "alice cert alice@example [ops admins] true"},
		{"cert source-address", "alice", "srcok", "user", "alice cert alice@example [] false"},
		{"key with options", "alice", "", "other", "alice key  [] false"},
		{"cert wrong principal", "alice", "wrongname", "user", ""},
		{"cert expired", "alice", "expired", "user", ""},
		{"cert force-command", "alice", "forced", "user", ""},
		{"cert source-address refused", "alice", "srcbad", "user", ""},
		{"key from refused", "carol", "", "user", ""},
		{"key command", "dave", "", "user", ""},
		{"unknown key", "alice", "", "third", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{
				"-F", "/dev/null", "-p", port, "-l", tt.user,
				"-i", filepath.Join(dir, tt.key),
				"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
				"-o", "UserKnownHostsFile=" + filepath.Join(dir, "known_hosts"),
				"-o", "StrictHostKeyChecking=yes", "-o", "PasswordAuthentication=no",
			}
			if tt.cert != "" {
				args = append(args, "-o", "CertificateFile="+filepath.Join(dir, tt.cert+"-cert.pub"))
			}
			args = append(args, hostPort, "whoami")
			out, err := exec.Command(sshBin, args...).CombinedOutput()
			if tt.want == "" {
				if err == nil {
					t.Fatalf("accepted: %s", out)
				}
				if !strings.Contains(string(out), "Permission denied") {
					t.Errorf("unexpected failure: %s", out)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
