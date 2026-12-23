package frontend

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/wire"
)

// openssh runs the system ssh client against a harness.
type openssh struct {
	t    *testing.T
	h    *harness
	bin  string
	key  string
	host string
	port string
}

func newOpenSSH(t *testing.T, h *harness) *openssh {
	t.Helper()
	bin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not installed")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "id")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	host, port, _ := strings.Cut(h.addr, ":")
	return &openssh{t: t, h: h, bin: bin, key: key, host: host, port: port}
}

func (o *openssh) cmd(user string, extra ...string) *exec.Cmd {
	args := []string{"-F", "none", "-i", o.key, "-p", o.port, "-l", user,
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes"}
	args = append(args, extra...)
	return exec.Command(o.bin, args...)
}

// run runs a command with ssh HOST COMMAND and returns its result.
func (o *openssh) run(user string, command ...string) result {
	o.t.Helper()
	c := o.cmd(user, append([]string{o.host}, command...)...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr, c.Stdin = &out, &errb, nil
	err := c.Run()
	r := result{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.status = ee.ExitCode()
	case err != nil:
		o.t.Fatal(err)
	}
	return r
}

func TestOpenSSHCommands(t *testing.T) {
	h := newHarness(t, nil)
	o := newOpenSSH(t, h)
	h.console("node0001").write("one\ntwo\n")
	tests := []struct {
		user    string
		command []string
		status  int
		stdout  string
		stderr  string
	}{
		{"alice", []string{"tail", "-n", "1", "node0001"}, 0, "two\n", ""},
		{"alice", []string{"tail -n 1 node[0001-0002]"}, 0, "node0001: two\n", ""},
		{"alice", []string{"node0100"}, wire.ExitRedirect, "", "[conforward] node0100 is served by cf2.example:2222\n"},
		{"eve", []string{"node0001"}, wire.ExitDenied, "", "[conforward] node0001: access denied\n"},
		{"bob", []string{"who"}, wire.ExitDenied, "", "who: admin access required"},
		{"bob", []string{"bogus", "x"}, wire.ExitUsage, "", `unknown command "bogus" (try: help)`},
		{"root", []string{"reconnect", "node0001"}, 0, `{"node":"node0001"}` + "\n", ""},
		{"bob", []string{"help"}, 0, wire.Usage, ""},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.command, " "), func(t *testing.T) {
			r := o.run(tt.user, tt.command...)
			if r.status != tt.status || !strings.Contains(r.stdout, tt.stdout) || !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("got %+v, want status %d stdout %q stderr %q", r, tt.status, tt.stdout, tt.stderr)
			}
		})
	}
	// Interactive ssh with no command prints usage.
	if r := o.run("bob"); r.status != 0 || r.stdout != wire.Usage {
		t.Errorf("shell: %+v", r)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestOpenSSHAttach attaches with ssh -tt, types, sends a break with the
// ~B escape, and detaches with ~.
func TestOpenSSHAttach(t *testing.T) {
	h := newHarness(t, nil)
	o := newOpenSSH(t, h)
	con := h.console("node0001")
	con.write("login: ")
	c := o.cmd("alice", "-tt", "-e", "~", h.addr[:strings.IndexByte(h.addr, ':')], "attach", "--replay", "1K", "node0001")
	stdin, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	wait := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !cond() {
			select {
			case err := <-done:
				t.Fatalf("ssh exited waiting for %s: %v\n%s", what, err, out.String())
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s\n%q", what, out.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait("replay", func() bool { return strings.Contains(out.String(), "login: ") })
	wait("replay notice lines", func() bool {
		s := out.String()
		return strings.Contains(s, "login: \r\n[conforward]") &&
			strings.Contains(s, "\r\n[conforward] node0001: end of replay\r\n")
	})
	wait("mode", func() bool { return strings.Contains(out.String(), "node0001: mode (rw)\r\n") })
	con.write("live\r\n")
	wait("live", func() bool { return strings.Contains(out.String(), "live\r\n") })
	io.WriteString(stdin, "root\r")
	wait("input", func() bool { return con.input() == "root\r" })
	io.WriteString(stdin, "\r~B")
	wait("break", func() bool { con.mu.Lock(); defer con.mu.Unlock(); return con.breaks == 1 })
	io.WriteString(stdin, "\r~.")
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		c.Process.Kill()
		t.Fatal("~. did not disconnect")
	}
	waitFor(t, "detach", func() bool { return h.srv.sessionCounts()["node0001"] == 0 })
}
