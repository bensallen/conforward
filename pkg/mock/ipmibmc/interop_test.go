package ipmibmc

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/bensallen/conforward/pkg/mock/console"
)

// These tests exercise the mock against ipmitool and FreeIPMI so that its
// behavior stays faithful to what real tooling expects. They are skipped
// when the tools are not installed.

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not installed", name)
	}
	return p
}

// hostOutput writes a recognizable line to the console until ctx is done.
func hostOutput(ctx context.Context, c *console.Console) {
	g := console.Generator{Host: "mocknode", Interval: 50 * time.Millisecond}
	_, _ = g.Run(ctx, c)
}

func ipmitoolArgs(s *Server, suite uint8, pass string, cmd ...string) []string {
	return append([]string{"-I", "lanplus", "-H", "127.0.0.1", "-p", strconv.Itoa(s.Addr().Port),
		"-U", "ADMIN", "-P", pass, "-C", strconv.Itoa(int(suite)), "-N", "1", "-R", "1"}, cmd...)
}

func TestIpmitoolCommands(t *testing.T) {
	bin := lookPath(t, "ipmitool")
	tests := []struct {
		name   string
		suites []uint8
		suite  uint8
		pass   string
		cmd    []string
		want   string
		fail   bool
	}{
		{"mc info cs3", nil, 3, "ADMIN", []string{"mc", "info"}, "Device ID", false},
		{"mc info cs17", nil, 17, "ADMIN", []string{"mc", "info"}, "Device ID", false},
		{"sol info", nil, 17, "ADMIN", []string{"sol", "info"}, "Enabled                         : true", false},
		{"bad password", nil, 17, "nope", []string{"mc", "info"}, "Unable to establish", true},
		{"suite not offered", []uint8{17}, 3, "ADMIN", []string{"mc", "info"}, "", true},
		{"unsupported suite", nil, 8, "ADMIN", []string{"mc", "info"}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startServer(t, Config{Console: console.New(), CipherSuites: tt.suites})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, bin, ipmitoolArgs(s, tt.suite, tt.pass, tt.cmd...)...).CombinedOutput()
			if tt.fail != (err != nil) {
				t.Fatalf("err = %v, output:\n%s", err, out)
			}
			if !strings.Contains(string(out), tt.want) {
				t.Fatalf("output missing %q:\n%s", tt.want, out)
			}
		})
	}
}

// solSession drives an interactive SOL client: waits for host output, types
// a line, checks it reached the host and was echoed, then sends escape.
func solSession(t *testing.T, c *console.Console, in io.Writer, out *syncBuf, escape string) {
	t.Helper()
	waitFor(t, 10*time.Second, func() bool { return strings.Contains(out.String(), "mocknode seq=") })
	if _, err := io.WriteString(in, "typed-input\r"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return bytes.Contains(c.Input(), []byte("typed-input")) })
	waitFor(t, 5*time.Second, func() bool { return strings.Contains(out.String(), "typed-input") })
	if _, err := io.WriteString(in, "\r"+escape); err != nil {
		t.Fatal(err)
	}
}

func TestIpmitoolSOL(t *testing.T) {
	bin := lookPath(t, "ipmitool")
	for _, suite := range []uint8{3, 17} {
		t.Run(fmt.Sprintf("cs%d", suite), func(t *testing.T) {
			c := console.New(console.WithEcho(true))
			s := startServer(t, Config{Console: c})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			go hostOutput(ctx, c)

			cmd := exec.CommandContext(ctx, bin, ipmitoolArgs(s, suite, "ADMIN", "sol", "activate")...)
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out := &syncBuf{}
			cmd.Stdout, cmd.Stderr = out, out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			solSession(t, c, in, out, "~.")
			if err := cmd.Wait(); err != nil {
				t.Fatalf("ipmitool: %v\n%s", err, out)
			}
			waitFor(t, 5*time.Second, func() bool { return !s.SOLActive() })
		})
	}
}

func TestIpmitoolSOLBusyAndDeactivate(t *testing.T) {
	bin := lookPath(t, "ipmitool")
	c := console.New()
	s := startServer(t, Config{Console: c})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	holder := exec.CommandContext(ctx, bin, ipmitoolArgs(s, 17, "ADMIN", "sol", "activate")...)
	hin, _ := holder.StdinPipe()
	holder.Stdout, holder.Stderr = io.Discard, io.Discard
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hin.Close(); _ = holder.Process.Kill(); _ = holder.Wait() }()
	waitFor(t, 10*time.Second, s.SOLActive)

	out, _ := exec.CommandContext(ctx, bin, ipmitoolArgs(s, 17, "ADMIN", "sol", "activate")...).CombinedOutput()
	if !strings.Contains(string(out), "already active") {
		t.Fatalf("second activate output:\n%s", out)
	}
	if out, err := exec.CommandContext(ctx, bin, ipmitoolArgs(s, 17, "ADMIN", "sol", "deactivate")...).CombinedOutput(); err != nil {
		t.Fatalf("deactivate: %v\n%s", err, out)
	}
	waitFor(t, 5*time.Second, func() bool { return !s.SOLActive() })
}

// startLowPortServer starts a server on a port below 32768. FreeIPMI 1.6
// rejects higher ports ("Servname not supported"), which excludes Linux
// ephemeral ports.
func startLowPortServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	var last error
	for port := 20000 + int(time.Now().UnixNano()%10000); port < 32768; port += 7 {
		s, err := New("127.0.0.1:"+strconv.Itoa(port), cfg)
		if err != nil {
			last = err
			continue
		}
		s.Start()
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	t.Fatalf("no free low port: %v", last)
	return nil
}

func ipmiconsoleArgs(s *Server, suite uint8, pass string, extra ...string) []string {
	return append([]string{"-h", "127.0.0.1:" + strconv.Itoa(s.Addr().Port), "--config-file", "/dev/null",
		"-u", "ADMIN", "-p", pass, "-I", strconv.Itoa(int(suite))}, extra...)
}

// startPTY runs cmd on a pseudo-terminal, as ipmiconsole requires a TTY.
func startPTY(t *testing.T, cmd *exec.Cmd) (io.Writer, *syncBuf) {
	t.Helper()
	f, err := pty.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	out := &syncBuf{}
	go func() { _, _ = io.Copy(out, f) }()
	return f, out
}

func waitExit(t *testing.T, cmd *exec.Cmd, out *syncBuf) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd.Path, err, out)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("%s did not exit\n%s", cmd.Path, out)
	}
}

func TestIpmiconsoleSOL(t *testing.T) {
	bin := lookPath(t, "ipmiconsole")
	for _, suite := range []uint8{3, 17} {
		t.Run(fmt.Sprintf("cs%d", suite), func(t *testing.T) {
			c := console.New(console.WithEcho(true))
			s := startLowPortServer(t, Config{Console: c})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			go hostOutput(ctx, c)

			cmd := exec.CommandContext(ctx, bin, ipmiconsoleArgs(s, suite, "ADMIN")...)
			in, out := startPTY(t, cmd)
			solSession(t, c, in, out, "&.")
			waitExit(t, cmd, out)
			waitFor(t, 5*time.Second, func() bool { return !s.SOLActive() })
		})
	}
}

func TestIpmiconsoleErrors(t *testing.T) {
	bin := lookPath(t, "ipmiconsole")
	ipmitool, _ := exec.LookPath("ipmitool")
	tests := []struct {
		name   string
		pass   string
		extra  []string
		occupy bool
		want   string
	}{
		{"bad password", "nope", nil, false, "password invalid"},
		{"dont steal", "ADMIN", []string{"--dont-steal"}, true, "SOL in use"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := console.New()
			s := startLowPortServer(t, Config{Console: c})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if tt.occupy {
				if ipmitool == "" {
					t.Skip("ipmitool not installed")
				}
				holder := exec.CommandContext(ctx, ipmitool, ipmitoolArgs(s, 17, "ADMIN", "sol", "activate")...)
				hin, _ := holder.StdinPipe()
				holder.Stdout, holder.Stderr = io.Discard, io.Discard
				if err := holder.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = hin.Close(); _ = holder.Process.Kill(); _ = holder.Wait() }()
				waitFor(t, 10*time.Second, s.SOLActive)
			}
			cmd := exec.CommandContext(ctx, bin, ipmiconsoleArgs(s, 17, tt.pass, tt.extra...)...)
			_, out := startPTY(t, cmd)
			waitFor(t, 10*time.Second, func() bool { return strings.Contains(out.String(), tt.want) })
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
	}
}

// ipmiconsole takes over a SOL payload held by another session; the holder
// must be told its session was stolen.
func TestIpmiconsoleStealNotifiesHolder(t *testing.T) {
	bin := lookPath(t, "ipmiconsole")
	ipmitool := lookPath(t, "ipmitool")
	c := console.New()
	s := startLowPortServer(t, Config{Console: c})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	holder := exec.CommandContext(ctx, bin, ipmiconsoleArgs(s, 17, "ADMIN")...)
	_, hout := startPTY(t, holder)
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
	waitFor(t, 10*time.Second, s.SOLActive)

	if out, err := exec.CommandContext(ctx, ipmitool, ipmitoolArgs(s, 17, "ADMIN", "sol", "deactivate")...).CombinedOutput(); err != nil {
		t.Fatalf("deactivate: %v\n%s", err, out)
	}
	waitFor(t, 10*time.Second, func() bool { return strings.Contains(hout.String(), "SOL session stolen") })
}
