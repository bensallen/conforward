package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/bensallen/conforward/internal/journal"
)

// writeConfig writes a minimal config with the console off and no nodes
// collected.
func writeConfig(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "inv"), 0o755)
	os.WriteFile(filepath.Join(dir, "inv", "nodes.yaml"), []byte("node1: {bmc: 127.0.0.1, bmcuser: u, bmcpassword: {env: CONFORWARD_TEST_PW}, conforward: {protocol: ssh, ssh: {port: 1, host_key_check: 'off'}}}\n"), 0o600)
	p := filepath.Join(dir, "conforward.yaml")
	cfg := "inventory: inv\ncollect: node1\nconsole: {mode: off}\n" + extra
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMain(m *testing.M) {
	os.Setenv("CONFORWARD_TEST_PW", "pw")
	os.Exit(m.Run())
}

func TestRunFlags(t *testing.T) {
	cfg := writeConfig(t, "")
	tests := []struct {
		name    string
		args    []string
		wantOut string
		wantErr string
	}{
		{"version", []string{"collector", "--version"}, "conforwardd dev (group lookup: ", ""},
		{"check", []string{"collector", "-c", cfg, "--check"}, ": ok, 1 consoles", ""},
		{"check invalid", []string{"collector", "-c", filepath.Join(t.TempDir(), "nope"), "--check"}, "", "nope"},
		{"help", []string{"--help"}, "", pflag.ErrHelp.Error()},
		{"no subcommand", nil, "", "want collector or frontend"},
		{"bare version", []string{"--version"}, "", "want collector or frontend"},
		{"bare check", []string{"-c", cfg, "--check"}, "", "want collector or frontend"},
		{"unknown subcommand", []string{"extra"}, "", "unknown subcommand"},
		{"bad flag", []string{"collector", "--bogus"}, "", "bogus"},
		{"args", []string{"collector", "extra"}, "", "unexpected arguments"},
		{"log level", []string{"collector", "-c", cfg, "--log-level", "loud"}, "", "--log-level"},
		{"log format", []string{"collector", "-c", cfg, "--log-format", "xml"}, "", "--log-format"},
		{"config", []string{"collector", "-c", filepath.Join(t.TempDir(), "nope")}, "", "nope"},
		{"frontend check", []string{"frontend", "-c", cfg, "--check"}, ": ok, 1 consoles", ""},
		{"frontend args", []string{"frontend", "extra"}, "", "unexpected arguments"},
		{"frontend mode off", []string{"frontend", "-c", cfg}, "", "console.mode is off"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			err := run(context.Background(), tt.args, &out, &errb)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if !strings.Contains(out.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want %q", out.String(), tt.wantOut)
			}
		})
	}
}

// TestRunSignals reloads on SIGHUP and stops on SIGTERM.
func TestRunSignals(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			cfg := writeConfig(t, "")
			var errb syncBuf
			done := make(chan error, 1)
			go func() {
				done <- run(context.Background(), []string{"collector", "-c", cfg, "--log-format", format}, &bytes.Buffer{}, &errb)
			}()
			waitLog(t, &errb, "consoles started", done)

			os.WriteFile(cfg, []byte("bogus: 1\n"), 0o600)
			syscall.Kill(os.Getpid(), syscall.SIGHUP)
			waitLog(t, &errb, "reload failed", done)
			os.WriteFile(cfg, []byte("inventory: inv\ncollect: node1\nconsole: {mode: off}\n"), 0o600)
			syscall.Kill(os.Getpid(), syscall.SIGHUP)
			waitLog(t, &errb, "config reloaded", done)

			syscall.Kill(os.Getpid(), syscall.SIGTERM)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("run did not stop on SIGTERM")
			}
		})
	}
}

// TestRunFrontend runs the frontend without a collector, reloads it on
// SIGHUP, and stops it on SIGTERM.
func TestRunFrontend(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "authorized_keys"), nil, 0o600)
	console := "feed: {socket: " + filepath.Join(dir, "feed.sock") + "}\nconsole: {listen: '127.0.0.1:0', host_key: " +
		filepath.Join(dir, "host_key") + ", authorized_keys_file: " + filepath.Join(dir, "authorized_keys") + "}\n"
	cfg := writeConfig(t, "")
	b, _ := os.ReadFile(cfg)
	on := strings.Replace(string(b), "console: {mode: off}\n", console, 1)
	os.WriteFile(cfg, []byte(on), 0o600)
	var errb syncBuf
	done := make(chan error, 1)
	go func() {
		done <- run(context.Background(), []string{"frontend", "-c", cfg, "--log-format", "text"}, &bytes.Buffer{}, &errb)
	}()
	waitLog(t, &errb, "frontend starting", done)
	syscall.Kill(os.Getpid(), syscall.SIGHUP)
	waitLog(t, &errb, "config reloaded", done)
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop on SIGTERM")
	}
}

func waitLog(t *testing.T, b *syncBuf, s string, done chan error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(b.String(), s) {
		select {
		case err := <-done:
			t.Fatalf("run ended: %v\n%s", err, b.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %q:\n%s", s, b.String())
		}
		time.Sleep(10 * time.Millisecond)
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

func TestNewLoggerJournal(t *testing.T) {
	defer func(f func(slog.Leveler) (slog.Handler, error)) { newJournal = f }(newJournal)
	errX := errors.New("x")
	tests := []struct {
		name    string
		h       slog.Handler
		err     error
		wantErr error
		wantOut string
	}{
		{"running", slog.NewJSONHandler(io.Discard, nil), nil, nil, ""},
		{"no journald", nil, journal.ErrNoJournal, nil, "journald is not running"},
		{"error", nil, errX, errX, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newJournal = func(slog.Leveler) (slog.Handler, error) { return tt.h, tt.err }
			var out bytes.Buffer
			log, err := newLogger(&options{logLevel: "info", logFormat: "journal"}, &out)
			if !errors.Is(err, tt.wantErr) || (err == nil) != (log != nil) {
				t.Fatalf("newLogger: %v, %v", log, err)
			}
			if tt.h != nil && log.Handler() != tt.h {
				t.Error("handler not used")
			}
			if !strings.Contains(out.String(), tt.wantOut) {
				t.Errorf("output %q, want %q", out.String(), tt.wantOut)
			}
		})
	}
}
