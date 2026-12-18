package daemon

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
)

// TestScaleDaemon runs the real collector against external mock BMCs. It is
// opt-in because it creates N listeners and N SSH or websocket connections.
//
//	CONFORWARD_SCALE_NODES=25000 go test -timeout 300s -run TestScaleDaemon -v ./internal/daemon
//
// CONFORWARD_SCALE_PROTOCOL selects ssh (the default) or websocket.
// CONFORWARD_SCALE_SECONDS sets the measured window (default 30s), and
// CONFORWARD_SCALE_FILE=1 enables the compressed file sink.
// CONFORWARD_SCALE_FLUSH sets its flush delay (default 30s, as in the
// production config). CONFORWARD_SCALE_GMP changes runtime threads (default 4).
func TestScaleDaemon(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("CONFORWARD_SCALE_NODES"))
	if n == 0 {
		t.Skip("set CONFORWARD_SCALE_NODES to run")
	}
	if n < 1 || n > 60000 {
		t.Fatal("nodes must be between 1 and 60000")
	}
	protocol := os.Getenv("CONFORWARD_SCALE_PROTOCOL")
	if protocol == "" {
		protocol = "ssh"
	}
	if protocol != "ssh" && protocol != "websocket" {
		t.Fatalf("protocol %q", protocol)
	}
	seconds := 30
	if s := os.Getenv("CONFORWARD_SCALE_SECONDS"); s != "" {
		var err error
		if seconds, err = strconv.Atoi(s); err != nil || seconds < 1 {
			t.Fatalf("CONFORWARD_SCALE_SECONDS %q", s)
		}
	}
	// The target deployment uses CPUQuota=300%. Runtime container-aware
	// defaults choose the same value under systemd; set it directly here.
	procs := 3
	if s := os.Getenv("CONFORWARD_SCALE_GMP"); s != "" {
		var err error
		if procs, err = strconv.Atoi(s); err != nil || procs < 1 {
			t.Fatalf("CONFORWARD_SCALE_GMP %q", s)
		}
	}
	oldProcs := runtime.GOMAXPROCS(procs)
	defer runtime.GOMAXPROCS(oldProcs)
	t.Setenv("CONFORWARD_TEST_PW", "ADMIN")

	bmc := startScaleBMC(t, protocol, n)
	cfg := writeScaleConfig(t, protocol, n, bmc)
	d, err := New(Options{ConfigPath: cfg, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	waitScale(t, "consoles connected", 2*time.Minute, func() bool {
		d.mu.RLock()
		defer d.mu.RUnlock()
		if len(d.consoles) != n {
			return false
		}
		for _, c := range d.consoles {
			if c.Status().State != collector.StateUp {
				return false
			}
		}
		return true
	})
	t.Logf("%d %s consoles connected through the full daemon", n, protocol)
	time.Sleep(3 * time.Second)
	before := scaleBytes(d)
	cpu0 := scaleCPU()
	var prof *os.File
	if path := os.Getenv("CONFORWARD_SCALE_CPU"); path != "" {
		var err error
		if prof, err = os.Create(path); err != nil {
			t.Fatal(err)
		}
		if err := pprof.StartCPUProfile(prof); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	time.Sleep(time.Duration(seconds) * time.Second)
	if prof != nil {
		pprof.StopCPUProfile()
		_ = prof.Close()
	}
	wall := time.Since(start)
	after := scaleBytes(d)
	cpu1 := scaleCPU()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	goroutines := runtime.NumGoroutine()
	var ru1 syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru1)

	var ringBytes int64
	d.mu.RLock()
	for _, c := range d.consoles {
		ringBytes += int64(c.ring.Stats().Buffer)
	}
	d.mu.RUnlock()
	if d.files != nil {
		st := d.files.Stats()
		t.Logf("file bytes=%d lost=%d errors=%d open=%d ring=%.1fMiB", st.Bytes, st.Lost, st.WriteErrors, st.OpenFiles, float64(ringBytes)/(1<<20))
	}
	if path := os.Getenv("CONFORWARD_SCALE_HEAP"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		_ = pprof.WriteHeapProfile(f)
		_ = f.Close()
	}
	progress := 0
	d.mu.RLock()
	for name := range d.consoles {
		if after[name] > before[name] {
			progress++
		}
	}
	d.mu.RUnlock()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("daemon did not stop")
	}

	cpu := cpu1 - cpu0
	t.Logf("window=%s cpu=%.3fs cores=%.3f max_rss=%.1fMiB heap=%.1fMiB goroutines=%d progress=%d/%d",
		wall, cpu, cpu/wall.Seconds(), float64(ru1.Maxrss)/1024, float64(ms.HeapInuse)/(1<<20), goroutines, progress, n)
	if progress != n {
		t.Fatalf("%d/%d consoles made progress", progress, n)
	}
}

func scaleCPU() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	return tv(ru.Utime) + tv(ru.Stime)
}

func scaleBytes(d *Daemon) map[string]uint64 {
	out := make(map[string]uint64, len(d.consoles))
	d.mu.RLock()
	defer d.mu.RUnlock()
	for name, c := range d.consoles {
		out[name] = c.Status().BytesIn
	}
	return out
}

func waitScale(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// startScaleBMC builds the bench helper and starts its mock-only role.
// It returns the first node IP.
func startScaleBMC(t *testing.T, protocol string, n int) netip.Addr {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bench")
	cmd := exec.Command("go", "build", "-o", bin, "./internal/bench")
	cmd.Dir = "../.."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build bench: %v\n%s", err, out)
	}
	ip := netip.MustParseAddr("127.90.0.1")
	ready := filepath.Join(dir, "ready")
	log, err := os.Create(filepath.Join(dir, "bmc.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	cmd = exec.Command(bin, "protobmc", "-protocol", protocol, "-nodes", strconv.Itoa(n),
		"-base-ip", ip.String(), "-rate", "1", "-ready", ready)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	})
	waitScale(t, "mock BMC readiness", 2*time.Minute, func() bool {
		select {
		case <-exited:
			out, _ := os.ReadFile(log.Name())
			t.Fatalf("mock BMC exited: %v\n%s", waitErr, out)
		default:
		}
		_, err := os.Stat(ready)
		return err == nil
	})
	return ip
}

func writeScaleConfig(t *testing.T, protocol string, n int, ip netip.Addr) (cfgPath string) {
	t.Helper()
	dir := t.TempDir()
	inv := filepath.Join(dir, "inv")
	if err := os.Mkdir(inv, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(inv, "nodes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	for i := range n {
		name := fmt.Sprintf("node%05d", i)
		fmt.Fprintf(w, "%s: {bmc: %s, bmcuser: ADMIN, bmcpassword: {env: CONFORWARD_TEST_PW}, conforward: {protocol: %s}}\n", name, ip, protocol)
		ip = ip.Next()
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(dir, "conforward.yaml")
	cfg := fmt.Sprintf("inventory: %s\ncollect: 'node[00000-%05d]'\nconsole: {mode: off}\ndefaults: {ssh: {host_key_check: 'off'}, websocket: {port: 8443, tls: {insecure_skip_verify: true}}}\n", inv, n-1)
	if os.Getenv("CONFORWARD_SCALE_FILE") == "1" {
		flush := os.Getenv("CONFORWARD_SCALE_FLUSH")
		if flush == "" {
			flush = "30s"
		}
		cfg += fmt.Sprintf("sinks: {file: {enabled: true, root: %s, path: '{{ name }}/{{ year }}/{{ name }}-{{ date }}.log', flush_max_delay: %s}}\n", filepath.Join(dir, "logs"), flush)
	}
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}
