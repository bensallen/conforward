package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"regexp"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"runtime/trace"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/feed"
	"github.com/bensallen/conforward/pkg/frontend"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sink/file"
	"github.com/bensallen/conforward/pkg/sink/kafka"
)

const lineLen = 80

// console is a synthetic console: a ring that a writer goroutine fills,
// or with sh set, a mock shell that answers input.
type console struct {
	name string
	r    *ring.Ring
	sh   *shell
}

func (c *console) Ring() *ring.Ring { return c.r }
func (c *console) Write(p []byte) (int, error) {
	if c.sh != nil {
		c.sh.input(p)
	}
	return len(p), nil
}
func (c *console) Break(context.Context) error { return nil }
func (c *console) Reconnect()                  {}
func (c *console) Status() collector.Status {
	return collector.Status{State: collector.StateUp, BytesIn: uint64(c.r.Stats().Head)}
}

// consoles is the collector's backend for the in-process frontend and
// for the feed server.
type consoles struct {
	names []string
	by    map[string]*console
}

func (b *consoles) Expand(expr string) ([]string, error) { return expand(expr) }
func (b *consoles) Names() []string                      { return b.names }
func (b *consoles) Rekey(string) error                   { return nil }
func (b *consoles) Info() frontend.Info                  { return frontend.Info{Instance: "bench"} }
func (b *consoles) Locate(n string) frontend.Location {
	if c, ok := b.by[n]; ok {
		return frontend.Location{Console: c}
	}
	return frontend.Location{}
}
func (b *consoles) Console(n string) feed.Console {
	if c, ok := b.by[n]; ok {
		return c
	}
	return nil
}

// hists spreads histogram updates over shards to avoid one hot cache
// line under many writers.
type hists [64]hist

func (h *hists) add(i int, d time.Duration) { h[i%len(h)].add(d) }
func (h *hists) reset() {
	for i := range h {
		h[i].reset()
	}
}
func (h *hists) summary() summary {
	var all hist
	for i := range h {
		for j := range h[i].b {
			all.b[j].Add(h[i].b[j].Load())
		}
	}
	return all.summary()
}

// lagSource measures the time from a ring write to a sink reading it.
type lagSource struct {
	*ring.Cursor
	h *hists
	i int
}

func (s *lagSource) TryRead() (ring.Batch, error) {
	b, err := s.Cursor.TryRead()
	now := time.Now()
	for _, e := range b.Entries {
		if e.Event == nil {
			s.h.add(s.i, now.Sub(e.Time))
		}
	}
	return b, err
}

type collectResult struct {
	Mode       string  `json:"mode"`
	Consoles   int     `json:"consoles"`
	Rate       float64 `json:"rate"`
	Writes     summary `json:"write"`
	Late       summary `json:"late"`
	KafkaLag   summary `json:"kafka_lag"`
	FileLag    summary `json:"file_lag"`
	SchedLat   summary `json:"sched_latency"`
	GCPause    summary `json:"gc_pause"`
	GCCycles   uint64  `json:"gc_cycles"`
	CPU        float64 `json:"cpu_s"`
	MaxRSSMiB  float64 `json:"max_rss_mib"`
	KafkaLost  int64   `json:"kafka_lost"`
	KafkaBytes int64   `json:"kafka_bytes"`
}

// window snapshots process counters at the start of the measured window.
type window struct {
	ru      syscall.Rusage
	samples []metrics.Sample
}

var metricNames = []string{"/sched/latencies:seconds", "/sched/pauses/total/gc:seconds", "/gc/cycles/total:gc-cycles"}

func startWindow() *window {
	w := &window{samples: make([]metrics.Sample, len(metricNames))}
	for i, n := range metricNames {
		w.samples[i].Name = n
	}
	metrics.Read(w.samples)
	syscall.Getrusage(syscall.RUSAGE_SELF, &w.ru)
	return w
}

// end returns CPU seconds, max RSS, sched latency, GC pauses and GC
// cycles since start.
func (w *window) end() (cpu, rss float64, sched, gc summary, cycles uint64) {
	now := &window{samples: make([]metrics.Sample, len(metricNames))}
	for i, n := range metricNames {
		now.samples[i].Name = n
	}
	metrics.Read(now.samples)
	syscall.Getrusage(syscall.RUSAGE_SELF, &now.ru)
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	cpu = tv(now.ru.Utime) + tv(now.ru.Stime) - tv(w.ru.Utime) - tv(w.ru.Stime)
	rss = float64(now.ru.Maxrss) / 1024
	sched = runtimeHist(w.samples[0].Value.Float64Histogram(), now.samples[0].Value.Float64Histogram())
	gc = runtimeHist(w.samples[1].Value.Float64Histogram(), now.samples[1].Value.Float64Histogram())
	cycles = now.samples[2].Value.Uint64() - w.samples[2].Value.Uint64()
	return
}

func collect(args []string) error {
	fs := flag.NewFlagSet("collector", flag.ExitOnError)
	mode := fs.String("mode", "single", "single or split")
	n := fs.Int("consoles", 10000, "consoles")
	rate := fs.Float64("rate", 15, "writes per second per console; 0 for idle consoles")
	scrollback := fs.Int("scrollback", 64<<10, "ring size")
	brokerAddr := fs.String("broker", "127.0.0.1:19092", "Kafka broker")
	fileRoot := fs.String("files", "", "file sink root; empty disables")
	sshAddr := fs.String("ssh", "127.0.0.1:2222", "frontend listen address (single)")
	feedAddr := fs.String("feed", "", "feed listen address (split): unix:PATH or tls:HOST:PORT")
	keyDir := fs.String("keys", "", "key directory")
	burn := fs.Int("burn", 0, "grep-like burner goroutines (single)")
	warmup := fs.Duration("warmup", 15*time.Second, "time before measuring")
	dur := fs.Duration("duration", 45*time.Second, "measured time")
	out := fs.String("out", "", "result file")
	cpuprofile := fs.String("cpuprofile", "", "write a CPU profile of the measured window")
	traceFile := fs.String("trace", "", "write an execution trace of the first 5s of the measured window")
	shells := fs.Int("shells", 0, "consoles, from node00000, that run a mock shell instead of a writer")
	bmcDelay := fs.Duration("bmc-delay", 0, "mock shell: delay before each reply, as a BMC round trip")
	feedInterval := fs.Duration("feed-interval", 0, "feed poll interval (split); 0 is the default")
	fs.Parse(args)

	quiet := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	slog.SetDefault(quiet)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	b := &consoles{by: make(map[string]*console, *n)}
	for i := range *n {
		c := &console{name: nodeName(i), r: ring.New(*scrollback)}
		if i < *shells {
			c.sh = newShell(c.name, c.r, *bmcDelay)
		}
		b.names = append(b.names, c.name)
		b.by[c.name] = c
	}

	var kafkaLag, fileLag, writes, late hists
	ks, err := kafka.New(kafka.Config{Brokers: []string{*brokerAddr}, Topic: topic, Instance: "bench", Logger: quiet})
	if err != nil {
		return err
	}
	var fsink *file.Sink
	if *fileRoot != "" {
		if fsink, err = file.New(file.Config{Root: *fileRoot, Compress: "zstd", Timestamps: true, MaxSize: 64 << 20, Logger: quiet}); err != nil {
			return err
		}
	}
	path := func(vars map[string]any) (string, error) { return "", nil }
	for i, name := range b.names {
		r := b.by[name].r
		ks.Add(name, "ssh", &lagSource{Cursor: r.Cursor(0), h: &kafkaLag, i: i})
		if fsink != nil {
			name := name
			path = func(vars map[string]any) (string, error) {
				return name + "/" + vars["date"].(string) + ".log", nil
			}
			fsink.Add(name, path, &lagSource{Cursor: r.Cursor(0), h: &fileLag, i: i})
		}
	}
	sinksDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() { ks.Run(sinksDone, 5*time.Second) })
	if fsink != nil {
		wg.Go(func() { fsink.Run(sinksDone) })
	}

	switch *mode {
	case "single":
		srv, err := newFrontend(*keyDir, b)
		if err != nil {
			return err
		}
		wg.Go(func() {
			if err := serveSSH(ctx, srv, *sshAddr); err != nil {
				fmt.Fprintln(os.Stderr, "bench: frontend:", err)
			}
		})
		startBurners(ctx, *burn)
	case "split":
		ln, err := feedListen(*feedAddr, *keyDir)
		if err != nil {
			return err
		}
		fsrv := feed.NewServer(feed.ServerConfig{Backend: b, Interval: *feedInterval, Logger: quiet})
		wg.Go(func() { fsrv.Serve(ctx, ln) })
	default:
		return fmt.Errorf("mode %q", *mode)
	}

	interval := time.Duration(float64(time.Second) / max(*rate, 1e-9))
	start := time.Now()
	var writers sync.WaitGroup
	for i, name := range b.names {
		if i < *shells || *rate <= 0 {
			continue
		}
		r := b.by[name].r
		writers.Go(func() { writer(ctx, r, i, start, interval, &writes, &late) })
	}

	sleepCtx(ctx, *warmup)
	writes.reset()
	late.reset()
	kafkaLag.reset()
	fileLag.reset()
	ks0 := ks.Stats()
	w := startWindow()
	if *cpuprofile != "" {
		f, err := os.Create(*cpuprofile)
		if err != nil {
			return err
		}
		defer f.Close()
		pprof.StartCPUProfile(f)
	}
	if *traceFile != "" {
		f, err := os.Create(*traceFile)
		if err != nil {
			return err
		}
		defer f.Close()
		trace.Start(f)
		time.AfterFunc(min(5*time.Second, *dur), trace.Stop)
	}
	sleepCtx(ctx, *dur)
	pprof.StopCPUProfile()
	res := collectResult{Mode: *mode, Consoles: *n, Rate: *rate,
		Writes: writes.summary(), Late: late.summary(), KafkaLag: kafkaLag.summary(), FileLag: fileLag.summary()}
	res.CPU, res.MaxRSSMiB, res.SchedLat, res.GCPause, res.GCCycles = w.end()
	ks1 := ks.Stats()
	res.KafkaLost, res.KafkaBytes = ks1.Lost-ks0.Lost, ks1.Bytes-ks0.Bytes

	cancel()
	writers.Wait()
	close(sinksDone)
	wg.Wait()
	return writeJSON(*out, res)
}

// writer writes one 80-byte line every interval, starting at a random
// phase. Each line carries its write time for end-to-end latency.
func writer(ctx context.Context, r *ring.Ring, i int, start time.Time, interval time.Duration, writes, late *hists) {
	line := make([]byte, lineLen)
	next := start.Add(time.Duration(rand.Int64N(int64(interval))))
	var seq int64
	for {
		if d := time.Until(next); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		now := time.Now()
		late.add(i, now.Sub(next))
		formatLine(line, now, i, seq)
		r.Write(now, line)
		writes.add(i, time.Since(now))
		seq++
		next = next.Add(interval)
		if now.Sub(next) > interval {
			next = now // fell far behind; do not burst
		}
	}
}

// formatLine writes "ts=<unix ns> node<i> seq=<n> xxx...\n".
func formatLine(line []byte, t time.Time, i int, seq int64) {
	b := append(line[:0], "ts="...)
	b = strconv.AppendInt(b, t.UnixNano(), 10)
	b = append(b, " node"...)
	b = strconv.AppendInt(b, int64(i), 10)
	b = append(b, " seq="...)
	b = strconv.AppendInt(b, seq, 10)
	b = append(b, ' ')
	for len(b) < lineLen-1 {
		b = append(b, 'x')
	}
	line[lineLen-1] = '\n'
}

// startBurners runs n goroutines that build fresh text buffers and run a
// regex over them, as a history grep would: CPU and allocation heavy.
func startBurners(ctx context.Context, n int) {
	re := regexp.MustCompile(`(?i)(error|panic|fail\w*)\s+[0-9]{3}`)
	for range n {
		go func() {
			rng := rand.New(rand.NewPCG(rand.Uint64(), 0))
			for ctx.Err() == nil {
				buf := make([]byte, 1<<20)
				for i := range buf {
					buf[i] = "abcdefghijklmnopqrstuvwxyz error 123 \n"[rng.IntN(38)]
				}
				_ = re.FindAllIndex(buf, -1)
				runtime.Gosched()
			}
		}()
	}
}

func writeJSON(path string, v any) error {
	var w io.Writer = os.Stdout
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
