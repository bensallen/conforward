package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/collector/wscon"
	mockconsole "github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/fleet"
)

// protoBMC runs only the mock endpoints, so protocol client CPU and memory
// do not include the BMC side. All nodes use one host key or certificate.
func protoBMC(args []string) error {
	fs := flag.NewFlagSet("protobmc", flag.ExitOnError)
	protocol := fs.String("protocol", "ssh", "ssh or websocket")
	n := fs.Int("nodes", 10000, "mock nodes")
	base := fs.String("base-ip", "127.90.0.1", "first loopback address")
	port := fs.Int("port", 0, "listen port: 2200 or 8443")
	rate := fs.Float64("rate", 1, "console lines per second per node")
	ready := fs.String("ready", "", "create this file after all listeners start")
	fs.Parse(args)
	if *port == 0 {
		if *protocol == "websocket" {
			*port = 8443
		} else {
			*port = 2200
		}
	}
	ip, err := netip.ParseAddr(*base)
	if err != nil {
		return err
	}
	var p fleet.Protocol
	switch *protocol {
	case "ssh":
		p = fleet.SSH
	case "websocket":
		p = fleet.Websocket
	default:
		return fmt.Errorf("protocol %q", *protocol)
	}
	cfg := fleet.Config{
		Nodes:     fmt.Sprintf("node[00000-%05d]", *n-1),
		Protocols: []fleet.Protocol{p},
		BaseIP:    ip,
		Echo:      true,
		Generator: &mockconsole.Generator{
			Interval: time.Duration(float64(time.Second) / *rate),
			Payload:  "kernel: protocol benchmark line of moderate length",
		},
	}
	if p == fleet.SSH {
		cfg.SSHPort = *port
	} else {
		cfg.WSPort = *port
	}
	f, err := fleet.Start(cfg)
	if err != nil {
		return err
	}
	defer f.Close()
	if *ready != "" {
		if err := os.WriteFile(*ready, nil, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "protobmc: %d %s nodes ready\n", *n, *protocol)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

// newProtoDialer returns a production collector dialer for one address.
func newProtoDialer(protocol, addr string, settle time.Duration) (collector.Dialer, error) {
	password := func() ([]byte, error) { return []byte("ADMIN"), nil }
	switch protocol {
	case "ssh":
		return sshcon.New(sshcon.Config{
			Addr: addr, User: "ADMIN", Password: password,
			HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
			KeepaliveInterval: -1,
		})
	case "websocket":
		return wscon.New(wscon.Config{
			URL: "wss://" + addr + "/console0", User: "ADMIN", Password: password,
			InsecureSkipVerify: true, PingInterval: -1, Settle: settle,
		})
	default:
		return nil, fmt.Errorf("protocol %q", protocol)
	}
}

// protoConnect dials each console once, up to concurrency at a time. Close
// each returned session after measuring a handshake. Otherwise its caller
// starts Run. A storm calls this once per round with the same dialers, which
// lets the websocket TLS session cache resume connections.
func protoConnect(parent context.Context, dialers []collector.Dialer, concurrency int, keep bool, hs *hists) ([]collector.Conn, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	conns := make([]collector.Conn, len(dialers))
	sem := make(chan struct{}, max(concurrency, 1))
	if hs == nil {
		hs = &hists{}
	}
	var once sync.Once
	var first error
	fail := func(err error) {
		once.Do(func() { first = err; cancel() })
	}
	var wg sync.WaitGroup
loop:
	for i, d := range dialers {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Go(func() {
			defer func() { <-sem }()
			start := time.Now()
			c, err := d.Dial(ctx)
			hs.add(i%len(hs), time.Since(start))
			if err != nil {
				fail(fmt.Errorf("dial %d: %w", i, err))
				return
			}
			if keep {
				conns[i] = c
			} else {
				_ = c.Close()
			}
		})
	}
	wg.Wait()
	if first != nil || ctx.Err() != nil {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
		if first != nil {
			return nil, first
		}
		return nil, ctx.Err()
	}
	return conns, nil
}

type byteCounter struct{ n atomic.Uint64 }

func (w *byteCounter) Write(p []byte) (int, error) {
	w.n.Add(uint64(len(p)))
	return len(p), nil
}

type protocolResult struct {
	Scenario       string  `json:"scenario"`
	Protocol       string  `json:"protocol"`
	Nodes          int     `json:"nodes"`
	Rounds         int     `json:"rounds,omitempty"`
	Rate           float64 `json:"rate"`
	Concurrency    int     `json:"concurrency"`
	GOMAXPROCS     int     `json:"gomaxprocs"`
	Seconds        float64 `json:"seconds"`
	Connections    int     `json:"connections"`
	Dial           summary `json:"dial"`
	CPU            float64 `json:"cpu_s"`
	MaxRSSMiB      float64 `json:"max_rss_mib"`
	HeapInuseMiB   float64 `json:"heap_inuse_mib"`
	Goroutines     int     `json:"goroutines"`
	Bytes          uint64  `json:"bytes,omitempty"`
	BytesPerSecond float64 `json:"bytes_per_second,omitempty"`
}

func protoClient(args []string) error {
	fs := flag.NewFlagSet("protoclient", flag.ExitOnError)
	scenario := fs.String("scenario", "steady", "steady or storm")
	protocol := fs.String("protocol", "ssh", "ssh or websocket")
	n := fs.Int("nodes", 10000, "nodes")
	base := fs.String("base-ip", "127.90.0.1", "first loopback address")
	port := fs.Int("port", 0, "listen port: 2200 or 8443")
	rate := fs.Float64("rate", 1, "console lines per second per node")
	concurrency := fs.Int("concurrency", 256, "concurrent dials")
	rounds := fs.Int("rounds", 10, "dials per node in a storm")
	warmup := fs.Duration("warmup", 5*time.Second, "steady-state warmup")
	duration := fs.Duration("duration", 30*time.Second, "steady-state measurement")
	settle := fs.Duration("settle", -1, "websocket post-upgrade settle wait")
	profile := fs.String("profile", "", "write PREFIX.cpu, PREFIX.trace, and PREFIX.heap")
	out := fs.String("out", "", "result file")
	fs.Parse(args)
	if *port == 0 {
		if *protocol == "websocket" {
			*port = 8443
		} else {
			*port = 2200
		}
	}
	ip, err := netip.ParseAddr(*base)
	if err != nil {
		return err
	}
	dialers := make([]collector.Dialer, *n)
	for i := range dialers {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(*port))
		if dialers[i], err = newProtoDialer(*protocol, addr, *settle); err != nil {
			return err
		}
		ip = ip.Next()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res := protocolResult{Scenario: *scenario, Protocol: *protocol, Nodes: *n, Rounds: *rounds,
		Rate: *rate, Concurrency: *concurrency, GOMAXPROCS: runtime.GOMAXPROCS(0)}
	switch *scenario {
	case "storm":
		start := time.Now()
		w := startWindow()
		stopProfile, err := startProfile(*profile)
		if err != nil {
			return err
		}
		defer stopProfile()
		var hs hists
		for range *rounds {
			if _, err = protoConnect(ctx, dialers, *concurrency, false, &hs); err != nil {
				return err
			}
		}
		res.Dial = hs.summary()
		res.Seconds = time.Since(start).Seconds()
		res.CPU, res.MaxRSSMiB, _, _, _ = w.end()
		res.Connections = *n * *rounds
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		res.HeapInuseMiB = float64(ms.HeapInuse) / (1 << 20)
		res.Goroutines = runtime.NumGoroutine()
	case "steady":
		res.Rounds = 0
		res.Connections = *n
		start := time.Now()
		var hs hists
		conns, err := protoConnect(ctx, dialers, *concurrency, true, &hs)
		res.Dial = hs.summary()
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "protoclient: %d %s sessions in %.3fs\n", *n, *protocol, time.Since(start).Seconds())
		counter := &byteCounter{}
		runCtx, cancel := context.WithCancel(ctx)
		runErr := make(chan error, len(conns))
		var runners sync.WaitGroup
		for i, c := range conns {
			runners.Go(func() {
				if err := c.Run(runCtx, counter); runCtx.Err() == nil {
					runErr <- fmt.Errorf("run %d: %w", i, err)
				}
			})
		}
		sleepCtx(ctx, *warmup)
		counter.n.Store(0)
		w := startWindow()
		stopProfile, err := startProfile(*profile)
		if err != nil {
			cancel()
			runners.Wait()
			return err
		}
		defer stopProfile()
		begin := time.Now()
		sleepCtx(ctx, *duration)
		res.Seconds = time.Since(begin).Seconds()
		res.CPU, res.MaxRSSMiB, _, _, _ = w.end()
		res.Bytes = counter.n.Load()
		res.BytesPerSecond = float64(res.Bytes) / res.Seconds
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		res.HeapInuseMiB = float64(ms.HeapInuse) / (1 << 20)
		res.Goroutines = runtime.NumGoroutine()
		cancel()
		runners.Wait()
		select {
		case err := <-runErr:
			return err
		default:
		}
	default:
		return fmt.Errorf("scenario %q", *scenario)
	}
	return writeJSON(*out, res)
}
