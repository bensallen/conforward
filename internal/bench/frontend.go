package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bensallen/conforward/pkg/feed"
	"github.com/bensallen/conforward/pkg/frontend"
)

// mirrors is the frontend's backend in split mode.
type mirrors struct{ c *feed.Client }

func (m mirrors) Expand(expr string) ([]string, error) { return expand(expr) }
func (m mirrors) Names() []string                      { return m.c.Names() }
func (m mirrors) Rekey(n string) error                 { return m.c.Rekey(n) }
func (m mirrors) Info() frontend.Info                  { return frontend.Info{Instance: "bench"} }
func (m mirrors) Locate(n string) frontend.Location {
	if c := m.c.Console(n); c != nil {
		return frontend.Location{Console: c}
	}
	return frontend.Location{}
}

func front(args []string) error {
	fs := flag.NewFlagSet("frontend", flag.ExitOnError)
	sshAddr := fs.String("ssh", "127.0.0.1:2222", "listen address")
	feedAddr := fs.String("feed", "", "collector feed address: unix:PATH or tls:HOST:PORT")
	keyDir := fs.String("keys", "", "key directory")
	scrollback := fs.Int("scrollback", 64<<10, "mirror ring size")
	burn := fs.Int("burn", 0, "grep-like burner goroutines")
	hold := fs.String("hold", "", "nodeset to keep subscribed, as if users watched it")
	warmup := fs.Duration("warmup", 15*time.Second, "time before measuring")
	dur := fs.Duration("duration", 45*time.Second, "measured time")
	out := fs.String("out", "", "result file")
	profile := fs.String("profile", "", "write PREFIX.cpu and PREFIX.trace for the measured window")
	fs.Parse(args)
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dial, err := feedDialer(*feedAddr, *keyDir)
	if err != nil {
		return err
	}
	fc := feed.NewClient(feed.ClientConfig{Dial: dial, Scrollback: *scrollback})
	go fc.Run(ctx)
	select {
	case <-fc.Ready():
	case <-time.After(30 * time.Second):
		return fmt.Errorf("collector feed not ready")
	}
	if *hold != "" {
		nodes, err := expand(*hold)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			if m := fc.Console(n); m != nil {
				go m.Ring()
			}
		}
	}
	srv, err := newFrontend(*keyDir, mirrors{fc})
	if err != nil {
		return err
	}
	startBurners(ctx, *burn)
	go func() {
		sleepCtx(ctx, *warmup)
		w := startWindow()
		stopProfile, err := startProfile(*profile)
		if err != nil {
			slog.Error("bench: profile", "err", err)
			stopProfile = func() {}
		}
		sleepCtx(ctx, *dur)
		stopProfile()
		if ctx.Err() != nil {
			return
		}
		var r frontResult
		r.CPU, r.MaxRSSMiB, r.SchedLat, r.GCPause, r.GCCycles = w.end()
		writeJSON(*out, r)
	}()
	return serveSSH(ctx, srv, *sshAddr)
}

type frontResult struct {
	CPU       float64 `json:"cpu_s"`
	MaxRSSMiB float64 `json:"max_rss_mib"`
	SchedLat  summary `json:"sched_latency"`
	GCPause   summary `json:"gc_pause"`
	GCCycles  uint64  `json:"gc_cycles"`
}
