package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/client"
	"github.com/bensallen/conforward/pkg/wire"
)

type loadResult struct {
	Scenario string  `json:"scenario"`
	Latency  summary `json:"latency"`
	Lines    uint64  `json:"lines"`
	Logins   uint64  `json:"logins"`
	Failed   uint64  `json:"failed"`
	LoginLat summary `json:"login_latency"`
	Lost     int64   `json:"lost"`
}

// lineLatency finds "ts=<unix ns> " markers in p and records now - ts.
// partial carries an incomplete marker between calls.
type lineLatency struct {
	h       *hist
	lines   *atomic.Uint64
	partial []byte
}

func (l *lineLatency) feed(p []byte, now time.Time) {
	if len(l.partial) > 0 {
		p = append(l.partial, p...)
		l.partial = l.partial[:0]
	}
	for {
		i := bytes.Index(p, []byte("ts="))
		if i < 0 {
			return
		}
		p = p[i+3:]
		j := bytes.IndexByte(p, ' ')
		if j < 0 {
			l.partial = append(append(l.partial, "ts="...), p...)
			return
		}
		ns, err := strconv.ParseInt(string(p[:j]), 10, 64)
		if err == nil {
			l.h.add(now.Sub(time.Unix(0, ns)))
			l.lines.Add(1)
		}
		p = p[j:]
	}
}

func load(args []string) error {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	addr := fs.String("ssh", "127.0.0.1:2222", "frontend address")
	keyDir := fs.String("keys", "", "key directory")
	scenario := fs.String("scenario", "idle", "idle, attach, tail, or login")
	n := fs.Int("n", 50, "attach: viewers; tail: tail -f channels; login: logins per second")
	span := fs.Int("span", 10000, "tail: consoles per tail")
	consoles := fs.Int("consoles", 10000, "consoles on the collector")
	warmup := fs.Duration("warmup", 15*time.Second, "time before measuring")
	dur := fs.Duration("duration", 45*time.Second, "measured time")
	out := fs.String("out", "", "result file")
	profile := fs.String("profile", "", "write PREFIX.cpu and PREFIX.trace for the measured window")
	fs.Parse(args)

	kb, err := os.ReadFile(filepath.Join(*keyDir, "user_key"))
	if err != nil {
		return err
	}
	key, err := ssh.ParsePrivateKey(kb)
	if err != nil {
		return err
	}
	me, err := user.Current()
	if err != nil {
		return err
	}
	cfg := client.Config{User: me.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}

	ctx, cancel := context.WithTimeout(context.Background(), *warmup+*dur+10*time.Second)
	defer cancel()
	res := loadResult{Scenario: *scenario}
	var lat, loginLat hist
	var lines, logins, failed atomic.Uint64
	var lost atomic.Int64
	var wg sync.WaitGroup

	switch *scenario {
	case "idle":
	case "attach":
		for i := range *n {
			wg.Go(func() {
				// Spread viewers over the consoles.
				node := nodeName(i * (*consoles / *n))
				cl, err := client.Dial(ctx, *addr, cfg)
				if err != nil {
					failed.Add(1)
					fmt.Fprintln(os.Stderr, "bench: dial:", err)
					return
				}
				defer cl.Close()
				s, err := cl.Attach(ctx, node, client.AttachOptions{Mode: wire.ModeRO, Events: func(e wire.Event) {
					if e.Type == wire.EventLost {
						lost.Add(e.Lost)
					}
				}})
				if err != nil {
					failed.Add(1)
					fmt.Fprintln(os.Stderr, "bench: attach:", err)
					return
				}
				context.AfterFunc(ctx, func() { s.Close() })
				ll := &lineLatency{h: &lat, lines: &lines}
				buf := make([]byte, 32<<10)
				for {
					k, err := s.Read(buf)
					ll.feed(buf[:k], time.Now())
					if err != nil {
						if err != io.EOF && ctx.Err() == nil {
							failed.Add(1)
						}
						return
					}
				}
			})
		}
	case "tail":
		cl, err := client.Dial(ctx, *addr, cfg)
		if err != nil {
			return err
		}
		defer cl.Close()
		set := fmt.Sprintf("node[%05d-%05d]", 0, min(*span, *consoles)-1)
		for range *n {
			wg.Go(func() {
				lls := map[string]*lineLatency{}
				err := cl.Tail(ctx, set, client.TailOptions{Bytes: 1, Follow: true, Events: func(e wire.Event) {
					if e.Type == wire.EventLost {
						lost.Add(e.Lost)
					}
				}}, func(r wire.Record) error {
					ll := lls[r.Node]
					if ll == nil {
						ll = &lineLatency{h: &lat, lines: &lines}
						lls[r.Node] = ll
					}
					ll.feed(r.Data, time.Now())
					return nil
				})
				if err != nil && ctx.Err() == nil {
					failed.Add(1)
					fmt.Fprintln(os.Stderr, "bench: tail:", err)
				}
			})
		}
	case "login":
		wg.Go(func() {
			t := time.NewTicker(time.Second / time.Duration(*n))
			defer t.Stop()
			var inner sync.WaitGroup
			defer inner.Wait()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				inner.Go(func() {
					start := time.Now()
					cl, err := client.Dial(ctx, *addr, cfg)
					if err == nil {
						_, err = cl.Status(ctx)
						cl.Close()
					}
					if err != nil {
						if ctx.Err() == nil {
							failed.Add(1)
						}
						return
					}
					loginLat.add(time.Since(start))
					logins.Add(1)
				})
			}
		})
	default:
		return fmt.Errorf("scenario %q", *scenario)
	}

	sleepCtx(ctx, *warmup)
	lat.reset()
	loginLat.reset()
	lines.Store(0)
	logins.Store(0)
	lost.Store(0)
	stopProfile, err := startProfile(*profile)
	if err != nil {
		return err
	}
	sleepCtx(ctx, *dur)
	stopProfile()
	res.Latency, res.LoginLat = lat.summary(), loginLat.summary()
	res.Lines, res.Logins, res.Failed, res.Lost = lines.Load(), logins.Load(), failed.Load(), lost.Load()
	cancel()
	wg.Wait()
	return writeJSON(*out, res)
}
