package main

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/collector"
	mockconsole "github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/fleet"
)

func TestProtocolBenchmark(t *testing.T) {
	for _, protocol := range []string{"ssh", "websocket"} {
		t.Run(protocol, func(t *testing.T) {
			p := fleet.SSH
			if protocol == "websocket" {
				p = fleet.Websocket
			}
			f, err := fleet.Start(fleet.Config{
				Nodes: "node[00000-00001]", Protocols: []fleet.Protocol{p},
				BaseIP:    netip.MustParseAddr("127.98.0.1"),
				Generator: &mockconsole.Generator{Interval: 5 * time.Millisecond, Payload: "benchmark"},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()

			dialers := make([]collector.Dialer, len(f.Nodes))
			for i, n := range f.Nodes {
				addr := n.SSHAddr
				if p == fleet.Websocket {
					addr = n.WSAddr
				}
				if dialers[i], err = newProtoDialer(protocol, addr, -1); err != nil {
					t.Fatal(err)
				}
			}
			var hs hists
			conns, err := protoConnect(context.Background(), dialers, 2, true, &hs)
			if err != nil {
				t.Fatal(err)
			}
			if hs.summary().N != uint64(len(conns)) {
				t.Fatalf("dial count %d, want %d", hs.summary().N, len(conns))
			}

			counter := &byteCounter{}
			ctx, cancel := context.WithCancel(context.Background())
			runErr := make(chan error, len(conns))
			var runners sync.WaitGroup
			for _, c := range conns {
				runners.Go(func() {
					if err := c.Run(ctx, counter); ctx.Err() == nil {
						runErr <- err
					}
				})
			}
			deadline := time.Now().Add(5 * time.Second)
			for counter.n.Load() == 0 && time.Now().Before(deadline) {
				select {
				case err := <-runErr:
					t.Fatal(err)
				default:
					time.Sleep(time.Millisecond)
				}
			}
			cancel()
			runners.Wait()
			if counter.n.Load() == 0 {
				t.Fatal("no console output")
			}
			if _, err := protoConnect(context.Background(), dialers, 2, false, &hs); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := newProtoDialer("unknown", "bmc1:22", 0); err == nil {
		t.Error("unknown protocol: expected error")
	}
}
