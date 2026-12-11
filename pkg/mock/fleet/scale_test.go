package fleet

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/console"
)

// TestScaleSSH attaches one SSH client per mock node and measures delivered
// throughput. Size it with CONFORWARD_SCALE_NODES (default 0 = skipped).
func TestScaleSSH(t *testing.T) {
	nodes, _ := strconv.Atoi(os.Getenv("CONFORWARD_SCALE_NODES"))
	if nodes == 0 {
		t.Skip("set CONFORWARD_SCALE_NODES to run")
	}
	start := time.Now()
	f, err := Start(Config{
		Nodes:     fmt.Sprintf("s[1-%d]", nodes),
		Protocols: []Protocol{SSH},
		BaseIP:    netip.MustParseAddr("127.16.0.1"),
		SSHPort:   2200,
		Generator: &console.Generator{Interval: time.Second, Payload: "kernel: scale test line of moderate length"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Logf("started %d mock BMCs in %s", nodes, time.Since(start))

	var bytesIn atomic.Int64
	cfg := &ssh.ClientConfig{User: "ADMIN", Auth: []ssh.AuthMethod{ssh.Password("ADMIN")},
		HostKeyCallback: ssh.FixedHostKey(f.HostKey), Timeout: 30 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sem := make(chan struct{}, 256)
	var wg sync.WaitGroup
	start = time.Now()
	for _, n := range f.Nodes {
		sem <- struct{}{}
		wg.Go(func() {
			c, err := ssh.Dial("tcp", n.SSHAddr, cfg)
			<-sem
			if err != nil {
				t.Error(err)
				return
			}
			s, _ := c.NewSession()
			out, _ := s.StdoutPipe()
			_ = s.Shell()
			go func() { <-ctx.Done(); _ = c.Close() }()
			buf := make([]byte, 4096)
			for {
				k, err := out.Read(buf)
				bytesIn.Add(int64(k))
				if err == io.EOF || err != nil {
					return
				}
			}
		})
	}
	if err := f.WaitAttached(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	t.Logf("attached %d SSH sessions in %s", nodes, time.Since(start))
	bytesIn.Store(0)
	time.Sleep(5 * time.Second)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("throughput %.1f KiB/s, goroutines %d, heap %d MiB",
		float64(bytesIn.Load())/5/1024, runtime.NumGoroutine(), ms.HeapInuse>>20)
	cancel()
	wg.Wait()
}
