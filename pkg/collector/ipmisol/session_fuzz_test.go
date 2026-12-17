package ipmisol

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/ipmibmc"
)

// relay forwards datagrams between one client and the BMC. inject runs
// once with a function that sends a datagram to the client as if from
// the BMC. When drop is set, BMC replies are not forwarded.
type relay struct {
	pc   *net.UDPConn
	bmc  *net.UDPAddr
	drop bool

	mu     sync.Mutex
	client *net.UDPAddr
	seen   chan struct{}
	once   sync.Once
}

func newRelay(t *testing.T, bmc *net.UDPAddr, drop bool) *relay {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	r := &relay{pc: pc, bmc: bmc, drop: drop, seen: make(chan struct{})}
	go r.run()
	return r
}

func (r *relay) run() {
	buf := make([]byte, 65536)
	for {
		n, from, err := r.pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if from.Port == r.bmc.Port && from.IP.Equal(r.bmc.IP) {
			if !r.drop {
				r.toClient(buf[:n])
			}
			continue
		}
		r.mu.Lock()
		r.client = from
		r.mu.Unlock()
		r.once.Do(func() { close(r.seen) })
		_, _ = r.pc.WriteToUDP(buf[:n], r.bmc)
	}
}

func (r *relay) toClient(p []byte) {
	r.mu.Lock()
	c := r.client
	r.mu.Unlock()
	if c != nil {
		_, _ = r.pc.WriteToUDP(p, c)
	}
}

// datagrams splits b into datagrams at each 0xff 0x00 pair.
func datagrams(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i+1 < len(b); i++ {
		if b[i] == 0xff && b[i+1] == 0 {
			out = append(out, b[start:i])
			start = i + 2
			i++
		}
	}
	return append(out, b[start:])
}

// FuzzSessionDatagrams sends arbitrary datagrams to a SOL client from
// the BMC's address. With login set the datagrams replace the BMC's
// replies to session setup. Otherwise they arrive during an active SOL
// session, as from an attacker who spoofs the BMC. The client must not
// panic or hang, and must not write injected bytes to the console log.
func FuzzSessionDatagrams(f *testing.F) {
	f.Add(true, []byte{0x06, 0x00, 0xff, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x81, 0x1c, 0x63, 0x20, 0x04, 0x38, 0x00})
	f.Add(false, []byte{0x06, 0x00, 0xff, 0x07, 0x06, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0, 1, 0, 0, 0, 'E', 'V', 'I', 'L'})
	f.Add(false, []byte{0x06, 0x00, 0xff, 0x07, 0x06, 0x41, 0, 0, 0, 0, 1, 0, 0, 0, 0x10, 0, 1, 0, 0, 0, 'E', 'V', 'I', 'L', 0xff, 0, 0x06, 0x00, 0xff, 0x06})
	f.Add(true, []byte{})
	con := console.New()
	s, err := ipmibmc.New("127.0.0.1:0", ipmibmc.Config{Console: con})
	if err != nil {
		f.Fatal(err)
	}
	s.Start()
	f.Cleanup(func() { _ = s.Close() })
	f.Fuzz(func(t *testing.T, login bool, in []byte) {
		r := newRelay(t, s.Addr(), login)
		d, err := New(Config{Host: "127.0.0.1", Port: r.pc.LocalAddr().(*net.UDPAddr).Port, User: "ADMIN", Password: pw("ADMIN"),
			CipherSuite: 17, Timeout: 500 * time.Millisecond, PacketTimeout: 100 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if login {
			go func() {
				select {
				case <-r.seen:
				case <-ctx.Done():
					return
				}
				for _, p := range datagrams(in) {
					r.toClient(p)
				}
			}()
		}
		c, err := d.Dial(ctx)
		if err != nil {
			return
		}
		out := &syncBuf{}
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx, out) }()
		if !login {
			for _, p := range datagrams(in) {
				r.toClient(p)
			}
		}
		time.Sleep(20 * time.Millisecond)
		_ = c.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Run did not return")
		}
		if got := out.String(); len(got) > 0 && !login {
			t.Fatalf("injected bytes reached the log: %q", got)
		}
	})
}
