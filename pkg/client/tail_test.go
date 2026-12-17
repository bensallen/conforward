package client

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	hist "github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/wire"
)

// sink gathers tail records and events.
type sink struct {
	mu   sync.Mutex
	data map[string]string
	ev   []wire.Event
}

func newCollector() *sink { return &sink{data: map[string]string{}} }

func (c *sink) record(r wire.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data[r.Node] += string(r.Data)
	return nil
}

func (c *sink) event(e wire.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ev = append(c.ev, e)
}

func (c *sink) get(node string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data[node]
}

func (c *sink) types() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, e := range c.ev {
		out = append(out, e.Type+":"+e.Nodes+e.Node)
	}
	slices.Sort(out)
	return out
}

func TestTail(t *testing.T) {
	c := newCluster(t, 3)
	for _, n := range []string{"node0001", "node0101", "node0102", "node0201"} {
		c.write(n, "one "+n+"\ntwo "+n+"\n")
	}
	c.console("node0001").r.Event(time.Now(), ring.Event{Type: "connected"})
	tests := []struct {
		name   string
		user   string
		nodes  string
		opt    TailOptions
		want   map[string]string
		events []string
		err    string
	}{
		{"local", "alice", "node0001", TailOptions{Lines: 1}, map[string]string{"node0001": "two node0001\n"},
			[]string{"connected:node0001"}, ""},
		{"fan out", "alice", "node[0001,0101-0102,0201]", TailOptions{Lines: 1}, map[string]string{
			"node0001": "two node0001\n", "node0101": "two node0101\n", "node0102": "two node0102\n", "node0201": "two node0201\n",
		}, []string{"connected:node0001"}, ""},
		{"remote only", "alice", "node0101", TailOptions{Bytes: 5}, map[string]string{"node0101": "0101\n"}, nil, ""},
		{"not collected", "alice", "node[0001,0999]", TailOptions{Lines: 1}, map[string]string{"node0001": "two node0001\n"},
			[]string{"connected:node0001", "notice:node0999"}, ""},
		{"denied", "eve", "node0001", TailOptions{}, map[string]string{}, []string{"denied:node0001"}, "exit status 4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			col := newCollector()
			tt.opt.Events = col.event
			err := c.dial(tt.user, 0).Tail(ctxT(t), tt.nodes, tt.opt, col.record)
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Fatalf("err = %v, want %q", err, tt.err)
			}
			for n, want := range tt.want {
				if got := col.get(n); got != want {
					t.Errorf("%s: %q, want %q", n, got, want)
				}
			}
			if len(col.data) != len(tt.want) {
				t.Errorf("data for %d nodes, want %d", len(col.data), len(tt.want))
			}
			if got := col.types(); !slices.Equal(got, tt.events) {
				t.Errorf("events = %v, want %v", got, tt.events)
			}
		})
	}
}

func TestTailFollow(t *testing.T) {
	c := newCluster(t, 2)
	col := newCollector()
	ctx, cancel := context.WithCancel(ctxT(t))
	done := make(chan error, 1)
	go func() {
		done <- c.dial("alice", 0).Tail(ctx, "node[0001,0101]", TailOptions{Follow: true, Events: col.event}, col.record)
	}()
	waitFor(t, "follow", func() bool {
		c.write("node0001", "a")
		c.write("node0101", "b")
		return strings.Contains(col.get("node0001"), "a") && strings.Contains(col.get("node0101"), "b")
	})
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestTailCallbackError(t *testing.T) {
	c := newCluster(t, 2)
	c.write("node0101", "x\n")
	stop := errors.New("stop")
	err := c.dial("alice", 0).Tail(ctxT(t), "node[0001,0101]", TailOptions{Follow: true}, func(r wire.Record) error {
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("err = %v", err)
	}
}

func TestTailOwnerDown(t *testing.T) {
	c := newCluster(t, 1, func(_ int, b *backend) {
		b.owners["node0101"] = "127.0.0.1:1"
	})
	c.write("node0001", "x\n")
	col := newCollector()
	err := c.dial("alice", 0).Tail(ctxT(t), "node[0001,0101]", TailOptions{}, col.record)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Fatalf("err = %v", err)
	}
	if col.get("node0001") != "x\n" {
		t.Fatalf("local data = %q", col.get("node0001"))
	}
}

func TestTailUsage(t *testing.T) {
	c := newCluster(t, 1)
	var re *RejectError
	err := c.dial("alice", 0).Tail(ctxT(t), "", TailOptions{}, newCollector().record)
	if !errors.As(err, &re) {
		t.Fatalf("err = %v", err)
	}
}

func TestSplit(t *testing.T) {
	var nodes []string
	for i := range 2000 {
		nodes = append(nodes, "n"+itoa(i*7)+"x")
	}
	big := strings.Join(nodes, ",")
	tests := []struct {
		name string
		set  string
		n    int
		err  bool
	}{
		{"small", "node[1-10]", 1, false},
		{"big", big, 0, false},
		{"bad", big + ",[", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := split(tt.set)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v", err)
			}
			if tt.n > 0 && len(got) != tt.n || tt.n == 0 && !tt.err && len(got) < 2 {
				t.Fatalf("split = %d sets", len(got))
			}
		})
	}
}

// history serves each node's text as one record an hour ago.
type history struct{}

func (history) Scan(ctx context.Context, q hist.Query, fn func(hist.Record) error) (hist.Stats, error) {
	for _, n := range q.Nodes {
		if err := fn(hist.Record{Node: n, Epoch: 1, Time: time.Now().Add(-time.Hour), Data: []byte("boot " + n + "\npanic " + n + "\n")}); err != nil {
			return hist.Stats{}, err
		}
	}
	return hist.Stats{}, nil
}

func (history) Last(context.Context, []hist.Want, int64) (map[string][]hist.Record, hist.Stats, error) {
	return nil, hist.Stats{}, nil
}

func TestGrep(t *testing.T) {
	c := newCluster(t, 2, func(i int, b *backend) {
		if i == 0 {
			b.history = history{}
		}
	})
	col := newCollector()
	var offs []int64
	err := c.dial("alice", 0).Grep(ctxT(t), "panic", "node[0001,0101]", GrepOptions{Since: time.Now().Add(-2 * time.Hour), Events: col.event},
		func(r wire.Record) error {
			offs = append(offs, r.Offset)
			return col.record(r)
		})
	// Instance 1 has no history: its part fails, instance 0's part
	// succeeds.
	if err == nil || !strings.Contains(err.Error(), "history is not enabled") {
		t.Fatalf("err = %v", err)
	}
	if got := col.get("node0001"); got != "panic node0001\n" || len(col.data) != 1 || offs[0] != int64(len("boot node0001\n")) {
		t.Errorf("records %v offsets %v", col.data, offs)
	}
	stop := errors.New("stop")
	if err := c.dial("alice", 0).Grep(ctxT(t), "panic", "node0001", GrepOptions{}, func(wire.Record) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("callback error: %v", err)
	}
}
