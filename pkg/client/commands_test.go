package client

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/wire"
)

func names[T any](v []T, key func(T) string) []string {
	var out []string
	for _, x := range v {
		out = append(out, key(x))
	}
	return out
}

func TestNodes(t *testing.T) {
	c := newCluster(t, 3)
	ctx := ctxT(t)
	tests := []struct {
		name   string
		user   string
		inst   int
		nodes  string
		want   []string
		owners map[string]string // node -> instance address, for remote states
	}{
		{"local only", "alice", 0, "node[0001-0002]", []string{"node0001", "node0002"}, nil},
		{"dialed instance", "alice", 1, "", []string{"node0101", "node0102", "node0103"}, nil},
		{"fan out", "alice", 0, "node[0001,0101,0201-0202]", []string{"node0001", "node0101", "node0201", "node0202"}, nil},
		{"not collected", "alice", 2, "node[0003,0999]", []string{"node0003", "node0999"}, nil},
		{"denied user", "eve", 0, "node[0001,0101]", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := c.dial(tt.user, tt.inst).Nodes(ctx, tt.nodes)
			if err != nil {
				t.Fatal(err)
			}
			if n := names(got, func(s wire.NodeStatus) string { return s.Name }); !slices.Equal(n, tt.want) {
				t.Fatalf("nodes = %v, want %v", n, tt.want)
			}
			for _, s := range got {
				want := "up"
				if s.Name == "node0999" {
					want = wire.StateNotCollected
				}
				if s.State != want {
					t.Errorf("%s: state %q, want %q", s.Name, s.State, want)
				}
			}
		})
	}
}

func TestNodesOwnerDown(t *testing.T) {
	c := newCluster(t, 2, func(i int, b *backend) {
		if i == 0 {
			b.owners["node0201"] = "127.0.0.1:1"
		}
	})
	got, err := c.dial("alice", 0).Nodes(ctxT(t), "node[0001,0101,0201]")
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Fatalf("err = %v", err)
	}
	want := []string{"node0001", "node0101", "node0201"}
	if n := names(got, func(s wire.NodeStatus) string { return s.Name }); !slices.Equal(n, want) {
		t.Fatalf("nodes = %v, want %v", n, want)
	}
	if got[2].State != wire.StateRemote || got[2].Owner != "127.0.0.1:1" {
		t.Fatalf("node0201 = %+v", got[2])
	}
}

// TestNodesOneHop checks that an owner that names yet another owner is
// not followed.
func TestNodesOneHop(t *testing.T) {
	c := newCluster(t, 3, func(i int, b *backend) {
		if i == 1 {
			delete(b.consoles, "node0101")
		}
	})
	c.insts[1].owners["node0101"] = c.addrs[2]
	got, err := c.dial("alice", 0).Nodes(ctxT(t), "node0101")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].State != wire.StateRemote || got[0].Owner != c.addrs[2] {
		t.Fatalf("got %+v", got)
	}
}

func TestStatus(t *testing.T) {
	c := newCluster(t, 2)
	st, err := c.dial("alice", 1).Status(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if st.Instance != c.addrs[1] || st.Consoles != 3 || st.States["up"] != 3 {
		t.Fatalf("status = %+v", st)
	}
}

func TestAdmin(t *testing.T) {
	c := newCluster(t, 2)
	ctx := ctxT(t)
	root := c.dial("root", 0)

	res, err := root.Reconnect(ctx, "node[0001,0101-0102]")
	if err != nil {
		t.Fatal(err)
	}
	if n := names(res, func(r wire.Result) string { return r.Node + "@" + r.Owner }); !slices.Equal(n, []string{"node0001@", "node0101@", "node0102@"}) {
		t.Fatalf("reconnect = %v", n)
	}
	for _, n := range []string{"node0001", "node0101", "node0102"} {
		if c.console(n).reconnects != 1 {
			t.Errorf("%s: reconnects = %d", n, c.console(n).reconnects)
		}
	}

	res, err = root.Rekey(ctx, "node[0002-0003]")
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].Error != "" || res[1].Error != "no learned key" {
		t.Fatalf("rekey = %+v", res)
	}

	alice := c.dial("alice", 0)
	s, err := alice.Attach(ctx, "node0102", AttachOptions{Mode: wire.ModeRO})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "session", func() bool {
		w, _ := root.Who(ctx, "node0102")
		return len(w) == 1
	})
	who, err := root.Who(ctx, "node[0001,0102]")
	if err != nil || len(who) != 1 || who[0].User != "alice" || who[0].Node != "node0102" {
		t.Fatalf("who = %+v, %v", who, err)
	}
	if who, err := root.Who(ctx, ""); err != nil || len(who) != 0 {
		t.Fatalf("who on instance 0 = %+v, %v", who, err)
	}
	res, err = root.Kick(ctx, "node0102", "alice")
	if err != nil || len(res) != 1 || res[0].Count != 1 {
		t.Fatalf("kick = %+v, %v", res, err)
	}
	var ee *ExitError
	if err := s.Wait(); !errors.As(err, &ee) || ee.Status != wire.ExitKicked || !strings.Contains(ee.Message, "detached by root") {
		t.Fatalf("Wait = %v", err)
	}

	for _, f := range []func() error{
		func() error { _, err := alice.Reconnect(ctx, "node0001"); return err },
		func() error { _, err := alice.Who(ctx, ""); return err },
		func() error { _, err := alice.Who(ctx, "node0001"); return err },
	} {
		if err := f(); !errors.As(err, &ee) || ee.Status != wire.ExitDenied || !strings.Contains(err.Error(), "admin access required") {
			t.Fatalf("non-admin: %v", err)
		}
	}
}

func TestUsageError(t *testing.T) {
	c := newCluster(t, 1)
	tests := []struct {
		name   string
		nodes  string
		reject bool
	}{
		{"bad nodeset", "node[1-2", false},
		{"control character", "node\x01", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.dial("alice", 0).Nodes(ctxT(t), tt.nodes)
			var re *RejectError
			var ee *ExitError
			switch {
			case tt.reject && !errors.As(err, &re):
				t.Fatalf("err = %v, want RejectError", err)
			case !tt.reject && (!errors.As(err, &ee) || ee.Status != wire.ExitUsage):
				t.Fatalf("err = %v, want usage ExitError", err)
			}
		})
	}
}

func TestChunks(t *testing.T) {
	var nodes []string
	for i := range 3000 {
		nodes = append(nodes, "n"+itoa(i*7)+"x")
	}
	tests := []struct {
		name  string
		nodes []string
		want  int
	}{
		{"one", []string{"node1"}, 1},
		{"folds", []string{"node1", "node2", "node3"}, 1},
		{"splits", nodes, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := chunks(tt.nodes)
			if tt.want > 0 && len(got) != tt.want {
				t.Fatalf("chunks = %d, want %d", len(got), tt.want)
			}
			total := 0
			for _, s := range got {
				if len(s) > maxSet {
					t.Fatalf("chunk of %d bytes", len(s))
				}
				set, err := nodeset.Parse(s)
				if err != nil {
					t.Fatal(err)
				}
				total += set.Len()
			}
			if tt.want == 0 && (len(got) < 2 || total != len(tt.nodes)) {
				t.Fatalf("%d chunks, %d nodes", len(got), total)
			}
		})
	}
}
