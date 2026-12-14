package shard

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/bensallen/nodeset"
)

func set(t testing.TB, expr string) *nodeset.Set {
	t.Helper()
	s, err := nodeset.Parse(expr)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func members(n int) []Member {
	ms := make([]Member, n)
	for i := range ms {
		ms[i] = Member{Name: fmt.Sprintf("cf%d.example:2222", i+1), Weight: 1}
	}
	return ms
}

func mustNew(t testing.TB, ms []Member, self string) *Map {
	t.Helper()
	m, err := New(ms, self)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const nkeys = 20000

func key(i int) (node, bmc string) {
	return fmt.Sprintf("node%05d", i), fmt.Sprintf("node%05d-bmc", i)
}

func assign(m *Map) []string {
	out := make([]string, nkeys)
	for i := range out {
		out[i], _ = m.Owner(key(i))
	}
	return out
}

// TestGolden pins the hash, cross-checked with an independent
// implementation. If this fails, deployed instances would disagree with the
// new code about ownership: don't update the values.
func TestGolden(t *testing.T) {
	m := mustNew(t, members(3), "cf1.example:2222")
	w := members(3)
	w[0].Weight = 2.5
	mw := mustNew(t, w, "cf1.example:2222")
	tests := []struct {
		bmc, uniform, weighted string
	}{
		{"node0001-bmc", "cf1.example:2222", "cf1.example:2222"},
		{"node0002-bmc", "cf3.example:2222", "cf3.example:2222"},
		{"x1000c0s0b0", "cf3.example:2222", "cf3.example:2222"},
		{"10.1.2.2", "cf2.example:2222", "cf1.example:2222"},
		{"bmc1", "cf2.example:2222", "cf2.example:2222"},
	}
	for _, tt := range tests {
		if got, _ := m.Owner("n", tt.bmc); got != tt.uniform {
			t.Errorf("uniform Owner(%s) = %s, want %s", tt.bmc, got, tt.uniform)
		}
		if got, _ := mw.Owner("n", tt.bmc); got != tt.weighted {
			t.Errorf("weighted Owner(%s) = %s, want %s", tt.bmc, got, tt.weighted)
		}
	}
	if got := hashString("bmc1"); got != 0x491ac8c594c9ecc9 {
		t.Errorf("hashString = %#x", got)
	}
	if got := m.Fingerprint(); got != "4a53abe3c0fd" {
		t.Errorf("Fingerprint = %s", got)
	}
}

// TestUniformMatchesWeighted checks the integer path for equal weights
// gives the same owners as the log method.
func TestUniformMatchesWeighted(t *testing.T) {
	ms := members(7)
	u := mustNew(t, ms, ms[0].Name)
	f := mustNew(t, ms, ms[0].Name)
	f.uniform = false
	ms[3].Weight = 0 // still uniform among the rest
	u0 := mustNew(t, ms, ms[0].Name)
	f0 := mustNew(t, ms, ms[0].Name)
	f0.uniform = false
	if !u.uniform || !u0.uniform {
		t.Fatal("not uniform")
	}
	for i := range nkeys {
		n, b := key(i)
		a, _ := u.Owner(n, b)
		c, _ := f.Owner(n, b)
		if a != c {
			t.Fatalf("%s: uniform %s, weighted %s", b, a, c)
		}
		a, _ = u0.Owner(n, b)
		c, _ = f0.Owner(n, b)
		if a != c {
			t.Fatalf("%s: uniform %s, weighted %s with a drained member", b, a, c)
		}
	}
}

func TestBalance(t *testing.T) {
	tests := []struct {
		name    string
		weights []float64
	}{
		{"3 equal", []float64{1, 1, 1}},
		{"10 equal", []float64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1}},
		{"weighted", []float64{2, 1, 1, 0.5, 1.42}},
		{"drained", []float64{1, 0, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ms := members(len(tt.weights))
			total := 0.0
			for i, w := range tt.weights {
				ms[i].Weight = w
				total += w
			}
			count := map[string]int{}
			for _, o := range assign(mustNew(t, ms, ms[0].Name)) {
				count[o]++
			}
			for _, x := range ms {
				want := nkeys * x.Weight / total
				if got := float64(count[x.Name]); math.Abs(got-want) > 0.06*nkeys/float64(len(ms)) {
					t.Errorf("%s: %v keys, want about %v", x.Name, got, want)
				}
			}
		})
	}
}

// TestMinimalMovement checks that every change moves only keys to or from
// the changed member.
func TestMinimalMovement(t *testing.T) {
	base := members(10)
	changed := func(f func(ms []Member) []Member) []Member {
		return f(append([]Member(nil), base...))
	}
	tests := []struct {
		name   string
		ms     []Member
		member string
	}{
		{"add", changed(func(ms []Member) []Member {
			return append(ms, Member{Name: "cf11.example:2222", Weight: 1})
		}), "cf11.example:2222"},
		{"remove middle", changed(func(ms []Member) []Member { return append(ms[:4], ms[5:]...) }), "cf5.example:2222"},
		{"reweight", changed(func(ms []Member) []Member { ms[2].Weight = 1.5; return ms }), "cf3.example:2222"},
		{"drain", changed(func(ms []Member) []Member { ms[2].Weight = 0; return ms }), "cf3.example:2222"},
		{"limit nodes", changed(func(ms []Member) []Member { ms[6].Nodes = set(t, "node[00000-09999]"); return ms }), "cf7.example:2222"},
		{"reorder", changed(func(ms []Member) []Member { ms[0], ms[9] = ms[9], ms[0]; return ms }), ""},
	}
	before := assign(mustNew(t, base, base[0].Name))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			after := assign(mustNew(t, tt.ms, tt.ms[0].Name))
			moved := 0
			for i := range before {
				if before[i] == after[i] {
					continue
				}
				moved++
				if before[i] != tt.member && after[i] != tt.member {
					t.Fatalf("key %d moved %s -> %s", i, before[i], after[i])
				}
			}
			if tt.member == "" && moved > 0 {
				t.Fatalf("%d keys moved", moved)
			}
		})
	}
}

func TestNodes(t *testing.T) {
	ms := []Member{
		{Name: "cf1:2222", Weight: 1, Nodes: set(t, "node[00000-00099]")},
		{Name: "cf2:2222", Weight: 1, Nodes: set(t, "node[00050-00199]")},
		{Name: "cf3:2222", Weight: 1},
	}
	m := mustNew(t, ms, "cf3:2222")
	seen := map[string]bool{}
	for i := range 300 {
		n, b := key(i)
		o, ok := m.Owner(n, b)
		if !ok {
			t.Fatalf("%s: no owner", n)
		}
		seen[o] = true
		switch {
		case o == "cf1:2222" && i >= 100, o == "cf2:2222" && (i < 50 || i >= 200):
			t.Errorf("%s owned by %s", n, o)
		}
		if m.Mine(n, b) != (o == "cf3:2222") {
			t.Errorf("Mine(%s)", n)
		}
	}
	if len(seen) != 3 {
		t.Errorf("owners %v", seen)
	}

	m = mustNew(t, []Member{{Name: "a", Weight: 1, Nodes: set(t, "n1")}, {Name: "b"}}, "b")
	if o, ok := m.Owner("n2", "n2-bmc"); ok {
		t.Errorf("Owner(n2) = %s, want none", o)
	}
	if m.Mine("n2", "n2-bmc") {
		t.Error("Mine(n2) with no eligible member")
	}
}

func TestKey(t *testing.T) {
	m := mustNew(t, members(5), "cf1.example:2222")
	a, _ := m.Owner("n", "Node0001-BMC ")
	b, _ := m.Owner("n", "node0001-bmc")
	if a != b {
		t.Errorf("%s != %s", a, b)
	}
}

func TestNewErrors(t *testing.T) {
	tests := []struct {
		name string
		ms   []Member
		self string
		want string
	}{
		{"none", nil, "a", "no members"},
		{"empty name", []Member{{Weight: 1}}, "", "name is empty"},
		{"duplicate", []Member{{Name: "a", Weight: 1}, {Name: "a", Weight: 1}}, "a", "listed twice"},
		{"negative", []Member{{Name: "a", Weight: -1}}, "a", "must be finite"},
		{"nan", []Member{{Name: "a", Weight: math.NaN()}}, "a", "must be finite"},
		{"inf", []Member{{Name: "a", Weight: math.Inf(1)}}, "a", "must be finite"},
		{"all zero", []Member{{Name: "a"}, {Name: "b"}}, "a", "every member has weight 0"},
		{"self", members(2), "cf9", `self "cf9" is not a member`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.ms, tt.self)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestAccessors(t *testing.T) {
	ms := []Member{{Name: "b", Weight: 2, Nodes: set(t, "n[1-2]")}, {Name: "a", Weight: 1}}
	m := mustNew(t, ms, "b")
	if m.Self() != "b" {
		t.Errorf("Self = %s", m.Self())
	}
	got := m.Members()
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" || got[1].Weight != 2 || got[1].Nodes.Len() != 2 {
		t.Errorf("Members = %+v", got)
	}
	if m.uniform {
		t.Error("uniform with weights 2 and 1")
	}

	fp := func(ms []Member) string { return mustNew(t, ms, ms[0].Name).Fingerprint() }
	base := fp(ms)
	if fp([]Member{ms[1], ms[0]}) != base {
		t.Error("fingerprint depends on order")
	}
	for name, other := range map[string][]Member{
		"weight": {{Name: "b", Weight: 3, Nodes: ms[0].Nodes}, ms[1]},
		"nodes":  {{Name: "b", Weight: 2, Nodes: set(t, "n1")}, ms[1]},
		"name":   {ms[0], {Name: "c", Weight: 1}},
	} {
		if fp(other) == base {
			t.Errorf("fingerprint ignores %s", name)
		}
	}
}

func TestMatchHost(t *testing.T) {
	ms := []Member{
		{Name: "cf1.example:2222"},
		{Name: "CF2.example"},
		{Name: "cf3.other:2222"},
		{Name: "cf3.example:2222"},
		{Name: "[fd00::1]:2222"},
	}
	tests := []struct {
		host, want, err string
	}{
		{"cf1.example", "cf1.example:2222", ""},
		{"cf1", "cf1.example:2222", ""},
		{"cf2", "CF2.example", ""},
		{"CF2.EXAMPLE", "CF2.example", ""},
		{"cf3.example", "cf3.example:2222", ""},
		{"fd00::1", "[fd00::1]:2222", ""},
		{"cf1.other", "", "matches no member"},
		{"cf4", "", "matches no member"},
		{"cf3", "", "matches cf3.other:2222, cf3.example:2222"},
	}
	for _, tt := range tests {
		got, err := MatchHost(ms, tt.host)
		if got != tt.want || (err == nil) != (tt.err == "") || (err != nil && !strings.Contains(err.Error(), tt.err)) {
			t.Errorf("MatchHost(%s) = %q, %v", tt.host, got, err)
		}
	}
}

// BenchmarkOwner looks up one key among 10 members.
func BenchmarkOwner(b *testing.B) {
	for _, weighted := range []bool{false, true} {
		b.Run(fmt.Sprintf("weighted=%v", weighted), func(b *testing.B) {
			ms := members(10)
			if weighted {
				ms[0].Weight = 2
			}
			m := mustNew(b, ms, ms[0].Name)
			b.ReportAllocs()
			for b.Loop() {
				m.Owner("node012345", "node012345-bmc")
			}
		})
	}
}
