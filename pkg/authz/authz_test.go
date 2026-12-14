package authz

import (
	"fmt"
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

func TestAccess(t *testing.T) {
	rules := []Rule{
		{Groups: []string{"hpc-admins"}, Access: RW},
		{Nodes: set(t, "login[01-04]"), Users: []string{"alice"}, Access: RW},
		{Groups: []string{"hpc-staff"}, Access: RO},
		{Nodes: set(t, "x1000c0s0b0n[0-3]"), Users: []string{"bob"}, Groups: []string{"ops"}, Access: RO},
		{Nodes: set(t, "x1000c0s0b0n0"), Users: []string{"bob"}, Access: RW},
	}
	alice := Identity{User: "alice", Groups: []string{"hpc-staff"}}
	tests := []struct {
		name string
		mode Access
		id   Identity
		node string
		want Access
	}{
		{"group rw everywhere", RW, Identity{User: "carol", Groups: []string{"users", "hpc-admins"}}, "node0001", RW},
		{"user rw on listed node", RW, alice, "login02", RW},
		{"falls back to group ro", RW, alice, "node0001", RO},
		{"user ro on x-name", RW, Identity{User: "bob"}, "x1000c0s0b0n2", RO},
		{"group ro on x-name", RW, Identity{User: "dave", Groups: []string{"ops"}}, "x1000c0s0b0n0", RO},
		{"later rule more permissive", RW, Identity{User: "bob"}, "x1000c0s0b0n0", RW},
		{"outside nodeset", RW, Identity{User: "bob"}, "x1000c0s0b0n4", None},
		{"no matching rule", RW, Identity{User: "eve", Groups: []string{"users"}}, "node0001", None},
		{"no groups", RW, Identity{User: "eve"}, "login01", None},
		{"user name is not a group", RW, Identity{User: "hpc-admins"}, "node0001", None},
		{"mode ro caps rw", RO, Identity{User: "x", Groups: []string{"hpc-admins"}}, "node0001", RO},
		{"mode ro keeps ro", RO, alice, "node0001", RO},
		{"mode off", None, Identity{User: "x", Groups: []string{"hpc-admins"}}, "node0001", None},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := New(tt.mode, rules, Admin{})
			if got := p.Access(tt.id, tt.node); got != tt.want {
				t.Errorf("Access = %v, want %v", got, tt.want)
			}
			if p.Mode() != tt.mode {
				t.Errorf("Mode = %v", p.Mode())
			}
		})
	}
}

func TestNewCopiesRules(t *testing.T) {
	rules := []Rule{{Users: []string{"a"}, Access: RW}}
	p := New(RW, rules, Admin{})
	rules[0].Access = None
	if got := p.Access(Identity{User: "a"}, "n1"); got != RW {
		t.Errorf("Access = %v after caller changed rules", got)
	}
}

func TestAdmin(t *testing.T) {
	p := New(RW, nil, Admin{Users: []string{"root"}, Groups: []string{"hpc-admins"}})
	tests := []struct {
		id   Identity
		want bool
	}{
		{Identity{User: "root"}, true},
		{Identity{User: "carol", Groups: []string{"wheel", "hpc-admins"}}, true},
		{Identity{User: "eve", Groups: []string{"wheel"}}, false},
		{Identity{}, false},
	}
	for _, tt := range tests {
		if got := p.Admin(tt.id); got != tt.want {
			t.Errorf("Admin(%+v) = %v", tt.id, got)
		}
		// Admin rights don't grant console access.
		if got := p.Access(tt.id, "n1"); got != None {
			t.Errorf("Access(%+v) = %v", tt.id, got)
		}
	}
}

func TestParseAccess(t *testing.T) {
	tests := []struct {
		in   string
		want Access
		err  bool
	}{
		{"none", None, false},
		{"off", None, false},
		{"ro", RO, false},
		{"rw", RW, false},
		{"RW", None, true},
		{"", None, true},
	}
	for _, tt := range tests {
		got, err := ParseAccess(tt.in)
		if got != tt.want || (err != nil) != tt.err {
			t.Errorf("ParseAccess(%q) = %v, %v", tt.in, got, err)
		}
	}
	for a, s := range map[Access]string{None: "none", RO: "ro", RW: "rw", Access(7): "none"} {
		if a.String() != s {
			t.Errorf("%d.String() = %q", int(a), a.String())
		}
	}
}

// BenchmarkAccess checks a user against 50 rules over 100k-node sets.
func BenchmarkAccess(b *testing.B) {
	var rules []Rule
	for i := range 50 {
		rules = append(rules, Rule{
			Nodes:  set(b, fmt.Sprintf("node[%06d-%06d]", i*2000+1, (i+1)*2000)),
			Groups: []string{fmt.Sprintf("team%02d", i)},
			Access: RO,
		})
	}
	p := New(RW, rules, Admin{})
	id := Identity{User: "u", Groups: []string{"users", "team25", "team49"}}
	b.ReportAllocs()
	for b.Loop() {
		if p.Access(id, "node099999") != RO {
			b.Fatal("no access")
		}
	}
}
