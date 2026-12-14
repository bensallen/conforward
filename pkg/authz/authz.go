// Package authz decides console access: a user and their groups, against a
// list of rules mapping nodesets to read-only or read-write access.
//
// The most permissive matching rule wins, capped by a global mode. No
// matching rule means no access. Admin rights are separate and never
// imply console access.
package authz

import (
	"fmt"
	"slices"

	"github.com/bensallen/nodeset"
)

// Access is a level of console access.
type Access int

// Access levels, in increasing order.
const (
	None Access = iota
	RO
	RW
)

func (a Access) String() string {
	switch a {
	case RO:
		return "ro"
	case RW:
		return "rw"
	}
	return "none"
}

// ParseAccess parses "none" (or "off"), "ro", or "rw".
func ParseAccess(s string) (Access, error) {
	switch s {
	case "none", "off":
		return None, nil
	case "ro":
		return RO, nil
	case "rw":
		return RW, nil
	}
	return None, fmt.Errorf("authz: access %q: want none, ro, or rw", s)
}

// Identity is an authenticated user.
type Identity struct {
	User   string
	Groups []string
}

// Rule grants Access on Nodes to Users and members of Groups.
type Rule struct {
	// Nodes is nil for every node.
	Nodes  *nodeset.Set
	Users  []string
	Groups []string
	Access Access
}

func (r *Rule) matches(id Identity) bool {
	return slices.Contains(r.Users, id.User) || slices.ContainsFunc(id.Groups, func(g string) bool {
		return slices.Contains(r.Groups, g)
	})
}

// Admin lists who may run admin commands.
type Admin struct {
	Users  []string
	Groups []string
}

// Policy is an immutable access policy. It is safe for concurrent use.
type Policy struct {
	mode  Access
	rules []Rule
	admin Rule
}

// New returns a Policy. mode caps every grant.
func New(mode Access, rules []Rule, admin Admin) *Policy {
	return &Policy{
		mode:  mode,
		rules: slices.Clone(rules),
		admin: Rule{Users: admin.Users, Groups: admin.Groups},
	}
}

// Mode returns the global ceiling.
func (p *Policy) Mode() Access { return p.mode }

// Access returns id's access to node.
func (p *Policy) Access(id Identity, node string) Access {
	best := None
	for i := range p.rules {
		r := &p.rules[i]
		if r.Access <= best || !r.matches(id) || (r.Nodes != nil && !r.Nodes.Contains(node)) {
			continue
		}
		if best = r.Access; best >= p.mode {
			break
		}
	}
	return min(best, p.mode)
}

// Admin reports whether id may run admin commands.
func (p *Policy) Admin(id Identity) bool { return p.admin.matches(id) }
