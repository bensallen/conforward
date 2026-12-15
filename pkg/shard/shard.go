// Package shard assigns consoles to conforward instances with weighted
// rendezvous hashing (Schindelhauer and Schomaker's logarithmic method).
//
// Each eligible member scores every key. The best score owns the key. Adding,
// removing, or reweighting a member moves only keys to or from that
// member. The key is the console's BMC endpoint, so consoles that share a
// BMC land on the same instance.
//
// The hash is part of the wire contract between instances and must never
// change: FNV-1a 64 of the key and of each member name, each finished with
// the splitmix64 mixer, and the score is mix(key hash XOR member hash).
package shard

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/bensallen/nodeset"
)

// Member is one instance.
type Member struct {
	// Name is the instance's client-facing address, e.g. cf1.example:2222.
	Name string
	// Weight is the member's relative share. Zero drains the member.
	Weight float64
	// Nodes limits the member to these nodes. Nil allows every node.
	Nodes *nodeset.Set
}

type member struct {
	Member
	hash uint64
}

// Map is an immutable assignment of nodes to members. It is safe for
// concurrent use.
type Map struct {
	members []member // sorted by name
	self    int
	// uniform is set when every positive weight is equal, so scores
	// compare as integers with no floating point.
	uniform     bool
	fingerprint string
}

// New returns a Map. self names the local member.
func New(members []Member, self string) (*Map, error) {
	if len(members) == 0 {
		return nil, errors.New("shard: no members")
	}
	m := &Map{members: make([]member, len(members)), self: -1}
	for i, x := range members {
		m.members[i] = member{Member: x, hash: hashString(x.Name)}
	}
	slices.SortFunc(m.members, func(a, b member) int { return cmp.Compare(a.Name, b.Name) })
	var w float64
	m.uniform = true
	for i, x := range m.members {
		switch {
		case x.Name == "":
			return nil, errors.New("shard: member name is empty")
		case i > 0 && m.members[i-1].Name == x.Name:
			return nil, fmt.Errorf("shard: member %s listed twice", x.Name)
		case !(x.Weight >= 0) || math.IsInf(x.Weight, 1):
			return nil, fmt.Errorf("shard: member %s: weight %v must be finite and not negative", x.Name, x.Weight)
		}
		if x.Name == self {
			m.self = i
		}
		if x.Weight > 0 {
			if w > 0 && x.Weight != w {
				m.uniform = false
			}
			w = x.Weight
		}
	}
	if w == 0 {
		return nil, errors.New("shard: every member has weight 0")
	}
	if m.self < 0 {
		return nil, fmt.Errorf("shard: self %q is not a member", self)
	}
	m.fingerprint = fingerprint(m.members)
	return m, nil
}

// Self returns the local member's name.
func (m *Map) Self() string { return m.members[m.self].Name }

// Members returns the members, sorted by name.
func (m *Map) Members() []Member {
	out := make([]Member, len(m.members))
	for i, x := range m.members {
		out[i] = x.Member
	}
	return out
}

// Fingerprint identifies the layout: members, weights, and node limits,
// independent of order. Instances with different fingerprints disagree
// about ownership.
func (m *Map) Fingerprint() string { return m.fingerprint }

// Owner returns the member that owns node, whose BMC endpoint is bmc. It
// returns false if no member with a positive weight may collect node.
func (m *Map) Owner(node, bmc string) (string, bool) {
	i := m.owner(node, bmc)
	if i < 0 {
		return "", false
	}
	return m.members[i].Name, true
}

// Mine reports whether the local member owns node.
func (m *Map) Mine(node, bmc string) bool { return m.owner(node, bmc) == m.self }

func (m *Map) owner(node, bmc string) int {
	k := hashString(Key(bmc))
	best := -1
	var bestInt uint64
	bestScore := math.Inf(1)
	for i := range m.members {
		x := &m.members[i]
		if x.Weight == 0 || (x.Nodes != nil && !x.Nodes.Contains(node)) {
			continue
		}
		s := mix(k ^ x.hash)
		// Members are sorted, so ties go to the first name either way.
		if m.uniform {
			if best < 0 || s > bestInt {
				best, bestInt = i, s
			}
			continue
		}
		if score := -math.Log(unit(s)) / x.Weight; score < bestScore {
			best, bestScore = i, score
		}
	}
	return best
}

// Key normalizes a BMC endpoint for hashing.
func Key(bmc string) string { return strings.ToLower(strings.TrimSpace(bmc)) }

// MatchHost returns the member whose host part matches hostname: the full
// name, or the first label when hostname has no domain. Exactly one member
// must match.
func MatchHost(members []Member, hostname string) (string, error) {
	hostname = strings.ToLower(hostname)
	var found []string
	for _, x := range members {
		h := x.Name
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		h = strings.ToLower(h)
		short, _, _ := strings.Cut(h, ".")
		if h == hostname || (!strings.Contains(hostname, ".") && short == hostname) {
			found = append(found, x.Name)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("shard: host %s matches no member; set shard.self", hostname)
	}
	return "", fmt.Errorf("shard: host %s matches %s; set shard.self", hostname, strings.Join(found, ", "))
}

func hashString(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return mix(h.Sum64())
}

// mix is the splitmix64 finalizer.
func mix(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

// unit maps x into the open interval (0, 1), so the log is finite.
func unit(x uint64) float64 { return (float64(x>>11) + 0.5) / (1 << 53) }

func fingerprint(members []member) string {
	h := sha256.New()
	for _, x := range members {
		nodes := "*"
		if x.Nodes != nil {
			nodes = x.Nodes.String()
		}
		fmt.Fprintf(h, "%s\x00%s\x00%s\n", x.Name, strconv.FormatFloat(x.Weight, 'g', -1, 64), nodes)
	}
	return hex.EncodeToString(h.Sum(nil)[:6])
}
