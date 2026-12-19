package sshauth

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Options are the authorized_keys options this package enforces. Options
// for features the server never offers (forwarding, X11, user rc, tunnels)
// are accepted and have no effect. Options it cannot enforce make the key
// unusable, so a key is never accepted with fewer restrictions than its
// line states.
type Options struct {
	// From is nil when the key has no from= option.
	From *Patterns
	// Expiry is zero when the key has no expiry-time= option.
	Expiry time.Time
	// PTY is false after no-pty, or restrict without a later pty.
	PTY bool
	// NoTouch waives the FIDO user-presence check.
	NoTouch bool
}

// ParseOptions parses the options field of an authorized_keys line, as
// returned by ssh.ParseAuthorizedKey. loc is the time zone for
// expiry-time values without a Z suffix.
func ParseOptions(opts []string, loc *time.Location) (Options, error) {
	o := Options{PTY: true}
	for _, opt := range opts {
		name, val, hasVal := strings.Cut(opt, "=")
		name = strings.ToLower(name)
		if hasVal {
			v, err := unquote(val)
			if err != nil {
				return Options{}, fmt.Errorf("option %s: %w", name, err)
			}
			val = v
		}
		switch name {
		case "from":
			if o.From != nil {
				return Options{}, errors.New(`multiple "from" clauses`)
			}
			p, err := ParsePatterns(val)
			if err != nil {
				return Options{}, fmt.Errorf("from: %w", err)
			}
			o.From = p
		case "expiry-time":
			t, err := parseExpiry(val, loc)
			if err != nil {
				return Options{}, err
			}
			// OpenSSH uses the earliest of multiple expiry times.
			if o.Expiry.IsZero() || t.Before(o.Expiry) {
				o.Expiry = t
			}
		case "no-pty":
			o.PTY = false
		case "restrict":
			o.PTY = false
		case "pty":
			o.PTY = true
		case "no-touch-required":
			o.NoTouch = true
		case "no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding", "no-user-rc",
			"port-forwarding", "agent-forwarding", "x11-forwarding", "user-rc",
			"permitopen", "permitlisten", "tunnel", "environment":
			// Features the server never offers.
		default:
			// command, verify-required, cert-authority, principals, and
			// anything unknown.
			return Options{}, fmt.Errorf("unsupported option %s", name)
		}
	}
	return o, nil
}

// Allows reports whether the key may be used from addr at now.
func (o *Options) Allows(addr netip.Addr, now time.Time) error {
	if !o.Expiry.IsZero() && !now.Before(o.Expiry) {
		return fmt.Errorf("key expired at %s", o.Expiry.Format(time.RFC3339))
	}
	if o.From != nil && !o.From.Match(addr) {
		return fmt.Errorf("key not allowed from %s", addr)
	}
	return nil
}

func unquote(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", errors.New("value must be quoted")
	}
	return strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`), nil
}

// parseExpiry parses YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z], as sshd(8) does.
func parseExpiry(s string, loc *time.Location) (time.Time, error) {
	v := s
	if strings.HasSuffix(v, "Z") || strings.HasSuffix(v, "z") {
		v, loc = v[:len(v)-1], time.UTC
	}
	layouts := map[int]string{8: "20060102", 12: "200601021504", 14: "20060102150405"}
	layout, ok := layouts[len(v)]
	if !ok {
		return time.Time{}, fmt.Errorf("expiry-time %q: want YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]", s)
	}
	t, err := time.ParseInLocation(layout, v, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("expiry-time %q: %w", s, err)
	}
	return t, nil
}

// Patterns is a from= pattern list: addresses with * and ? wildcards, or
// CIDR blocks, each optionally negated with !. Host name patterns are not
// supported, since matching them needs DNS.
type Patterns struct {
	list []pattern
}

type pattern struct {
	neg    bool
	prefix netip.Prefix // valid for CIDR patterns
	glob   string
}

// ParsePatterns parses a comma-separated pattern list.
func ParsePatterns(s string) (*Patterns, error) {
	p := &Patterns{}
	for f := range strings.SplitSeq(s, ",") {
		var x pattern
		if strings.HasPrefix(f, "!") {
			x.neg, f = true, f[1:]
		}
		switch {
		case f == "":
			return nil, errors.New("empty pattern")
		case strings.Contains(f, "/"):
			pf, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, fmt.Errorf("pattern %q: %w", f, err)
			}
			if pf.Masked() != pf {
				return nil, fmt.Errorf("pattern %q: host bits set", f)
			}
			x.prefix = pf
		case isAddrGlob(f):
			x.glob = strings.ToLower(f)
		default:
			return nil, fmt.Errorf("pattern %q: host names are not supported, use addresses or CIDR", f)
		}
		p.list = append(p.list, x)
	}
	return p, nil
}

// isAddrGlob reports whether f can only match an address: digits, dots,
// and wildcards for IPv4, or also hex digits with a colon for IPv6.
func isAddrGlob(f string) bool {
	v6 := strings.Contains(f, ":")
	for _, c := range f {
		switch {
		case c >= '0' && c <= '9', c == '.', c == '*', c == '?':
		case v6 && (c == ':' || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')):
		default:
			return false
		}
	}
	return true
}

// Match reports whether addr matches: no negated pattern matches and at
// least one other pattern does.
func (p *Patterns) Match(addr netip.Addr) bool {
	addr = addr.Unmap()
	s := addr.String()
	ok := false
	for _, x := range p.list {
		var m bool
		if x.prefix.IsValid() {
			m = x.prefix.Contains(addr)
		} else {
			m = glob(x.glob, s)
		}
		if m && x.neg {
			return false
		}
		ok = ok || m
	}
	return ok
}

// glob matches s against a pattern of literal bytes, * (any run), and ?
// (any one byte).
func glob(p, s string) bool {
	px, sx := 0, 0
	star, mark := -1, 0
	for sx < len(s) {
		switch {
		case px < len(p) && p[px] == '*':
			star, mark = px, sx
			px++
		case px < len(p) && (p[px] == '?' || p[px] == s[sx]):
			px++
			sx++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(p) && p[px] == '*' {
		px++
	}
	return px == len(p)
}

// remoteAddr returns the IP of a connection's remote address.
func remoteAddr(a net.Addr) (netip.Addr, error) {
	if tcp, ok := a.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(tcp.IP); ok {
			return ip.Unmap(), nil
		}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, fmt.Errorf("remote address %s: %w", a, err)
	}
	return ap.Addr().Unmap(), nil
}
