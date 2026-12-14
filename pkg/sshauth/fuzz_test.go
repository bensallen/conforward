package sshauth

import (
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// globRef is a reference glob built on regexp.
func globRef(p, s string) bool {
	re := "^" + strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(p)) + "$"
	return regexp.MustCompile("(?s)" + re).MatchString(s)
}

func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= 0x80 })
}

func FuzzGlob(f *testing.F) {
	for _, s := range [][2]string{{"10.0.0.*", "10.0.0.1"}, {"*", ""}, {"?", ""}, {"a*b*c", "abxbc"}, {"**?", "x"}, {"*:*", "::1"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, p, s string) {
		// The regexp reference works on runes; glob on bytes. Compare on
		// ASCII, where they agree.
		if len(p) > 64 || len(s) > 64 || !ascii(p) || !ascii(s) {
			return
		}
		if got, want := glob(p, s), globRef(p, s); got != want {
			t.Fatalf("glob(%q, %q) = %v, want %v", p, s, got, want)
		}
	})
}

func FuzzPatterns(f *testing.F) {
	for _, s := range []string{"10.0.0.0/8", "!10.1.0.0/16,10.0.0.0/8", "192.0.2.*", "2001:db8::/32", "fe80::?", "host.example", "*", "!*", ",", "1.2.3.4/33", "::ffff:10.0.0.0/104"} {
		f.Add(s, []byte{10, 1, 2, 3})
	}
	f.Fuzz(func(t *testing.T, s string, ip []byte) {
		p, err := ParsePatterns(s)
		if err != nil {
			return
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return
		}
		m := p.Match(addr)
		// A negated pattern that matches always wins.
		for f := range strings.SplitSeq(s, ",") {
			neg, ok := strings.CutPrefix(f, "!")
			if !ok {
				continue
			}
			one, err := ParsePatterns(neg)
			if err != nil {
				t.Fatalf("%q parsed but %q alone did not: %v", s, neg, err)
			}
			if one.Match(addr) && m {
				t.Fatalf("%q matched %s despite !%s", s, addr, neg)
			}
		}
		// Nothing but addresses: a glob can't contain host name letters.
		for _, x := range p.list {
			if strings.ContainsFunc(x.glob, func(r rune) bool { return r > 'f' && r <= 'z' }) {
				t.Fatalf("%q: host name pattern %q accepted", s, x.glob)
			}
		}
		// IPv4-mapped addresses match as IPv4.
		if addr.Is4() && p.Match(netip.AddrFrom16(addr.As16())) != m {
			t.Fatalf("%q: %s and its mapped form differ", s, addr)
		}
	})
}

func FuzzParseExpiry(f *testing.F) {
	for _, s := range []string{"20260101", "20260101Z", "202601011230", "20260101123059z", "20261301", "2026010", "-0260101", "20260229"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tm, err := parseExpiry(s, time.UTC)
		if err != nil {
			return
		}
		v := strings.TrimRight(s, "Zz")
		layout := map[int]string{8: "20060102", 12: "200601021504", 14: "20060102150405"}[len(v)]
		if got := tm.UTC().Format(layout); got != v {
			t.Fatalf("parseExpiry(%q) = %v, formats as %q", s, tm, got)
		}
	})
}

// enforced and ignored are the options ParseOptions may accept.
var (
	enforced = []string{"from", "expiry-time", "no-pty", "restrict", "pty", "no-touch-required"}
	ignored  = []string{"no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding", "no-user-rc",
		"port-forwarding", "agent-forwarding", "x11-forwarding", "user-rc",
		"permitopen", "permitlisten", "tunnel", "environment"}
)

// FuzzAuthenticate fuzzes an authorized_keys file around a line for the
// presented key, and checks a key is never accepted with fewer
// restrictions than the line states.
func FuzzAuthenticate(f *testing.F) {
	for _, s := range [][3]string{
		{"", "", ""},
		{"no-pty", "", ""},
		{`from="10.0.0.0/8"`, "", ""},
		{`from="192.0.2.0/24"`, "", ""},
		{`command="ro node01"`, "", ""},
		{`expiry-time="20200101Z"`, "", ""},
		{`expiry-time="29991231Z",restrict,pty`, "", ""},
		{`restrict`, "# c\n", "\ngarbage"},
		{`cert-authority`, "", ""},
		{`environment="A=b",permitopen="x:1"`, "", ""},
		{`FROM="10.0.0.0/8"`, "", ""},
		{`from="10.0.0.0/8",from="0.0.0.0/0"`, "", ""},
		{`no-pty pty`, "", ""},
		{`from="\"10.0.0.0/8"`, "", ""},
	} {
		f.Add(s[0], s[1], s[2])
	}
	dir := f.TempDir()
	key := newSigner(f).PublicKey()
	line := authLine(key)
	path := filepath.Join(dir, "keys")
	a, err := New(Config{AuthorizedKeysFile: path, Logger: quiet})
	if err != nil {
		f.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	a.loc = time.UTC
	remote := conn("alice", "10.1.2.3")
	f.Fuzz(func(t *testing.T, opts, before, after string) {
		file := before + "\n" + strings.TrimSpace(opts+" "+line) + "\n" + after
		writeFile(t, path, file, 0o600)
		p, err := a.Authenticate(remote, key)
		if err != nil {
			return
		}
		id := FromPermissions(p)
		if id == nil || id.User != "alice" || id.Method != "key" || id.Fingerprint != ssh.FingerprintSHA256(key) {
			t.Fatalf("bad identity %+v", id)
		}
		// Find the line that authorized the key with x/crypto's parser and
		// check its options independently of ParseOptions.
		for rest := []byte(file); len(rest) > 0; {
			k, _, o, r, err := ssh.ParseAuthorizedKey(rest)
			if err != nil {
				break
			}
			rest = r
			if string(k.Marshal()) != string(key.Marshal()) || !usable(o, remote, now) {
				continue
			}
			pty := true
			for _, x := range o {
				switch name, _, _ := strings.Cut(strings.ToLower(x), "="); name {
				case "no-pty", "restrict":
					pty = false
				case "pty":
					pty = true
				}
			}
			if id.PTY != pty {
				t.Fatalf("options %q: PTY %v", o, id.PTY)
			}
			_, nt := p.Extensions["no-touch-required"]
			if nt != slices.ContainsFunc(o, func(x string) bool { return strings.EqualFold(x, "no-touch-required") }) {
				t.Fatalf("options %q: no-touch-required %v", o, nt)
			}
			return
		}
		t.Fatalf("accepted with no usable line:\n%s", file)
	})
}

// usable is an independent check of whether a line's options allow the
// key from conn at now.
func usable(opts []string, c meta, now time.Time) bool {
	addr := netip.MustParseAddr(c.addr.(*net.TCPAddr).IP.String())
	for _, x := range opts {
		name, val, hasVal := strings.Cut(x, "=")
		name = strings.ToLower(name)
		if !slices.Contains(enforced, name) && !slices.Contains(ignored, name) {
			return false
		}
		if hasVal && (len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"') {
			return false
		}
		if (name == "from" || name == "expiry-time") && !hasVal {
			return false
		}
		switch name {
		case "from":
			p, err := ParsePatterns(strings.ReplaceAll(val[1:len(val)-1], `\"`, `"`))
			if err != nil || !p.Match(addr) {
				return false
			}
		case "expiry-time":
			tm, err := parseExpiry(val[1:len(val)-1], time.UTC)
			if err != nil || !now.Before(tm) {
				return false
			}
		}
	}
	return true
}
