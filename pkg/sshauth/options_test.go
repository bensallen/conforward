package sshauth

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseOptions(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		opts []string
		want Options
		err  string
	}{
		{"none", nil, Options{PTY: true}, ""},
		{"no-pty", []string{"no-pty"}, Options{}, ""},
		{"restrict", []string{"restrict"}, Options{}, ""},
		{"restrict then pty", []string{"restrict", "pty"}, Options{PTY: true}, ""},
		{"case insensitive", []string{"No-PTY", "No-Touch-Required"}, Options{NoTouch: true}, ""},
		{"harmless", []string{"no-port-forwarding", "no-agent-forwarding", "no-X11-forwarding", "no-user-rc",
			"port-forwarding", "agent-forwarding", "X11-forwarding", "user-rc",
			`permitopen="h:1"`, `permitlisten="1"`, `tunnel="0"`, `environment="A=b"`}, Options{PTY: true}, ""},
		{"expiry utc", []string{`expiry-time="20270102Z"`}, Options{PTY: true, Expiry: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)}, ""},
		{"expiry local", []string{`expiry-time="202701021530"`}, Options{PTY: true, Expiry: time.Date(2027, 1, 2, 15, 30, 0, 0, ny)}, ""},
		{"expiry seconds", []string{`expiry-time="20270102153045z"`}, Options{PTY: true, Expiry: time.Date(2027, 1, 2, 15, 30, 45, 0, time.UTC)}, ""},
		{"expiry earliest", []string{`expiry-time="20270102Z"`, `expiry-time="20260102Z"`}, Options{PTY: true, Expiry: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}, ""},
		{"expiry not replaced", []string{`expiry-time="20260102Z"`, `expiry-time="20270102Z"`}, Options{PTY: true, Expiry: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}, ""},
		{"multiple from", []string{`from="10.0.0.0/8"`, `from="0.0.0.0/0"`}, Options{}, "multiple \"from\" clauses"},
		{"expiry length", []string{`expiry-time="2027"`}, Options{}, "want YYYYMMDD"},
		{"expiry date", []string{`expiry-time="20271301"`}, Options{}, "month out of range"},
		{"unquoted", []string{"from=10.0.0.1"}, Options{}, "must be quoted"},
		{"bad from", []string{`from="host.example"`}, Options{}, "host names are not supported"},
		{"command", []string{`command="ro node01"`}, Options{}, "unsupported option command"},
		{"verify-required", []string{"verify-required"}, Options{}, "unsupported option verify-required"},
		{"cert-authority", []string{"cert-authority", `principals="a"`}, Options{}, "unsupported option cert-authority"},
		{"unknown", []string{"future-thing"}, Options{}, "unsupported option future-thing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseOptions(tt.opts, ny)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got.From = nil
			if !got.Expiry.Equal(tt.want.Expiry) || got.PTY != tt.want.PTY || got.NoTouch != tt.want.NoTouch {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestAllows(t *testing.T) {
	o, err := ParseOptions([]string{`from="10.1.0.0/16,!10.1.2.3"`, `expiry-time="20270101Z"`}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	tests := []struct {
		addr string
		now  time.Time
		err  string
	}{
		{"10.1.9.9", before, ""},
		{"10.1.2.3", before, "not allowed from 10.1.2.3"},
		{"10.2.0.1", before, "not allowed from"},
		{"10.1.9.9", before.Add(time.Second), "key expired at 2027-01-01T00:00:00Z"},
	}
	for _, tt := range tests {
		err := o.Allows(netip.MustParseAddr(tt.addr), tt.now)
		if (err == nil) != (tt.err == "") || (err != nil && !strings.Contains(err.Error(), tt.err)) {
			t.Errorf("Allows(%s, %v) = %v, want %q", tt.addr, tt.now, err, tt.err)
		}
	}
	if err := (&Options{}).Allows(netip.MustParseAddr("192.0.2.1"), before); err != nil {
		t.Errorf("no restrictions: %v", err)
	}
}

func TestPatterns(t *testing.T) {
	tests := []struct {
		patterns string
		addr     string
		want     bool
	}{
		{"10.0.0.1", "10.0.0.1", true},
		{"10.0.0.1", "10.0.0.10", false},
		{"10.0.0.*", "10.0.0.10", true},
		{"10.0.?.1", "10.0.5.1", true},
		{"10.0.?.1", "10.0.55.1", false},
		{"*", "192.0.2.1", true},
		{"10.*.1", "10.2.3.1", true},
		{"10.*.1", "10.2.3.2", false},
		{"10.0.0.0/8", "10.255.0.1", true},
		{"10.0.0.0/8", "11.0.0.1", false},
		{"10.0.0.0/8", "::ffff:10.0.0.1", true}, // v4-mapped
		{"*,!10.0.0.0/8", "10.0.0.1", false},
		{"*,!10.0.0.0/8", "192.0.2.1", true},
		{"!192.0.2.1", "192.0.2.2", false}, // negation alone matches nothing
		{"fd00::/8", "fd12::1", true},
		{"fd00::1", "FD00::1", true},
		{"fd00::*", "fd00::abcd", true},
		{"fd00::*", "fe80::1", false},
	}
	for _, tt := range tests {
		p, err := ParsePatterns(tt.patterns)
		if err != nil {
			t.Fatalf("%s: %v", tt.patterns, err)
		}
		if got := p.Match(netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("%s Match(%s) = %v", tt.patterns, tt.addr, got)
		}
	}
	for _, bad := range []string{"", "10.0.0.1,", "!", "10.0.0.0/33", "10.0.0.1/8", "host", "*.example.com", "fd00::g"} {
		if _, err := ParsePatterns(bad); err == nil {
			t.Errorf("ParsePatterns(%q) succeeded", bad)
		}
	}
}

func TestGlob(t *testing.T) {
	tests := []struct {
		p, s string
		want bool
	}{
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"**", "abc", true},
		{"a*c", "abbbc", true},
		{"a*c", "abbbd", false},
		{"a*b*c", "axbxxc", true},
		{"a*b*c", "axcxxb", false},
		{"?", "", false},
		{"a?", "ab", true},
		{"*?", "*", true},
		{"a*", "a*", true},
	}
	for _, tt := range tests {
		if got := glob(tt.p, tt.s); got != tt.want {
			t.Errorf("glob(%q, %q) = %v", tt.p, tt.s, got)
		}
	}
}

type strAddr string

func (a strAddr) Network() string { return "x" }
func (a strAddr) String() string  { return string(a) }

func TestRemoteAddr(t *testing.T) {
	tests := []struct {
		addr net.Addr
		want string
		err  bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}, "192.0.2.1", false},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 1}, "192.0.2.1", false},
		{&net.TCPAddr{IP: net.IP{1, 2}}, "", true},
		{strAddr("[fd00::1]:22"), "fd00::1", false},
		{strAddr("pipe"), "", true},
	}
	for _, tt := range tests {
		got, err := remoteAddr(tt.addr)
		if (err != nil) != tt.err || (err == nil && got.String() != tt.want) {
			t.Errorf("remoteAddr(%v) = %v, %v", tt.addr, got, err)
		}
	}
}
