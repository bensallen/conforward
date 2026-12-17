package wire

import (
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// checkCommand asserts invariants every accepted command must hold.
func checkCommand(t *testing.T, in string, cmd Command) {
	t.Helper()
	if cmd == nil {
		t.Fatalf("%q: nil command without error", in)
	}
	if err := cmd.validate(); err != nil {
		t.Fatalf("%q: accepted %#v fails validate: %v", in, cmd, err)
	}
	var names []string
	switch c := cmd.(type) {
	case Attach:
		names = []string{c.Node}
		if c.Node == "" || c.Replay < 0 || c.Replay > MaxReplay {
			t.Fatalf("%q: bad attach %#v", in, c)
		}
	case Tail:
		names = []string{c.Nodes}
		if c.Lines < 0 || c.Bytes < 0 || c.Lines > MaxReplay || c.Bytes > MaxReplay {
			t.Fatalf("%q: bad tail %#v", in, c)
		}
	case Grep:
		names = []string{c.Nodes, c.Pattern}
		if len(c.Pattern) > MaxPattern || !c.Since.IsZero() && !c.Until.IsZero() && !c.Since.Before(c.Until) {
			t.Fatalf("%q: bad grep %#v", in, c)
		}
	case Nodes:
		names = []string{c.Nodes}
	case Who:
		names = []string{c.Nodes}
	case Reconnect:
		names = []string{c.Nodes}
	case Kick:
		names = []string{c.Nodes, c.User}
	case Rekey:
		names = []string{c.Nodes}
	case Status, Help:
	default:
		t.Fatalf("%q: unexpected type %T", in, cmd)
	}
	for _, n := range names {
		for _, r := range n {
			if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
				t.Fatalf("%q: accepted non-printing %q in %q", in, r, n)
			}
		}
	}
	if cmd.Channel() == "" {
		return
	}
	// Whatever the exec path accepts, the library path accepts the same.
	got, err := DecodeChannel(cmd.Channel(), Encode(cmd))
	if err != nil || !reflect.DeepEqual(got, cmd) {
		t.Fatalf("%q: round trip %#v: got %#v, %v", in, cmd, got, err)
	}
}

func FuzzParseCommand(f *testing.F) {
	for _, s := range []string{
		"", "help", "node01", "ro node01", "rw node01", "attach --rw --replay 16K node01",
		"attach --replay=2MiB n1", "tail -n 200 -f node[01-04]", "tail -c 5 n1", "tail --lines=5 n1",
		"nodes", "nodes @compute", "status", "who n[1-2]", "reconnect n1", "kick --user alice n1",
		"rekey n1", "-x", "tail -n -1 n1", "ro --rw n1", "attach --replay 1024MiB n1",
		"tail -nf n1", "kick --user= n1", "attach -- n1", "tail -- -n", "node01\x00",
		"grep panic n1", "grep --since 2h --until 1h a n[1-2]", "grep --since 2026-12-01 x n1",
		"grep --since 2026-12-01T10:00:00+05:00 (a|b)+ n1", "grep --since 9999999h a n1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		cmd, err := ParseCommand(s)
		if err != nil {
			if cmd != nil {
				t.Fatalf("%q: command %#v with error %v", s, cmd, err)
			}
			return
		}
		if len(s) > MaxRequest {
			t.Fatalf("accepted %d byte command", len(s))
		}
		if strings.TrimSpace(s) == "" {
			if _, ok := cmd.(Help); !ok {
				t.Fatalf("%q: blank command parsed as %#v", s, cmd)
			}
		}
		checkCommand(t, s, cmd)
	})
}

func FuzzDecodeChannel(f *testing.F) {
	chans := []string{ChanAttach, ChanTail, ChanNodes, ChanStatus, ChanWho, ChanReconnect, ChanKick, ChanRekey, ChanGrep}
	for i, p := range []string{
		`{"node":"n1","mode":"ro","replay":10}`, `{"nodes":"n[1-2]","lines":5,"follow":true}`,
		`{"nodes":"n1"}`, `{}`, ``, `{"nodes":"n1"}`, `{"nodes":"n1","user":"bob"}`, `{"nodes":"n1"}`,
		`{"pattern":"a","nodes":"n1","since":"2026-12-01T00:00:00Z","until":"2026-12-02T00:00:00+01:00"}`,
		`{"node":"n1"}{}`, `null`, `{"node":"\u0000"}`, `{"replay":1e99}`, `{"node":"n1","Node":"n2"}`,
	} {
		f.Add(uint8(i), []byte(p))
	}
	f.Fuzz(func(t *testing.T, ci uint8, payload []byte) {
		channel := chans[int(ci)%len(chans)]
		cmd, err := DecodeChannel(channel, payload)
		if err != nil {
			if cmd != nil {
				t.Fatalf("command %#v with error %v", cmd, err)
			}
			return
		}
		if len(payload) > MaxRequest {
			t.Fatalf("accepted %d byte payload", len(payload))
		}
		if cmd.Channel() != channel {
			t.Fatalf("%s decoded as %T", channel, cmd)
		}
		checkCommand(t, string(payload), cmd)
	})
}

func FuzzParseSize(f *testing.F) {
	for _, s := range []string{"0", "512", "4K", "4KiB", "1M", "1024MiB", "1025M", "-1", "+5", "0x10", "1_000"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := ParseSize(s)
		if err != nil {
			return
		}
		if n < 0 || n > MaxReplay {
			t.Fatalf("ParseSize(%q) = %d, out of range", s, n)
		}
	})
}

// FuzzPrintable checks that Printable output holds only graphic runes
// and keeps the rune count.
func FuzzPrintable(f *testing.F) {
	for _, s := range []string{"ok", "\x1b[31m", "\u009b", "\xff\xfe", "\u202e", "tab\there"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p := Printable(s)
		if !utf8.ValidString(p) || utf8.RuneCountInString(p) != utf8.RuneCountInString(s) {
			t.Fatalf("%q -> %q", s, p)
		}
		for _, r := range p {
			if !unicode.IsGraphic(r) {
				t.Fatalf("%q -> %q has %U", s, p, r)
			}
		}
	})
}
