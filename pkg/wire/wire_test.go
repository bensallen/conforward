package wire

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseCommand(t *testing.T) {
	tests := []struct {
		in   string
		want Command
		err  string
	}{
		{"", Help{}, ""},
		{"   ", Help{}, ""},
		{"help", Help{}, ""},
		{"-h", Help{}, ""},
		{"node01", Attach{Node: "node01"}, ""},
		{"  node01  ", Attach{Node: "node01"}, ""},
		{"ro node01", Attach{Node: "node01", Mode: ModeRO}, ""},
		{"rw node01", Attach{Node: "node01", Mode: ModeRW}, ""},
		{"attach node01", Attach{Node: "node01"}, ""},
		{"console --ro node01", Attach{Node: "node01", Mode: ModeRO}, ""},
		{"attach --rw --replay 16K node01", Attach{Node: "node01", Mode: ModeRW, Replay: 16 << 10}, ""},
		{"attach --replay=2MiB node01", Attach{Node: "node01", Replay: 2 << 20}, ""},
		{"attach --replay 100 node01", Attach{Node: "node01", Replay: 100}, ""},
		{"ro --rw node01", nil, "--ro and --rw conflict"},
		{"attach --replay x node01", nil, `size "x"`},
		{"attach --replay 2048M node01", nil, `size "2048M"`},
		{"attach --replay -1 node01", nil, `size "-1"`},
		{"attach", nil, "attach: missing operand"},
		{"attach a b", nil, `attach: unexpected arguments ["b"]`},
		{"attach --bogus n1", nil, "unknown flag: --bogus"},
		{"tail node[01-04]", Tail{Nodes: "node[01-04]"}, ""},
		{"tail -n 200 -f node[01-04]", Tail{Nodes: "node[01-04]", Lines: 200, Follow: true}, ""},
		{"tail -c 1024 n1", Tail{Nodes: "n1", Bytes: 1024}, ""},
		{"tail --lines=5 --follow n1", Tail{Nodes: "n1", Lines: 5, Follow: true}, ""},
		{"tail -n -5 n1", nil, "want 0 to"},
		{"tail -n 99999999999999999999 n1", nil, "invalid argument"},
		{"tail -n 2000000000 n1", nil, "want 0 to"},
		{"tail", nil, "tail: missing operand"},
		{"nodes", Nodes{}, ""},
		{"nodes @compute", Nodes{Nodes: "@compute"}, ""},
		{"status", Status{}, ""},
		{"status x", nil, "status: takes no arguments"},
		{"who", Who{}, ""},
		{"who n[1-2]", Who{Nodes: "n[1-2]"}, ""},
		{"reconnect n1", Reconnect{Nodes: "n1"}, ""},
		{"reconnect", nil, "missing operand"},
		{"kick n1", Kick{Nodes: "n1"}, ""},
		{"kick --user alice n1", Kick{Nodes: "n1", User: "alice"}, ""},
		{"kick --user al\x01ice n1", nil, "user \"al\\x01ice\": invalid character"},
		{"rekey n1", Rekey{Nodes: "n1"}, ""},
		{"node01 extra", nil, `unknown command "node01"`},
		{"-x", nil, `unknown command "-x"`},
		{"tail n\x1b[2J", nil, "invalid character"},
		{"tail n\xff", nil, "invalid character"},
		{"n\u200b1", nil, "invalid character"},
		{strings.Repeat("a", MaxRequest+1), nil, "command over 4096 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseCommand(tt.in)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestDecodeChannel(t *testing.T) {
	tests := []struct {
		channel string
		payload string
		want    Command
		err     string
	}{
		{ChanAttach, `{"node":"n1","mode":"ro","replay":10}`, Attach{Node: "n1", Mode: ModeRO, Replay: 10}, ""},
		{ChanAttach, ` {"node":"n1"} `, Attach{Node: "n1"}, ""},
		{ChanAttach, `{"node":"n1","mode":"admin"}`, nil, `mode "admin"`},
		{ChanAttach, `{"node":"n1","replay":-1}`, nil, "replay -1"},
		{ChanAttach, `{"node":"n1","replay":1073741825}`, nil, "replay 1073741825"},
		{ChanAttach, `{}`, nil, "node is required"},
		{ChanAttach, ``, nil, "node is required"},
		{ChanAttach, `{"node":"n1"}{"node":"n2"}`, nil, "trailing data"},
		{ChanAttach, `{"node":"n1"} x`, nil, "trailing data"},
		{ChanAttach, `{"node":"n1","x":1}`, nil, `unknown field "x"`},
		{ChanAttach, `{"node":1}`, nil, "cannot unmarshal"},
		{ChanAttach, `[`, nil, "unexpected EOF"},
		{ChanAttach, `null`, nil, "node is required"},
		{ChanAttach, `{"node":"n1\n"}`, nil, "invalid character"},
		{ChanTail, `{"nodes":"n[1-2]","lines":5,"follow":true}`, Tail{Nodes: "n[1-2]", Lines: 5, Follow: true}, ""},
		{ChanTail, `{"nodes":"n1","bytes":-1}`, nil, "want 0 to"},
		{ChanNodes, ``, Nodes{}, ""},
		{ChanNodes, `{"nodes":"n1"}`, Nodes{Nodes: "n1"}, ""},
		{ChanStatus, `{}`, Status{}, ""},
		{ChanStatus, `{"x":1}`, nil, "unknown field"},
		{ChanWho, ``, Who{}, ""},
		{ChanReconnect, `{"nodes":"n1"}`, Reconnect{Nodes: "n1"}, ""},
		{ChanReconnect, `{}`, nil, "nodes is required"},
		{ChanKick, `{"nodes":"n1","user":"bob"}`, Kick{Nodes: "n1", User: "bob"}, ""},
		{ChanKick, `{"user":"bob"}`, nil, "nodes is required"},
		{ChanRekey, `{"nodes":"n1"}`, Rekey{Nodes: "n1"}, ""},
		{"session", ``, nil, "unknown channel type"},
		{"x" + Namespace, ``, nil, "unknown channel type"},
		{ChanAttach, `{"node":"` + strings.Repeat("a", MaxRequest) + `"}`, nil, "request over 4096 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.channel+" "+tt.payload, func(t *testing.T) {
			got, err := DecodeChannel(tt.channel, []byte(tt.payload))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %#v, want %#v", got, tt.want)
			}
		})
	}
	if _, err := DecodeChannel("x", nil); !errors.Is(err, ErrUnknownChannel) {
		t.Errorf("unknown channel error %v", err)
	}
}

// TestRoundTrip checks every command survives Encode and DecodeChannel,
// and that Channel names are distinct.
func TestRoundTrip(t *testing.T) {
	cmds := []Command{
		Attach{Node: "n1", Mode: ModeRW, Replay: 5}, Tail{Nodes: "n[1-2]", Lines: 3, Bytes: 4, Follow: true},
		Nodes{Nodes: "n1"}, Status{}, Who{Nodes: "n1"}, Reconnect{Nodes: "n1"}, Kick{Nodes: "n1", User: "u"}, Rekey{Nodes: "n1"},
	}
	seen := map[string]bool{}
	for _, c := range cmds {
		if seen[c.Channel()] {
			t.Errorf("duplicate channel %s", c.Channel())
		}
		seen[c.Channel()] = true
		got, err := DecodeChannel(c.Channel(), Encode(c))
		if err != nil || !reflect.DeepEqual(got, c) {
			t.Errorf("%#v: got %#v, %v", c, got, err)
		}
	}
	if (Help{}).Channel() != "" {
		t.Error("Help has a channel")
	}
	if deref(Help{}) != (Help{}) {
		t.Error("deref Help")
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		in   string
		want int
		err  bool
	}{
		{"0", 0, false},
		{"512", 512, false},
		{"4K", 4096, false},
		{"4KiB", 4096, false},
		{"1M", 1 << 20, false},
		{"1024MiB", 1 << 30, false},
		{"1025M", 0, true},
		{"1073741825", 0, true},
		{"", 0, true},
		{"K", 0, true},
		{"1G", 0, true},
		{"-1K", 0, true},
		{"1.5K", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseSize(tt.in)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ParseSize(%q) = %d, %v", tt.in, got, err)
		}
	}
}
