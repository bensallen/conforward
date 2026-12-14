package frontend

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/wire"
)

func TestLastLines(t *testing.T) {
	tests := []struct {
		data string
		n    int
		want string
	}{
		{"", 3, ""},
		{"a\nb\nc\n", 2, "b\nc\n"},
		{"a\nb\nc", 2, "b\nc"},
		{"a\nb\nc\n", 5, "a\nb\nc\n"},
		{"a\nb\nc\n", 1, "c\n"},
		{"\n\n", 1, "\n"},
		{"abc", 1, "abc"},
	}
	for _, tt := range tests {
		if got := tt.data[lastLines([]byte(tt.data), tt.n):]; got != tt.want {
			t.Errorf("lastLines(%q, %d) = %q, want %q", tt.data, tt.n, got, tt.want)
		}
	}
}

func TestTail(t *testing.T) {
	h := newHarness(t, nil)
	n1, n2 := h.console("node0001"), h.console("node0002")
	for i := range 15 {
		n1.write(strings.Repeat("x", i) + "\n")
	}
	n1.write("partial")
	n2.write("two-a\ntwo-b\n")
	n2.r.Event(time.Now(), ringEvent("connected", ""))
	n2.write("two-c\n")

	tests := []struct {
		name   string
		user   string
		cmd    string
		stdout string
		stderr []string
		status int
	}{
		{"default 10 lines", "alice", "tail node0001",
			strings.Join([]string{"xxxxxx", "xxxxxxx", "xxxxxxxx", "xxxxxxxxx", "xxxxxxxxxx", "xxxxxxxxxxx", "xxxxxxxxxxxx", "xxxxxxxxxxxxx", "xxxxxxxxxxxxxx", "partial"}, "\n"), nil, 0},
		{"lines", "alice", "tail -n 2 node0001", "xxxxxxxxxxxxxx\npartial", nil, 0},
		{"bytes", "alice", "tail -c 4 node0001", "tial", nil, 0},
		{"event in range", "alice", "tail -n 2 node0002", "two-b\ntwo-c\n", []string{"node0002: connected"}, 0},
		{"event at start", "alice", "tail -n 1 node0002", "two-c\n", []string{"node0002: connected"}, 0},
		{"event before start", "alice", "tail -c 3 node0002", "-c\n", nil, 0},
		{"multi prefixed", "alice", "tail -n 1 node[0001-0002]", "node0001: partial\nnode0002: two-c\n", []string{"node0002: connected"}, 0},
		{"mixed", "bob", "tail -n 1 node0002,node0100,node0200,node9999", "node0002: two-c\n",
			[]string{"node0100 is served by cf2.example:2222", "node0200 is served by cf3.example:2222", "node9999: not collected"}, 0},
		{"denied", "eve", "tail node0001", "", []string{"node0001: access denied"}, wire.ExitDenied},
		{"remote only", "alice", "tail node[0100-0101]", "", []string{"node[0100-0101] is served by cf2.example:2222"}, wire.ExitRedirect},
		{"missing only", "alice", "tail node9999", "", []string{"node9999: not collected"}, wire.ExitError},
		{"bad nodeset", "alice", "tail node[1-", "", []string{"[conforward] "}, wire.ExitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := h.run(tt.user, tt.cmd)
			if r.status != tt.status || (tt.status == 0 && r.stdout != tt.stdout) {
				t.Errorf("got status %d stdout %q, want %d %q (stderr %q)", r.status, r.stdout, tt.status, tt.stdout, r.stderr)
			}
			for _, s := range tt.stderr {
				if !strings.Contains(r.stderr, s) {
					t.Errorf("stderr %q missing %q", r.stderr, s)
				}
			}
			if len(tt.stderr) == 0 && r.stderr != "" {
				t.Errorf("unexpected stderr %q", r.stderr)
			}
		})
	}
}

func TestTailFollow(t *testing.T) {
	h := newHarness(t, nil)
	n1, n3 := h.console("node0001"), h.console("node0003")
	n1.write("old\n")
	l := h.start(h.dial("alice"), "tail -f -n 1 node0001,node0003", false)
	l.waitOut("node0001: old\n")
	n3.write("half")
	n1.write("new\n")
	l.waitOut("node0001: new\n")
	n3.write(" line\n")
	l.waitOut("node0003: half line\n")
	n1.r.Event(time.Now(), ringEvent("disconnected", "gone"))
	l.waitErr("node0001: disconnected (gone)")
	n3.write("no newline")
	time.Sleep(20 * time.Millisecond)
	h.console("node0003").r.Close()
	l.waitOut("node0003: no newline\n")
	l.detach()
}

// TestFollowLost checks that tail -f and attach report output dropped
// while the client wasn't reading.
func TestFollowLost(t *testing.T) {
	for _, cmd := range []wire.Command{wire.Tail{Nodes: "node0001", Follow: true}, wire.Attach{Node: "node0001"}} {
		t.Run(cmd.Channel(), func(t *testing.T) {
			h := newHarness(t, nil)
			ch, reqs, err := h.dial("alice").OpenChannel(cmd.Channel(), wire.Encode(cmd))
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(reqs)
			con := h.console("node0001")
			big := strings.Repeat("y", 16<<10)
			// Write well past the 2 MiB window plus the 64 KiB ring.
			for range 256 {
				con.write(big)
				time.Sleep(100 * time.Microsecond)
			}
			var mu sync.Mutex
			var stderr bytes.Buffer
			go io.Copy(lockedWriter{&mu, &stderr}, ch.Stderr())
			go io.Copy(io.Discard, ch)
			waitFor(t, "lost event", func() bool {
				mu.Lock()
				defer mu.Unlock()
				return strings.Contains(stderr.String(), `"type":"lost","node":"node0001","lost":`)
			})
			ch.Close()
		})
	}
}

func TestTailLibrary(t *testing.T) {
	h := newHarness(t, nil)
	con := h.console("node0002")
	con.write("one\ntwo\n")
	con.r.Event(time.Now(), ringEvent("connected", ""))
	l, err := h.open(h.dial("alice"), wire.Tail{Nodes: "node0002,node0100", Lines: 5})
	if err != nil {
		t.Fatal(err)
	}
	if st := l.wait(); st != 0 {
		t.Fatalf("status %d stderr %q", st, l.errs())
	}
	recs := jsonLines[wire.Record](t, l.out())
	if len(recs) != 2 || string(recs[0].Data) != "one\ntwo\n" || recs[0].Offset != 0 || recs[1].Event == nil || recs[1].Event.Type != "connected" {
		t.Errorf("records %+v", recs)
	}
	evs := jsonLines[wire.Event](t, l.errs())
	if len(evs) != 1 || evs[0].Type != wire.EventRedirect || evs[0].Owner != "cf2.example:2222" || evs[0].Nodes != "node0100" {
		t.Errorf("events %+v", evs)
	}
}

func TestTailFollowLimit(t *testing.T) {
	h := newHarness(t, nil)
	for i := range wire.MaxFollow + 1 {
		h.backend.consoles[nodeName(i)] = newConsole()
	}
	r := h.run("root", "tail -f n[00000-10000]")
	if r.status != wire.ExitUsage || !strings.Contains(r.stderr, "at most 10000") {
		t.Errorf("%+v", r)
	}
}

func nodeName(i int) string { return "n" + strings.Repeat("0", 5-len(itoa(i))) + itoa(i) }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestNodes(t *testing.T) {
	h := newHarness(t, nil)
	h.console("node0001").write("abc")
	a := h.start(h.dial("alice"), "node0001", false)
	a.waitErr("mode (rw)")

	r := h.run("bob", "nodes node0001,node0100,node9999")
	got := jsonLines[wire.NodeStatus](t, r.stdout)
	if len(got) != 3 || got[0].State != string(collector.StateUp) || got[0].BytesIn != 3 || got[0].Sessions != 1 ||
		got[1].State != wire.StateRemote || got[1].Owner != "cf2.example:2222" || got[2].State != wire.StateNotCollected {
		t.Errorf("nodes: %+v", got)
	}
	if r := h.run("bob", "nodes"); len(jsonLines[wire.NodeStatus](t, r.stdout)) != 3 {
		t.Errorf("nodes, all: %q", r.stdout)
	}
	if r := h.run("eve", "nodes"); r.stdout != "" || r.status != 0 {
		t.Errorf("eve sees nodes: %+v", r)
	}
	if r := h.run("root", "nodes"); len(jsonLines[wire.NodeStatus](t, r.stdout)) != 3 {
		t.Errorf("admin nodes: %q", r.stdout)
	}
	if r := h.run("bob", "nodes node[x"); r.status != wire.ExitUsage {
		t.Errorf("bad nodeset: %+v", r)
	}
	a.detach()
}

func TestStatus(t *testing.T) {
	h := newHarness(t, nil)
	a := h.start(h.dial("alice"), "node0001", false)
	a.waitErr("mode (rw)")
	r := h.run("eve", "status")
	got := jsonLines[wire.InstanceStatus](t, r.stdout)
	if len(got) != 1 || got[0].Consoles != 3 || got[0].States["up"] != 3 || got[0].Sessions != 1 ||
		got[0].Instance != "cf1.example:2222" || got[0].Fingerprint != "4a53abe3c0fd" {
		t.Errorf("status: %+v", got)
	}
	a.detach()
}

func TestAdmin(t *testing.T) {
	h := newHarness(t, nil)
	a := h.start(h.dial("alice"), "node0001", false)
	a.waitErr("mode (rw)")
	tests := []struct {
		name   string
		user   string
		cmd    string
		status int
		stdout []string
		stderr string
	}{
		{"who denied", "alice", "who", wire.ExitDenied, nil, "who: admin access required"},
		{"reconnect denied", "alice", "reconnect node0001", wire.ExitDenied, nil, "reconnect: admin access required"},
		{"kick denied", "bob", "kick node0001", wire.ExitDenied, nil, "kick: admin access required"},
		{"rekey denied", "bob", "rekey node0001", wire.ExitDenied, nil, "rekey: admin access required"},
		{"who", "root", "who node0001", 0, []string{`"node":"node0001","user":"alice","mode":"rw"`}, ""},
		{"who other node", "root", "who node0002", 0, nil, ""},
		{"who bad nodeset", "root", "who node[", wire.ExitUsage, nil, ""},
		{"reconnect", "root", "reconnect node[0001-0002],node0200", 0,
			[]string{`{"node":"node0001"}`, `{"node":"node0002"}`, `{"node":"node0200","owner":"cf3.example:2222"}`}, ""},
		{"reconnect bad nodeset", "root", "reconnect ,", wire.ExitUsage, nil, ""},
		{"rekey", "root", "rekey node0003", 0, []string{`{"node":"node0003"}`}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := h.run(tt.user, tt.cmd)
			if r.status != tt.status || !strings.Contains(r.stderr, tt.stderr) {
				t.Fatalf("got %+v", r)
			}
			for _, s := range tt.stdout {
				if !strings.Contains(r.stdout, s) {
					t.Errorf("stdout %q missing %q", r.stdout, s)
				}
			}
			if len(tt.stdout) == 0 && r.stdout != "" {
				t.Errorf("unexpected stdout %q", r.stdout)
			}
		})
	}
	h.console("node0001").mu.Lock()
	if n := h.console("node0001").reconnects; n != 1 {
		t.Errorf("reconnects %d", n)
	}
	h.console("node0001").mu.Unlock()
	h.backend.rekeyErr = errors.New("no tofu entry")
	if r := h.run("root", "rekey node0002"); !strings.Contains(r.stdout, `"error":"no tofu entry"`) {
		t.Errorf("rekey error: %+v", r)
	}
	if len(h.backend.rekeys) != 2 {
		t.Errorf("rekeys %v", h.backend.rekeys)
	}
	a.detach()
}

func TestAdminLibrary(t *testing.T) {
	h := newHarness(t, nil)
	c := h.dial("root")
	for _, cmd := range []wire.Command{wire.Who{}, wire.Reconnect{Nodes: "node0001"}, wire.Kick{Nodes: "node0001"},
		wire.Rekey{Nodes: "node0001"}, wire.Nodes{}, wire.Status{}} {
		l, err := h.open(c, cmd)
		if err != nil {
			t.Fatalf("%T: %v", cmd, err)
		}
		if st := l.wait(); st != 0 {
			t.Errorf("%T: status %d stderr %q", cmd, st, l.errs())
		}
	}
	l, err := h.open(h.dial("bob"), wire.Who{})
	if err != nil {
		t.Fatal(err)
	}
	if st := l.wait(); st != wire.ExitDenied || !strings.Contains(l.errs(), `"type":"error","message":"who: admin access required"`) {
		t.Errorf("bob who: %d %q", st, l.errs())
	}
}

func TestCommandChannelRequests(t *testing.T) {
	h := newHarness(t, nil)
	l, err := h.open(h.dial("alice"), wire.Tail{Nodes: "node0001", Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if l.req("break", nil) || l.req(wire.ReqTakeover, nil) {
		t.Error("console request accepted on a tail channel")
	}
	l.detach()
}

func TestHelp(t *testing.T) {
	h := newHarness(t, nil)
	for _, cmd := range []string{"help", "--help", ""} {
		r := h.run("eve", cmd)
		if r.status != 0 || r.stdout != wire.Usage {
			t.Errorf("%q: %+v", cmd, r)
		}
	}
	c := h.dial("alice")
	s, _ := c.NewSession()
	defer s.Close()
	if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	out, err := s.Output("help")
	if err != nil || !strings.HasSuffix(string(out), "rekey NODESET\r\n") {
		t.Errorf("pty help: %q %v", out, err)
	}
}

func TestSessionChannel(t *testing.T) {
	h := newHarness(t, nil)
	c := h.dial("bob")

	// bob's key has no-pty: the pty request is refused, the session still works.
	s, _ := c.NewSession()
	if err := s.RequestPty("xterm", 24, 80, nil); err == nil {
		t.Error("pty granted to a no-pty key")
	}
	if out, err := s.Output("status"); err != nil || !strings.Contains(string(out), `"consoles":3`) {
		t.Errorf("status after refused pty: %q %v", out, err)
	}

	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	for _, tt := range []struct {
		typ     string
		payload []byte
		want    bool
	}{
		{"env", ssh.Marshal(struct{ K, V string }{"A", "b"}), false},
		{"exec", []byte{1, 2}, false}, // malformed
		{"break", nil, false},         // nothing attached yet
		{"subsystem", ssh.Marshal(struct{ S string }{"sftp"}), false},
		{"exec", ssh.Marshal(struct{ C string }{"tail -f node0003"}), true},
		{"exec", ssh.Marshal(struct{ C string }{"status"}), false}, // second command
		{"pty-req", nil, false},                                    // after the command started
		{"break", nil, false},                                      // not an attach
	} {
		if ok, err := ch.SendRequest(tt.typ, true, tt.payload); err != nil || ok != tt.want {
			t.Errorf("%s: ok=%v err=%v", tt.typ, ok, err)
		}
	}
	ch.Close()

	// A session closed without a command.
	ch2, reqs2, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs2)
	ch2.Close()

	// Global requests are refused.
	if ok, _, _ := c.SendRequest("tcpip-forward", true, nil); ok {
		t.Error("tcpip-forward accepted")
	}
}
