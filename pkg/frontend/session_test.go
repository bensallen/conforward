package frontend

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/wire"
)

func TestNew(t *testing.T) {
	ok := Config{HostKey: signer(t), Auth: users{}.auth, Backend: &fakeBackend{}, Policy: defaultPolicy()}
	s, err := New(ok)
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.Groups == nil || s.log == nil || s.cfg.MaxChannelsPerConn != 64 || s.cfg.MaxChannelsPerUser != 256 {
		t.Errorf("defaults not applied: %+v", s.cfg)
	}
	for _, mod := range []func(*Config){
		func(c *Config) { c.HostKey = nil },
		func(c *Config) { c.Auth = nil },
		func(c *Config) { c.Backend = nil },
		func(c *Config) { c.Policy = nil },
	} {
		c := ok
		mod(&c)
		if _, err := New(c); err == nil {
			t.Error("New accepted incomplete config")
		}
	}
}

func TestAttachExec(t *testing.T) {
	tests := []struct {
		name   string
		user   string
		cmd    string
		mode   string
		status int
		stderr string
	}{
		{"policy rw", "alice", "node0001", "rw", 0, ""},
		{"policy ro", "alice", "node0003", "ro", 0, ""},
		{"force ro", "alice", "ro node0001", "ro", 0, ""},
		{"rw denied", "alice", "rw node0003", "", wire.ExitDenied, "node0003: access denied"},
		{"no access", "eve", "node0001", "", wire.ExitDenied, "node0001: access denied"},
		{"redirect", "alice", "node0100", "", wire.ExitRedirect, "node0100 is served by cf2.example:2222"},
		{"not collected", "alice", "node9999", "", wire.ExitError, "node9999 is not collected"},
		{"bad command", "alice", "node0001 extra", "", wire.ExitUsage, `unknown command "node0001"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, nil)
			if tt.status != 0 {
				r := h.run(tt.user, tt.cmd)
				if r.status != tt.status || !strings.Contains(r.stderr, tt.stderr) {
					t.Fatalf("got %+v, want status %d stderr %q", r, tt.status, tt.stderr)
				}
				return
			}
			l := h.start(h.dial(tt.user), tt.cmd, false)
			l.waitErr("[conforward] node000")
			l.waitErr(": mode (" + tt.mode + ")")
			l.detach()
		})
	}
}

func TestAttachIO(t *testing.T) {
	h := newHarness(t, nil)
	con := h.console("node0001")
	con.write("before\n")
	l := h.start(h.dial("alice"), "attach --replay 1K node0001", false)
	l.waitOut("before\n")
	l.waitErr("node0001: end of replay")
	con.write("live output\n")
	l.waitOut("live output\n")
	l.write("typed")
	waitFor(t, "input", func() bool { return con.input() == "typed" })
	if !l.req("break", nil) {
		t.Error("break refused")
	}
	waitFor(t, "break", func() bool { con.mu.Lock(); defer con.mu.Unlock(); return con.breaks == 1 })

	con.r.Event(time.Now(), ringEvent("disconnected", "bmc reset"))
	l.waitErr("node0001: disconnected (bmc reset)")

	con.mu.Lock()
	con.writeErr = errors.New("console not connected")
	con.breakErr = errors.New("no session")
	con.mu.Unlock()
	l.write("x")
	l.waitErr("input not sent: console not connected")
	if l.req("break", nil) {
		t.Error("failed break reported success")
	}
	l.waitErr("break failed: no session")
	if l.req("unknown", nil) {
		t.Error("unknown request accepted")
	}

	// EOF on input doesn't detach, so ssh HOST ro NODE </dev/null works.
	l.stdin.Close()
	con.write("after eof\n")
	l.waitOut("after eof")
	l.detach()
}

func TestReplayEmpty(t *testing.T) {
	h := newHarness(t, nil)
	l := h.start(h.dial("alice"), "attach --replay 1K node0001", false)
	l.waitErr("node0001: end of replay")
	l.detach()
}

func TestReadOnly(t *testing.T) {
	h := newHarness(t, nil)
	con := h.console("node0003")
	l := h.start(h.dial("alice"), "node0003", true)
	l.waitErr("mode (ro)\r\n")
	l.write("ignored")
	l.waitErr("node0003: read-only, input ignored")
	l.write("again")
	if l.req("break", nil) {
		t.Error("break accepted read-only")
	}
	l.waitErr("read-only, break ignored")
	time.Sleep(20 * time.Millisecond)
	if strings.Count(l.errs(), "input ignored") != 1 {
		t.Errorf("warned more than once: %q", l.errs())
	}
	if con.input() != "" {
		t.Errorf("read-only input reached console: %q", con.input())
	}
	l.detach()
}

func TestMultipleWriters(t *testing.T) {
	h := newHarness(t, nil)
	con := h.console("node0001")
	a := h.start(h.dial("alice"), "node0001", false)
	a.waitErr("mode (rw)")
	r := h.start(h.dial("root"), "node0001", false)
	r.waitErr("mode (rw)")
	a.waitErr("node0001: root attached (rw)")
	a.write("a")
	waitFor(t, "a", func() bool { return con.input() == "a" })
	r.write("r")
	waitFor(t, "ar", func() bool { return con.input() == "ar" })
	con.write("both see this\n")
	a.waitOut("both see this")
	r.waitOut("both see this")

	who := h.run("root", "who")
	sessions := jsonLines[wire.Session](t, who.stdout)
	if len(sessions) != 2 || sessions[0].User != "alice" || sessions[1].User != "root" || sessions[0].Mode != wire.ModeRW {
		t.Errorf("who: %+v", sessions)
	}
	r.detach()
	a.waitErr("node0001: root detached")
	a.detach()
}

func TestRWExclusive(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.RWExclusive = true })
	con := h.console("node0001")
	a, err := h.open(h.dial("alice"), wire.Attach{Node: "node0001"})
	if err != nil {
		t.Fatal(err)
	}
	a.waitErr(`"type":"mode","node":"node0001","message":"rw"`)
	r, err := h.open(h.dial("root"), wire.Attach{Node: "node0001"})
	if err != nil {
		t.Fatal(err)
	}
	r.waitErr(`"message":"ro"`)
	r.waitErr("alice is writing; attached read-only")
	r.write("dropped")
	r.waitErr("read-only, input ignored")

	mode := func(m wire.Mode) []byte { return []byte(`{"mode":"` + string(m) + `"}`) }
	if r.req(wire.ReqMode, mode(wire.ModeRW)) {
		t.Error("rw accepted while alice writes")
	}
	r.waitErr("alice is writing; take over to write")
	if !r.req(wire.ReqTakeover, nil) {
		t.Fatal("takeover refused")
	}
	a.waitErr("taken over by root; now read-only")
	r.write("root")
	waitFor(t, "root input", func() bool { return con.input() == "root" })
	a.write("alice")
	a.waitErr("read-only, input ignored")

	if !r.req(wire.ReqMode, mode(wire.ModeRO)) {
		t.Error("switch to ro refused")
	}
	if !a.req(wire.ReqMode, mode(wire.ModeRW)) {
		t.Error("rw refused after writer left")
	}
	for _, bad := range [][]byte{mode("xx"), []byte("{"), []byte(strings.Repeat(" ", wire.MaxRequest+1))} {
		if a.req(wire.ReqMode, bad) {
			t.Errorf("bad mode %q accepted", bad)
		}
	}

	b, err := h.open(h.dial("bob"), wire.Attach{Node: "node0001"})
	if err != nil {
		t.Fatal(err)
	}
	b.waitErr(`"message":"ro"`)
	if b.req(wire.ReqTakeover, nil) {
		t.Error("takeover without rw access")
	}
	b.waitErr("rw access denied")

	for _, l := range []*live{a, r, b} {
		l.detach()
	}
}

func TestSetPolicy(t *testing.T) {
	h := newHarness(t, nil)
	a := h.start(h.dial("alice"), "node0001", false)
	a.waitErr("mode (rw)")
	b := h.start(h.dial("bob"), "node0002", false)
	b.waitErr("mode (ro)")
	f := h.start(h.dial("bob"), "tail -f node0003", false)
	g := h.start(h.dial("alice"), "tail -f node0003", false)
	time.Sleep(50 * time.Millisecond)

	// alice keeps ro everywhere; bob loses everything.
	h.srv.SetPolicy(authz.New(authz.RW, []authz.Rule{{Users: []string{"alice"}, Access: authz.RO}}, authz.Admin{}))
	a.waitErr("node0001: access is now read-only")
	a.write("x")
	a.waitErr("read-only, input ignored")
	if st := b.wait(); st != wire.ExitDenied || !strings.Contains(b.errs(), "access to node0002 revoked") {
		t.Errorf("bob attach: status %d stderr %q", st, b.errs())
	}
	if st := f.wait(); st != wire.ExitDenied || !strings.Contains(f.errs(), "access to node0003 revoked") {
		t.Errorf("bob tail: status %d stderr %q", st, f.errs())
	}
	h.console("node0003").write("still here\n")
	g.waitOut("still here")
	g.detach()
	a.detach()
}

func TestKick(t *testing.T) {
	h := newHarness(t, nil)
	a := h.start(h.dial("alice"), "node0001", false)
	a.waitErr("mode (rw)")
	b := h.start(h.dial("bob"), "node0001", false)
	b.waitErr("mode (ro)")

	r := h.run("root", "kick --user bob node[0001-0002],node0100,node9999")
	got := jsonLines[wire.Result](t, r.stdout)
	want := []wire.Result{{Node: "node0001", Count: 1}, {Node: "node0002"}, {Node: "node0100", Owner: "cf2.example:2222"}, {Node: "node9999", Error: "not collected"}}
	if len(got) != len(want) {
		t.Fatalf("kick: %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("kick[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if st := b.wait(); st != wire.ExitKicked || !strings.Contains(b.errs(), "node0001: detached by root") {
		t.Errorf("bob: status %d stderr %q", st, b.errs())
	}
	if r := h.run("root", "kick node0001"); !strings.Contains(r.stdout, `"count":1`) {
		t.Errorf("kick all: %+v", r)
	}
	if st := a.wait(); st != wire.ExitKicked {
		t.Errorf("alice: status %d", st)
	}
}

// TestKickStalled checks a kick reaches a client that stopped reading.
func TestKickStalled(t *testing.T) {
	h := newTunedHarness(t, nil, func(s *Server) { s.drainTimeout = time.Second })
	c := h.dial("alice")
	ch, reqs, err := c.OpenChannel(wire.ChanAttach, wire.Encode(wire.Attach{Node: "node0001"}))
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	go io.Copy(io.Discard, ch.Stderr())
	// Fill the 2 MiB channel window while the client reads nothing.
	con := h.console("node0001")
	big := strings.Repeat("x", 16<<10)
	stalled := func() bool {
		for range 16 {
			con.write(big)
			time.Sleep(time.Millisecond)
		}
		h.srv.mu.Lock()
		defer h.srv.mu.Unlock()
		for ss := range h.srv.consoles["node0001"].all {
			return ss.st.ch != nil && con.r.Stats().Head > 3<<20
		}
		return false
	}
	waitFor(t, "stall", stalled)
	if r := h.run("root", "kick node0001"); !strings.Contains(r.stdout, `"count":1`) {
		t.Fatalf("kick: %+v", r)
	}
	// Still blocked: the session can't finish while its write is stuck.
	time.Sleep(200 * time.Millisecond)
	if h.srv.sessionCounts()["node0001"] != 1 {
		t.Fatal("session ended without the drain timeout; it was not stalled")
	}
	// The client never reads; the server must give up on its own.
	waitFor(t, "unregister without reading", func() bool { return h.srv.sessionCounts()["node0001"] == 0 })
}

func TestConsoleRemoved(t *testing.T) {
	h := newHarness(t, nil)
	l := h.start(h.dial("alice"), "node0001", false)
	l.waitErr("mode (rw)")
	h.console("node0001").r.Close()
	if st := l.wait(); st != wire.ExitError || !strings.Contains(l.errs(), "node0001: console removed") {
		t.Errorf("status %d stderr %q", st, l.errs())
	}
}

func TestLibraryAttachRejected(t *testing.T) {
	h := newHarness(t, nil)
	c := h.dial("alice")
	tests := []struct {
		channel string
		payload string
		reason  ssh.RejectionReason
		msg     string
	}{
		{wire.ChanAttach, `{"node":"node0100"}`, ssh.Prohibited, `redirect {"node":"node0100","owner":"cf2.example:2222"}`},
		{wire.ChanAttach, `{"node":"node0003","mode":"rw"}`, ssh.Prohibited, "node0003: access denied"},
		{wire.ChanAttach, `{"node":"node0001","extra":1}`, ssh.Prohibited, `unknown field "extra"`},
		{"x11", "", ssh.UnknownChannelType, "unknown channel type"},
		{"direct-tcpip", "", ssh.UnknownChannelType, "unknown channel type"},
	}
	for _, tt := range tests {
		_, _, err := c.OpenChannel(tt.channel, []byte(tt.payload))
		var oe *ssh.OpenChannelError
		if !errors.As(err, &oe) || oe.Reason != tt.reason || !strings.Contains(oe.Message, tt.msg) {
			t.Errorf("%s %s: %v, want %v %q", tt.channel, tt.payload, err, tt.reason, tt.msg)
		}
	}
}

func TestChannelLimits(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.MaxChannelsPerConn, c.MaxChannelsPerUser = 2, 3 })
	c1, c2 := h.dial("alice"), h.dial("alice")
	var open []*live
	for _, c := range []*ssh.Client{c1, c1, c2} {
		l, err := h.open(c, wire.Attach{Node: "node0003"})
		if err != nil {
			t.Fatal(err)
		}
		l.waitErr(`"type":"mode"`)
		open = append(open, l)
	}
	for _, c := range []*ssh.Client{c1, c2} {
		_, err := h.open(c, wire.Attach{Node: "node0003"})
		var oe *ssh.OpenChannelError
		if !errors.As(err, &oe) || oe.Reason != ssh.ResourceShortage {
			t.Errorf("over limit: %v", err)
		}
	}
	// Other users have their own limit.
	b, err := h.open(h.dial("bob"), wire.Attach{Node: "node0003"})
	if err != nil {
		t.Fatal(err)
	}
	open = append(open, b)
	open[0].detach()
	waitFor(t, "slot freed", func() bool {
		l, err := h.open(c1, wire.Attach{Node: "node0003"})
		if err != nil {
			return false
		}
		open = append(open, l)
		return true
	})
	for _, l := range open[1:] {
		l.detach()
	}
}

func ringEvent(typ, reason string) ring.Event { return ring.Event{Type: typ, Reason: reason} }
