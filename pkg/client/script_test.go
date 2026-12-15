package client

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/wire"
)

// reply is a scripted answer to one channel open.
type reply struct {
	reject string // reject with this message
	stdout string
	stderr string
	status int // -1 sends no exit-status
	raw    []byte
}

// scripted starts an SSH server that answers each channel with
// script(channel type, payload).
func scripted(t *testing.T, script func(typ string, payload []byte) reply) string {
	t.Helper()
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					r := script(nch.ChannelType(), nch.ExtraData())
					if r.reject != "" {
						nch.Reject(ssh.Prohibited, r.reject)
						continue
					}
					ch, creqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go ssh.DiscardRequests(creqs)
					go func() {
						ch.Stderr().Write([]byte(r.stderr))
						ch.Write([]byte(r.stdout))
						switch {
						case r.raw != nil:
							ch.SendRequest("exit-status", true, r.raw)
						case r.status >= 0:
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(r.status)}))
						}
						ch.Close()
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func dialScripted(t *testing.T, addr string) *Client {
	t.Helper()
	cl, err := Dial(context.Background(), addr, Config{
		User: "alice", Auth: []ssh.AuthMethod{ssh.Password("x")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

func TestMalformedReplies(t *testing.T) {
	long := strings.Repeat("x", maxLine+1)
	tests := []struct {
		name string
		r    reply
		call func(*Client) error
		want string
	}{
		{"status bad json", reply{stdout: "{\n"}, func(c *Client) error { _, err := c.Status(ctxT(t)); return err }, "bad reply"},
		{"status two replies", reply{stdout: "{}\n{}\n"}, func(c *Client) error { _, err := c.Status(ctxT(t)); return err }, "got 2 replies"},
		{"line too long", reply{stdout: long}, func(c *Client) error { _, err := c.Nodes(ctxT(t), ""); return err }, "too long"},
		{"no exit status", reply{status: -1}, func(c *Client) error { _, err := c.Nodes(ctxT(t), ""); return err }, "without exit status"},
		{"bad exit status", reply{raw: []byte{1}}, func(c *Client) error { _, err := c.Nodes(ctxT(t), ""); return err }, "without exit status"},
		{"exit status capped", reply{status: 1 << 20, stderr: "not json\n\n"}, func(c *Client) error { _, err := c.Nodes(ctxT(t), ""); return err }, "exit status 255"},
		// The client closes the channel. The exit status can arrive first.
		{"stderr too long", reply{stderr: long, status: 0}, func(c *Client) error { c.Nodes(ctxT(t), ""); return nil }, ""},
		{"record bad json", reply{stdout: "[]\n"}, func(c *Client) error {
			return c.Tail(ctxT(t), "n1", TailOptions{}, func(wire.Record) error { return nil })
		}, "bad record"},
		{"record no node", reply{stdout: "{}\n"}, func(c *Client) error {
			return c.Tail(ctxT(t), "n1", TailOptions{}, func(wire.Record) error { return nil })
		}, "no node"},
		{"who bad nodes reply", reply{stdout: "{\n"}, func(c *Client) error { _, err := c.Who(ctxT(t), "n1"); return err }, "bad reply"},
		{"rejected", reply{reject: "nope"}, func(c *Client) error { _, err := c.Nodes(ctxT(t), ""); return err }, "nope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := scripted(t, func(typ string, _ []byte) reply {
				if typ == wire.ChanWho {
					return reply{}
				}
				return tt.r
			})
			err := tt.call(dialScripted(t, addr))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestHostileOwners checks that owners from replies are checked before
// the client dials them.
func TestHostileOwners(t *testing.T) {
	var owners strings.Builder
	for i := range maxOwners + 1 {
		owners.WriteString(`{"name":"n` + itoa(i) + `","state":"remote","owner":"h` + itoa(i) + `:1"}` + "\n")
	}
	tests := []struct {
		name   string
		stdout string
		want   string
		n      int
	}{
		{"invalid owner kept", `{"name":"n1","state":"remote","owner":"no port"}` + "\n" +
			`{"name":"n2","state":"remote","owner":"bad\u0007:1"}` + "\n", "", 2},
		{"too many owners", owners.String(), "at most 256", maxOwners + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := scripted(t, func(string, []byte) reply { return reply{stdout: tt.stdout} })
			got, err := dialScripted(t, addr).Nodes(ctxT(t), "n[1-2]")
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if len(got) != tt.n {
				t.Fatalf("got %d results, want %d", len(got), tt.n)
			}
		})
	}
}

// TestWhoFanout checks that who asks each owner, using the owners from
// a nodes reply.
func TestWhoFanout(t *testing.T) {
	var addr string
	owner := scripted(t, func(typ string, payload []byte) reply {
		return reply{stdout: `{"node":"n2","user":"carol","mode":"ro","since":"2026-01-02T00:00:00Z","remote":"x"}` + "\n" +
			`{"node":"n2","user":"bob","mode":"ro","since":"2026-01-01T00:00:00Z","remote":"x"}` + "\n"}
	})
	addr = scripted(t, func(typ string, payload []byte) reply {
		switch typ {
		case wire.ChanWho:
			return reply{stdout: `{"node":"n1","user":"alice","mode":"rw","since":"2026-01-01T00:00:00Z","remote":"x"}` + "\n"}
		case wire.ChanNodes:
			return reply{stdout: `{"name":"n1","state":"up"}` + "\n" + `{"name":"n2","state":"remote","owner":"` + owner + `"}` + "\n"}
		}
		return reply{reject: "unexpected"}
	})
	got, err := dialScripted(t, addr).Who(ctxT(t), "n[1-2]")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].User != "alice" || got[1].User != "bob" || got[2].User != "carol" {
		t.Fatalf("who = %+v", got)
	}
}

// TestTailRedirectChecks checks redirect events that the client must not
// follow, and the one-hop rule.
func TestTailRedirectChecks(t *testing.T) {
	var owner string
	owner = scripted(t, func(typ string, payload []byte) reply {
		ev := `{"type":"redirect","owner":"` + owner + `","nodes":"n9","node":"n9"}` + "\n"
		return reply{stderr: ev, stdout: `{"node":"n2","event":{"type":"connected"}}` + "\n", status: wire.ExitOK}
	})
	ev := `{"type":"redirect","owner":"no-port","nodes":"n3"}` + "\n" +
		`{"type":"redirect","owner":"` + owner + `","nodes":""}` + "\n" +
		`{"type":"redirect","owner":"` + owner + `","nodes":"n2"}` + "\n" +
		`{"type":"redirect","owner":"` + owner + `","nodes":"n4"}` + "\n" +
		`{"type":"redirect","owner":"127.0.0.1:1","nodes":"n[5"}` + "\n"
	addr := scripted(t, func(string, []byte) reply { return reply{stderr: ev, status: wire.ExitRedirect} })
	if err := dialScripted(t, addr).Tail(ctxT(t), "n[1-5]", TailOptions{}, newCollector().record); err == nil {
		t.Fatal("no error without Events")
	}
	col := newCollector()
	err := dialScripted(t, addr).Tail(ctxT(t), "n[1-5]", TailOptions{Events: col.event}, col.record)
	var ee *ExitError
	if err == nil || errors.As(err, &ee) {
		t.Fatalf("err = %v, want only the bad nodeset error", err)
	}
	if !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Fatalf("err = %v", err)
	}
	want := []string{"connected:n2", "redirect:n3", "redirect:n4", "redirect:n9n9", "redirect:"}
	got := col.types()
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || g == w
		}
		if !found {
			t.Errorf("events %v lack %q", got, w)
		}
	}
}

func TestParseRedirect(t *testing.T) {
	tests := []struct {
		msg   string
		owner string
		ok    bool
	}{
		{`redirect {"node":"n1","owner":"cf2.example:2222"}`, "cf2.example:2222", true},
		{`redirect {"node":"n1","owner":"[::1]:2222"}`, "[::1]:2222", true},
		{`n1: access denied`, "", false},
		{`redirect {"node":"n2","owner":"cf2.example:2222"}`, "", false},
		{`redirect {"node":"n1","owner":"cf2.example"}`, "", false},
		{`redirect {"node":"n1","owner":":2222"}`, "", false},
		{`redirect {"node":"n1","owner":"cf2.example:"}`, "", false},
		{`redirect {"node":"n1","owner":"a b:1"}`, "", false},
		{`redirect {"node":"n1","owner":"` + strings.Repeat("a", 600) + `:1"}`, "", false},
		{`redirect {`, "", false},
	}
	for _, tt := range tests {
		r, ok := parseRedirect(tt.msg, "n1")
		if ok != tt.ok || r.Owner != tt.owner {
			t.Errorf("%q: %+v %v", tt.msg, r, ok)
		}
	}
}

func TestDecodeRecord(t *testing.T) {
	tests := []struct {
		in    string
		node  string
		event string
		err   bool
	}{
		{`{"node":"n1","offset":3,"data":"YQ=="}`, "n1", "", false},
		{`{"node":"n1","event":{"type":"connected"}}`, "n1", "n1", false},
		{`{"node":"n1","event":{"type":"connected","node":"n2"}}`, "n1", "n2", false},
		{`{"offset":3}`, "", "", true},
		{`{"node":"n1","data":"!"}`, "", "", true},
	}
	for _, tt := range tests {
		r, err := decodeRecord([]byte(tt.in))
		if (err != nil) != tt.err {
			t.Errorf("%s: err = %v", tt.in, err)
			continue
		}
		if err == nil && (r.Node != tt.node || (r.Event != nil && r.Event.Node != tt.event)) {
			t.Errorf("%s: %+v", tt.in, r)
		}
	}
}

func TestExitErrorMessage(t *testing.T) {
	if s := (&ExitError{Status: 3}).Error(); s != "exit status 3" {
		t.Fatal(s)
	}
	if s := (&ExitError{Status: 1, Message: "boom"}).Error(); s != "boom" {
		t.Fatal(s)
	}
}
