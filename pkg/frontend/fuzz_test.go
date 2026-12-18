package frontend

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/wire"
)

var fuzzChannels = []string{"session", wire.ChanAttach, wire.ChanTail, wire.ChanNodes, wire.ChanStatus,
	wire.ChanWho, wire.ChanReconnect, wire.ChanKick, wire.ChanRekey, wire.ChanGrep}

var fuzzRequests = []string{"exec", "shell", "pty-req", "break", "env", "subsystem", "window-change",
	wire.ReqMode, wire.ReqTakeover}

// FuzzConnection drives a server with fuzzed channels, payloads,
// requests, and input from users with rw, ro, and no access, and checks
// that access control holds, nothing hangs, and channel slots are freed.
func FuzzConnection(f *testing.F) {
	seeds := []struct {
		user       uint8
		ch         uint8
		payload    string
		req        uint8
		reqPayload string
		input      string
	}{
		{0, 0, "node0001", 0, "", "typed"},
		{1, 0, "rw node0001", 2, "", "x"},
		{2, 0, "tail -f node[0001-0003]", 3, "", ""},
		{2, 1, `{"node":"node0001","replay":100}`, 3, "", "x"},
		{1, 1, `{"node":"node0001"}`, 7, `{"mode":"rw"}`, "x"},
		{1, 1, `{"node":"node0001"}`, 8, "", "x"},
		{0, 2, `{"nodes":"node[0001-0003]","follow":true}`, 3, "", ""},
		{2, 3, ``, 0, "", ""},
		{2, 6, `{}`, 0, "", ""},
		{1, 7, `{"nodes":"node0001"}`, 0, "", ""},
		{0, 0, "", 1, "", ""},
		{2, 0, "kick --user alice node0001", 0, "", ""},
		{2, 0, "grep --since 2h scroll node[0001-0003]", 0, "", ""},
		{2, 9, `{"pattern":"s","nodes":"node0001"}`, 0, "", ""},
		{0, 0, "tail -n 100 node0001", 0, "", ""},
	}
	for _, s := range seeds {
		f.Add(s.user, s.ch, []byte(s.payload), s.req, []byte(s.reqPayload), []byte(s.input))
	}
	defer func(n int) { nodeset.MaxNodes = n }(nodeset.MaxNodes)
	nodeset.MaxNodes = 1 << 10

	// A marker the fuzzer can't produce, so seeing it means console data
	// leaked rather than an echo of the input.
	b := make([]byte, 16)
	rand.Read(b)
	secret := hex.EncodeToString(b)
	fh := &fakeHistory{recs: map[string][]history.Record{}}
	for _, n := range []string{"node0001", "node0002", "node0003"} {
		fh.recs[n] = lines(1, "history "+secret, 3)
	}
	h := newTunedHarness(f, func(c *Config) { c.History, c.AuditLevel = fh, AuditAll }, func(s *Server) { s.drainTimeout = 100 * time.Millisecond })
	for _, n := range []string{"node0001", "node0002", "node0003"} {
		h.console(n).write("scrollback " + secret + "\n")
	}
	clients := map[string]*ssh.Client{}
	for _, u := range []string{"alice", "bob", "eve"} {
		clients[u] = h.dial(u)
	}
	inputs := func() map[string]string {
		m := map[string]string{}
		for n, c := range h.backend.consoles {
			m[n] = c.input()
		}
		return m
	}

	f.Fuzz(func(t *testing.T, user, chIdx uint8, payload []byte, reqIdx uint8, reqPayload, input []byte) {
		name := []string{"alice", "bob", "eve"}[int(user)%3]
		c := clients[name]
		before := inputs()

		typ := fuzzChannels[int(chIdx)%len(fuzzChannels)]
		var open []byte
		if typ != "session" {
			open = payload
		}
		ch, reqs, err := c.OpenChannel(typ, open)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		var mu sync.Mutex
		var out strings.Builder
		var wg sync.WaitGroup
		for _, r := range []io.Reader{ch, ch.Stderr()} {
			wg.Go(func() {
				buf := make([]byte, 4096)
				for {
					n, err := r.Read(buf)
					mu.Lock()
					out.Write(buf[:n])
					mu.Unlock()
					if err != nil {
						return
					}
				}
			})
		}
		if typ == "session" {
			ch.SendRequest("exec", true, ssh.Marshal(struct{ C string }{string(payload)}))
		}
		ch.SendRequest(fuzzRequests[int(reqIdx)%len(fuzzRequests)], true, reqPayload)
		ch.Write(input)
		// Leaked output would arrive directly after the input.
		h.console("node0001").write("live " + secret + "\n")
		time.Sleep(time.Millisecond)
		ch.Close()

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("channel did not close")
		}
		waitFor(t, "channel slot freed", func() bool {
			h.srv.mu.Lock()
			defer h.srv.mu.Unlock()
			return h.srv.channels[name] == 0
		})
		mu.Lock()
		got := out.String()
		mu.Unlock()
		if name == "eve" && strings.Contains(got, secret) {
			t.Fatalf("eve read console data: %q", got)
		}
		if name != "alice" {
			after := inputs()
			for n, v := range after {
				if v != before[n] {
					t.Fatalf("%s wrote %q to %s", name, strings.TrimPrefix(v, before[n]), n)
				}
			}
		}
	})
}

// FuzzLineBuf checks that grep's line joining emits every input byte once,
// in lines that end in a newline and stay within maxGrepLine.
func FuzzLineBuf(f *testing.F) {
	f.Add([]byte("\x00\x00ab\nc\x01\x02d\n\x00\x09e"))
	f.Add([]byte(strings.Repeat("x", 300)))
	f.Fuzz(func(t *testing.T, in []byte) {
		lb := &lineBuf{}
		var got, want int
		var off int64
		emit := func(_ *lineBuf, line []byte) error {
			if len(line) == 0 || line[len(line)-1] != '\n' || len(line) > maxGrepLine+1 {
				t.Fatalf("line %q", line)
			}
			got += len(line)
			return nil
		}
		lines := 0
		count := func(_ *lineBuf, line []byte) error { lines++; return emit(nil, line) }
		// Each record: epoch byte, offset skip byte, length byte, data.
		for len(in) >= 3 {
			ep, skip, n := int64(in[0]%2), int64(in[1]%4), min(int(in[2]), len(in)-3)
			d := in[3 : 3+n]
			in = in[3+n:]
			off += skip
			if err := lb.add(history.Record{Epoch: ep, Offset: off, Data: d}, count); err != nil {
				t.Fatal(err)
			}
			off += int64(n)
			want += n
		}
		if len(lb.buf) > 0 {
			lb.end(count)
		}
		// Each line adds at most one newline.
		if got < want || got > want+lines {
			t.Fatalf("emitted %d bytes in %d lines from %d", got, lines, want)
		}
	})
}
