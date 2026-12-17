package feed

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
)

// FuzzServerConn feeds arbitrary bytes to a server connection, as a
// compromised frontend could. The server must not panic, must return
// once the connection closes, and must remove every ring watcher.
func FuzzServerConn(f *testing.F) {
	f.Add(appendSub(nil, 1, "n1"))
	f.Add(append(appendSub(nil, 1, "n1"), appendID(nil, tUnsub, 1)...))
	f.Add(append(appendSub(nil, 1, "n1"), appendSub(nil, 1, "n1")...))
	f.Add(append(appendSub(nil, 7, "n2"), appendSub(nil, 8, "nope")...))
	for _, op := range []string{"status", "break", "reconnect", "rekey", "bogus"} {
		f.Add(appendJSON(nil, tCall, []byte(`{"seq":1,"op":"`+op+`","node":"n1"}`)))
	}
	f.Add(appendJSON(nil, tCall, []byte(`{"seq":1,"op":"input","node":"n1","data":"YQ=="}`)))
	f.Add(appendJSON(nil, tCall, []byte(`{"seq":1,"op":"input","node":"zz","data":"YQ=="}`)))
	f.Add(appendJSON(nil, tCall, []byte(`{"seq":`)))
	f.Add(appendID(nil, tData, 1, 0))
	f.Add([]byte{0, 0, 0, 1, 99})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	b := newBackend("n1", "n2")
	b.consoles["n1"].r.Write(time.Now(), []byte("retained output\n"))
	srv := NewServer(ServerConfig{Backend: b, Interval: time.Millisecond, Logger: quiet})
	f.Fuzz(func(t *testing.T, in []byte) {
		a, z := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConn(context.Background(), a)
		}()
		go func() {
			z.Write(in)
			// Read replies until the server closes, then close our end.
			buf := make([]byte, 4096)
			z.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			for {
				if _, err := z.Read(buf); err != nil {
					break
				}
			}
			z.Close()
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("server did not return")
		}
		for _, n := range []string{"n1", "n2"} {
			if w := b.consoles[n].r.Stats().Watchers; w != 0 {
				t.Fatalf("%s: %d watchers left", n, w)
			}
		}
	})
}

// FuzzDecode checks each decoder on arbitrary payloads: it must not
// panic, and a payload it accepts must encode back to the same bytes.
func FuzzDecode(f *testing.F) {
	for _, fr := range [][]byte{
		appendData(nil, 1, 2, 3, []byte("abc")),
		appendEvent(nil, 1, 2, 3, "connected", "ok"),
		appendID(nil, tSynced, 1, 3),
		appendID(nil, tGone, 1),
		appendSub(nil, 9, "node0001"),
		appendID(nil, tEpoch, 1, -5),
	} {
		f.Add(fr[4], fr[5:])
	}
	f.Fuzz(func(t *testing.T, typ byte, p []byte) {
		var back []byte
		switch typ % 6 {
		case 0:
			if e, err := decodeEntry(tData, p); err == nil {
				back = appendData(nil, e.id, e.off, e.t, e.data)
			}
		case 1:
			if e, err := decodeEntry(tEvent, p); err == nil {
				back = appendEvent(nil, e.id, e.off, e.t, e.typ, e.reason)
			}
		case 2:
			if id, head, err := decodeSynced(p); err == nil {
				back = appendID(nil, tSynced, id, head)
			}
		case 3:
			if id, err := decodeID(p); err == nil {
				back = appendID(nil, tGone, id)
				p = p[:4]
			}
		case 4:
			if id, node, err := decodeSub(p); err == nil {
				back = appendSub(nil, id, node)
			}
		case 5:
			if id, v, err := decodeIDValue(p); err == nil {
				back = appendID(nil, tEpoch, id, v)
			}
		}
		if back != nil && !bytes.Equal(back[5:], p) {
			t.Fatalf("round trip %x != %x", back[5:], p)
		}
	})
}

// FuzzReadFrame reads frames from arbitrary bytes. Every frame must be
// within the limit, and reading must end with an error.
func FuzzReadFrame(f *testing.F) {
	f.Add(appendSub(nil, 1, "n1"))
	f.Add([]byte{0, 0, 0, 2, 1})
	f.Add([]byte{0, 2, 0, 1, 1, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		br := bufio.NewReader(bytes.NewReader(in))
		var buf []byte
		for read := 0; ; {
			_, p, err := readFrame(br, buf, maxServerFrame)
			if err != nil {
				return
			}
			if len(p) >= maxServerFrame {
				t.Fatalf("frame of %d bytes", len(p))
			}
			if read += len(p) + 5; read > len(in) {
				t.Fatalf("read %d bytes from %d", read, len(in))
			}
			buf = p
		}
	})
}

// FuzzClientFrames feeds arbitrary frames to the client handler. It must
// not panic.
func FuzzClientFrames(f *testing.F) {
	f.Add(appendData(nil, 1, 0, 1, []byte("abc")))
	f.Add(appendEvent(nil, 1, 3, 1, "connected", "ok"))
	f.Add(appendID(nil, tSynced, 1, 3))
	f.Add(appendID(nil, tGone, 1))
	f.Add(appendID(nil, tEpoch, 1, 7))
	f.Add(appendJSON(nil, tNames, []byte(`["n1","n2"]`)))
	f.Add(appendJSON(nil, tReply, []byte(`{"seq":1,"n":3}`)))
	f.Add(appendData(nil, 1, 1<<62, 1, []byte("x")))
	f.Fuzz(func(t *testing.T, in []byte) {
		c := NewClient(ClientConfig{Logger: quiet})
		c.handle(tNames, []byte(`["n1"]`))
		var out bytes.Buffer
		c.out = bufio.NewWriter(&out)
		m := c.Console("n1")
		ms := &msub{id: 1, m: m, r: ring.New(c.cfg.Scrollback), synced: make(chan struct{})}
		m.sub, c.byID[1] = ms, ms
		br := bufio.NewReader(bytes.NewReader(in))
		for {
			typ, p, err := readFrame(br, nil, maxClientFrame)
			if err != nil {
				break
			}
			if c.handle(typ, p) != nil {
				break
			}
		}
		if st := ms.r.Stats(); st.Head < st.Tail || st.Head-st.Tail > int64(c.cfg.Scrollback) {
			t.Fatalf("mirror %+v", st)
		}
	})
}
