package feed

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

// FuzzServerConn feeds arbitrary bytes to a server connection. The
// server must not panic and must close the connection on bad input.
func FuzzServerConn(f *testing.F) {
	f.Add(appendSub(nil, 1, "n1"))
	f.Add(append(appendSub(nil, 1, "n1"), appendID(nil, tUnsub, 1)...))
	f.Add(appendJSON(nil, tCall, []byte(`{"seq":1,"op":"status","node":"n1"}`)))
	f.Add(appendJSON(nil, tCall, []byte(`{"seq":1,"op":"input","node":"n1","data":"YQ=="}`)))
	f.Add([]byte{0, 0, 0, 1, 99})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	b := newBackend("n1")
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
	})
}

// FuzzClientFrames feeds arbitrary frames to the client handler. It must
// not panic.
func FuzzClientFrames(f *testing.F) {
	f.Add(appendData(nil, 1, 0, 1, []byte("abc")))
	f.Add(appendEvent(nil, 1, 3, 1, "connected", "ok"))
	f.Add(appendID(nil, tSynced, 1, 3))
	f.Add(appendID(nil, tGone, 1))
	f.Add(appendJSON(nil, tNames, []byte(`["n1","n2"]`)))
	f.Add(appendJSON(nil, tReply, []byte(`{"seq":1,"n":3}`)))
	f.Add(appendData(nil, 1, 1<<62, 1, []byte("x")))
	f.Fuzz(func(t *testing.T, in []byte) {
		c := NewClient(ClientConfig{Logger: quiet})
		c.handle(tNames, []byte(`["n1"]`))
		var out bytes.Buffer
		c.out = bufio.NewWriter(&out)
		m := c.Console("n1")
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
		if st := m.r.Stats(); st.Head < st.Tail || st.Head-st.Tail > int64(c.cfg.Scrollback) {
			t.Fatalf("mirror %+v", st)
		}
	})
}
