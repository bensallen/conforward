package wscon

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// fuzzDialer returns a Dialer whose connections reach bmc over a pipe.
func fuzzDialer(t *testing.T, bmc func(net.Conn)) *Dialer {
	t.Helper()
	d, err := New(Config{URL: "ws://bmc1/console0", User: "u", Password: pw("p"),
		Timeout: time.Second, PingInterval: -1, Settle: -1})
	if err != nil {
		t.Fatal(err)
	}
	d.client.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
		a, z := net.Pipe()
		go bmc(z)
		return a, nil
	}
	return d
}

// countWriter counts bytes written to it.
type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

// session dials and runs until the BMC side ends, with a deadline. It
// returns the bytes Run wrote.
func session(t *testing.T, d *Dialer) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.Dial(ctx)
	if err != nil {
		return 0
	}
	var w countWriter
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, &w) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	return w.n
}

// FuzzUpgradeResponse sends an arbitrary reply to the upgrade request.
// Dial must fail or succeed without a panic, and Run must end when the
// BMC closes.
func FuzzUpgradeResponse(f *testing.F) {
	f.Add([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\n\r\nnope!"))
	f.Add([]byte("HTTP/1.1 503 Service Unavailable\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n\x82\x01a"))
	f.Add([]byte("\x00\xff garbage"))
	f.Fuzz(func(t *testing.T, resp []byte) {
		d := fuzzDialer(t, func(c net.Conn) {
			defer c.Close()
			go io.Copy(io.Discard, c)
			c.Write(resp)
		})
		session(t, d)
	})
}

// FuzzFrames completes the upgrade, then sends arbitrary bytes as the
// websocket stream. Run must end without a panic and write no more bytes
// than the BMC sent.
func FuzzFrames(f *testing.F) {
	f.Add([]byte("\x82\x05hello"))
	f.Add([]byte("\x81\x03abc\x88\x02\x03\xe8"))
	f.Add([]byte("\x88\x0a\x03\xe8too many"))
	f.Add([]byte("\x02\x02ab\x80\x02cd"))
	f.Add([]byte("\x89\x00\x8a\x00\x82\x01z"))
	f.Add([]byte("\x82\x7f\x00\x00\x00\x00\x00\x10\x00\x00"))
	f.Add([]byte("\x82\x81\x00\x00\x00\x00a"))
	f.Fuzz(func(t *testing.T, stream []byte) {
		d := fuzzDialer(t, func(c net.Conn) {
			defer c.Close()
			if !upgrade(c) {
				return
			}
			go io.Copy(io.Discard, c)
			c.Write(stream)
		})
		if n := session(t, d); n > len(stream) {
			t.Fatalf("wrote %d bytes from %d", n, len(stream))
		}
	})
}

// upgrade reads the client's upgrade request and accepts it.
func upgrade(c net.Conn) bool {
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return false
	}
	h := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	_, err = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: "+base64.StdEncoding.EncodeToString(h[:])+"\r\n\r\n")
	return err == nil
}

func TestUpgradeHelper(t *testing.T) {
	// A binary frame through the fuzz path reaches the writer.
	frame := append([]byte{0x82, 5}, "hello"...)
	d := fuzzDialer(t, func(c net.Conn) {
		defer c.Close()
		if !upgrade(c) {
			return
		}
		go io.Copy(io.Discard, c)
		c.Write(frame)
		c.Write(binary.BigEndian.AppendUint16([]byte{0x88, 2}, 1000))
	})
	if n := session(t, d); n != 5 {
		t.Fatalf("wrote %d bytes, want 5", n)
	}
}
