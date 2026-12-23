package termline

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func FuzzCoordinator(f *testing.F) {
	f.Add([]byte("login: \x1b[31m"), "[conforward] end\n", uint8(3), false)
	f.Add([]byte("\x1b]0;title\x07\n"), "notice\n", uint8(1), true)
	f.Add([]byte("\x1b[?25l\r\n"), "", uint8(0), false)
	f.Fuzz(func(t *testing.T, p []byte, msg string, split uint8, raw bool) {
		var transcript bytes.Buffer
		c := New(&transcript, &transcript, func() bool { return raw })
		n := int(split) % (len(p) + 1)
		if _, err := c.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		if err := c.Message(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(p[n:]); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if _, err := c.Write(nil); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Write after Close = %v", err)
		}
	})
}
