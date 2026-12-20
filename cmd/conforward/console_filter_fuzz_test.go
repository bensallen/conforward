package main

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzTerminalFilter(f *testing.F) {
	f.Add([]byte("\x1b[0;32m OK \x1b[0m\x1b[!p\x1b]104\a\x1b[?7h\x1b[6n\x1b[32766;32766H\x1b[6n"), uint8(3))
	f.Add([]byte("\x1b]0;title\x1b\\"), uint8(0))
	f.Add([]byte("\x1bPpayload\x1b\\"), uint8(9))
	f.Add([]byte("\x1b["), uint8(1))
	f.Add([]byte("\x1b[38:2::255:0:0mred\x1b[m"), uint8(20))
	f.Add(bytes.Repeat([]byte{'1'}, maxFilteredSequence+2), uint8(200))
	f.Fuzz(func(t *testing.T, input []byte, split uint8) {
		for _, mode := range []int{-1, 0, 1} {
			var out bytes.Buffer
			w := newTerminalFilter(&out)
			switch mode {
			case -1:
				if n, err := w.Write(input); n != len(input) || err != nil {
					t.Fatalf("Write = %d, %v", n, err)
				}
			case 0:
				for _, b := range input {
					if n, err := w.Write([]byte{b}); n != 1 || err != nil {
						t.Fatalf("Write = %d, %v", n, err)
					}
				}
			case 1:
				n := int(split) % (len(input) + 1)
				for _, p := range [][]byte{input[:n], input[n:]} {
					if n, err := w.Write(p); n != len(p) || err != nil {
						t.Fatalf("Write = %d, %v", n, err)
					}
				}
			}
			got := out.Bytes()
			if !bytes.Contains(input, []byte{0x1b}) && !bytes.Equal(got, input) {
				t.Fatalf("plain input changed: %q -> %q", input, got)
			}
			assertSafeFilterOutput(t, got)
		}
	})
}

func assertSafeFilterOutput(t *testing.T, p []byte) {
	t.Helper()
	for i, b := range p {
		if b != 0x1b {
			continue
		}
		if i+1 >= len(p) || p[i+1] != '[' {
			t.Fatalf("unexpected escape %q", p)
		}
		j := i + 2
		for j < len(p) && ((p[j] >= '0' && p[j] <= '9') || strings.ContainsRune(";:", rune(p[j]))) {
			j++
		}
		if j >= len(p) || p[j] != 'm' {
			t.Fatalf("unsafe CSI in %q", p)
		}
	}
}
