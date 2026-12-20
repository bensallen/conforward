package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/creack/pty"
)

func TestTerminalFilter(t *testing.T) {
	colors := "\x1b[0;32m OK \x1b[0m \x1b[0;1;31mFAILED\x1b[m"
	probe := "\x1b[!p\x1b]104\a\x1b[?7h\x1b[6n\x1b[32766;32766H\x1b[6n"
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"plain", "boot\r\r\nlogin: ", "boot\r\r\nlogin: "},
		{"colors", colors, colors},
		{"SGR colors with colons", "\x1b[38:2::255:0:0mred\x1b[m", "\x1b[38:2::255:0:0mred\x1b[m"},
		{"private SGR is not styling", "a\x1b[?1m\x1b[>4mb", "ab"},
		{"probe", "before" + probe + "after", "beforeafter"},
		{"cursor report query", "a\x1b[?6nb", "ab"},
		{"OSC with BEL", "a\x1b]0;title\ab", "ab"},
		{"OSC with ST", "a\x1b]0;title\x1b\\b", "ab"},
		{"OSC malformed ST", "a\x1b]0;title\x1bXbrokenb", "a"},
		{"DCS", "a\x1bPpayload\x1b\\b", "ab"},
		{"SOS", "a\x1bXpayload\x1b\\b", "ab"},
		{"PM", "a\x1b^payload\x1b\\b", "ab"},
		{"APC", "a\x1b_payload\x1b\\b", "ab"},
		{"string ST split", "a\x1bPpayload\x1b\\rest", "arest"},
		{"reset escape", "a\x1bcb", "ab"},
		{"unterminated OSC", "before\x1b]0;title", "before"},
		{"unterminated CSI", "before\x1b[31", "before"},
		{"stray escape", "before\x1b", "before"},
		{"stray escape pair", "a\x1b\\b", "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			f := newTerminalFilter(&out)
			for i := range len(tt.input) {
				n, err := f.Write([]byte{tt.input[i]})
				if n != 1 || err != nil {
					t.Fatalf("Write(%d) = %d, %v", i, n, err)
				}
			}
			if out.String() != tt.want {
				t.Errorf("output = %q, want %q", out.String(), tt.want)
			}
		})
	}
}

func TestTerminalFilterSplitEveryBoundary(t *testing.T) {
	input := "a\x1b[0;32mgreen\x1b[0m\x1b]104\a\x1b[6n\x1b[32766;32766H\x1b[6nend"
	want := "a\x1b[0;32mgreen\x1b[0mend"
	for split := 0; split <= len(input); split++ {
		var out bytes.Buffer
		f := newTerminalFilter(&out)
		for _, chunk := range []string{input[:split], input[split:]} {
			n, err := f.Write([]byte(chunk))
			if n != len(chunk) || err != nil {
				t.Fatalf("split %d: Write = %d, %v", split, n, err)
			}
		}
		if out.String() != want {
			t.Errorf("split %d: output = %q, want %q", split, out.String(), want)
		}
	}
}

func TestTerminalFilterSequenceLimit(t *testing.T) {
	atLimit := "\x1b[" + strings.Repeat("1", maxFilteredSequence-3) + "m"
	long := "\x1b[" + strings.Repeat("1", maxFilteredSequence-1) + "m"
	var out bytes.Buffer
	f := newTerminalFilter(&out)
	for _, part := range []string{atLimit, long} {
		if _, err := f.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if out.String() != atLimit {
		t.Fatalf("allowed sequence output = %d bytes, want %d", out.Len(), len(atLimit))
	}
	if _, err := f.Write([]byte("rest")); err != nil {
		t.Fatal(err)
	}
	if out.String() != atLimit+"rest" {
		t.Fatalf("tail = %q", out.String())
	}
}

type filterFailWriter struct{ err error }

func (w filterFailWriter) Write(p []byte) (int, error) { return len(p) / 2, w.err }

func TestTerminalFilterErrors(t *testing.T) {
	f := newTerminalFilter(filterFailWriter{err: errors.New("closed")})
	if n, err := f.Write([]byte("text")); n != 0 || err == nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if n, err := f.Write([]byte("text\x1b[31m")); n != 0 || err == nil {
		t.Fatalf("Write before an escape = %d, %v", n, err)
	}
	f = newTerminalFilter(filterFailWriter{})
	if n, err := f.Write([]byte("\x1b[31m")); n != 0 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if err := f.emit(nil); err != nil {
		t.Fatal(err)
	}
	invalid := &terminalFilter{}
	for _, seq := range [][]byte{[]byte("m"), {0x1b, 'x'}, {0x1b, '[', '?', '1'}} {
		invalid.seq = seq
		if invalid.validSGR('m') {
			t.Errorf("validSGR(%q) = true", seq)
		}
	}
	invalid.seq = []byte{0x1b, '[', '0', ';', '1'}
	if !invalid.validSGR('m') || invalid.validSGR('n') {
		t.Fatal("SGR validation")
	}
}

func TestRecordWriterTerminalMode(t *testing.T) {
	ptm, pts, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	defer ptm.Close()
	defer pts.Close()
	a := &app{stdout: pts}
	if !terminalOutput(pts) {
		t.Fatal("PTY is not a terminal")
	}
	if terminalOutput(&bytes.Buffer{}) {
		t.Fatal("buffer is a terminal")
	}
	if _, ok := a.records(&globals{}, "node0001", false).output.(*terminalFilter); !ok {
		t.Fatal("TTY output is unfiltered")
	}
	if got := a.records(&globals{}, "node0001", true).output; got != pts {
		t.Fatalf("--raw changed the writer: %T", got)
	}
	if got := a.records(&globals{}, "node0001", false).output; got == pts {
		t.Fatal("TTY was not wrapped")
	}
}
