package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/creack/pty"
)

func TestConsoleIOMessageLines(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		messages []string
		raw      bool
		wantErr  string
	}{
		{name: "partial line", output: "login: ", messages: []string{"[conforward] node0001: end of replay\n", "[conforward] detached\n"}, wantErr: "\n[conforward] node0001: end of replay\n[conforward] detached\n"},
		{name: "existing LF", output: "login: \n", messages: []string{"end\n"}, wantErr: "end\n"},
		{name: "existing CRLF raw", output: "login: \r\n", messages: []string{"end\n"}, raw: true, wantErr: "end\r\n"},
		{name: "bare CR raw", output: "login: \r", messages: []string{"end\n"}, raw: true, wantErr: "\r\nend\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, notices bytes.Buffer
			cio := &consoleIO{a: &app{stdout: &out, stderr: &notices}, coordinated: true}
			cio.raw.Store(tt.raw)
			if _, err := cio.Write([]byte(tt.output)); err != nil {
				t.Fatal(err)
			}
			for _, msg := range tt.messages {
				cio.msg(msg)
			}
			if notices.String() != tt.wantErr {
				t.Fatalf("notices %q, want %q", notices.String(), tt.wantErr)
			}
		})
	}
}

func TestConsoleIORedirectedMessages(t *testing.T) {
	var out, notices bytes.Buffer
	cio := newConsoleIO(&app{stdout: &out, stderr: &notices}, nil, nil)
	if cio.coordinated {
		t.Fatal("redirected output was coordinated")
	}
	cio.raw.Store(true)
	if _, err := cio.Write([]byte("login: ")); err != nil {
		t.Fatal(err)
	}
	cio.msg("notice\n")
	if out.String() != "login: " || notices.String() != "notice\r\n" {
		t.Fatalf("output %q notices %q", out.String(), notices.String())
	}
}

type oneByteWriter struct{ bytes.Buffer }

func (w *oneByteWriter) Write(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return w.Buffer.Write(p)
}

func TestConsoleIOPartialWrite(t *testing.T) {
	var out oneByteWriter
	var notices bytes.Buffer
	cio := &consoleIO{a: &app{stdout: &out, stderr: &notices}, coordinated: true}
	if _, err := cio.Write([]byte("x\n")); err != nil {
		t.Fatal(err)
	}
	cio.msg("notice\n")
	if out.String() != "x" || notices.String() != "\nnotice\n" {
		t.Fatalf("output %q notices %q", out.String(), notices.String())
	}
}

func TestSameTerminal(t *testing.T) {
	ptm1, pts1, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	defer ptm1.Close()
	defer pts1.Close()
	ptm2, pts2, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	defer ptm2.Close()
	defer pts2.Close()

	if !sameTerminal(pts1, pts1) {
		t.Error("same PTY was not identified")
	}
	if sameTerminal(pts1, pts2) {
		t.Error("different PTYs were identified as one display")
	}
	if sameTerminal(pts1, &bytes.Buffer{}) {
		t.Error("file and buffer were identified as one display")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if sameTerminal(null, null) {
		t.Error("non-terminal file was identified as a terminal")
	}
}
