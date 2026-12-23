package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/creack/pty"
	"golang.org/x/term"
)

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

func TestConsoleIOTerminalMessages(t *testing.T) {
	ptm, pts, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	defer ptm.Close()
	defer pts.Close()
	old, err := term.MakeRaw(int(pts.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer term.Restore(int(pts.Fd()), old)

	cio := newConsoleIO(&app{stdout: pts, stderr: pts}, nil, nil)
	if cio.term == nil {
		t.Fatal("same-terminal output is not coordinated")
	}
	cio.raw.Store(true)
	var transcript syncBuffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1024)
		for {
			n, err := ptm.Read(buf)
			if n > 0 {
				transcript.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		cio.close()
		pts.Close()
		ptm.Close()
		<-done
	}()

	if _, err := cio.Write([]byte("login: ")); err != nil {
		t.Fatal(err)
	}
	cio.msg("[conforward] node0001: end of replay\n")
	cio.msg("[conforward] detached\n")
	waitFor(t, "detached notice", func() bool {
		return strings.Contains(transcript.String(), "[conforward] detached")
	})
	want := "login: \r\n[conforward] node0001: end of replay\r\n[conforward] detached\r\n"
	if got := transcript.String(); got != want {
		t.Fatalf("transcript %q, want %q", got, want)
	}
}

func TestConsoleIORedirectedMessages(t *testing.T) {
	var out, notices bytes.Buffer
	cio := newConsoleIO(&app{stdout: &out, stderr: &notices}, nil, nil)
	if cio.term != nil {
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
