package main

import (
	"bufio"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/creack/pty"
	"golang.org/x/term"

	"github.com/bensallen/conforward/pkg/sshconfig"
)

func TestTTY(t *testing.T) {
	ptm, pts, err := pty.Open()
	if err != nil {
		t.Skip(err)
	}
	defer ptm.Close()
	tt := newTTY(pts, pts)
	defer tt.Close()
	r := bufio.NewReader(ptm)

	go ptm.Write([]byte("yes\n"))
	if l, err := tt.Line("ok? "); err != nil || l != "yes" {
		t.Fatalf("Line = %q, %v", l, err)
	}
	go ptm.Write([]byte("secret\n"))
	if pw, err := tt.Password("pass: "); err != nil || string(pw) != "secret" {
		t.Fatalf("Password = %q, %v", pw, err)
	}
	// The prompt is echoed, the password is not.
	out, _ := r.ReadString(':')
	if !strings.Contains(out, "ok? ") {
		t.Errorf("tty output %q", out)
	}

	restore, err := tt.MakeRaw()
	if err != nil {
		t.Fatal(err)
	}
	st, _ := term.GetState(int(pts.Fd()))
	restore()
	st2, _ := term.GetState(int(pts.Fd()))
	if st == nil || *st == *st2 {
		t.Error("raw mode not set or not restored")
	}

	f, _ := os.Open(os.DevNull)
	defer f.Close()
	if _, err := newTTY(f, f).MakeRaw(); err == nil {
		t.Error("MakeRaw on /dev/null")
	}
	if _, err := newTTY(f, f).Line("x"); !errors.Is(err, sshconfig.ErrNoPrompt) {
		t.Errorf("Line on /dev/null: %v", err)
	}
	if _, err := newTTY(f, f).Password("x"); !errors.Is(err, sshconfig.ErrNoPrompt) {
		t.Errorf("Password on /dev/null: %v", err)
	}
	if t2, err := openTTY(); err == nil {
		t2.Close()
	}
}
