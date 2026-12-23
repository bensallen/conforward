package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/bensallen/conforward/pkg/sshconfig"
)

// terminal is the controlling terminal: prompts, and raw mode for the
// console.
type terminal interface {
	sshconfig.Prompter
	// MakeRaw puts stdin in raw mode and returns the function that
	// restores it. It fails when stdin is not a terminal.
	MakeRaw() (restore func(), err error)
	Close() error
}

// tty prompts on /dev/tty, so prompts work when stdin and stdout are
// redirected.
type tty struct {
	f     *os.File
	r     *bufio.Reader
	stdin *os.File
}

func openTTY() (*tty, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return newTTY(f, os.Stdin), nil
}

func newTTY(f, stdin *os.File) *tty { return &tty{f: f, r: bufio.NewReader(f), stdin: stdin} }

func (t *tty) Close() error { return t.f.Close() }

func (t *tty) Password(msg string) ([]byte, error) {
	fmt.Fprint(t.f, msg)
	pw, err := term.ReadPassword(int(t.f.Fd()))
	fmt.Fprintln(t.f)
	if err != nil {
		return nil, errors.Join(sshconfig.ErrNoPrompt, err)
	}
	return pw, nil
}

func (t *tty) Line(msg string) (string, error) {
	fmt.Fprint(t.f, msg)
	s, err := t.r.ReadString('\n')
	if err != nil {
		return "", errors.Join(sshconfig.ErrNoPrompt, err)
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func terminalOutput(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// sameTerminal reports whether both writers name the same terminal display.
func sameTerminal(a, b io.Writer) bool {
	fa, aok := a.(*os.File)
	fb, bok := b.(*os.File)
	if !aok || !bok || !terminalOutput(fa) || !terminalOutput(fb) {
		return false
	}
	as, err := fa.Stat()
	if err != nil {
		return false
	}
	bs, err := fb.Stat()
	return err == nil && os.SameFile(as, bs)
}

func (t *tty) MakeRaw() (func(), error) {
	fd := int(t.stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("stdin is not a terminal")
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	return func() { term.Restore(fd, old) }, nil
}
