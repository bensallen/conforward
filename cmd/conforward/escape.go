package main

import (
	"errors"
	"fmt"
)

// Escape commands, the byte that follows the escape character.
const (
	escDetach   = '.'
	escBreak    = 'B'
	escHelp     = '?'
	escWho      = 'w'
	escTakeover = 'F'
	escMode     = 'm'
)

// step is one result of escape processing: input to send, or a command.
type step struct {
	data []byte
	cmd  byte
}

// escaper finds escape sequences in console input. As in ssh, the escape
// character is recognized only at the start of input or after a newline.
// Typing it twice sends it once. Other bytes after it are sent with it.
type escaper struct {
	ch      byte
	off     bool
	nl      bool // the last byte was a newline, or there was no input yet
	pending bool // the last byte was an escape character
}

func newEscaper(ch byte, off bool) *escaper { return &escaper{ch: ch, off: off, nl: true} }

// feed returns the steps for p, in order.
func (e *escaper) feed(p []byte) []step {
	if e.off {
		if len(p) == 0 {
			return nil
		}
		return []step{{data: p}}
	}
	var out []step
	var data []byte
	emit := func() {
		if len(data) > 0 {
			out = append(out, step{data: data})
			data = nil
		}
	}
	for _, b := range p {
		switch {
		case e.pending:
			e.pending = false
			switch b {
			case e.ch:
				data = append(data, b)
			case escDetach, escBreak, escHelp, escWho, escTakeover, escMode:
				emit()
				out = append(out, step{cmd: b})
				continue
			default:
				data = append(data, e.ch, b)
			}
		case e.nl && b == e.ch:
			e.pending = true
			continue
		default:
			data = append(data, b)
		}
		e.nl = b == '\r' || b == '\n'
	}
	emit()
	return out
}

// parseEscape parses -e: one character, ^X for a control character, or
// "none".
func parseEscape(s string) (ch byte, off bool, err error) {
	switch {
	case s == "none":
		return 0, true, nil
	case len(s) == 1 && s[0] >= 0x20 && s[0] < 0x7f:
		return s[0], false, nil
	case len(s) == 2 && s[0] == '^' && s[1] >= '@' && s[1] <= '_':
		return s[1] - '@', false, nil
	case len(s) == 2 && s[0] == '^' && s[1] >= 'a' && s[1] <= 'z':
		return s[1] - 'a' + 1, false, nil
	}
	return 0, false, errors.New(`want one character, ^X, or "none"`)
}

// escapeName shows ch as the user types it.
func escapeName(ch byte) string {
	if ch < 0x20 {
		return "^" + string(rune(ch+'@'))
	}
	return string(rune(ch))
}

func escapeHelp(ch byte) string {
	e := escapeName(ch)
	return fmt.Sprintf(`Supported escape sequences:
 %[1]s.   - detach
 %[1]sB   - send a serial break
 %[1]sm   - switch between read-only and read-write
 %[1]sF   - take over as the writer
 %[1]sw   - list the users on this console (admin)
 %[1]s?   - this message
 %[1]s%[1]s   - send the escape character
(Escapes are only recognized immediately after a newline.)
`, e)
}
