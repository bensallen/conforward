// Package termline coordinates console output and diagnostic notices on a
// shared terminal.
package termline

const maxSequence = 4096

type parseState uint8

const (
	stateText parseState = iota
	stateEscape
	stateCSI
	stateString
	stateStringEscape
)

// Tracker records whether output leaves the cursor on a fresh line. Its zero
// value is ready to use. The caller must serialize method calls.
type Tracker struct {
	state   parseState
	partial bool
	sgr     bool
	seq     int
	bel     bool
}

// Fresh reports whether a notice can start without a preceding newline.
func (t *Tracker) Fresh() bool {
	return t.state == stateText && !t.partial
}

// Busy reports whether output ends inside a terminal operation.
func (t *Tracker) Busy() bool {
	return t.state != stateText
}

// Write applies actually written console bytes to the terminal state.
func (t *Tracker) Write(p []byte) {
	for _, b := range p {
		switch t.state {
		case stateText:
			switch b {
			case '\n':
				t.partial = false
			case 0x1b:
				t.state = stateEscape
			default:
				// Bare CR, printable text, and other controls are not a
				// fresh line. A protective newline is safe for all of them.
				t.partial = true
			}

		case stateEscape:
			switch b {
			case '[':
				t.state = stateCSI
				t.sgr = true
				t.seq = 0
			case ']':
				t.state = stateString
				t.bel = true
				t.partial = true
			case 'P', 'X', '^', '_':
				t.state = stateString
				t.bel = false
				t.partial = true
			default:
				t.state = stateText
				t.partial = true
			}

		case stateCSI:
			switch {
			case b == 0x1b:
				t.state = stateEscape
				t.partial = true
			case b == 0x18 || b == 0x1a: // CAN and SUB cancel CSI.
				t.state = stateText
				t.partial = true
			case b >= 0x40 && b <= 0x7e:
				t.state = stateText
				if b != 'm' || !t.sgr {
					t.partial = true
				}
			default:
				t.seq++
				if t.seq > maxSequence || !sgrByte(b) {
					t.sgr = false
				}
			}

		case stateString:
			switch {
			case t.bel && b == 0x07:
				t.state = stateText
			case b == 0x1b:
				t.state = stateStringEscape
			}

		case stateStringEscape:
			if b == '\\' {
				t.state = stateText
			} else {
				t.state = stateString
			}
		}
	}
}

func sgrByte(b byte) bool {
	return b >= '0' && b <= '9' || b == ';' || b == ':'
}
