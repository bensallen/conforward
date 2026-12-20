package main

import (
	"bytes"
	"io"
)

// maxFilteredSequence bounds buffered bytes in one incomplete CSI sequence.
// Other control strings are discarded without buffering.
const maxFilteredSequence = 4096

type terminalFilterState uint8

const (
	filterText terminalFilterState = iota
	filterEscape
	filterCSI
	filterDiscardCSI
	filterString
	filterStringEscape
)

// terminalFilter passes text and SGR styling to w. It discards other
// terminal operations, including cursor movement, status requests, mode
// changes, and control strings. Its state spans writes.
type terminalFilter struct {
	w     io.Writer
	state terminalFilterState
	seq   []byte
	bel   bool
}

func newTerminalFilter(w io.Writer) *terminalFilter {
	return &terminalFilter{w: w}
}

func (f *terminalFilter) emit(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	n, err := f.w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

// Write filters p and consumes all input unless the underlying writer fails.
func (f *terminalFilter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		switch f.state {
		case filterText:
			i := bytes.IndexByte(p, 0x1b)
			if i < 0 {
				if err := f.emit(p); err != nil {
					return 0, err
				}
				return n, nil
			}
			if err := f.emit(p[:i]); err != nil {
				return 0, err
			}
			p = p[i+1:]
			f.seq = append(f.seq[:0], 0x1b)
			f.state = filterEscape

		case filterEscape:
			switch p[0] {
			case '[':
				f.seq = append(f.seq, p[0])
				f.state = filterCSI
			case ']':
				f.bel = true
				f.seq = f.seq[:0]
				f.state = filterString
			case 'P', 'X', '^', '_':
				f.bel = false
				f.seq = f.seq[:0]
				f.state = filterString
			default:
				f.seq = f.seq[:0]
				f.state = filterText
			}
			p = p[1:]

		case filterCSI:
			b := p[0]
			p = p[1:]
			if b >= 0x40 && b <= 0x7e {
				if b == 'm' && len(f.seq) < maxFilteredSequence && f.validSGR(b) {
					f.seq = append(f.seq, b)
					if err := f.emit(f.seq); err != nil {
						return 0, err
					}
				}
				f.seq = f.seq[:0]
				f.state = filterText
				continue
			}
			if len(f.seq) >= maxFilteredSequence {
				f.seq = f.seq[:0]
				f.state = filterDiscardCSI
				continue
			}
			f.seq = append(f.seq, b)

		case filterDiscardCSI:
			b := p[0]
			p = p[1:]
			if b >= 0x40 && b <= 0x7e {
				f.state = filterText
			}

		case filterString:
			b := p[0]
			p = p[1:]
			switch {
			case f.bel && b == 0x07:
				f.state = filterText
			case b == 0x1b:
				f.state = filterStringEscape
			}

		case filterStringEscape:
			b := p[0]
			p = p[1:]
			if b == '\\' {
				f.state = filterText
			} else {
				f.state = filterString
			}
		}
	}
	return n, nil
}

// validSGR permits numeric SGR styles, including colon-separated color
// values. Private and intermediate parameters are not SGR styling.
func (f *terminalFilter) validSGR(final byte) bool {
	if final != 'm' || len(f.seq) < 2 || f.seq[0] != 0x1b || f.seq[1] != '[' {
		return false
	}
	for _, b := range f.seq[2:] {
		if (b < '0' || b > '9') && b != ';' && b != ':' {
			return false
		}
	}
	return true
}
