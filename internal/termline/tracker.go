// Package termline tracks line boundaries on a shared terminal.
package termline

// Tracker records whether the last successful output byte was LF. Its zero
// value is a fresh line. The caller must serialize method calls.
type Tracker struct {
	midLine bool
}

// Write records the last byte actually written.
func (t *Tracker) Write(p []byte) {
	if len(p) > 0 {
		t.midLine = p[len(p)-1] != '\n'
	}
}

// Fresh reports whether a notice can start without a preceding newline.
func (t *Tracker) Fresh() bool {
	return !t.midLine
}
