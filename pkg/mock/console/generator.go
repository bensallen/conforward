package console

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"time"
)

// Generator writes synthetic, sequence-numbered console lines so tests can
// detect loss and reordering end to end.
type Generator struct {
	// Host is embedded in every line.
	Host string
	// Interval between lines. Zero writes as fast as possible.
	Interval time.Duration
	// Burst is the number of lines written per interval. Defaults to 1.
	Burst int
	// Count stops after this many lines. Zero runs until ctx is done.
	Count uint64
	// Payload is appended to every line to control line size.
	Payload string
}

// Line formats the line with sequence number seq.
func (g *Generator) Line(seq uint64) []byte {
	b := make([]byte, 0, len(g.Host)+len(g.Payload)+24)
	b = append(b, g.Host...)
	b = append(b, " seq="...)
	b = strconv.AppendUint(b, seq, 10)
	if g.Payload != "" {
		b = append(b, ' ')
		b = append(b, g.Payload...)
	}
	return append(b, '\r', '\n')
}

// ParseLine extracts host and sequence number from a line produced by Line.
func ParseLine(line string) (host string, seq uint64, err error) {
	if _, err = fmt.Sscanf(line, "%s seq=%d", &host, &seq); err != nil {
		return "", 0, fmt.Errorf("parse %q: %w", line, err)
	}
	return host, seq, nil
}

// Run writes lines to w until Count is reached, ctx is done, or a write fails.
// It returns the number of lines written.
func (g *Generator) Run(ctx context.Context, w io.Writer) (uint64, error) {
	burst := max(g.Burst, 1)
	var tick <-chan time.Time
	if g.Interval > 0 {
		t := time.NewTicker(g.Interval)
		defer t.Stop()
		tick = t.C
	}
	var seq uint64
	for {
		for range burst {
			if g.Count > 0 && seq >= g.Count {
				return seq, nil
			}
			if _, err := w.Write(g.Line(seq)); err != nil {
				return seq, err
			}
			seq++
		}
		if tick == nil {
			if err := ctx.Err(); err != nil {
				return seq, err
			}
			continue
		}
		select {
		case <-ctx.Done():
			return seq, ctx.Err()
		case <-tick:
		}
	}
}
