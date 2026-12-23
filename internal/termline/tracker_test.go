package termline

import "testing"

func TestTracker(t *testing.T) {
	tests := []struct {
		name   string
		writes []string
		fresh  bool
		busy   bool
	}{
		{name: "initial", fresh: true},
		{name: "partial", writes: []string{"login: "}, fresh: false},
		{name: "LF", writes: []string{"login: ", "\n"}, fresh: true},
		{name: "CRLF", writes: []string{"login: ", "\r\n"}, fresh: true},
		{name: "bare CR", writes: []string{"login: ", "\r"}, fresh: false},
		{name: "SGR after LF", writes: []string{"\n", "\x1b[38:2::255:0:0m"}, fresh: true},
		{name: "SGR after text", writes: []string{"x", "\x1b[31m"}, fresh: false},
		{name: "cursor operation", writes: []string{"\n", "\x1b[2K"}, fresh: false},
		{name: "OSC BEL", writes: []string{"\n", "\x1b]0;title\x07"}, fresh: false},
		{name: "OSC ST", writes: []string{"\n", "\x1b]0;title\x1b\\"}, fresh: false},
		{name: "two byte escape", writes: []string{"\n", "\x1b7"}, fresh: false},
		{name: "cancelled CSI", writes: []string{"\n", "\x1b[31\x18"}, fresh: false},
		{name: "trailing escape", writes: []string{"x", "\x1b"}, busy: true},
		{name: "trailing CSI", writes: []string{"x", "\x1b[31"}, busy: true},
		{name: "trailing OSC", writes: []string{"x", "\x1b]0;title"}, busy: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tracker Tracker
			for _, p := range tt.writes {
				tracker.Write([]byte(p))
			}
			if got := tracker.Fresh(); got != tt.fresh {
				t.Errorf("Fresh = %v, want %v", got, tt.fresh)
			}
			if got := tracker.Busy(); got != tt.busy {
				t.Errorf("Busy = %v, want %v", got, tt.busy)
			}
		})
	}
}

func TestTrackerSGRSplit(t *testing.T) {
	const sequence = "\x1b[38:2::255:0:0m"
	for _, prefix := range []string{"\n", "x"} {
		for split := 0; split <= len(sequence); split++ {
			var tracker Tracker
			tracker.Write([]byte(prefix))
			tracker.Write([]byte(sequence[:split]))
			tracker.Write([]byte(sequence[split:]))
			wantFresh := prefix == "\n"
			if tracker.Fresh() != wantFresh || tracker.Busy() {
				t.Fatalf("prefix %q split %d: Fresh %v Busy %v", prefix, split, tracker.Fresh(), tracker.Busy())
			}
		}
	}
}

func FuzzTracker(f *testing.F) {
	for _, seed := range []string{"", "login: ", "\n\x1b[31m", "\x1b]0;title\x07", "\x1b[?25l", "\x1bP1;2|text\x1b\\"} {
		f.Add([]byte(seed), uint8(0))
	}
	f.Fuzz(func(t *testing.T, p []byte, split uint8) {
		var whole, parts Tracker
		whole.Write(p)
		n := int(split) % (len(p) + 1)
		parts.Write(p[:n])
		parts.Write(p[n:])
		if whole.Fresh() != parts.Fresh() || whole.Busy() != parts.Busy() {
			t.Fatalf("split %d changed state: whole Fresh %v Busy %v; parts Fresh %v Busy %v", n,
				whole.Fresh(), whole.Busy(), parts.Fresh(), parts.Busy())
		}
	})
}
