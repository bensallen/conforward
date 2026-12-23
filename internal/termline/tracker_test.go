package termline

import (
	"bytes"
	"strconv"
	"testing"
)

func TestTracker(t *testing.T) {
	tests := []struct {
		name   string
		writes []string
		fresh  bool
	}{
		{name: "initial", fresh: true},
		{name: "empty after text", writes: []string{"x", ""}, fresh: false},
		{name: "partial line", writes: []string{"login: "}, fresh: false},
		{name: "LF", writes: []string{"login: ", "\n"}, fresh: true},
		{name: "CRLF", writes: []string{"login: ", "\r\n"}, fresh: true},
		{name: "bare CR", writes: []string{"login: ", "\r"}, fresh: false},
		{name: "SGR is not parsed", writes: []string{"\n", "\x1b[0m"}, fresh: false},
		{name: "last write decides", writes: []string{"x", "\n", "y", "\n"}, fresh: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tracker Tracker
			for _, p := range tt.writes {
				tracker.Write([]byte(p))
			}
			if got := tracker.Fresh(); got != tt.fresh {
				t.Fatalf("Fresh = %v, want %v", got, tt.fresh)
			}
		})
	}
}

func BenchmarkTrackerWrite(b *testing.B) {
	for _, size := range []int{80, 64 << 10} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			p := bytes.Repeat([]byte("x"), size)
			var tracker Tracker
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				tracker.Write(p)
			}
		})
	}
}
