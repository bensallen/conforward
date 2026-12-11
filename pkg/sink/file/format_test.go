package file

import (
	"testing"
	"time"
)

func TestFormatter(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 123e6, time.UTC)
	t1 := t0.Add(time.Second)
	type op struct {
		t    time.Time
		data string
		ev   string
	}
	tests := []struct {
		name   string
		stamps bool
		loc    *time.Location
		ops    []op
		want   string
	}{
		{"stamp per line", true, time.UTC, []op{{t: t0, data: "a\nb\n"}},
			"2026-12-10T12:00:00.123Z a\n2026-12-10T12:00:00.123Z b\n"},
		{"line spans writes", true, time.UTC, []op{{t: t0, data: "ab"}, {t: t1, data: "c\nd"}},
			"2026-12-10T12:00:00.123Z abc\n2026-12-10T12:00:01.123Z d"},
		{"event mid line", true, time.UTC, []op{{t: t0, data: "login: "}, {t: t1, ev: "disconnected: EOF"}, {t: t1, data: "x\n"}},
			"2026-12-10T12:00:00.123Z login: \n2026-12-10T12:00:01.123Z [conforward disconnected: EOF]\n2026-12-10T12:00:01.123Z x\n"},
		{"event at line start", true, time.UTC, []op{{t: t0, ev: "connected"}},
			"2026-12-10T12:00:00.123Z [conforward connected]\n"},
		{"newline in event", true, time.UTC, []op{{t: t0, ev: "a\nb"}},
			"2026-12-10T12:00:00.123Z [conforward a b]\n"},
		{"local zone", true, time.FixedZone("X", -6*3600), []op{{t: t0, data: "a\n"}},
			"2026-12-10T06:00:00.123-06:00 a\n"},
		{"no stamps", false, time.UTC, []op{{t: t0, data: "a\nb"}, {t: t0, data: ""}, {t: t1, ev: "disconnected"}, {t: t1, data: "c\n"}, {t: t1, ev: "connected"}},
			"a\nb\n[conforward 2026-12-10T12:00:01.123Z disconnected]\nc\n[conforward 2026-12-10T12:00:01.123Z connected]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := formatter{stamps: tt.stamps, loc: tt.loc}
			var out []byte
			for _, o := range tt.ops {
				if o.ev != "" {
					out = f.event(out, o.t, o.ev)
				} else {
					out = f.data(out, o.t, []byte(o.data))
				}
			}
			if string(out) != tt.want {
				t.Fatalf("got\n%q\nwant\n%q", out, tt.want)
			}
		})
	}
}
