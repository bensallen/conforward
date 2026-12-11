package file

import (
	"testing"
	"time"
)

func TestPeriod(t *testing.T) {
	utc := time.UTC
	chi := time.FixedZone("CST", -6*3600)
	d := func(loc *time.Location, day, h, m int) time.Time { return time.Date(2026, 12, day, h, m, 0, 0, loc) }
	tests := []struct {
		name       string
		t          time.Time
		loc        *time.Location
		interval   time.Duration
		start, end time.Time
	}{
		{"daily default", d(utc, 11, 13, 5), utc, 0, d(utc, 11, 0, 0), d(utc, 12, 0, 0)},
		{"hourly", d(utc, 11, 13, 5), utc, time.Hour, d(utc, 11, 13, 0), d(utc, 11, 14, 0)},
		{"7h ends at midnight", d(utc, 11, 22, 0), utc, 7 * time.Hour, d(utc, 11, 21, 0), d(utc, 12, 0, 0)},
		{"24h", d(utc, 11, 13, 5), utc, 24 * time.Hour, d(utc, 11, 0, 0), d(utc, 12, 0, 0)},
		{"local zone", d(utc, 11, 3, 0), chi, 0, d(chi, 10, 0, 0), d(chi, 11, 0, 0)},
		// 2026-12-11 is day 20798 since the epoch; 20798 % 7 == 1.
		{"weekly", d(utc, 11, 13, 5), utc, 7 * 24 * time.Hour, d(utc, 10, 0, 0), d(utc, 17, 0, 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, e := period(tt.t, tt.loc, tt.interval)
			if !s.Equal(tt.start) || !e.Equal(tt.end) {
				t.Fatalf("got [%v, %v), want [%v, %v)", s, e, tt.start, tt.end)
			}
		})
	}
}
