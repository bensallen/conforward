package file

import "time"

// period returns the clock-aligned span in loc that contains t. Spans end
// at least at each midnight, so date fields in the path can change, and at
// each interval boundary when interval > 0. Intervals under a day align to
// midnight; intervals of a day or more are whole days counted from the Unix
// epoch's date.
func period(t time.Time, loc *time.Location, interval time.Duration) (start, end time.Time) {
	t = t.In(loc)
	y, m, d := t.Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, loc)
	next := time.Date(y, m, d+1, 0, 0, 0, 0, loc)
	switch {
	case interval <= 0:
		return midnight, next
	case interval < 24*time.Hour:
		start = midnight.Add(t.Sub(midnight) / interval * interval)
		return start, earliest(start.Add(interval), next)
	}
	n := int64(interval / (24 * time.Hour))
	day := time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400
	first := day - day%n
	start = time.Date(y, m, d-int(day-first), 0, 0, 0, 0, loc)
	return start, time.Date(y, m, d-int(day-first)+int(n), 0, 0, 0, 0, loc)
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
