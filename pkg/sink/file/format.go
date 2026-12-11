package file

import (
	"bytes"
	"strings"
	"time"
)

const stampLayout = "2006-01-02T15:04:05.000Z07:00"

// formatter turns console output and events into log file bytes. With
// stamps, each line starts with the arrival time of its first byte.
// Events go on their own line.
type formatter struct {
	stamps  bool
	loc     *time.Location
	midLine bool
}

func (f *formatter) stamp(dst []byte, t time.Time) []byte {
	return t.In(f.loc).AppendFormat(dst, stampLayout)
}

func (f *formatter) data(dst []byte, t time.Time, p []byte) []byte {
	if len(p) == 0 {
		return dst
	}
	if !f.stamps {
		f.midLine = p[len(p)-1] != '\n'
		return append(dst, p...)
	}
	for len(p) > 0 {
		if !f.midLine {
			dst = append(f.stamp(dst, t), ' ')
			f.midLine = true
		}
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			return append(dst, p...)
		}
		dst = append(dst, p[:i+1]...)
		p = p[i+1:]
		f.midLine = false
	}
	return dst
}

// event appends "[conforward msg]" on its own line.
func (f *formatter) event(dst []byte, t time.Time, msg string) []byte {
	if f.midLine {
		dst = append(dst, '\n')
		f.midLine = false
	}
	if f.stamps {
		dst = append(f.stamp(dst, t), " [conforward "...)
	} else {
		dst = append(f.stamp(append(dst, "[conforward "...), t), ' ')
	}
	dst = append(dst, strings.ReplaceAll(msg, "\n", " ")...)
	return append(dst, "]\n"...)
}
