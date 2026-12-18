// Package journal sends slog records to the systemd journal through
// github.com/systemd/slog-journal.
//
// Each attribute becomes a journal field, with its key mapped to a valid
// field name (see FieldName). The MESSAGE field holds the record message
// followed by the attributes as key=value, so plain journalctl output is
// readable. A duration is in MESSAGE only, as integer nanoseconds, the
// same as in JSON output.
package journal

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	slogjournal "github.com/systemd/slog-journal"
)

// Socket is the journald native protocol socket.
const Socket = "/run/systemd/journal/socket"

// ErrNoJournal reports that the journald socket does not exist.
var ErrNoJournal = errors.New("journald socket " + Socket + " not found")

// Replaced in tests.
var (
	stat       = os.Stat
	newHandler = slogjournal.NewHandler
)

// New returns a handler that sends records at level and above to the
// journal. It returns ErrNoJournal when journald does not run.
func New(level slog.Leveler) (slog.Handler, error) {
	if _, err := stat(Socket); err != nil {
		return nil, ErrNoJournal
	}
	h, err := newHandler(&slogjournal.Options{
		Level:        level,
		ReplaceAttr:  replaceAttr,
		ReplaceGroup: FieldName,
	})
	if err != nil {
		return nil, err
	}
	return Wrap(h), nil
}

// replaceAttr maps the key to a field name. It drops a duration, which
// MESSAGE holds.
func replaceAttr(_ []string, a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindDuration {
		return slog.Attr{}
	}
	a.Key = FieldName(a.Key)
	return a
}

// Wrap returns a handler that adds the attributes to the message of each
// record and passes it to h.
func Wrap(h slog.Handler) slog.Handler { return &handler{next: h} }

type handler struct {
	next   slog.Handler
	prefix string // group prefix for message keys
	attrs  []byte // formatted WithAttrs attributes
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	b := append([]byte(nil), r.Message...)
	b = append(b, h.attrs...)
	r.Attrs(func(a slog.Attr) bool {
		b = appendAttr(b, h.prefix, a)
		return true
	})
	nr := slog.NewRecord(r.Time, r.Level, string(b), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(a)
		return true
	})
	return h.next.Handle(ctx, nr)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h2 := *h
	h2.next = h.next.WithAttrs(attrs)
	h2.attrs = slices.Clip(h.attrs)
	for _, a := range attrs {
		h2.attrs = appendAttr(h2.attrs, h.prefix, a)
	}
	return &h2
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	h2 := *h
	h2.next = h.next.WithGroup(name)
	h2.prefix = h.prefix + name + "."
	return &h2
}

// appendAttr appends " key=value" for a, and for each attribute of a
// group.
func appendAttr(b []byte, prefix string, a slog.Attr) []byte {
	v := a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return b
	}
	if v.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, g := range v.Group() {
			b = appendAttr(b, prefix, g)
		}
		return b
	}
	var s string
	switch v.Kind() {
	case slog.KindTime:
		s = v.Time().Format(time.RFC3339Nano)
	case slog.KindDuration:
		s = strconv.FormatInt(int64(v.Duration()), 10)
	default:
		s = v.String()
	}
	b = append(b, ' ')
	b = appendValue(b, prefix+a.Key)
	b = append(b, '=')
	return appendValue(b, s)
}

// appendValue appends s, quoted when it is empty or holds spaces, '=',
// '"', or runes that are not graphic.
func appendValue(b []byte, s string) []byte {
	if s == "" || strings.IndexFunc(s, func(r rune) bool {
		return r == ' ' || r == '=' || r == '"' || r == unicode.ReplacementChar || !unicode.IsGraphic(r)
	}) >= 0 {
		return strconv.AppendQuote(b, s)
	}
	return append(b, s...)
}

// maxField is the longest journal field name.
const maxField = 64

// reserved are field names and prefixes with a meaning to journald or
// journalctl. FieldName moves keys that use them under X_.
var reserved = []string{"MESSAGE", "MESSAGE_ID", "PRIORITY", "ERRNO", "INVOCATION_ID", "USER_INVOCATION_ID",
	"DOCUMENTATION", "TID", "UNIT", "USER_UNIT", "CODE_", "SYSLOG_", "OBJECT_", "COREDUMP_"}

// FieldName maps a slog key to a journal field name. Letters become
// upper case, and other runes outside A-Z, 0-9 become '_'. A name that
// is empty, starts with a digit or '_', or is reserved gets the prefix
// X_. Names are cut to 64 bytes.
func FieldName(key string) string {
	b := make([]byte, 0, len(key)+2)
	for i := 0; i < len(key); i++ {
		switch c := key[i]; {
		case c >= 'a' && c <= 'z':
			b = append(b, c-'a'+'A')
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	s := string(b)
	if s == "" || s[0] == '_' || (s[0] >= '0' && s[0] <= '9') || isReserved(s) {
		s = "X_" + s
	}
	return s[:min(len(s), maxField)]
}

func isReserved(s string) bool {
	for _, r := range reserved {
		if s == r || (strings.HasSuffix(r, "_") && strings.HasPrefix(s, r)) {
			return true
		}
	}
	return false
}
