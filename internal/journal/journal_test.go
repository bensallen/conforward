package journal

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	slogjournal "github.com/systemd/slog-journal"
)

// capture records what Wrap passes on.
type capture struct {
	level slog.Level
	recs  *[]slog.Record
	attrs []slog.Attr
	group string
}

func (c *capture) Enabled(_ context.Context, l slog.Level) bool { return l >= c.level }
func (c *capture) Handle(_ context.Context, r slog.Record) error {
	*c.recs = append(*c.recs, r)
	return nil
}
func (c *capture) WithAttrs(a []slog.Attr) slog.Handler {
	c2 := *c
	c2.attrs = append(append([]slog.Attr(nil), c.attrs...), a...)
	return &c2
}
func (c *capture) WithGroup(g string) slog.Handler { c2 := *c; c2.group = g; return &c2 }

func TestWrap(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 13, 44, 41, 5, time.UTC)
	tests := []struct {
		name string
		log  func(*slog.Logger)
		want string
	}{
		{"plain", func(l *slog.Logger) { l.Info("started") }, "started"},
		{"attrs", func(l *slog.Logger) {
			l.Info("login", "user", "alice", "n", 3, "ok", true, "d", 1500*time.Millisecond, "t", t0, "keys", []string{"a", "b"})
		}, "login user=alice n=3 ok=true d=1.5s t=2026-12-18T13:44:41.000000005Z keys=\"[a b]\""},
		{"quoted", func(l *slog.Logger) {
			l.Info("grep", "pattern", "a b", "empty", "", "eq", "k=v", "q", `say "hi"`, "nl", "a\nb", "bad", "\xff", "ctl", "\x1b[2J")
		}, `grep pattern="a b" empty="" eq="k=v" q="say \"hi\"" nl="a\nb" bad="\xff" ctl="\x1b[2J"`},
		{"unicode", func(l *slog.Logger) { l.Info("x", "node", "nœud") }, "x node=nœud"},
		{"with", func(l *slog.Logger) { l.With("log", "audit").Info("logout", "user", "bob") }, "logout log=audit user=bob"},
		{"group", func(l *slog.Logger) {
			l.WithGroup("g").With("a", 1).Info("x", "b", 2, slog.Group("h", "c", 3), slog.Group("", "d", 4), slog.Group("e"))
		}, "x g.a=1 g.b=2 g.h.c=3 g.d=4"},
		{"empty group name", func(l *slog.Logger) { l.WithGroup("").Info("x", "a", 1) }, "x a=1"},
		{"zero attr", func(l *slog.Logger) { l.Info("x", slog.Attr{}, "a", 1) }, "x a=1"},
		{"key quoted", func(l *slog.Logger) { l.Info("x", "a b", 1) }, `x "a b"=1`},
		{"valuer", func(l *slog.Logger) { l.Info("x", "v", valuer{}) }, "x v=resolved"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var recs []slog.Record
			tt.log(slog.New(Wrap(&capture{recs: &recs})))
			if len(recs) != 1 || recs[0].Message != tt.want {
				t.Fatalf("message %q, want %q", recs[0].Message, tt.want)
			}
		})
	}
}

type valuer struct{}

func (valuer) LogValue() slog.Value { return slog.StringValue("resolved") }

func TestWrapPassesThrough(t *testing.T) {
	var recs []slog.Record
	c := &capture{level: slog.LevelWarn, recs: &recs}
	l := slog.New(Wrap(c)).WithGroup("g").With("a", 1)
	l.Info("dropped")
	l.Warn("kept", "b", 2)
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn || recs[0].Time.IsZero() || recs[0].PC == 0 {
		t.Fatalf("records %v", recs)
	}
	var keys []string
	recs[0].Attrs(func(a slog.Attr) bool { keys = append(keys, a.Key); return true })
	if strings.Join(keys, ",") != "b" {
		t.Errorf("record attrs %v, want [b]", keys)
	}
	h := l.Handler().(*handler)
	if h.WithGroup("") != h {
		t.Error("WithGroup(\"\") made a new handler")
	}
	if c2 := h.next.(*capture); c2.group != "g" || len(c2.attrs) != 1 || c2.attrs[0].Key != "a" {
		t.Errorf("next handler %+v", c2)
	}
}

func TestFieldName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"user", "USER"},
		{"failed_attempts", "FAILED_ATTEMPTS"},
		{"Bytes-In", "BYTES_IN"},
		{"g.key", "G_KEY"},
		{"nœud", "N__UD"},
		{"", "X_"},
		{"_hidden", "X__HIDDEN"},
		{"9lives", "X_9LIVES"},
		{"message", "X_MESSAGE"},
		{"priority", "X_PRIORITY"},
		{"code_line", "X_CODE_LINE"},
		{"syslog_identifier", "X_SYSLOG_IDENTIFIER"},
		{"unit", "X_UNIT"},
		{"units", "UNITS"},
		{"messages", "MESSAGES"},
		{strings.Repeat("a", 80), strings.Repeat("A", 64)},
	}
	for _, tt := range tests {
		if got := FieldName(tt.in); got != tt.want {
			t.Errorf("FieldName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNew(t *testing.T) {
	defer func(s func(string) (os.FileInfo, error), n func(*slogjournal.Options) (*slogjournal.Handler, error)) {
		stat, newHandler = s, n
	}(stat, newHandler)

	stat = func(string) (os.FileInfo, error) { return nil, fs.ErrNotExist }
	if _, err := New(slog.LevelInfo); !errors.Is(err, ErrNoJournal) {
		t.Errorf("no socket: %v", err)
	}

	stat = func(string) (os.FileInfo, error) { return nil, nil }
	errX := errors.New("x")
	newHandler = func(*slogjournal.Options) (*slogjournal.Handler, error) { return nil, errX }
	if _, err := New(slog.LevelInfo); err != errX {
		t.Errorf("handler error: %v", err)
	}

	var opts *slogjournal.Options
	newHandler = func(o *slogjournal.Options) (*slogjournal.Handler, error) {
		opts = o
		return &slogjournal.Handler{}, nil
	}
	h, err := New(slog.LevelWarn)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.(*handler); !ok || opts.Level != slog.LevelWarn {
		t.Errorf("New = %T, level %v", h, opts.Level)
	}
	if a := opts.ReplaceAttr(nil, slog.String("user", "x")); a.Key != "USER" || a.Value.String() != "x" {
		t.Errorf("ReplaceAttr = %v", a)
	}
	if a := opts.ReplaceAttr(nil, slog.Duration("duration", 1500*time.Millisecond)); a.Key != "DURATION" ||
		a.Value.Kind() != slog.KindInt64 || a.Value.Int64() != 1500000000 {
		t.Errorf("ReplaceAttr duration = %v", a)
	}
	if g := opts.ReplaceGroup("http"); g != "HTTP" {
		t.Errorf("ReplaceGroup %q", g)
	}
}

// TestJournal sends a record to the running journald, when there is one.
func TestJournal(t *testing.T) {
	h, err := New(slog.LevelInfo)
	if errors.Is(err, ErrNoJournal) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelDebug, "conforward journal test", 0)); err != nil {
		t.Error(err)
	}
}

var fieldRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// FuzzMessage checks that attribute keys and values, which can come from
// users, give valid field names and a message without control
// characters, so a value cannot forge a second line.
func FuzzMessage(f *testing.F) {
	f.Add("user", "alice")
	f.Add("pattern", "a\nfake line")
	f.Add("_x", "\x1b[2J\r")
	f.Add("message", "\xff\xfe")
	f.Fuzz(func(t *testing.T, key, value string) {
		if n := FieldName(key); !fieldRE.MatchString(n) || isReserved(n) {
			t.Errorf("FieldName(%q) = %q", key, n)
		}
		var recs []slog.Record
		slog.New(Wrap(&capture{recs: &recs})).Info("event", key, value)
		m := recs[0].Message
		if !utf8.ValidString(m) {
			t.Fatalf("message %q is not valid UTF-8", m)
		}
		for _, r := range m {
			if r != ' ' && !unicode.IsGraphic(r) {
				t.Fatalf("message %q holds %U", m, r)
			}
		}
	})
}
