package file

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/klauspost/compress/zstd"
)

var day = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

const defaultPath = "{{.name}}/{{.year}}/{{.month}}/{{.name}}-{{.date}}.log"

// textPath returns a PathFunc that renders src as a text/template with
// name and the date variables.
func textPath(name, src string) PathFunc {
	t := template.Must(template.New("").Option("missingkey=error").Funcs(template.FuncMap{
		"prefix": func(n int, s string) string { return s[:min(n, len(s))] },
	}).Parse(src))
	return func(vars map[string]any) (string, error) {
		vars["name"] = name
		var b strings.Builder
		err := t.Execute(&b, vars)
		return b.String(), err
	}
}

type env struct {
	t    *testing.T
	path string
	root string
	s    *Sink
	now  atomic.Int64
	logs *bytes.Buffer
}

func (e *env) setNow(t time.Time) { e.now.Store(t.UnixNano()) }

func newEnv(t *testing.T, cfg Config) *env {
	t.Helper()
	e := &env{t: t, path: defaultPath, root: t.TempDir(), logs: &bytes.Buffer{}}
	e.setNow(day)
	if cfg.Root == "" {
		cfg.Root = e.root
	} else {
		e.root = cfg.Root
	}
	cfg.Now = func() time.Time { return time.Unix(0, e.now.Load()) }
	cfg.Logger = slog.New(slog.NewTextHandler(e.logs, nil))
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	t.Cleanup(func() {
		if e.s != nil {
			e.s.Close()
		}
	})
	return e
}

func newEnvPath(t *testing.T, cfg Config, path string) *env {
	e := newEnv(t, cfg)
	e.path = path
	return e
}

func (e *env) add(host string) *ring.Ring {
	e.t.Helper()
	r := ring.New(64 << 10)
	if err := e.s.Add(host, textPath(host, e.path), r.Cursor(0)); err != nil {
		e.t.Fatal(err)
	}
	return r
}

// close stops the sink so retention workers finish.
func (e *env) close() {
	e.s.Close()
	e.s = nil
}

// files lists files under root, Root-relative and sorted.
func (e *env) files() []string {
	var out []string
	_ = filepath.WalkDir(e.root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(e.root, p)
			out = append(out, rel)
		}
		return nil
	})
	slices.Sort(out)
	return out
}

func (e *env) size(rel string) int64 {
	e.t.Helper()
	fi, err := os.Stat(filepath.Join(e.root, rel))
	if err != nil {
		e.t.Fatal(err)
	}
	return fi.Size()
}

func (e *env) read(rel string) string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, rel))
	if err != nil {
		e.t.Fatal(err)
	}
	switch {
	case strings.HasSuffix(rel, ".zst"):
		d, _ := zstd.NewReader(bytes.NewReader(b))
		defer d.Close()
		b, err = io.ReadAll(d)
	case strings.HasSuffix(rel, ".gz"):
		var z *gzip.Reader
		if z, err = gzip.NewReader(bytes.NewReader(b)); err == nil {
			b, err = io.ReadAll(z)
		}
	}
	if err != nil {
		e.t.Fatalf("%s: %v", rel, err)
	}
	return string(b)
}

func TestWriteCompressed(t *testing.T) {
	for _, comp := range []string{"zstd", "gzip", "none"} {
		t.Run(comp, func(t *testing.T) {
			e := newEnv(t, Config{Compress: comp, Timestamps: true})
			r := e.add("node0001")
			r.Event(day, ring.Event{Type: "connected"})
			r.Write(day, []byte("boot\nlogin: "))
			e.s.Flush()
			// A second flush appends a second frame.
			r.Write(day.Add(time.Second), []byte("root\n"))
			r.Event(day.Add(2*time.Second), ring.Event{Type: "disconnected", Reason: "EOF"})
			e.s.Flush()
			ext := map[string]string{"zstd": ".zst", "gzip": ".gz", "none": ""}[comp]
			name := "node0001/2026/12/node0001-2026-12-11.log" + ext
			// With nothing new, no flush writes a frame, empty or not.
			before, size := e.s.Stats().Bytes, e.size(name)
			e.s.Flush()
			e.s.FlushAll()
			if got := e.s.Stats().Bytes; got != before || e.size(name) != size {
				t.Fatalf("idle flush wrote: bytes %d -> %d, size %d -> %d", before, got, size, e.size(name))
			}
			if got := e.files(); !slices.Equal(got, []string{name}) {
				t.Fatalf("files = %v", got)
			}
			want := "2026-12-11T10:00:00.000Z [conforward connected]\n" +
				"2026-12-11T10:00:00.000Z boot\n" +
				"2026-12-11T10:00:00.000Z login: root\n" +
				"2026-12-11T10:00:02.000Z [conforward disconnected: EOF]\n"
			if got := e.read(name); got != want {
				t.Fatalf("got\n%s\nwant\n%s", got, want)
			}
			if st := e.s.Stats(); st.Bytes == 0 || st.Consoles != 1 || st.OpenFiles != 1 {
				t.Fatalf("stats = %+v", st)
			}
		})
	}
}

func TestRollAtMidnight(t *testing.T) {
	e := newEnv(t, Config{Compress: "none"})
	r := e.add("node0001")
	r.Write(day.Add(13*time.Hour+59*time.Minute), []byte("late\n"))
	r.Write(day.Add(14*time.Hour+time.Minute), []byte("early\n")) // next day
	e.s.Flush()
	want := []string{"node0001/2026/12/node0001-2026-12-11.log", "node0001/2026/12/node0001-2026-12-12.log"}
	if got := e.files(); !slices.Equal(got, want) {
		t.Fatalf("files = %v", got)
	}
	if e.read(want[0]) != "late\n" || e.read(want[1]) != "early\n" {
		t.Fatal("contents")
	}
	if e.s.Stats().Rotations != 1 {
		t.Fatalf("rotations = %d", e.s.Stats().Rotations)
	}
}

func TestRollBySizeAndInterval(t *testing.T) {
	e := newEnv(t, Config{Compress: "none", MaxSize: 10, Interval: time.Hour})
	r := e.add("node0001")
	// Size is checked after each flush, so a file can pass MaxSize by up to
	// one flush of output.
	r.Write(day, []byte("01234567"))
	r.Write(day.Add(time.Second), []byte("89\n"))
	e.s.Flush()
	r.Write(day.Add(time.Minute), []byte("a\n"))
	e.s.Flush()
	r.Write(day.Add(time.Hour), []byte("b\n")) // next interval
	e.s.Flush()
	base := "node0001/2026/12/node0001-2026-12-11"
	want := []string{base + ".1.log", base + ".2.log", base + ".log"}
	if got := e.files(); !slices.Equal(got, want) {
		t.Fatalf("files = %v", got)
	}
	if e.read(base+".log") != "0123456789\n" || e.read(base+".1.log") != "a\n" || e.read(base+".2.log") != "b\n" {
		t.Fatal("contents")
	}
}

func TestResume(t *testing.T) {
	root := t.TempDir()
	base := "node0001/2026/12/node0001-2026-12-11"
	mk := func(rel, data string, mod time.Time) {
		p := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		_ = os.WriteFile(p, []byte(data), 0o640)
		_ = os.Chtimes(p, mod, mod)
	}
	mk(base+".log", "full\n", day)
	mk(base+".2.log", "two\n", day)
	mk(base+".x.log", "junk\n", day)
	mk(base+".02.log", "junk\n", day)
	mk(base+".0.log", "junk\n", day)
	mk("node0001/2026/12/other.log", "x\n", day)

	tests := []struct {
		name    string
		maxSize int64
		mod     time.Time
		want    string
	}{
		{"append to newest", 0, day, base + ".2.log"},
		{"newest full", 4, day, base + ".3.log"},
		{"newest older than period", 0, day.Add(-48 * time.Hour), base + ".3.log"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_ = os.Chtimes(filepath.Join(root, base+".2.log"), tt.mod, tt.mod)
			e := newEnv(t, Config{Root: root, Compress: "none", MaxSize: tt.maxSize})
			got, _ := e.s.resume(base+".log", day.Truncate(24*time.Hour))
			if got != tt.want {
				t.Fatalf("resume = %q, want %q", got, tt.want)
			}
		})
	}
	e := newEnv(t, Config{Root: root, Compress: "none"})
	if got, size := e.s.resume("node0002/x.log", day); got != "node0002/x.log" || size != 0 {
		t.Fatalf("new file = %q %d", got, size)
	}
}

func TestRestartAppends(t *testing.T) {
	root := t.TempDir()
	for i, line := range []string{"first\n", "second\n"} {
		e := newEnv(t, Config{Root: root, Compress: "zstd"})
		r := e.add("node0001")
		r.Write(day.Add(time.Duration(i)*time.Minute), []byte(line))
		e.s.Flush()
		e.close()
	}
	e := newEnv(t, Config{Root: root, Compress: "zstd"})
	name := "node0001/2026/12/node0001-2026-12-11.log.zst"
	if got := e.files(); !slices.Equal(got, []string{name}) {
		t.Fatalf("files = %v", got)
	}
	if got := e.read(name); got != "first\nsecond\n" {
		t.Fatalf("got %q", got)
	}
}

func TestLostBytes(t *testing.T) {
	e := newEnv(t, Config{Compress: "none"})
	r := ring.New(8)
	_ = e.s.Add("node0001", textPath("node0001", e.path), r.Cursor(0))
	r.Write(day, []byte("0123456789ab\n"))
	e.s.Flush()
	got := e.read("node0001/2026/12/node0001-2026-12-11.log")
	if got != "[conforward 2026-12-11T10:00:00.000Z lost 5 bytes: file sink fell behind]\n56789ab\n" {
		t.Fatalf("got %q", got)
	}
	// Loss with nothing after it is stamped with the current time.
	e.setNow(day.Add(time.Minute))
	before := e.s.Stats().Lost
	_ = e.s.Add("node0002", textPath("node0002", e.path), &lossOnly{})
	e.s.Flush()
	if e.s.Stats().Lost-before != 3 {
		t.Fatalf("lost = %d", e.s.Stats().Lost-before)
	}
	if got := e.read("node0002/2026/12/node0002-2026-12-11.log"); got != "[conforward 2026-12-11T10:01:00.000Z lost 3 bytes: file sink fell behind]\n" {
		t.Fatalf("got %q", got)
	}
}

// lossOnly reports a loss once, with no entries.
type lossOnly struct{ done bool }

func (l *lossOnly) TryRead() (ring.Batch, error) {
	if l.done {
		return ring.Batch{}, nil
	}
	l.done = true
	return ring.Batch{Lost: 3}, nil
}

func (l *lossOnly) Pending() (int64, time.Time, bool) { return 3, time.Time{}, !l.done }

func TestRetention(t *testing.T) {
	type file struct {
		rel  string
		size int
		age  time.Duration
	}
	base := "node0001/2026/"
	old := []file{
		{base + "10/node0001-2026-10-01.log", 10, 70 * 24 * time.Hour},
		{base + "11/node0001-2026-11-01.log", 10, 40 * 24 * time.Hour},
		{base + "12/node0001-2026-12-01.log", 10, 10 * 24 * time.Hour},
		{base + "12/node0001-2026-12-01.1.log", 10, 10 * 24 * time.Hour},
		{base + "12/node0001-2026-12-02.log", 10, 10 * 24 * time.Hour},
		{base + "12/node0001-2026-12-10.log", 10, 24 * time.Hour},
		{base + "12/notes.txt", 10, 100 * 24 * time.Hour},
		{"node00010/2026/12/node00010-2026-12-01.log", 10, 100 * 24 * time.Hour},
	}
	tests := []struct {
		name string
		cfg  Config
		gone []string
	}{
		// Newest first: 12-10, then the three 10-day-old files by index
		// then name (12-01.1, 12-02, 12-01), then 11-01, 10-01.
		{"max files", Config{MaxFiles: 3}, []string{old[0].rel, old[1].rel, old[2].rel, old[4].rel}},
		{"max age", Config{MaxAge: 30 * 24 * time.Hour}, []string{old[0].rel, old[1].rel}},
		{"max total", Config{MaxTotalSize: 34}, []string{old[0].rel, old[1].rel, old[2].rel}},
		{"same mtime by index then name", Config{MaxFiles: 4}, []string{old[0].rel, old[1].rel, old[2].rel}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.Compress = "none"
			e := newEnv(t, tt.cfg)
			for _, f := range old {
				p := filepath.Join(e.root, f.rel)
				_ = os.MkdirAll(filepath.Dir(p), 0o750)
				_ = os.WriteFile(p, bytes.Repeat([]byte("x"), f.size), 0o640)
				m := day.Add(-f.age)
				_ = os.Chtimes(p, m, m)
			}
			r := e.add("node0001")
			e.add("node00010")
			r.Write(day, []byte("now\n"))
			e.s.Flush() // writes the active file, then queues retention
			e.close()
			got := e.files()
			for _, g := range tt.gone {
				if slices.Contains(got, g) {
					t.Errorf("%s kept", g)
				}
			}
			for _, f := range append(old, file{rel: "node0001/2026/12/node0001-2026-12-11.log"}) {
				if !slices.Contains(tt.gone, f.rel) && !slices.Contains(got, f.rel) && !strings.HasPrefix(f.rel, "node00010") {
					t.Errorf("%s deleted", f.rel)
				}
			}
			if slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, base+"10/") }) {
				t.Error("file in 10/ survived")
			}
			if _, err := os.Stat(filepath.Join(e.root, base, "10")); err == nil {
				t.Error("empty month dir kept")
			}
		})
	}
}

func TestRetentionOnRotate(t *testing.T) {
	e := newEnv(t, Config{Compress: "none", MaxSize: 1, MaxFiles: 2})
	r := e.add("node0001")
	for i := range 5 {
		now := day.Add(time.Duration(i) * time.Second)
		e.setNow(now)
		r.Write(now, []byte{'a' + byte(i), '\n'})
		e.s.Flush()
		// Let the queued retention finish before the next rotation.
		for c := e.s.consoles["node0001"]; c.queued.Load(); {
			time.Sleep(time.Millisecond)
		}
	}
	e.close()
	if got := e.files(); len(got) != 2 {
		t.Fatalf("files = %v", got)
	}
}

func TestRetentionNeedsHostDir(t *testing.T) {
	e := newEnvPath(t, Config{MaxFiles: 1}, "{{.name}}.log")
	e.add("node0001")
	e.add("node0002")
	if n := strings.Count(e.logs.String(), "retention skipped"); n != 1 {
		t.Fatalf("warnings = %d: %s", n, e.logs)
	}
	e.s.queueRetain(e.s.consoles["node0001"])
	if len(e.s.retainQ) != 0 {
		t.Fatal("queued")
	}
}

func TestHostDir(t *testing.T) {
	tests := []struct {
		path, want string
	}{
		{"{{.name}}.log", "."},
		{"{{.name}}/console.log", "node0001"},
		{"{{prefix 6 .name}}/{{.name}}/{{.year}}/{{.name}}-{{.date}}.log", "node00/node0001"},
		{"{{.year}}/{{.month}}/{{.name}}.log", "."},
		{"logs/{{.name}}-{{.date}}.log", "logs"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			e := newEnvPath(t, Config{}, tt.path)
			e.add("node0001")
			if got := e.s.consoles["node0001"].hostDir; got != tt.want {
				t.Fatalf("hostDir = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAddErrors(t *testing.T) {
	tests := []struct{ path, want string }{
		{"../{{.name}}.log", "under the root"},
		{"/abs/{{.name}}.log", "under the root"},
		{"{{.nope}}", "nope"},
		{"{{if false}}x{{end}}", "under the root"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			e := newEnvPath(t, Config{}, tt.path)
			err := e.s.Add("node0001", textPath("node0001", e.path), ring.New(1).Cursor(0))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
	e := newEnv(t, Config{})
	e.add("node0001")
	if err := e.s.Add("node0001", textPath("node0001", e.path), ring.New(1).Cursor(0)); err == nil {
		t.Fatal("duplicate add")
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New(Config{Compress: "lzma"}); err == nil {
		t.Fatal("bad compression")
	}
	s, err := New(Config{})
	if err != nil || s.cfg.Location != time.UTC || s.cfg.Logger == nil || s.cfg.Now == nil {
		t.Fatalf("defaults: %v", err)
	}
	s.Close()
}

func TestRemove(t *testing.T) {
	e := newEnv(t, Config{Compress: "none"})
	r := e.add("node0001")
	r.Write(day, []byte("bye\n"))
	e.s.Remove("node0001")
	e.s.Remove("node0001")
	r.Write(day, []byte("after\n"))
	e.s.Flush()
	if got := e.read("node0001/2026/12/node0001-2026-12-11.log"); got != "bye\n" {
		t.Fatalf("got %q", got)
	}
	if st := e.s.Stats(); st.Consoles != 0 || st.OpenFiles != 0 {
		t.Fatalf("stats = %+v", st)
	}
	// Removing a console that never wrote.
	e.add("node0002")
	e.s.Remove("node0002")
}

func TestWriteErrors(t *testing.T) {
	e := newEnv(t, Config{Compress: "none"})
	r := e.add("node0001")
	// A file where the host directory should be.
	blocker := filepath.Join(e.root, "node0001")
	_ = os.WriteFile(blocker, nil, 0o640)
	r.Write(day, []byte("a\n"))
	e.s.Flush()
	r.Write(day, []byte("b\n"))
	e.s.Flush()
	if st := e.s.Stats(); st.WriteErrors != 2 {
		t.Fatalf("write errors = %d", st.WriteErrors)
	}
	if n := strings.Count(e.logs.String(), "write failed"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
	_ = os.Remove(blocker)
	r.Write(day, []byte("c\n"))
	e.s.Flush()
	if !strings.Contains(e.logs.String(), "writes resumed") {
		t.Fatal("no resume log")
	}
	if got := e.read("node0001/2026/12/node0001-2026-12-11.log"); got != "c\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRun(t *testing.T) {
	e := newEnv(t, Config{Compress: "none", FlushInterval: 5 * time.Millisecond})
	r := e.add("node0001")
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		e.s.Run(done)
		close(finished)
	}()
	r.Write(day, []byte("tick\n"))
	time.Sleep(30 * time.Millisecond)
	if got := e.read("node0001/2026/12/node0001-2026-12-11.log"); got != "tick\n" {
		t.Fatalf("got %q", got)
	}
	r.Write(day, []byte("last\n"))
	close(done)
	<-finished
	e.s = nil
	if got := e.read("node0001/2026/12/node0001-2026-12-11.log"); got != "tick\nlast\n" {
		t.Fatalf("got %q", got)
	}
}

func TestIndexOf(t *testing.T) {
	tests := []struct {
		name string
		n    int
		ok   bool
	}{
		{"a.log.zst", 0, true},
		{"a.3.log.zst", 3, true},
		{"a.03.log.zst", 0, false},
		{"a.0.log.zst", 0, false},
		{"a.x.log.zst", 0, false},
		{"a3.log.zst", 0, false},
		{"b.log.zst", 0, false},
		{"a.log", 0, false},
	}
	for _, tt := range tests {
		n, ok := indexOf(tt.name, "a", ".log.zst")
		if n != tt.n || ok != tt.ok {
			t.Errorf("%s: got %d %v", tt.name, n, ok)
		}
	}
}

func TestRetentionRemoveError(t *testing.T) {
	e := newEnv(t, Config{Compress: "none", MaxFiles: 1})
	dir := filepath.Join(e.root, "node0001/2026/11")
	_ = os.MkdirAll(dir, 0o750)
	_ = os.WriteFile(filepath.Join(dir, "node0001-2026-11-01.log"), nil, 0o640)
	_ = os.Chmod(dir, 0o500)
	t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })
	r := e.add("node0001")
	r.Write(day, []byte("x\n"))
	e.s.Flush()
	e.close()
	if !strings.Contains(e.logs.String(), "file sink: retention") {
		t.Fatalf("logs: %s", e.logs)
	}
}

func TestRetainQueueFull(t *testing.T) {
	e := newEnv(t, Config{MaxFiles: 1})
	e.add("node0001")
	c := e.s.consoles["node0001"]
	// Hold a console's lock so both workers block, then fill the queue.
	busy := &console{hostDir: "x", match: c.match}
	busy.mu.Lock()
	for range 2 + cap(e.s.retainQ) {
		e.s.retainQ <- busy
	}
	e.s.queueRetain(c)
	if c.queued.Load() {
		t.Fatal("still marked queued")
	}
	busy.mu.Unlock()
}

func TestDateDependentPath(t *testing.T) {
	// Renders for the sample in Add, but is empty in 2026.
	e := newEnvPath(t, Config{Compress: "none"}, `{{if ne .year "2026"}}{{.name}}.log{{end}}`)
	r := e.add("node0001")
	r.Write(day, []byte("a\n"))
	r.Write(day.Add(time.Second*2), []byte("b\n"))
	e.s.Flush()
	if st := e.s.Stats(); st.WriteErrors == 0 || st.Bytes != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if n := strings.Count(e.logs.String(), "path failed"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
}

func TestDateInExtension(t *testing.T) {
	e := newEnvPath(t, Config{Compress: "none"}, "{{.name}}/{{.name}}.{{.date}}")
	r := e.add("node0001")
	r.Write(day, []byte("a\n"))
	e.s.Flush()
	if got := e.files(); !slices.Equal(got, []string{"node0001/node0001.2026-12-11"}) {
		t.Fatalf("files = %v", got)
	}
	if !e.s.consoles["node0001"].match.MatchString("node0001/node0001.2026-12-10.3") {
		t.Fatal("match")
	}
}

func TestFlushMaxDelay(t *testing.T) {
	name := "node0001/2026/12/node0001-2026-12-11.log.zst"
	e := newEnv(t, Config{Compress: "zstd", FlushMaxDelay: 30 * time.Second})
	r := e.add("node0001")
	exists := func() bool { return slices.Contains(e.files(), name) }

	r.Write(day, []byte("quiet\n"))
	e.s.Flush()
	if exists() {
		t.Fatal("wrote a small fresh batch")
	}
	e.setNow(day.Add(29 * time.Second))
	e.s.Flush()
	if exists() {
		t.Fatal("wrote before the delay")
	}
	e.setNow(day.Add(30 * time.Second))
	e.s.Flush()
	if e.read(name) != "quiet\n" {
		t.Fatal("not written after the delay")
	}
	// A burst is written at once.
	big := bytes.Repeat([]byte("x"), flushMinBytes)
	r.Write(day.Add(30*time.Second), big)
	e.s.Flush()
	if got := e.read(name); len(got) != len("quiet\n")+flushMinBytes {
		t.Fatalf("burst: len %d", len(got))
	}
	// FlushAll ignores the delay.
	r.Write(day.Add(30*time.Second), []byte("tail\n"))
	e.s.FlushAll()
	if !strings.HasSuffix(e.read(name), "tail\n") {
		t.Fatal("FlushAll")
	}
	// Without compression there is no delay.
	e2 := newEnv(t, Config{Compress: "none", FlushMaxDelay: time.Minute})
	if e2.s.cfg.FlushMaxDelay != 0 {
		t.Fatal("delay kept without compression")
	}
}
