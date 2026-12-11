// Package file writes console output to log files.
//
// Each console has a path from a template, such as
// "{{.Host}}/{{.Year}}/{{.Month}}/{{.Host}}-{{.Date}}.log". Every flush
// interval the sink drains each console's ring cursor, formats the output
// (optionally with a timestamp per line), and appends it to the file as one
// compressed frame. There is no goroutine or write buffer per console; the
// ring is the buffer.
//
// A file rotates when the path changes (a date field rolled over), at
// clock-aligned interval boundaries, or when it reaches MaxSize. A rotation
// that keeps the same path adds an index: node01-2026-12-11.1.log.zst.
// After a restart the sink appends to the newest existing file, so no state
// is kept outside the log directory.
//
// Retention applies per console to the files under its host directory: the
// part of the path above the first date field.
package file

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bensallen/conforward/pkg/bmcmap"
	"github.com/bensallen/conforward/pkg/ring"
)

// Source is a console's output, normally a *ring.Cursor.
type Source interface {
	TryRead() (ring.Batch, error)
	Pending() (n int64, oldest time.Time, ok bool)
}

// flushMinBytes is the pending output that makes a compressed console
// write before FlushMaxDelay.
const flushMinBytes = 4 << 10

// Config configures a Sink.
type Config struct {
	Root string
	// Path is relative to Root. It sees bmcmap.Data plus Year, Month, Day,
	// Hour, and Date (YYYY-MM-DD), in Location.
	Path *bmcmap.Template
	// Timestamps prefixes each line with its arrival time.
	Timestamps bool
	Location   *time.Location
	// Compress is "zstd", "gzip", or "none".
	Compress string

	MaxSize  int64
	Interval time.Duration

	MaxFiles     int
	MaxAge       time.Duration
	MaxTotalSize int64

	OpenFiles int
	// FlushInterval defaults to 1s.
	FlushInterval time.Duration
	// FlushMaxDelay lets a compressed console's output wait until it has
	// flushMinBytes or its oldest byte is this old, so frames hold more
	// than a line or two. 0 writes every flush. Ignored without
	// compression.
	FlushMaxDelay time.Duration
	// Workers defaults to GOMAXPROCS.
	Workers int
	Logger  *slog.Logger
	// Now defaults to time.Now. It is used for retention ages.
	Now func() time.Time
}

// Stats are cumulative counters.
type Stats struct {
	Bytes, Lost, WriteErrors, Rotations, Deleted int64
	OpenFiles, Consoles                          int
}

// Sink writes consoles to files. Create it with New.
type Sink struct {
	cfg   Config
	codec codec
	fds   *fdCache
	log   *slog.Logger

	mu       sync.Mutex
	consoles map[string]*console
	order    []*console

	retainQ chan *console
	wg      sync.WaitGroup
	warned  atomic.Bool

	bytes, lost, writeErrs, rotations, deleted atomic.Int64
}

type console struct {
	name string
	data bmcmap.Data
	src  Source

	mu      sync.Mutex
	fmt     formatter
	removed bool

	// match recognizes this console's files by path relative to Root;
	// hostDir is the Root-relative directory retention walks.
	match   *regexp.Regexp
	hostDir string

	cur       string // active file, Root-relative; "" before the first write
	base      string // path from the template for the current period
	periodEnd time.Time
	size      int64
	rotate    bool // rotate before the next write
	failing   bool // the last write failed; log again only after a success

	lastRetain atomic.Int64 // unix ns
	queued     atomic.Bool
}

// New returns a Sink. Call Run to start flushing.
func New(cfg Config) (*Sink, error) {
	c, err := newCodec(cfg.Compress)
	if err != nil {
		return nil, err
	}
	if cfg.Location == nil {
		cfg.Location = time.UTC
	}
	if cfg.OpenFiles < 1 {
		cfg.OpenFiles = 4096
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}
	if cfg.Workers < 1 {
		cfg.Workers = runtime.GOMAXPROCS(0)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if c.ext() == "" {
		cfg.FlushMaxDelay = 0
	}
	if cfg.Path == nil || cfg.Path.String() == "" {
		return nil, errors.New("file: path is required")
	}
	s := &Sink{
		cfg:      cfg,
		codec:    c,
		fds:      newFDCache(cfg.OpenFiles),
		log:      cfg.Logger,
		consoles: map[string]*console{},
		retainQ:  make(chan *console, 1024),
	}
	if s.retains() {
		for range 2 {
			s.wg.Go(func() {
				for c := range s.retainQ {
					s.retain(c)
				}
			})
		}
	}
	return s, nil
}

func (s *Sink) retains() bool {
	return s.cfg.MaxFiles > 0 || s.cfg.MaxAge > 0 || s.cfg.MaxTotalSize > 0
}

type pathData struct {
	bmcmap.Data
	Year, Month, Day, Hour, Date string
}

// Sentinels stand in for date fields to find the host directory and build
// the file-matching pattern.
var sentinels = []struct{ s, re string }{
	{"\x00Y\x00", `\d{4}`},
	{"\x00M\x00", `\d{2}`},
	{"\x00D\x00", `\d{2}`},
	{"\x00H\x00", `\d{2}`},
	{"\x00T\x00", `\d{4}-\d{2}-\d{2}`},
}

func (s *Sink) render(d bmcmap.Data, f func(i int) string) (string, error) {
	p, err := s.cfg.Path.ExecuteWith(d.Host, pathData{d, f(0), f(1), f(2), f(3), f(4)})
	if err != nil {
		return "", err
	}
	p = filepath.Clean(p)
	if filepath.IsAbs(p) || p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("file: path %q for %s must stay under the root", p, d.Host)
	}
	return p, nil
}

func (s *Sink) pathAt(d bmcmap.Data, t time.Time) (string, error) {
	t = t.In(s.cfg.Location)
	return s.render(d, func(i int) string {
		return t.Format([]string{"2006", "01", "02", "15", "2006-01-02"}[i])
	})
}

// Add registers a console. Its output is written from the next flush.
func (s *Sink) Add(name string, d bmcmap.Data, src Source) error {
	tmpl, err := s.render(d, func(i int) string { return sentinels[i].s })
	if err != nil {
		return err
	}
	c := &console{name: name, data: d, src: src, fmt: formatter{stamps: s.cfg.Timestamps, loc: s.cfg.Location}}
	c.hostDir = "."
	if parts := strings.Split(tmpl, "/"); len(parts) > 1 {
		i := slices.IndexFunc(parts, func(p string) bool { return strings.Contains(p, "\x00") })
		if i < 0 || i == len(parts)-1 {
			i = len(parts) - 1
		}
		if i > 0 {
			c.hostDir = filepath.Join(parts[:i]...)
		}
	}
	stem, ext := splitExt(tmpl)
	re := regexp.QuoteMeta(stem) + `(?:\.(\d+))?` + regexp.QuoteMeta(ext+s.codec.ext())
	for _, sn := range sentinels {
		re = strings.ReplaceAll(re, sn.s, sn.re)
	}
	c.match = regexp.MustCompile("^" + re + "$")
	if c.hostDir == "." && s.retains() && !s.warned.Swap(true) {
		s.log.Warn("file sink: retention skipped; sinks.file.path needs a per-host directory", "path", s.cfg.Path.String())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.consoles[name]; ok {
		return fmt.Errorf("file: console %s already added", name)
	}
	s.consoles[name] = c
	s.order = append(s.order, c)
	return nil
}

// Remove writes what is left of a console's output and stops writing it.
func (s *Sink) Remove(name string) {
	s.mu.Lock()
	c, ok := s.consoles[name]
	if ok {
		delete(s.consoles, name)
		s.order = slices.DeleteFunc(s.order, func(x *console) bool { return x == c })
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	var w worker
	c.mu.Lock()
	defer c.mu.Unlock()
	s.drain(&w, c)
	c.removed = true
	if c.cur != "" {
		s.fds.forget(c.cur)
	}
}

// splitExt splits "a/b.log" into "a/b" and ".log".
func splitExt(p string) (string, string) {
	ext := filepath.Ext(p)
	if strings.Contains(ext, "\x00") {
		ext = ""
	}
	return p[:len(p)-len(ext)], ext
}

// Stats returns a snapshot.
func (s *Sink) Stats() Stats {
	s.mu.Lock()
	n := len(s.consoles)
	s.mu.Unlock()
	return Stats{
		Bytes: s.bytes.Load(), Lost: s.lost.Load(), WriteErrors: s.writeErrs.Load(),
		Rotations: s.rotations.Load(), Deleted: s.deleted.Load(),
		OpenFiles: s.fds.len(), Consoles: n,
	}
}

// Run flushes every FlushInterval until done is closed, then writes all
// pending output and closes all files.
func (s *Sink) Run(done <-chan struct{}) {
	t := time.NewTicker(s.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.Flush()
		case <-done:
			s.FlushAll()
			s.Close()
			return
		}
	}
}

// Close stops retention and closes files. Call it after the last Flush.
func (s *Sink) Close() {
	close(s.retainQ)
	s.wg.Wait()
	s.fds.closeAll()
}

// worker holds scratch buffers reused across consoles.
type worker struct {
	out, enc []byte
}

// Flush writes the output of every console that is due; see FlushMaxDelay.
func (s *Sink) Flush() { s.flush(false) }

// FlushAll writes all pending output.
func (s *Sink) FlushAll() { s.flush(true) }

// due reports whether c's pending output should be written now.
func (s *Sink) due(c *console, now time.Time) bool {
	if s.cfg.FlushMaxDelay <= 0 {
		return true
	}
	n, oldest, ok := c.src.Pending()
	return ok && (n >= flushMinBytes || now.Sub(oldest) >= s.cfg.FlushMaxDelay)
}

func (s *Sink) flush(all bool) {
	now := s.cfg.Now()
	s.mu.Lock()
	cs := slices.Clone(s.order)
	s.mu.Unlock()
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(s.cfg.Workers, len(cs)) {
		wg.Go(func() {
			var w worker
			for {
				i := int(next.Add(1)) - 1
				if i >= len(cs) {
					return
				}
				c := cs[i]
				c.mu.Lock()
				if !c.removed && (all || s.due(c, now)) {
					s.drain(&w, c)
				}
				c.mu.Unlock()
			}
		})
	}
	wg.Wait()
	if s.retains() {
		for _, c := range cs {
			if now.Sub(time.Unix(0, c.lastRetain.Load())) >= 24*time.Hour {
				s.queueRetain(c)
			}
		}
	}
}

func (s *Sink) queueRetain(c *console) {
	if c.hostDir == "." || c.queued.Swap(true) {
		return
	}
	select {
	case s.retainQ <- c:
	default:
		c.queued.Store(false)
	}
}

// drain reads everything available from c and writes it. c.mu is held.
func (s *Sink) drain(w *worker, c *console) {
	for {
		b, _ := c.src.TryRead()
		if len(b.Entries) == 0 && b.Lost == 0 {
			break
		}
		if b.Lost > 0 {
			s.lost.Add(b.Lost)
			t := s.cfg.Now()
			if len(b.Entries) > 0 {
				t = b.Entries[0].Time
			}
			s.emit(w, c, t, func(dst []byte) []byte {
				return c.fmt.event(dst, t, fmt.Sprintf("lost %d bytes: file sink fell behind", b.Lost))
			})
		}
		for _, e := range b.Entries {
			if e.Event != nil {
				msg := e.Event.Type
				if e.Event.Reason != "" {
					msg += ": " + e.Event.Reason
				}
				s.emit(w, c, e.Time, func(dst []byte) []byte { return c.fmt.event(dst, e.Time, msg) })
				continue
			}
			s.emit(w, c, e.Time, func(dst []byte) []byte { return c.fmt.data(dst, e.Time, e.Data) })
		}
	}
	s.write(w, c)
}

// emit formats output at t, first writing out pending output if t belongs
// to a later file.
func (s *Sink) emit(w *worker, c *console, t time.Time, f func([]byte) []byte) {
	if c.cur == "" || !t.Before(c.periodEnd) || c.rotate {
		s.write(w, c)
		s.roll(c, t)
	}
	w.out = f(w.out)
}

// roll picks the file for output at t.
func (s *Sink) roll(c *console, t time.Time) {
	start, end := period(t, s.cfg.Location, s.cfg.Interval)
	base, err := s.pathAt(c.data, start)
	if err != nil {
		// Add checked the template, but it can still fail for some dates,
		// such as an if on .Year that renders an empty path.
		s.writeErrs.Add(1)
		if !c.failing {
			s.log.Error("file sink: path failed; output is dropped", "console", c.name, "err", err)
		}
		c.failing = true
		return
	}
	old := c.cur
	switch {
	case c.cur == "":
		c.cur, c.size = s.resume(base, start)
	case base != c.base:
		c.cur, c.size = s.resume(base, start)
		s.rotations.Add(1)
	default:
		c.cur, c.size = s.nextIndex(c.cur, base), 0
		s.rotations.Add(1)
	}
	c.base, c.periodEnd, c.rotate = base, end, false
	if old != "" && old != c.cur {
		s.fds.forget(old)
		s.queueRetain(c)
	}
}

// resume returns the newest existing file for base and its size, or a new
// file when the newest is full or older than the period.
func (s *Sink) resume(base string, start time.Time) (string, int64) {
	stem, ext := splitExt(base)
	ext += s.codec.ext()
	dir := filepath.Join(s.cfg.Root, filepath.Dir(base))
	ents, _ := os.ReadDir(dir)
	best, bestN := "", -1
	prefix := filepath.Base(stem)
	for _, e := range ents {
		n, ok := indexOf(e.Name(), prefix, ext)
		if ok && n > bestN {
			best, bestN = e.Name(), n
		}
	}
	if bestN < 0 {
		return base + s.codec.ext(), 0
	}
	cur := filepath.Join(filepath.Dir(base), best)
	fi, err := os.Stat(filepath.Join(s.cfg.Root, cur))
	if err == nil && (s.cfg.MaxSize <= 0 || fi.Size() < s.cfg.MaxSize) && !fi.ModTime().Before(start) {
		return cur, fi.Size()
	}
	return withIndex(base, bestN+1) + s.codec.ext(), 0
}

// indexOf parses name as prefix+ext (index 0) or prefix+".N"+ext.
func indexOf(name, prefix, ext string) (int, bool) {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return 0, false
	}
	rest, ok = strings.CutSuffix(rest, ext)
	if !ok {
		return 0, false
	}
	if rest == "" {
		return 0, true
	}
	num, ok := strings.CutPrefix(rest, ".")
	n, err := strconv.Atoi(num)
	if !ok || err != nil || n < 1 || strconv.Itoa(n) != num {
		return 0, false
	}
	return n, true
}

func withIndex(base string, n int) string {
	stem, ext := splitExt(base)
	return stem + "." + strconv.Itoa(n) + ext
}

func (s *Sink) nextIndex(cur, base string) string {
	stem, ext := splitExt(base)
	n, _ := indexOf(filepath.Base(cur), filepath.Base(stem), ext+s.codec.ext())
	return withIndex(base, n+1) + s.codec.ext()
}

func (s *Sink) open(rel string) (*os.File, error) {
	p := filepath.Join(s.cfg.Root, rel)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(p), 0o750); err == nil {
			f, err = os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
		}
	}
	return f, err
}

// write appends the formatted output in w to c's current file.
func (s *Sink) write(w *worker, c *console) {
	if len(w.out) == 0 {
		return
	}
	defer func() { w.out = w.out[:0] }()
	if c.cur == "" {
		return
	}
	w.enc = s.codec.encode(w.enc[:0], w.out)
	e, err := s.fds.acquire(c.cur, s.open)
	if err == nil {
		_, err = e.f.Write(w.enc)
		s.fds.release(e)
	}
	if err != nil {
		s.writeErrs.Add(1)
		if !c.failing {
			s.log.Error("file sink: write failed; output is dropped until writes succeed", "console", c.name, "file", c.cur, "err", err)
		}
		c.failing = true
		s.fds.forget(c.cur)
		return
	}
	if c.failing {
		s.log.Info("file sink: writes resumed", "console", c.name, "file", c.cur)
		c.failing = false
	}
	s.bytes.Add(int64(len(w.enc)))
	c.size += int64(len(w.enc))
	if s.cfg.MaxSize > 0 && c.size >= s.cfg.MaxSize {
		c.rotate = true
	}
}

type logFile struct {
	path string
	size int64
	mod  time.Time
	idx  int
}

// retain applies retention to c's files, never touching the active one.
func (s *Sink) retain(c *console) {
	defer c.queued.Store(false)
	c.mu.Lock()
	cur := c.cur
	c.mu.Unlock()
	c.lastRetain.Store(s.cfg.Now().UnixNano())

	var files []logFile
	root := filepath.Join(s.cfg.Root, c.hostDir)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(s.cfg.Root, p)
		m := c.match.FindStringSubmatch(rel)
		if m == nil || rel == cur {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			idx, _ := strconv.Atoi(m[1])
			files = append(files, logFile{rel, fi.Size(), fi.ModTime(), idx})
		}
		return nil
	})
	// Newest first: by mtime, then by index for files rotated together.
	slices.SortFunc(files, func(a, b logFile) int {
		if c := b.mod.Compare(a.mod); c != 0 {
			return c
		}
		if a.idx != b.idx {
			return b.idx - a.idx
		}
		return strings.Compare(b.path, a.path)
	})
	now := s.cfg.Now()
	var total int64
	if cur != "" {
		if fi, err := os.Stat(filepath.Join(s.cfg.Root, cur)); err == nil {
			total = fi.Size()
		}
	}
	kept := 0
	if cur != "" {
		kept = 1
	}
	for _, f := range files {
		keep := (s.cfg.MaxFiles <= 0 || kept < s.cfg.MaxFiles) &&
			(s.cfg.MaxAge <= 0 || now.Sub(f.mod) <= s.cfg.MaxAge) &&
			(s.cfg.MaxTotalSize <= 0 || total+f.size <= s.cfg.MaxTotalSize)
		if keep {
			kept++
			total += f.size
			continue
		}
		p := filepath.Join(s.cfg.Root, f.path)
		if err := os.Remove(p); err != nil {
			s.log.Error("file sink: retention", "console", c.name, "err", err)
			continue
		}
		s.deleted.Add(1)
		for dir := filepath.Dir(p); dir != root && strings.HasPrefix(dir, root); dir = filepath.Dir(dir) {
			if os.Remove(dir) != nil {
				break
			}
		}
	}
}
