package termline

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCoordinatorMessages(t *testing.T) {
	tests := []struct {
		name     string
		writes   []string
		messages []string
		raw      bool
		wantOut  string
		wantErr  string
	}{
		{name: "initial", messages: []string{"first\n"}, wantErr: "first\n"},
		{name: "partial", writes: []string{"login: "}, messages: []string{"end\n"}, wantOut: "login: ", wantErr: "\nend\n"},
		{name: "LF", writes: []string{"login: \n"}, messages: []string{"end\n"}, wantOut: "login: \n", wantErr: "end\n"},
		{name: "CRLF raw", writes: []string{"login: \r\n"}, messages: []string{"end\n"}, raw: true, wantOut: "login: \r\n", wantErr: "end\r\n"},
		{name: "bare CR raw", writes: []string{"login: \r"}, messages: []string{"end\n"}, raw: true, wantOut: "login: \r", wantErr: "\r\nend\r\n"},
		{name: "consecutive", writes: []string{"x"}, messages: []string{"first\n", "second\n"}, wantOut: "x", wantErr: "\nfirst\nsecond\n"},
		{name: "SGR after LF", writes: []string{"\n", "\x1b[31m"}, messages: []string{"end\n"}, wantOut: "\n\x1b[31m", wantErr: "end\n"},
		{name: "cursor after LF", writes: []string{"\n", "\x1b[2K"}, messages: []string{"end\n"}, wantOut: "\n\x1b[2K", wantErr: "\nend\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, notices bytes.Buffer
			c := New(&out, &notices, func() bool { return tt.raw })
			for _, p := range tt.writes {
				if _, err := c.Write([]byte(p)); err != nil {
					t.Fatal(err)
				}
			}
			for _, msg := range tt.messages {
				if err := c.Message(msg); err != nil {
					t.Fatal(err)
				}
			}
			if out.String() != tt.wantOut || notices.String() != tt.wantErr {
				t.Fatalf("output %q notices %q; want %q %q", out.String(), notices.String(), tt.wantOut, tt.wantErr)
			}
		})
	}
}

func TestCoordinatorDefersIncompleteSequence(t *testing.T) {
	var transcript bytes.Buffer
	c := New(&transcript, &transcript, nil)
	if _, err := c.Write([]byte("login: \x1b[")); err != nil {
		t.Fatal(err)
	}
	if err := c.Message("first\n"); err != nil {
		t.Fatal(err)
	}
	if err := c.Message("second\n"); err != nil {
		t.Fatal(err)
	}
	if got := transcript.String(); got != "login: \x1b[" {
		t.Fatalf("notice entered incomplete sequence: %q", got)
	}
	if _, err := c.Write([]byte("31m")); err != nil {
		t.Fatal(err)
	}
	want := "login: \x1b[31m\nfirst\nsecond\n"
	if got := transcript.String(); got != want {
		t.Fatalf("transcript %q, want %q", got, want)
	}
}

func TestCoordinatorRawAtFlush(t *testing.T) {
	var transcript bytes.Buffer
	raw := false
	c := New(&transcript, &transcript, func() bool { return raw })
	if _, err := c.Write([]byte("x\x1b[")); err != nil {
		t.Fatal(err)
	}
	if err := c.Message("notice\n"); err != nil {
		t.Fatal(err)
	}
	raw = true
	if _, err := c.Write([]byte("31m")); err != nil {
		t.Fatal(err)
	}
	want := "x\x1b[31m\r\nnotice\r\n"
	if got := transcript.String(); got != want {
		t.Fatalf("transcript %q, want %q", got, want)
	}
}

func TestCoordinatorCloseDropsPending(t *testing.T) {
	var transcript bytes.Buffer
	c := New(&transcript, &transcript, nil)
	if _, err := c.Write([]byte("x\x1b[")); err != nil {
		t.Fatal(err)
	}
	if err := c.Message("drop\n"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if c.queue != nil {
		t.Fatal("Close retained pending notices")
	}
	if _, err := c.Write([]byte("31m")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close: %v", err)
	}
	if err := c.Message("drop\n"); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Message after Close: %v", err)
	}
	if got := transcript.String(); got != "x\x1b[" {
		t.Fatalf("transcript %q", got)
	}
}

func TestCoordinatorQueueLimit(t *testing.T) {
	var out bytes.Buffer
	c := New(&out, &out, nil)
	if _, err := c.Write([]byte("\x1b[")); err != nil {
		t.Fatal(err)
	}
	for range QueueLimit + 3 {
		if err := c.Message("notice\n"); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.queue) != QueueLimit || c.dropped != 3 {
		t.Fatalf("queue %d dropped %d", len(c.queue), c.dropped)
	}
	c.Close()
}

type limitWriter struct {
	w   io.Writer
	max int
}

func (w limitWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.w.Write(p)
}

func TestCoordinatorPartialWrites(t *testing.T) {
	var output, notices bytes.Buffer
	c := New(limitWriter{&output, 1}, &notices, nil)
	n, err := c.Write([]byte("a\n"))
	if n != 1 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if err := c.Message("x\n"); err != nil {
		t.Fatal(err)
	}
	if got := notices.String(); got != "\nx\n" {
		t.Fatalf("notices %q", got)
	}

	c = New(io.Discard, limitWriter{&notices, 2}, nil)
	if err := c.Message("abc\n"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Message error = %v", err)
	}
	if c.tracker.Fresh() {
		t.Fatal("tracker ignored partial message write")
	}
	if err := c.Message("again\n"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("stored Message error = %v", err)
	}
}

func TestCoordinatorConcurrent(t *testing.T) {
	var transcript bytes.Buffer
	c := New(&transcript, &transcript, nil)
	errs := make(chan error, 16)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if _, err := c.Write([]byte("x")); err != nil {
					errs <- err
					return
				}
				if err := c.Message("[conforward] notice\n"); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	text := transcript.String()
	for offset := 0; ; {
		i := strings.Index(text[offset:], "[conforward]")
		if i < 0 {
			break
		}
		i += offset
		if i > 0 && text[i-1] != '\n' {
			t.Fatalf("notice at %d follows %q", i, text[i-1])
		}
		offset = i + len("[conforward]")
	}
	if strings.Contains(text, "\n\n[conforward]") {
		t.Fatal("consecutive notices gained a blank line")
	}
}

type blockingWriter struct {
	buf     bytes.Buffer
	block   atomic.Bool
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	if w.block.Load() {
		w.once.Do(func() { close(w.started) })
		<-w.release
	}
	return w.buf.Write(p)
}

func TestCoordinatorCloseDoesNotWaitForWriter(t *testing.T) {
	w := &blockingWriter{started: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(w.release) }) }
	defer unblock()
	c := New(w, w, nil)
	if _, err := c.Write([]byte("\x1b[")); err != nil {
		t.Fatal(err)
	}
	if err := c.Message("drop\n"); err != nil {
		t.Fatal(err)
	}
	w.block.Store(true)
	writeDone := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte("x"))
		writeDone <- err
	}()
	select {
	case <-w.started:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not block")
	}
	closed := make(chan struct{})
	go func() {
		c.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close waited for the blocked writer")
	}
	unblock()
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.buf.String(), "drop") {
		t.Fatal("pending notice was written during Close")
	}
}
