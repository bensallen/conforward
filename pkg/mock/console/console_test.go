package console

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestNewDefaults(t *testing.T) {
	tests := []struct {
		name      string
		opts      []Option
		buf, inpt int
		echo      bool
	}{
		{"defaults", nil, DefaultBufferSize, DefaultInputSize, false},
		{"custom", []Option{WithBufferSize(8), WithInputSize(4), WithEcho(true)}, 8, 4, true},
		{"invalid sizes", []Option{WithBufferSize(-1), WithInputSize(0)}, DefaultBufferSize, DefaultInputSize, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(tt.opts...)
			if c.bufSize != tt.buf || c.inputSize != tt.inpt || c.echo != tt.echo {
				t.Fatalf("got buf=%d input=%d echo=%v", c.bufSize, c.inputSize, c.echo)
			}
		})
	}
}

func TestFanOutAndEcho(t *testing.T) {
	tests := []struct {
		name  string
		echo  bool
		write string
		input string
		want  string
	}{
		{"no echo", false, "out", "in", "out"},
		{"echo", true, "out", "in", "outin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(WithEcho(tt.echo))
			a, _ := c.Attach()
			b, _ := c.Attach()
			if c.Attachments() != 2 {
				t.Fatalf("Attachments = %d", c.Attachments())
			}
			_, _ = c.Write([]byte(tt.write))
			_, _ = a.Write([]byte(tt.input))
			for _, att := range []*Attachment{a, b} {
				p := make([]byte, 64)
				n, err := att.ReadAvailable(p)
				if err != nil || string(p[:n]) != tt.want {
					t.Fatalf("ReadAvailable = %q, %v", p[:n], err)
				}
			}
			if string(c.Input()) != tt.input {
				t.Fatalf("Input = %q", c.Input())
			}
		})
	}
}

func TestOverflow(t *testing.T) {
	c := New(WithBufferSize(4), WithInputSize(3))
	a, _ := c.Attach()
	_, _ = c.Write([]byte("abcdef"))
	if a.Dropped() != 2 {
		t.Fatalf("Dropped = %d", a.Dropped())
	}
	p := make([]byte, 2)
	n, _ := a.Read(p)
	if string(p[:n]) != "cd" {
		t.Fatalf("first read %q", p[:n])
	}
	n, _ = a.Read(p)
	if string(p[:n]) != "ef" {
		t.Fatalf("second read %q", p[:n])
	}
	_, _ = a.Write([]byte("12345"))
	if string(c.Input()) != "345" {
		t.Fatalf("Input = %q", c.Input())
	}
}

func TestReadBlocksUntilData(t *testing.T) {
	c := New()
	a, _ := c.Attach()
	got := make(chan string, 1)
	go func() {
		p := make([]byte, 16)
		n, _ := a.Read(p)
		got <- string(p[:n])
	}()
	time.Sleep(10 * time.Millisecond)
	_, _ = c.Write([]byte("x"))
	_, _ = c.Write([]byte("y"))
	select {
	case s := <-got:
		if s != "x" && s != "xy" {
			t.Fatalf("Read = %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not wake")
	}
	if n, err := a.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero read = %d %v", n, err)
	}
}

func TestAttachmentClose(t *testing.T) {
	c := New()
	a, _ := c.Attach()
	b, _ := c.Attach()
	_, _ = c.Write([]byte("tail"))
	blocked := make(chan error, 1)
	if _, err := io.ReadFull(b, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := b.Read(make([]byte, 1))
		blocked <- err
	}()
	time.Sleep(5 * time.Millisecond)
	_ = b.Close()
	if err := <-blocked; err != io.EOF {
		t.Fatalf("blocked Read = %v", err)
	}

	_ = a.Close()
	_ = a.Close()
	if c.Attachments() != 0 {
		t.Fatalf("Attachments = %d", c.Attachments())
	}
	data, err := io.ReadAll(a)
	if err != nil || string(data) != "tail" {
		t.Fatalf("ReadAll after close = %q %v", data, err)
	}
	_, _ = c.Write([]byte("ignored"))
	tests := []struct {
		name string
		fn   func() error
	}{
		{"ReadAvailable", func() error { _, err := a.ReadAvailable(make([]byte, 1)); return err }},
		{"Write", func() error { _, err := a.Write([]byte("x")); return err }},
		{"SendBreak", func() error { return a.SendBreak(context.Background()) }},
	}
	for _, tt := range tests {
		if err := tt.fn(); !errors.Is(err, ErrClosed) {
			t.Errorf("%s = %v", tt.name, err)
		}
	}
}

func TestConsoleClose(t *testing.T) {
	c := New()
	a, _ := c.Attach()
	_ = c.Close()
	_ = c.Close()
	if _, err := a.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read = %v", err)
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Write = %v", err)
	}
	if _, err := c.Attach(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Attach = %v", err)
	}
	if _, err := c.handleInput([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("handleInput = %v", err)
	}
	if err := c.sendBreak(); !errors.Is(err, ErrClosed) {
		t.Fatalf("sendBreak = %v", err)
	}
	a.push([]byte("late"))
}

func TestBreakAndInputHandler(t *testing.T) {
	c := New(WithInputHandler(func(c *Console, p []byte) {
		if bytes.Contains(p, []byte("\r")) {
			_, _ = c.Write([]byte("login: "))
		}
	}))
	a, _ := c.Attach()
	_ = a.SendBreak(context.Background())
	if c.Breaks() != 1 {
		t.Fatalf("Breaks = %d", c.Breaks())
	}
	_, _ = a.Write([]byte("\r"))
	p := make([]byte, 16)
	n, _ := a.ReadAvailable(p)
	if string(p[:n]) != "login: " {
		t.Fatalf("got %q", p[:n])
	}
}

type errWriter struct{ after int }

func (w *errWriter) Write(p []byte) (int, error) {
	if w.after == 0 {
		return 0, io.ErrClosedPipe
	}
	w.after--
	return len(p), nil
}

func TestGenerator(t *testing.T) {
	tests := []struct {
		name    string
		gen     Generator
		ctx     func() (context.Context, context.CancelFunc)
		w       func() io.Writer
		wantN   uint64
		wantErr error
	}{
		{"count fast", Generator{Host: "n1", Count: 5}, ctxBG, bufW, 5, nil},
		{"count burst interval", Generator{Host: "n1", Count: 5, Burst: 2, Interval: time.Millisecond}, ctxBG, bufW, 5, nil},
		{"write error", Generator{Host: "n1"}, ctxBG, func() io.Writer { return &errWriter{after: 3} }, 3, io.ErrClosedPipe},
		{"cancel fast", Generator{Host: "n1", Burst: 1}, ctxDone, bufW, 1, context.Canceled},
		{"cancel interval", Generator{Host: "n1", Interval: time.Hour}, ctxDone, bufW, 1, context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := tt.ctx()
			defer cancel()
			n, err := tt.gen.Run(ctx, tt.w())
			if n != tt.wantN || !errors.Is(err, tt.wantErr) {
				t.Fatalf("Run = %d, %v", n, err)
			}
		})
	}
}

func ctxBG() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }

func ctxDone() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx, cancel
}

func bufW() io.Writer { return &bytes.Buffer{} }

func TestLineRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		gen     Generator
		seq     uint64
		want    string
		wantErr bool
	}{
		{"plain", Generator{Host: "node01"}, 7, "node01 seq=7\r\n", false},
		{"payload", Generator{Host: "node0001", Payload: "pad"}, 42, "node0001 seq=42 pad\r\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := string(tt.gen.Line(tt.seq))
			if line != tt.want {
				t.Fatalf("Line = %q", line)
			}
			host, seq, err := ParseLine(line)
			if err != nil || host != tt.gen.Host || seq != tt.seq {
				t.Fatalf("ParseLine = %q %d %v", host, seq, err)
			}
		})
	}
	if _, _, err := ParseLine("garbage"); err == nil || !strings.Contains(err.Error(), "garbage") {
		t.Fatalf("ParseLine(garbage) = %v", err)
	}
}

func BenchmarkFanOut(b *testing.B) {
	c := New()
	atts := make([]*Attachment, 4)
	for i := range atts {
		atts[i], _ = c.Attach()
	}
	line := (&Generator{Host: "node0001", Payload: strings.Repeat("x", 64)}).Line(0)
	p := make([]byte, 4096)
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		_, _ = c.Write(line)
		for _, a := range atts {
			_, _ = a.ReadAvailable(p)
		}
	}
}
