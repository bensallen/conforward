package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/wire"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// consoleRun runs the console command in the background.
type consoleRun struct {
	in   *io.PipeWriter
	out  syncBuffer
	err  syncBuffer
	done chan int
}

func (c *cluster) startConsole(t *testing.T, ctx context.Context, user string, tty terminal, args ...string) *consoleRun {
	t.Helper()
	pr, pw := io.Pipe()
	cr := &consoleRun{in: pw, done: make(chan int, 1)}
	t.Cleanup(func() { pw.Close() })
	go func() {
		cr.done <- c.runIO(ctx, user, pr, &cr.out, &cr.err, tty, nil, append([]string{"console"}, args...)...).code
	}()
	return cr
}

func (cr *consoleRun) wait(t *testing.T) int {
	t.Helper()
	select {
	case code := <-cr.done:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("console did not exit")
	}
	return -1
}

func TestConsole(t *testing.T) {
	tests := []struct {
		name string
		node string
	}{
		{"local", "node0001"},
		{"redirect", "node0101"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCluster(t)
			k := c.console(tt.node)
			c.write(tt.node, "old\r\n")
			tty := &fakeTTY{}
			cr := c.startConsole(t, ctxT(t), "alice", tty, "--rw", "--replay", "1K", tt.node)
			waitFor(t, "attach", func() bool { return c.attached(tt.node) })
			cr.in.Write([]byte("ls\r"))
			waitFor(t, "input", func() bool { return k.input() == "ls\r" })
			cr.in.Write([]byte("~B"))
			waitFor(t, "break", func() bool {
				k.mu.Lock()
				defer k.mu.Unlock()
				return k.breaks == 1
			})
			// Escape commands keep the line start: ~? then ~m work.
			// The server orders input and mode requests separately, so
			// wait for each mode change.
			cr.in.Write([]byte("~?~m"))
			waitFor(t, "ro", func() bool { return strings.Contains(cr.err.String(), "mode (ro)") })
			cr.in.Write([]byte("x"))
			waitFor(t, "ignored", func() bool { return strings.Contains(cr.err.String(), "read-only, input ignored") })
			cr.in.Write([]byte("\r~F"))
			waitFor(t, "rw", func() bool { return strings.Count(cr.err.String(), "mode (rw)") == 2 })
			cr.in.Write([]byte("~w"))
			cr.in.Write([]byte("~~y\r"))
			waitFor(t, "escaped tilde", func() bool { return strings.HasSuffix(k.input(), "\r~y\r") })
			cr.in.Write([]byte("~."))
			if code := cr.wait(t); code != 0 {
				t.Fatalf("code %d stderr %q", code, cr.err.String())
			}
			// The "\r" before ~F races the takeover on the server.
			if got := k.input(); got != "ls\r\r~y\r" && got != "ls\r~y\r" {
				t.Errorf("input %q", got)
			}
			errs := cr.err.String()
			for _, w := range []string{
				"attached to " + tt.node + "; ~. detaches",
				"Supported escape sequences:\r\n",
				"read-only, input ignored",
				"who: ",
				"[conforward] detached\r\n",
			} {
				if !strings.Contains(errs, w) {
					t.Errorf("stderr %q lacks %q", errs, w)
				}
			}
			if !strings.Contains(cr.out.String(), "old") {
				t.Errorf("stdout %q", cr.out.String())
			}
			if tty.raw != 1 || tty.restore != 1 {
				t.Errorf("raw %d restore %d", tty.raw, tty.restore)
			}
		})
	}
}

// attached reports whether node has a session.
func (c *cluster) attached(node string) bool {
	r := c.run(c.t, ctxT(c.t), "root", nil, nil, nil, "--json", "who", node)
	return strings.Contains(r.stdout, `"node":"`+node+`"`)
}

func TestConsoleAdminWho(t *testing.T) {
	c := newCluster(t)
	cr := c.startConsole(t, ctxT(t), "root", nil, "-e", "^]", "node0002")
	waitFor(t, "attach", func() bool { return c.attached("node0002") })
	cr.in.Write([]byte("\x1dw"))
	waitFor(t, "who", func() bool { return strings.Contains(cr.err.String(), "[conforward] node0002 root rw") })
	cr.in.Write([]byte("\x1d."))
	if code := cr.wait(t); code != 0 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(cr.err.String(), "^]. detaches") {
		t.Errorf("stderr %q", cr.err.String())
	}
}

func TestConsoleKicked(t *testing.T) {
	c := newCluster(t)
	cr := c.startConsole(t, ctxT(t), "bob", &fakeTTY{rawErr: errors.New("not a tty")}, "-e", "none", "node0003")
	waitFor(t, "attach", func() bool { return c.attached("node0003") })
	cr.in.Write([]byte("~."))
	if r := c.run(t, ctxT(t), "root", nil, nil, nil, "kick", "node0003"); r.code != 0 {
		t.Fatalf("kick %d %q", r.code, r.stderr)
	}
	if code := cr.wait(t); code != 5 {
		t.Fatalf("code %d stderr %q", code, cr.err.String())
	}
	errs := cr.err.String()
	if strings.Contains(errs, "attached to") || strings.Contains(errs, "\r\n") {
		t.Errorf("stderr %q", errs)
	}
	// Input from a ro session, including "~.", is not sent.
	if got := c.console("node0003").input(); got != "" {
		t.Errorf("input %q", got)
	}
}

func TestConsoleCancel(t *testing.T) {
	c := newCluster(t)
	ctx, cancel := context.WithCancel(ctxT(t))
	cr := c.startConsole(t, ctx, "alice", nil, "node0001")
	waitFor(t, "attach", func() bool { return c.attached("node0001") })
	cancel()
	if code := cr.wait(t); code != 0 {
		t.Fatalf("code %d stderr %q", code, cr.err.String())
	}
}

// TestConsoleStdinEOF checks that output continues after stdin ends.
func TestConsoleStdinEOF(t *testing.T) {
	c := newCluster(t)
	ctx, cancel := context.WithCancel(ctxT(t))
	cr := c.startConsole(t, ctx, "alice", nil, "node0002")
	waitFor(t, "attach", func() bool { return c.attached("node0002") })
	cr.in.Close()
	time.Sleep(50 * time.Millisecond)
	c.write("node0002", "after eof\r\n")
	waitFor(t, "session", func() bool { return c.attached("node0002") })
	time.Sleep(100 * time.Millisecond)
	cancel()
	cr.wait(t)
	if !strings.Contains(cr.out.String(), "after eof") {
		t.Errorf("stdout %q", cr.out.String())
	}
}

func TestConsoleErrors(t *testing.T) {
	c := newCluster(t)
	tests := []struct {
		name string
		user string
		args []string
		code int
		want string
	}{
		{"conflict", "alice", []string{"--ro", "--rw", "node0001"}, 2, "conflict"},
		{"bad replay", "alice", []string{"--replay", "x", "node0001"}, 2, "--replay"},
		{"bad escape", "alice", []string{"-e", "ab", "node0001"}, 2, "-e:"},
		{"operands", "alice", nil, 2, "missing operand"},
		{"denied", "eve", []string{"node0001"}, 4, "denied"},
		{"ro user rw", "bob", []string{"--rw", "node0001"}, 4, ""},
		{"unknown", "alice", []string{"node9999"}, 1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := c.run(t, ctxT(t), tt.user, nil, nil, nil, append([]string{"console"}, tt.args...)...)
			if r.code != tt.code || !strings.Contains(r.stderr, tt.want) {
				t.Errorf("code %d stderr %q, want %d %q", r.code, r.stderr, tt.code, tt.want)
			}
		})
	}
}

func TestEscaper(t *testing.T) {
	type st = step
	d := func(s string) st { return st{data: []byte(s)} }
	cmd := func(b byte) st { return st{cmd: b} }
	tests := []struct {
		name  string
		ch    byte
		off   bool
		feeds []string
		want  []st
	}{
		{"plain", '~', false, []string{"ls\r"}, []st{d("ls\r")}},
		{"detach at start", '~', false, []string{"~."}, []st{cmd('.')}},
		{"mid line", '~', false, []string{"a~."}, []st{d("a~.")}},
		{"after newline", '~', false, []string{"a\n~.b"}, []st{d("a\n"), cmd('.'), d("b")}},
		{"after cr", '~', false, []string{"a\r~B"}, []st{d("a\r"), cmd('B')}},
		{"double", '~', false, []string{"~~x"}, []st{d("~x")}},
		{"double keeps mid line", '~', false, []string{"~~~."}, []st{d("~~.")}},
		{"unknown", '~', false, []string{"~x"}, []st{d("~x")}},
		{"split", '~', false, []string{"\n~", "."}, []st{d("\n"), cmd('.')}},
		{"commands chain", '~', false, []string{"~?~m~F~w"}, []st{cmd('?'), cmd('m'), cmd('F'), cmd('w')}},
		{"control char", 0x1d, false, []string{"\x1d."}, []st{cmd('.')}},
		{"off", '~', true, []string{"~.", ""}, []st{d("~.")}},
		{"empty", '~', false, []string{""}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEscaper(tt.ch, tt.off)
			var got []st
			for _, f := range tt.feeds {
				got = append(got, e.feed([]byte(f))...)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i].cmd != tt.want[i].cmd || !bytes.Equal(got[i].data, tt.want[i].data) {
					t.Fatalf("got %+v, want %+v", got, tt.want)
				}
			}
		})
	}
}

func TestParseEscape(t *testing.T) {
	tests := []struct {
		in   string
		ch   byte
		off  bool
		err  bool
		name string
	}{
		{"~", '~', false, false, "~"},
		{"none", 0, true, false, ""},
		{"^]", 0x1d, false, false, "^]"},
		{"^a", 1, false, false, "^A"},
		{"^@", 0, false, false, "^@"},
		{"", 0, false, true, ""},
		{"ab", 0, false, true, ""},
		{"^1", 0, false, true, ""},
		{"\x01", 0, false, true, ""},
		{"\x7f", 0, false, true, ""},
	}
	for _, tt := range tests {
		ch, off, err := parseEscape(tt.in)
		if ch != tt.ch || off != tt.off || (err != nil) != tt.err {
			t.Errorf("%q: %q %v %v", tt.in, ch, off, err)
			continue
		}
		if err == nil && !off && escapeName(ch) != tt.name {
			t.Errorf("%q: name %q", tt.in, escapeName(ch))
		}
	}
}

// FuzzEscaper checks that the escaper loses no bytes: data plus the
// escape sequences reproduce the input, and the result does not depend
// on how the input is split.
func FuzzEscaper(f *testing.F) {
	for _, s := range []string{"ls\r", "~.", "a\n~~b", "~?~m\r~x", "\n~", "~~~."} {
		f.Add([]byte(s), uint8(1))
	}
	f.Fuzz(func(t *testing.T, in []byte, split uint8) {
		join := func(steps []step) []byte {
			var b []byte
			for _, s := range steps {
				if s.cmd != 0 {
					b = append(b, 0, s.cmd)
				}
				b = append(b, s.data...)
			}
			return b
		}
		whole := join(newEscaper('~', false).feed(in))
		e := newEscaper('~', false)
		n := int(split) % (len(in) + 1)
		parts := join(append(e.feed(in[:n]), e.feed(in[n:])...))
		if !bytes.Equal(whole, parts) {
			t.Fatalf("split at %d: %q vs %q", n, whole, parts)
		}
		// Undo the escaping and compare with the input. A trailing
		// lone escape character is held, not sent.
		var rebuilt []byte
		e2 := newEscaper('~', false)
		for _, s := range e2.feed(in) {
			if s.cmd != 0 {
				rebuilt = append(rebuilt, '~', s.cmd)
			}
			rebuilt = append(rebuilt, s.data...)
		}
		if e2.pending {
			rebuilt = append(rebuilt, '~')
		}
		if bytes.Count(rebuilt, []byte{'~'}) > bytes.Count(in, []byte{'~'}) {
			t.Fatalf("%q -> %q", in, rebuilt)
		}
		if !bytes.Equal(bytes.ReplaceAll(rebuilt, []byte("~"), nil), bytes.ReplaceAll(in, []byte("~"), nil)) {
			t.Fatalf("%q -> %q", in, rebuilt)
		}
	})
}

// failWriter fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

func TestConsoleOutputError(t *testing.T) {
	c := newCluster(t)
	c.write("node0001", "old\r\n")
	pr, pw := io.Pipe()
	defer pw.Close()
	var errb syncBuffer
	r := c.runIO(ctxT(t), "alice", pr, failWriter{}, &errb, nil, nil, "console", "--ro", "--replay", "1K", "node0001")
	if r.code != 1 || !strings.Contains(errb.String(), "stdout closed") {
		t.Errorf("code %d stderr %q", r.code, errb.String())
	}
}

func TestRecordWriterEvent(t *testing.T) {
	var out, errb bytes.Buffer
	a := &app{stdout: &out, stderr: &errb}
	e := &wire.Event{Type: wire.EventNotice, Node: "n1", Message: "hi\x07"}
	if err := a.records(&globals{}, "n1", false).record(wire.Record{Node: "n1", Event: e}); err != nil {
		t.Fatal(err)
	}
	if errb.String() != "[conforward] hi \n" || out.Len() != 0 {
		t.Errorf("stdout %q stderr %q", out.String(), errb.String())
	}
}
