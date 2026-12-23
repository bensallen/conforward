package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/spf13/pflag"

	"github.com/bensallen/conforward/internal/termline"
	"github.com/bensallen/conforward/pkg/client"
	"github.com/bensallen/conforward/pkg/wire"
)

func consoleCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	ro := fs.Bool("ro", false, "attach read-only")
	rw := fs.Bool("rw", false, "attach read-write")
	replay := fs.String("replay", "0", "send SIZE bytes of scrollback first (K, M suffixes)")
	esc := fs.StringP("escape", "e", "~", `escape character, ^X, or "none"`)
	return func(ctx context.Context, args []string) error {
		if err := operands("console", args, 1, 1); err != nil {
			return err
		}
		opt := client.AttachOptions{}
		switch {
		case *ro && *rw:
			return usageError{errors.New("console: --ro and --rw conflict")}
		case *ro:
			opt.Mode = wire.ModeRO
		case *rw:
			opt.Mode = wire.ModeRW
		}
		var err error
		if opt.Replay, err = wire.ParseSize(*replay); err != nil {
			return usageError{fmt.Errorf("console: --replay: %w", err)}
		}
		ch, off, err := parseEscape(*esc)
		if err != nil {
			return usageError{fmt.Errorf("console: -e: %w", err)}
		}
		return a.withClient(ctx, g, func(c *client.Client) error {
			return a.console(ctx, c, args[0], opt, newEscaper(ch, off))
		})
	}
}

// consoleIO is an attached console's terminal side.
type consoleIO struct {
	a   *app
	c   *client.Client
	s   *client.Session
	esc *escaper

	mu          sync.Mutex // serializes console output and notices on a shared terminal
	raw         atomic.Bool
	coordinated bool
	line        termline.Tracker
}

func newConsoleIO(a *app, c *client.Client, esc *escaper) *consoleIO {
	return &consoleIO{a: a, c: c, esc: esc, coordinated: sameTerminal(a.stdout, a.stderr)}
}

// Write writes console output and records the successful bytes when notices
// are coordinated.
func (cio *consoleIO) Write(p []byte) (int, error) {
	if !cio.coordinated {
		return cio.a.stdout.Write(p)
	}
	cio.mu.Lock()
	defer cio.mu.Unlock()
	return cio.writeTracked(cio.a.stdout, p)
}

// writeTracked records actual writes. The caller holds cio.mu.
func (cio *consoleIO) writeTracked(w io.Writer, p []byte) (int, error) {
	n, err := w.Write(p)
	if n > 0 && n <= len(p) {
		cio.line.Write(p[:n])
	}
	return n, err
}

// msg prints a local message on stderr. In raw mode, it ends lines
// with CRLF.
func (cio *consoleIO) msg(s string) {
	cio.mu.Lock()
	defer cio.mu.Unlock()
	if cio.coordinated {
		if !cio.line.Fresh() {
			nl := "\n"
			if cio.raw.Load() {
				nl = "\r\n"
			}
			cio.writeTracked(cio.a.stderr, []byte(nl))
		}
		if cio.raw.Load() {
			s = strings.ReplaceAll(s, "\n", "\r\n")
		}
		cio.writeTracked(cio.a.stderr, []byte(s))
		return
	}
	if cio.raw.Load() {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	fmt.Fprint(cio.a.stderr, s)
}

func (a *app) console(ctx context.Context, c *client.Client, node string, opt client.AttachOptions, esc *escaper) error {
	cio := newConsoleIO(a, c, esc)
	opt.Events = func(e wire.Event) { cio.msg("[conforward] " + e.Text() + "\n") }
	s, err := c.Attach(ctx, node, opt)
	if err != nil {
		return err
	}
	// Attach may deliver events while it returns. Publish s to msg under
	// the same lock before starting the input goroutine.
	cio.mu.Lock()
	cio.s = s
	cio.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	if a.tty != nil {
		if restore, err := a.tty.MakeRaw(); err == nil {
			cio.raw.Store(true)
			defer restore()
		}
	}
	if !esc.off {
		cio.msg(fmt.Sprintf("[conforward] attached to %s; %s. detaches, %s? for help\n",
			wire.Printable(node), escapeName(esc.ch), escapeName(esc.ch)))
	}
	go cio.input(ctx)
	// io.Copy returns at the end of the session, or when stdout fails.
	_, copyErr := io.Copy(cio, s)
	if copyErr != nil {
		s.Close()
	}
	err = errors.Join(s.Wait(), copyErr)
	if cio.raw.Load() {
		cio.msg("\n")
	}
	return err
}

// input copies stdin to the session and runs escape commands. At EOF on
// stdin it stops sending input. Output continues until the session
// ends.
func (cio *consoleIO) input(ctx context.Context) {
	buf := make([]byte, 4096)
	for {
		n, err := cio.a.stdin.Read(buf)
		for _, st := range cio.esc.feed(buf[:n]) {
			if st.cmd == 0 {
				if _, err := cio.s.Write(st.data); err != nil {
					return
				}
				continue
			}
			if cio.command(ctx, st.cmd) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// command runs an escape command. It returns true after detach.
func (cio *consoleIO) command(ctx context.Context, cmd byte) bool {
	fail := func(what string, err error) {
		if err != nil && !errors.Is(err, client.ErrRefused) {
			cio.msg(fmt.Sprintf("[conforward] %s: %s\n", what, wire.Printable(err.Error())))
		}
	}
	switch cmd {
	case escDetach:
		cio.msg("[conforward] detached\n")
		cio.s.Close()
		return true
	case escBreak:
		fail("break", cio.s.Break(ctx))
	case escTakeover:
		fail("takeover", cio.s.Takeover(ctx))
	case escMode:
		m := wire.ModeRW
		if cio.s.Mode() == wire.ModeRW {
			m = wire.ModeRO
		}
		fail("mode", cio.s.SetMode(ctx, m))
	case escHelp:
		cio.msg(escapeHelp(cio.esc.ch))
	case escWho:
		ss, err := cio.c.Who(ctx, cio.s.Node)
		if err != nil {
			fail("who", err)
			break
		}
		var b strings.Builder
		for _, r := range whoRows(ss) {
			for i := range r {
				r[i] = cell(r[i])
			}
			b.WriteString("[conforward] " + strings.Join(r, " ") + "\n")
		}
		cio.msg(b.String())
	}
	return false
}
