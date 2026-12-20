package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/pflag"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/client"
	"github.com/bensallen/conforward/pkg/wire"
)

// runFunc runs a command with its operands.
type runFunc func(ctx context.Context, args []string) error

// commands maps a command name to a function that defines its flags and
// returns its runner.
var commands = map[string]func(a *app, g *globals, fs *pflag.FlagSet) runFunc{
	"console":   consoleCmd,
	"tail":      tailCmd,
	"grep":      grepCmd,
	"nodes":     nodesCmd,
	"status":    statusCmd,
	"who":       whoCmd,
	"reconnect": adminCmd((*client.Client).Reconnect),
	"rekey":     adminCmd((*client.Client).Rekey),
	"kick":      kickCmd,
}

// operands checks the operand count.
func operands(name string, args []string, minN, maxN int) error {
	switch {
	case len(args) < minN:
		return usageError{fmt.Errorf("%s: missing operand", name)}
	case len(args) > maxN:
		return usageError{fmt.Errorf("%s: unexpected arguments %q", name, args[maxN:])}
	}
	return nil
}

func arg(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

// withClient dials, runs fn, and closes the client.
func (a *app) withClient(ctx context.Context, g *globals, fn func(*client.Client) error) error {
	c, done, err := a.dial(ctx, g)
	if err != nil {
		return err
	}
	defer done()
	return fn(c)
}

// event prints a service event on stderr.
func (a *app) event(e wire.Event) {
	fmt.Fprintln(a.stderr, "[conforward]", e.Text())
}

func tailCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	var opt client.TailOptions
	fs.IntVarP(&opt.Lines, "lines", "n", 0, "print the last LINES lines (default 10)")
	fs.IntVarP(&opt.Bytes, "bytes", "c", 0, "print the last BYTES bytes")
	fs.BoolVarP(&opt.Follow, "follow", "f", false, "print new output as it arrives")
	raw := fs.Bool("raw", false, "write all control sequences to the terminal")
	return func(ctx context.Context, args []string) error {
		if err := operands("tail", args, 1, 1); err != nil {
			return err
		}
		if opt.Lines < 0 || opt.Bytes < 0 {
			return usageError{errors.New("tail: -n and -c must not be negative")}
		}
		out := a.records(g, args[0], *raw)
		opt.Events = out.event
		return a.withClient(ctx, g, func(c *client.Client) error {
			err := c.Tail(ctx, args[0], opt, out.record)
			out.flush()
			if opt.Follow && errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		})
	}
}

func grepCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	since := fs.String("since", "", "start of the search (default 24h before --until)")
	until := fs.String("until", "", "end of the search (default now)")
	raw := fs.Bool("raw", false, "write all control sequences to the terminal")
	return func(ctx context.Context, args []string) error {
		if err := operands("grep", args, 2, 2); err != nil {
			return err
		}
		var opt client.GrepOptions
		var err error
		now := time.Now()
		if opt.Since, err = wire.ParseTime(*since, now); err != nil {
			return usageError{fmt.Errorf("grep: --since: %w", err)}
		}
		if opt.Until, err = wire.ParseTime(*until, now); err != nil {
			return usageError{fmt.Errorf("grep: --until: %w", err)}
		}
		if _, err := regexp.Compile(args[0]); err != nil {
			return usageError{fmt.Errorf("grep: %w", err)}
		}
		out := a.records(g, args[1], *raw)
		opt.Events = out.event
		return a.withClient(ctx, g, func(c *client.Client) error {
			err := c.Grep(ctx, args[0], args[1], opt, out.record)
			out.flush()
			return err
		})
	}
}

// recordWriter prints tail and grep records. Text output prefixes each
// line with "node: " when the nodeset can name more than one node.
type recordWriter struct {
	a       *app
	json    bool
	prefix  bool
	partial map[string][]byte
	enc     *json.Encoder
	output  io.Writer
}

func (a *app) records(g *globals, nodes string, raw bool) *recordWriter {
	s, err := nodeset.Parse(nodes)
	output := a.stdout
	if !raw && terminalOutput(output) {
		output = newTerminalFilter(output)
	}
	return &recordWriter{
		a: a, json: g.json, prefix: err != nil || s.Len() != 1,
		partial: map[string][]byte{}, enc: json.NewEncoder(a.stdout), output: output,
	}
}

func (w *recordWriter) event(e wire.Event) {
	if w.json {
		w.enc.Encode(wire.Record{Node: e.Node, Time: e.Time, Event: &e})
		return
	}
	w.a.event(e)
}

func (w *recordWriter) record(r wire.Record) error {
	if w.json {
		return w.enc.Encode(r)
	}
	if r.Event != nil {
		w.a.event(*r.Event)
		return nil
	}
	if !w.prefix {
		_, err := w.output.Write(r.Data)
		return err
	}
	var out []byte
	node := wire.Printable(r.Node)
	p := r.Data
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.partial[r.Node] = append(w.partial[r.Node], p...)
			break
		}
		out = append(out, node...)
		out = append(out, ": "...)
		out = append(out, w.partial[r.Node]...)
		out = append(out, p[:i+1]...)
		delete(w.partial, r.Node)
		p = p[i+1:]
	}
	_, err := w.output.Write(out)
	return err
}

// flush prints partial lines.
func (w *recordWriter) flush() {
	for _, n := range nodeset.New(slices.Collect(maps.Keys(w.partial))...).Nodes() {
		fmt.Fprintf(w.output, "%s: %s\n", wire.Printable(n), w.partial[n])
	}
	clear(w.partial)
}

// table prints rows as aligned columns. Cells are made printable.
func (a *app) table(header []string, rows [][]string) error {
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	for _, r := range append([][]string{header}, rows...) {
		for i, c := range r {
			r[i] = cell(c)
		}
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func cell(s string) string {
	s = strings.TrimSpace(wire.Printable(s))
	if s == "" {
		return "-"
	}
	return s
}

// printJSON prints each element of l as one JSON line.
func printJSON[T any](a *app, l ...T) error {
	enc := json.NewEncoder(a.stdout)
	for _, x := range l {
		if err := enc.Encode(x); err != nil {
			return err
		}
	}
	return nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format(time.DateTime)
}

func nodesCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	return func(ctx context.Context, args []string) error {
		if err := operands("nodes", args, 0, 1); err != nil {
			return err
		}
		return a.withClient(ctx, g, func(c *client.Client) error {
			st, err := c.Nodes(ctx, arg(args, 0))
			if g.json {
				return errors.Join(printJSON(a, st...), err)
			}
			rows := make([][]string, 0, len(st))
			for _, s := range st {
				state := s.State
				if s.Owner != "" {
					state += " (" + s.Owner + ")"
				}
				rows = append(rows, []string{s.Name, state, ago(s.Since), strconv.Itoa(s.Sessions), ago(s.LastData), s.LastError})
			}
			return errors.Join(a.table([]string{"NODE", "STATE", "SINCE", "SESSIONS", "LAST DATA", "LAST ERROR"}, rows), err)
		})
	}
}

func statusCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	return func(ctx context.Context, args []string) error {
		if err := operands("status", args, 0, 0); err != nil {
			return err
		}
		return a.withClient(ctx, g, func(c *client.Client) error {
			st, err := c.Status(ctx)
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(a, st)
			}
			rows := [][]string{
				{"instance:", st.Instance},
				{"version:", st.Version},
				{"host key:", st.Fingerprint},
				{"consoles:", strconv.Itoa(st.Consoles)},
				{"sessions:", strconv.Itoa(st.Sessions)},
			}
			for _, k := range slices.Sorted(maps.Keys(st.States)) {
				rows = append(rows, []string{"  " + k + ":", strconv.Itoa(st.States[k])})
			}
			tw := tabwriter.NewWriter(a.stdout, 0, 0, 1, ' ', 0)
			for _, r := range rows {
				fmt.Fprintf(tw, "%s\t%s\n", wire.Printable(r[0]), cell(r[1]))
			}
			return tw.Flush()
		})
	}
}

func whoCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	return func(ctx context.Context, args []string) error {
		if err := operands("who", args, 0, 1); err != nil {
			return err
		}
		return a.withClient(ctx, g, func(c *client.Client) error {
			ss, err := c.Who(ctx, arg(args, 0))
			if g.json {
				return errors.Join(printJSON(a, ss...), err)
			}
			return errors.Join(a.table([]string{"NODE", "USER", "MODE", "SINCE", "REMOTE"}, whoRows(ss)), err)
		})
	}
}

func whoRows(ss []wire.Session) [][]string {
	rows := make([][]string, 0, len(ss))
	for _, s := range ss {
		mode := string(s.Mode)
		if s.Writer {
			mode += " (writer)"
		}
		rows = append(rows, []string{s.Node, s.User, mode, ago(s.Since), s.Remote})
	}
	return rows
}

func adminCmd(fn func(*client.Client, context.Context, string) ([]wire.Result, error)) func(*app, *globals, *pflag.FlagSet) runFunc {
	return func(a *app, g *globals, fs *pflag.FlagSet) runFunc {
		return func(ctx context.Context, args []string) error {
			if err := operands(fs.Name()[len("conforward "):], args, 1, 1); err != nil {
				return err
			}
			return a.withClient(ctx, g, func(c *client.Client) error {
				res, err := fn(c, ctx, args[0])
				return a.results(g, res, err)
			})
		}
	}
}

func kickCmd(a *app, g *globals, fs *pflag.FlagSet) runFunc {
	user := fs.String("user", "", "detach only USER")
	return func(ctx context.Context, args []string) error {
		if err := operands("kick", args, 1, 1); err != nil {
			return err
		}
		return a.withClient(ctx, g, func(c *client.Client) error {
			res, err := c.Kick(ctx, args[0], *user)
			return a.results(g, res, err)
		})
	}
}

// errPartial reports results that hold errors.
var errPartial = errors.New("some nodes failed")

// results prints admin results. Results with an error make it fail.
func (a *app) results(g *globals, res []wire.Result, err error) error {
	failed := false
	rows := make([][]string, 0, len(res))
	for _, r := range res {
		out := "ok"
		switch {
		case r.Error != "":
			out, failed = "error: "+r.Error, true
		case r.Owner != "":
			out, failed = "served by "+r.Owner, true
		case r.Count > 0:
			out = fmt.Sprintf("ok (%d sessions)", r.Count)
		}
		rows = append(rows, []string{r.Node, out})
	}
	var perr error
	if g.json {
		perr = printJSON(a, res...)
	} else {
		perr = a.table([]string{"NODE", "RESULT"}, rows)
	}
	if failed && err == nil {
		err = errPartial
	}
	return errors.Join(perr, err)
}
