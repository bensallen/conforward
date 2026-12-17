package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/wire"
)

// TailOptions configures Tail.
type TailOptions struct {
	// Lines or Bytes chooses how much retained output to send first.
	// Lines wins when both are set. Neither means 10 lines.
	Lines int
	Bytes int
	// Follow keeps streaming new output until ctx is done.
	Follow bool
	// Events receives service events that are not records: redirects,
	// denied and not-collected nodes, and lost output.
	Events func(wire.Event)
}

// Tail sends recent output of each node in nodes to fn, as records in
// offset order per node. Records of different nodes interleave. It runs
// the request on every instance that owns one of the nodes. Calls to fn
// and Events do not overlap. An error from fn stops Tail and is
// returned.
//
// With Follow, Tail returns when ctx is done, with ctx.Err().
func (c *Client) Tail(ctx context.Context, nodes string, opt TailOptions, fn func(wire.Record) error) error {
	return c.fanOut(ctx, nodes, opt.Events, fn, func(set string) wire.Command {
		return wire.Tail{Nodes: set, Lines: opt.Lines, Bytes: opt.Bytes, Follow: opt.Follow}
	})
}

// GrepOptions configures Grep.
type GrepOptions struct {
	// Since and Until bound the search. Zero Until means now. Zero Since
	// means 24 hours before Until.
	Since, Until time.Time
	// Events receives service events that are not records.
	Events func(wire.Event)
}

// Grep sends each line of past output of nodes that matches pattern, an
// RE2 regular expression, to fn. A record holds one line. Records are in
// time order per node. Records of different nodes interleave. It runs
// the search on every instance that owns one of the nodes. Calls to fn
// and Events do not overlap. An error from fn stops Grep and is
// returned.
func (c *Client) Grep(ctx context.Context, pattern, nodes string, opt GrepOptions, fn func(wire.Record) error) error {
	return c.fanOut(ctx, nodes, opt.Events, fn, func(set string) wire.Command {
		return wire.Grep{Pattern: pattern, Nodes: set, Since: opt.Since, Until: opt.Until}
	})
}

// fanOut runs the record command that cmd builds on the dialed instance,
// and on each owner it redirects to.
func (c *Client) fanOut(ctx context.Context, nodes string, events func(wire.Event), fn func(wire.Record) error, cmd func(string) wire.Command) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	t := &tail{c: c, cmd: cmd, events: events, fn: fn, cancel: cancel, owners: map[string]bool{}}
	err := t.run(ctx, c.addr, nodes, true)
	t.wg.Wait()
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return errors.Join(append([]error{err}, t.errs...)...)
}

type tail struct {
	c      *Client
	cmd    func(nodes string) wire.Command
	events func(wire.Event)
	fn     func(wire.Record) error
	cancel context.CancelCauseFunc
	wg     sync.WaitGroup

	mu     sync.Mutex // serializes fn and Events, guards the rest
	owners map[string]bool
	errs   []error
}

func (t *tail) event(e wire.Event) {
	if t.events == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events(e)
}

func (t *tail) record(r wire.Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.fn(r); err != nil {
		t.cancel(err)
	}
}

// run runs the command on addr. On the dialed instance (first), redirect
// events start a tail on the owner.
func (t *tail) run(ctx context.Context, addr, nodes string, first bool) error {
	redirected := false
	events := func(e wire.Event) {
		if first && e.Type == wire.EventRedirect && e.Nodes != "" && t.redirect(e.Owner) {
			sets, err := split(e.Nodes)
			if err != nil {
				t.fail(e.Owner, err)
				return
			}
			redirected = true
			for _, set := range sets {
				t.wg.Go(func() {
					if err := t.run(ctx, e.Owner, set, false); err != nil {
						t.fail(e.Owner, err)
					}
				})
			}
			return
		}
		t.event(e)
	}
	k, err := t.c.open(ctx, addr, t.cmd(nodes), events)
	if err != nil {
		return rejectErr(err)
	}
	defer k.closeOn(ctx)()
	err = scanLines(k.ch, func(b []byte) error {
		r, err := decodeRecord(b)
		if err != nil {
			return fmt.Errorf("%s: bad record: %w", addr, err)
		}
		if r.Event != nil {
			t.event(*r.Event)
		} else {
			t.record(r)
		}
		return nil
	})
	if err != nil {
		k.ch.Close()
		<-k.done
		return err
	}
	err = k.wait(ctx)
	var ee *ExitError
	if errors.As(err, &ee) && ee.Status == wire.ExitRedirect && redirected {
		return nil
	}
	return err
}

func (t *tail) fail(owner string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.errs = append(t.errs, fmt.Errorf("%s: %w", owner, err))
}

// split checks a nodeset from a redirect and splits it into sets that fit
// in a request.
func split(set string) ([]string, error) {
	s, err := nodeset.Parser{Limit: maxRedirectNodes}.Parse(set)
	if err != nil {
		return nil, err
	}
	return chunks(s.Nodes()), nil
}

// redirect reports whether owner is valid and not yet tailed.
func (t *tail) redirect(owner string) bool {
	if !validOwner(owner) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owners[owner] || len(t.owners) >= maxOwners {
		return false
	}
	t.owners[owner] = true
	return true
}

// decodeRecord decodes one tail record. An event record carries its
// node in the event.
func decodeRecord(b []byte) (wire.Record, error) {
	var r wire.Record
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if r.Node == "" {
		return r, errors.New("no node")
	}
	if r.Event != nil && r.Event.Node == "" {
		r.Event.Node = r.Node
	}
	return r, nil
}
