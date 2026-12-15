package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/wire"
)

// maxOwners caps the instances one request fans out to. Shard maps have
// a few members. A higher count means a broken or hostile server.
const maxOwners = 256

// Nodes reports the status of nodes, from the instance that collects
// each one. An empty nodes means the dialed instance's nodes.
//
// When an owner fails, Nodes returns the remaining results, keeps the
// owner's nodes in state wire.StateRemote, and returns an error.
func (c *Client) Nodes(ctx context.Context, nodes string) ([]wire.NodeStatus, error) {
	return fanout(ctx, c, nodes,
		func(n string) wire.Command { return wire.Nodes{Nodes: n} },
		func(s wire.NodeStatus) (string, string) {
			if s.State != wire.StateRemote {
				return s.Name, ""
			}
			return s.Name, s.Owner
		})
}

// Status reports the dialed instance's status.
func (c *Client) Status(ctx context.Context) (wire.InstanceStatus, error) {
	out, err := lines[wire.InstanceStatus](ctx, c, c.addr, wire.Status{})
	if err != nil {
		return wire.InstanceStatus{}, err
	}
	if len(out) != 1 {
		return wire.InstanceStatus{}, fmt.Errorf("%s: status: got %d replies, want 1", c.addr, len(out))
	}
	return out[0], nil
}

// Who lists the sessions attached to nodes. An empty nodes means the
// dialed instance's sessions. Admin only.
func (c *Client) Who(ctx context.Context, nodes string) ([]wire.Session, error) {
	out, err := lines[wire.Session](ctx, c, c.addr, wire.Who{Nodes: nodes})
	if err != nil || nodes == "" {
		return out, err
	}
	// who does not report owners. nodes does.
	st, err := lines[wire.NodeStatus](ctx, c, c.addr, wire.Nodes{Nodes: nodes})
	if err != nil {
		return out, err
	}
	byOwner := map[string][]string{}
	for _, s := range st {
		if s.State == wire.StateRemote && validOwner(s.Owner) {
			byOwner[s.Owner] = append(byOwner[s.Owner], s.Name)
		}
	}
	res, err := each(ctx, byOwner, func(owner, set string) ([]wire.Session, error) {
		return lines[wire.Session](ctx, c, owner, wire.Who{Nodes: set})
	})
	out = append(out, res...)
	slices.SortStableFunc(out, func(a, b wire.Session) int {
		if c := nodeset.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		return a.Since.Compare(b.Since)
	})
	return out, err
}

// Reconnect reconnects the consoles of nodes now. Admin only.
func (c *Client) Reconnect(ctx context.Context, nodes string) ([]wire.Result, error) {
	return c.admin(ctx, nodes, func(n string) wire.Command { return wire.Reconnect{Nodes: n} })
}

// Kick detaches users from the consoles of nodes, or only user when it is
// set. Admin only.
func (c *Client) Kick(ctx context.Context, nodes, user string) ([]wire.Result, error) {
	return c.admin(ctx, nodes, func(n string) wire.Command { return wire.Kick{Nodes: n, User: user} })
}

// Rekey forgets the learned BMC host keys of nodes and reconnects them.
// Admin only.
func (c *Client) Rekey(ctx context.Context, nodes string) ([]wire.Result, error) {
	return c.admin(ctx, nodes, func(n string) wire.Command { return wire.Rekey{Nodes: n} })
}

func (c *Client) admin(ctx context.Context, nodes string, cmd func(string) wire.Command) ([]wire.Result, error) {
	return fanout(ctx, c, nodes, cmd, func(r wire.Result) (string, string) { return r.Node, r.Owner })
}

// fanout runs cmd(nodes) on the dialed instance. For each reply that
// names an owner, it runs cmd again on that owner for the owner's nodes
// and uses those replies instead. It follows one hop. The result is
// sorted by node name.
func fanout[T any](ctx context.Context, c *Client, nodes string, cmd func(string) wire.Command,
	key func(T) (node, owner string)) ([]T, error) {
	first, err := lines[T](ctx, c, c.addr, cmd(nodes))
	if err != nil {
		return nil, err
	}
	var out []T
	byOwner := map[string][]string{}
	remote := map[string]T{}
	for _, v := range first {
		n, o := key(v)
		if o == "" || !validOwner(o) {
			out = append(out, v)
			continue
		}
		byOwner[o] = append(byOwner[o], n)
		remote[n] = v
	}
	res, err := each(ctx, byOwner, func(owner, set string) ([]T, error) {
		return lines[T](ctx, c, owner, cmd(set))
	})
	out = append(out, res...)
	if err != nil {
		// Keep the redirect replies of nodes no owner answered for.
		got := make(map[string]bool, len(out))
		for _, v := range out {
			n, _ := key(v)
			got[n] = true
		}
		for n, v := range remote {
			if !got[n] {
				out = append(out, v)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b T) int {
		na, _ := key(a)
		nb, _ := key(b)
		return nodeset.Compare(na, nb)
	})
	return out, err
}

// each calls fn concurrently for each owner, once per nodeset chunk of
// its nodes, and joins the results and errors.
func each[T any](ctx context.Context, byOwner map[string][]string, fn func(owner, set string) ([]T, error)) ([]T, error) {
	if len(byOwner) > maxOwners {
		return nil, fmt.Errorf("reply names %d instances, at most %d", len(byOwner), maxOwners)
	}
	var (
		mu   sync.Mutex
		out  []T
		errs []error
		wg   sync.WaitGroup
	)
	for owner, nodes := range byOwner {
		wg.Go(func() {
			for _, set := range chunks(nodes) {
				res, err := fn(owner, set)
				mu.Lock()
				out = append(out, res...)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", owner, err))
				}
				mu.Unlock()
				if err != nil || ctx.Err() != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

// maxSet caps a nodeset in a request. The rest of MaxRequest holds the
// JSON field names and quoting.
const maxSet = wire.MaxRequest - 256

// maxRedirectNodes caps the nodes in a redirect event.
const maxRedirectNodes = 1 << 20

// chunks folds nodes into nodesets that fit in a request.
func chunks(nodes []string) []string {
	set := nodeset.New(nodes...).String()
	if len(set) <= maxSet || len(nodes) == 1 {
		return []string{set}
	}
	h := len(nodes) / 2
	return append(chunks(nodes[:h]), chunks(nodes[h:])...)
}
