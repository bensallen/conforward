package frontend

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/wire"
)

const breakTimeout = 5 * time.Second

// channel serves one channel until it closes.
func (c *conn) channel(ctx context.Context, nch ssh.NewChannel) {
	if nch.ChannelType() == "session" {
		c.session(ctx, nch)
		return
	}
	cmd, err := wire.DecodeChannel(nch.ChannelType(), nch.ExtraData())
	if err != nil {
		reason := ssh.Prohibited
		if errors.Is(err, wire.ErrUnknownChannel) {
			reason = ssh.UnknownChannelType
		}
		nch.Reject(reason, err.Error())
		return
	}
	var att *session
	if a, ok := cmd.(wire.Attach); ok {
		if att, err = c.prepareAttach(a); err != nil {
			e := err.(*exitErr)
			msg := e.msg
			if e.redirect != nil {
				b, _ := json.Marshal(e.redirect)
				msg = wire.RedirectPrefix + string(b)
			}
			nch.Reject(ssh.Prohibited, msg)
			return
		}
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st := c.newStream(ch, true, false)
	if att != nil {
		att.register(ctx, st)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		st.exit(c.run(ctx, st, cmd, att))
	}()
	for req := range reqs {
		c.request(ctx, req, att)
	}
	cancel()
	<-done
}

// session serves a stock ssh session channel: optional pty-req, then one
// exec or shell.
func (c *conn) session(ctx context.Context, nch ssh.NewChannel) {
	ch, reqs, err := nch.Accept()
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		pty    bool
		active atomic.Pointer[session]
		done   chan struct{}
	)
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			ok := c.ident.PTY && done == nil
			pty = pty || ok
			req.Reply(ok, nil)
		case "exec", "shell":
			var p struct{ Command string }
			if done != nil || (req.Type == "exec" && ssh.Unmarshal(req.Payload, &p) != nil) {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			done = make(chan struct{})
			st := c.newStream(ch, false, pty)
			go func() {
				defer close(done)
				st.exit(c.exec(ctx, st, p.Command, &active))
			}()
		default:
			c.request(ctx, req, active.Load())
		}
	}
	cancel()
	if done == nil {
		ch.Close()
		return
	}
	<-done
}

// exec parses and runs a stock ssh command.
func (c *conn) exec(ctx context.Context, st *stream, command string, active *atomic.Pointer[session]) error {
	cmd, err := wire.ParseCommand(command)
	if err != nil {
		return fail(wire.ExitUsage, "%v (try: help)", err)
	}
	var att *session
	if a, ok := cmd.(wire.Attach); ok {
		if att, err = c.prepareAttach(a); err != nil {
			return err
		}
		att.register(ctx, st)
		active.Store(att)
	}
	return c.run(ctx, st, cmd, att)
}

// run runs a parsed command. att is the prepared session for Attach.
func (c *conn) run(ctx context.Context, st *stream, cmd wire.Command, att *session) error {
	switch cmd := cmd.(type) {
	case wire.Attach:
		return att.run()
	case wire.Tail:
		return c.tail(ctx, st, cmd)
	case wire.Grep:
		return c.grep(ctx, st, cmd)
	case wire.Nodes:
		return c.nodes(ctx, st, cmd)
	case wire.Status:
		return c.status(st)
	case wire.Who:
		return c.who(st, cmd)
	case wire.Reconnect:
		return c.admin(ctx, st, "reconnect", cmd.Nodes, nil, func(n string, loc Location) wire.Result {
			loc.Console.Reconnect()
			return wire.Result{Node: n}
		})
	case wire.Kick:
		return c.admin(ctx, st, "kick", cmd.Nodes, []any{"target_user", cmd.User}, func(n string, _ Location) wire.Result {
			return wire.Result{Node: n, Count: c.srv.kick(n, cmd.User, c.id.User)}
		})
	case wire.Rekey:
		return c.admin(ctx, st, "rekey", cmd.Nodes, nil, func(n string, _ Location) wire.Result {
			r := wire.Result{Node: n}
			if err := c.srv.cfg.Backend.Rekey(n); err != nil {
				r.Error = err.Error()
			}
			return r
		})
	}
	usage := wire.Usage
	if st.pty {
		usage = strings.ReplaceAll(usage, "\n", "\r\n")
	}
	io.WriteString(st, usage)
	return nil
}

// request handles a channel request. att is the channel's console
// session, or nil.
func (c *conn) request(ctx context.Context, req *ssh.Request, att *session) {
	if att == nil {
		req.Reply(false, nil)
		return
	}
	switch req.Type {
	case "break":
		req.Reply(att.sendBreak(ctx) == nil, nil)
	case wire.ReqMode:
		var m wire.ModeRequest
		if len(req.Payload) > wire.MaxRequest || json.Unmarshal(req.Payload, &m) != nil {
			req.Reply(false, nil)
			return
		}
		req.Reply(att.setMode(m.Mode) == nil, nil)
	case wire.ReqTakeover:
		req.Reply(att.takeover() == nil, nil)
	default:
		req.Reply(false, nil)
	}
}
