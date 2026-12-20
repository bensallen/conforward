// Command conforward is the conforward user CLI. It reads ssh_config and
// known_hosts through "ssh -G", connects to the frontend with
// pkg/client, and follows redirects to the instances that own the nodes.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/client"
	"github.com/bensallen/conforward/pkg/sshconfig"
	"github.com/bensallen/conforward/pkg/wire"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// defaultPort is the frontend port when neither the server address, -p,
// nor ssh_config sets one.
const defaultPort = 2222

const usage = `usage: conforward [OPTIONS] COMMAND [ARGS]

commands:
  console [--ro|--rw] [--replay SIZE] [-e CHAR] NODE
  tail [-n LINES|-c BYTES] [-f] [--raw] NODESET
  grep [--since TIME] [--until TIME] [--raw] PATTERN NODESET
  nodes [NODESET]
  status
admin commands:
  who [NODESET]
  reconnect NODESET
  kick [--user USER] NODESET
  rekey NODESET

TIME is RFC 3339, YYYY-MM-DD, or a duration ago (90m, 2h, 7d).
The server comes from -s or $CONFORWARD_SERVER. ssh_config settings for
it apply: HostName, User, Port, IdentityFile, CertificateFile,
IdentityAgent, StrictHostKeyChecking, known_hosts files, and others.

options:
`

// app holds the process environment, so tests can replace it.
type app struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	// tty is the controlling terminal. It is nil without one.
	tty terminal
	// resolve reads the ssh settings for a host.
	resolve func(ctx context.Context, host string, o sshconfig.Options) (*sshconfig.Config, error)
}

type globals struct {
	server  string
	json    bool
	timeout time.Duration
	ssh     sshconfig.Options
}

// usageError is a command line error. It exits with wire.ExitUsage.
type usageError struct{ error }

func main() {
	a := &app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, resolve: sshconfig.Resolve}
	if t, err := openTTY(); err == nil {
		a.tty = t
		defer t.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run runs the CLI and returns the exit status.
func (a *app) run(ctx context.Context, args []string) int {
	err := a.main(ctx, args)
	if err == nil {
		return wire.ExitOK
	}
	if errors.Is(err, pflag.ErrHelp) {
		return wire.ExitOK
	}
	// A status without a message follows the events that explain it.
	var ee *client.ExitError
	if !errors.As(err, &ee) || ee.Message != "" || errors.Unwrap(err) != nil {
		fmt.Fprintln(a.stderr, "conforward:", wire.Printable(err.Error()))
	}
	return exitCode(err)
}

func exitCode(err error) int {
	var ue usageError
	var ee *client.ExitError
	var re *client.RedirectError
	var rj *client.RejectError
	switch {
	case errors.As(err, &ue):
		return wire.ExitUsage
	case errors.As(err, &ee):
		return ee.Status
	case errors.As(err, &re):
		return wire.ExitRedirect
	case errors.As(err, &rj) && strings.HasSuffix(rj.Message, ": access denied"):
		// The frontend rejects a console attach with this reason.
		return wire.ExitDenied
	}
	return wire.ExitError
}

func (a *app) main(ctx context.Context, args []string) error {
	g := &globals{}
	fs := pflag.NewFlagSet("conforward", pflag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.SetInterspersed(false)
	fs.SortFlags = false
	fs.StringVarP(&g.server, "server", "s", a.getenv("CONFORWARD_SERVER"), "frontend HOST[:PORT] or ssh_config Host")
	fs.StringVarP(&g.ssh.ConfigFile, "config", "F", "", "ssh_config file, as ssh -F")
	fs.StringArrayVarP(&g.ssh.Options, "option", "o", nil, "ssh_config option Keyword=value, as ssh -o")
	fs.StringVarP(&g.ssh.User, "login", "l", "", "user name, as ssh -l")
	fs.IntVarP(&g.ssh.Port, "port", "p", 0, "port, as ssh -p")
	fs.StringArrayVarP(&g.ssh.Identities, "identity", "i", nil, "identity file, as ssh -i")
	fs.BoolVar(&g.json, "json", false, "print JSON lines")
	fs.DurationVar(&g.timeout, "timeout", 0, "connect timeout (default ConnectTimeout, else 10s)")
	showVersion := fs.Bool("version", false, "print the version")
	fs.Usage = func() {
		fmt.Fprint(a.stderr, usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	if *showVersion {
		fmt.Fprintln(a.stdout, "conforward", version)
		return nil
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return usageError{errors.New("missing command")}
	}
	name, rest := fs.Arg(0), fs.Args()[1:]
	cmd, ok := commands[name]
	if !ok {
		return usageError{fmt.Errorf("unknown command %q", name)}
	}
	cfs := pflag.NewFlagSet("conforward "+name, pflag.ContinueOnError)
	cfs.SetOutput(a.stderr)
	cfs.SortFlags = false
	run := cmd(a, g, cfs)
	cfs.Usage = func() {
		fmt.Fprintf(a.stderr, "usage: conforward %s\n", commandUsage[name])
		cfs.PrintDefaults()
	}
	if err := cfs.Parse(rest); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return err
		}
		return usageError{fmt.Errorf("%s: %w", name, err)}
	}
	return run(ctx, cfs.Args())
}

var commandUsage = map[string]string{
	"console":   "console [--ro|--rw] [--replay SIZE] [-e CHAR] NODE",
	"tail":      "tail [-n LINES|-c BYTES] [-f] [--raw] NODESET",
	"grep":      "grep [--since TIME] [--until TIME] [--raw] PATTERN NODESET",
	"nodes":     "nodes [NODESET]",
	"status":    "status",
	"who":       "who [NODESET]",
	"reconnect": "reconnect NODESET",
	"kick":      "kick [--user USER] NODESET",
	"rekey":     "rekey NODESET",
}

// serverHost splits a server address. A port is present only with a
// colon after a host, or in brackets for IPv6.
func serverHost(s string) (host string, port int, err error) {
	if s == "" {
		return "", 0, usageError{errors.New("no server: set -s or $CONFORWARD_SERVER")}
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		// A single colon always splits. Several colons without
		// brackets are a bare IPv6 address.
		if strings.ContainsAny(s, "[]") {
			return "", 0, usageError{fmt.Errorf("bad server %q", s)}
		}
		return s, 0, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || h == "" {
		return "", 0, usageError{fmt.Errorf("bad server %q", s)}
	}
	return h, n, nil
}

// dial resolves the ssh settings and connects. Call done when the
// command ends: it closes the client and the agent connection, which
// signs for connections to redirect targets.
func (a *app) dial(ctx context.Context, g *globals) (c *client.Client, done func(), err error) {
	host, port, err := serverHost(g.server)
	if err != nil {
		return nil, nil, err
	}
	o := g.ssh
	explicit := o.Port != 0 || port != 0
	if o.Port == 0 {
		o.Port = port
	}
	sc, err := a.resolve(ctx, host, o)
	if err != nil {
		return nil, nil, err
	}
	// ssh -G reports 22 when nothing sets Port.
	if !explicit && sc.Port == 22 {
		sc.Port = defaultPort
	}
	var p sshconfig.Prompter
	if a.tty != nil {
		p = a.tty
	}
	keys, err := sc.Keys(p)
	if err != nil {
		return nil, nil, err
	}
	if len(keys.Signers) == 0 {
		keys.Close()
		return nil, nil, errors.New("no SSH keys: start ssh-agent or set IdentityFile")
	}
	timeout := g.timeout
	if timeout == 0 {
		timeout = sc.ConnectTimeout
	}
	c, err = client.Dial(ctx, sc.Addr(), client.Config{
		User:            sc.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(keys.Signers...)},
		HostKeyCallback: sc.HostKeyCallback(p),
		Timeout:         timeout,
	})
	if err != nil {
		keys.Close()
		return nil, nil, err
	}
	return c, func() {
		c.Close()
		keys.Close()
	}, nil
}
