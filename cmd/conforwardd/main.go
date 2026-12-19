// Command conforwardd collects BMC serial consoles and forwards them to
// files, Kafka, and the frontend. "conforwardd collector" runs collectors,
// and "conforwardd frontend" serves the consoles to SSH users.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"

	"github.com/bensallen/conforward/internal/daemon"
	"github.com/bensallen/conforward/internal/journal"
	"github.com/bensallen/conforward/pkg/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type options struct {
	frontend  bool
	config    string
	check     bool
	version   bool
	logLevel  string
	logFormat string
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	if len(args) == 0 {
		return nil, errors.New("want collector or frontend (use --help)")
	}
	name := ""
	help := false
	switch args[0] {
	case "collector":
		name, args = "conforwardd collector", args[1:]
	case "frontend":
		o.frontend, name, args = true, "conforwardd frontend", args[1:]
	case "-h", "--help":
		name, help, args = "conforwardd collector|frontend", true, args[1:]
	default:
		return nil, fmt.Errorf("unknown subcommand %q: want collector or frontend", args[0])
	}
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVarP(&o.config, "config", "c", "/etc/conforward/conforward.yaml", "config file")
	fs.BoolVar(&o.check, "check", false, "validate the config and inventory, then exit")
	fs.BoolVar(&o.version, "version", false, "print the version and exit")
	fs.StringVar(&o.logLevel, "log-level", "info", "log level: debug, info, warn, or error")
	fs.StringVar(&o.logFormat, "log-format", "json", "log format: json, text, or journal")
	if help {
		fmt.Fprintf(stderr, "usage: %s [flags]\n", name)
		fs.PrintDefaults()
		return nil, pflag.ErrHelp
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return o, nil
}

var newJournal = journal.New

func newLogger(o *options, w io.Writer) (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(o.logLevel)); err != nil {
		return nil, fmt.Errorf("--log-level: %w", err)
	}
	ho := &slog.HandlerOptions{Level: level}
	switch o.logFormat {
	case "json":
		return slog.New(slog.NewJSONHandler(w, ho)), nil
	case "text":
		return slog.New(slog.NewTextHandler(w, ho)), nil
	case "journal":
		h, err := newJournal(level)
		if errors.Is(err, journal.ErrNoJournal) {
			log := slog.New(slog.NewTextHandler(w, ho))
			log.Warn("journald is not running; logging text to stderr")
			return log, nil
		}
		if err != nil {
			return nil, fmt.Errorf("--log-format journal: %w", err)
		}
		return slog.New(h), nil
	}
	return nil, fmt.Errorf("--log-format %q: want json, text, or journal", o.logFormat)
}

// process is a Daemon or a Frontend.
type process interface {
	Run(ctx context.Context) error
	Reload() error
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, pflag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "conforwardd:", err)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if o.version {
		fmt.Fprintf(stdout, "conforwardd %s (group lookup: %s)\n", version, daemon.GroupLookup)
		return nil
	}
	if o.check {
		c, err := config.Load(o.config)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: ok, %d consoles\n", o.config, len(c.Nodes()))
		return nil
	}
	log, err := newLogger(o, stderr)
	if err != nil {
		return err
	}
	opts := daemon.Options{ConfigPath: o.config, Version: version, Logger: log}
	var d process
	if o.frontend {
		d, err = daemon.NewFrontend(opts)
	} else {
		d, err = daemon.New(opts)
	}
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-hup:
				if err := d.Reload(); err != nil {
					log.Error("reload failed; the running config stays in effect", "err", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return d.Run(ctx)
}
