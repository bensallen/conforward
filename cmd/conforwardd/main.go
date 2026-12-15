// Command conforwardd collects BMC serial consoles and forwards them to
// files, Kafka, and attached users.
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
	"github.com/bensallen/conforward/pkg/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type options struct {
	config    string
	check     bool
	version   bool
	logLevel  string
	logFormat string
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := pflag.NewFlagSet("conforwardd", pflag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVarP(&o.config, "config", "c", "/etc/conforward/conforward.yaml", "config file")
	fs.BoolVar(&o.check, "check", false, "validate the config and inventory, then exit")
	fs.BoolVar(&o.version, "version", false, "print the version and exit")
	fs.StringVar(&o.logLevel, "log-level", "info", "log level: debug, info, warn, or error")
	fs.StringVar(&o.logFormat, "log-format", "json", "log format: json or text")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return o, nil
}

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
	}
	return nil, fmt.Errorf("--log-format %q: want json or text", o.logFormat)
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
	d, err := daemon.New(daemon.Options{ConfigPath: o.config, Version: version, Logger: log})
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
