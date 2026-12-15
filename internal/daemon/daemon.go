// Package daemon runs conforwardd: one supervisor and ring per console,
// the file and Kafka sinks that read the rings, and the SSH frontend.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/config"
	"github.com/bensallen/conforward/pkg/frontend"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sink/file"
	"github.com/bensallen/conforward/pkg/sink/kafka"
	"github.com/bensallen/conforward/pkg/sshauth"
)

// kafkaFlushTimeout bounds how long shutdown waits for Kafka to accept
// buffered records.
const kafkaFlushTimeout = 10 * time.Second

// Options configures a Daemon.
type Options struct {
	// ConfigPath is the conforward.yaml path. Reload reads it again.
	ConfigPath string
	Version    string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// Daemon is a running conforwardd. Create it with New.
type Daemon struct {
	path     string
	version  string
	instance string
	log      *slog.Logger

	cfg     atomic.Pointer[config.Config]
	limiter *collector.Limiter
	agent   func() ([]ssh.Signer, error)
	files   *file.Sink
	kafka   *kafka.Sink
	front   *frontend.Server
	ln      net.Listener

	// mu guards the fields below. Reload holds it for writing.
	mu       sync.RWMutex
	runCtx   context.Context // nil outside Run
	consoles map[string]*console
	names    []string
	hostKeys map[string]*sshcon.HostKeys // by TOFU file
}

// New loads the config and creates the sinks and the frontend listener.
// It starts no consoles. Run starts them.
func New(opts Options) (_ *Daemon, err error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		path:     opts.ConfigPath,
		version:  opts.Version,
		instance: cfg.Instance,
		log:      opts.Logger,
		agent:    sshcon.Agent(""),
		consoles: map[string]*console{},
		hostKeys: map[string]*sshcon.HostKeys{},
	}
	d.cfg.Store(cfg)
	d.limiter = collector.NewLimiter(func(bmc string) collector.Limit {
		l := d.cfg.Load().Limit(bmc)
		return collector.Limit{MaxSessions: l.MaxSessions, LoginInterval: l.LoginInterval.D()}
	})
	defer func() {
		if err != nil {
			d.closeSinks()
		}
	}()
	if cfg.Sinks.File.Enabled {
		if d.files, err = file.New(fileConfig(cfg.Sinks.File, d.log)); err != nil {
			return nil, err
		}
	}
	if cfg.Sinks.Kafka.Enabled {
		kc, err := kafkaConfig(cfg.Sinks.Kafka, cfg.Instance, d.log)
		if err != nil {
			return nil, err
		}
		if d.kafka, err = kafka.New(kc); err != nil {
			return nil, err
		}
	}
	if cfg.Console.Mode != "off" {
		if err := d.newFrontend(cfg); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *Daemon) newFrontend(cfg *config.Config) error {
	cs := cfg.Console
	key, created, err := sshauth.LoadOrCreateHostKey(cs.HostKey)
	if err != nil {
		return fmt.Errorf("console.host_key: %w", err)
	}
	if created {
		d.log.Info("created ssh host key", "path", cs.HostKey, "fingerprint", ssh.FingerprintSHA256(key.PublicKey()))
	}
	auth, err := sshauth.New(sshauth.Config{
		TrustedUserCAKeys:     cs.TrustedUserCAKeys,
		AuthorizedKeysFile:    cs.AuthorizedKeysFile,
		AuthorizedKeysCommand: cs.AuthorizedKeysCommand,
		Logger:                d.log,
	})
	if err != nil {
		return err
	}
	d.front, err = frontend.New(frontend.Config{
		HostKey:            key,
		Auth:               auth.Authenticate,
		Backend:            backend{d},
		Policy:             cfg.Policy(),
		RWExclusive:        cs.RWExclusive,
		MaxChannelsPerConn: cs.MaxChannelsPerConn,
		MaxChannelsPerUser: cs.MaxChannelsPerUser,
		Logger:             d.log,
	})
	if err != nil {
		return err
	}
	if d.ln, err = net.Listen("tcp", cs.Listen); err != nil {
		return fmt.Errorf("console.listen: %w", err)
	}
	return nil
}

// Addr returns the frontend listen address, or nil with console.mode off.
func (d *Daemon) Addr() net.Addr {
	if d.ln == nil {
		return nil
	}
	return d.ln.Addr()
}

// closeSinks releases what New created, for a New that fails or a
// Daemon that never runs.
func (d *Daemon) closeSinks() {
	if d.files != nil {
		d.files.Close()
	}
	if d.kafka != nil {
		d.kafka.Close(0)
	}
	if d.ln != nil {
		d.ln.Close()
	}
}

// Run starts every console, the sinks and the frontend, and serves until
// ctx is done or the frontend listener fails. It then stops the consoles,
// writes their remaining output, and returns. Call Run once.
func (d *Daemon) Run(ctx context.Context) error {
	d.log.Info("starting", "version", d.version, "instance", d.instance, "group_lookup", GroupLookup)
	sinksDone := make(chan struct{})
	var sinks sync.WaitGroup
	if d.files != nil {
		sinks.Go(func() { d.files.Run(sinksDone) })
	}
	if d.kafka != nil {
		sinks.Go(func() { d.kafka.Run(sinksDone, kafkaFlushTimeout) })
	}

	runCtx, stopConsoles := context.WithCancel(context.WithoutCancel(ctx))
	defer stopConsoles()
	d.mu.Lock()
	d.runCtx = runCtx
	for _, n := range d.cfg.Load().Nodes() {
		d.add(n)
	}
	d.setNames()
	n := len(d.consoles)
	d.mu.Unlock()
	d.log.Info("consoles started", "count", n)

	var err error
	if d.front != nil {
		serveCtx, stopServe := context.WithCancel(ctx)
		served := make(chan error, 1)
		go func() { served <- d.front.Serve(serveCtx, d.ln) }()
		select {
		case <-ctx.Done():
		case err = <-served:
			err = fmt.Errorf("console.listen: %w", err)
		}
		stopServe()
		if ctx.Err() != nil {
			<-served
		}
	} else {
		<-ctx.Done()
	}

	d.log.Info("stopping")
	d.mu.Lock()
	stopConsoles()
	cs := slices.Collect(maps.Values(d.consoles))
	for _, c := range cs {
		<-c.done
	}
	d.runCtx = nil
	d.consoles = map[string]*console{}
	d.names = nil
	d.mu.Unlock()
	close(sinksDone)
	sinks.Wait()
	for _, c := range cs {
		c.ring.Close()
	}
	d.log.Info("stopped")
	return err
}

// Reload reads the config again and applies it. An invalid config, or one
// that changes shard, leaves the running config in effect. Other settings
// that need a restart are logged and ignored.
func (d *Daemon) Reload() error {
	nc, err := config.Load(d.path)
	if err != nil {
		return err
	}
	old := d.cfg.Load()
	if !reflect.DeepEqual(old.Shard, nc.Shard) {
		return errors.New("shard changed; restart to apply it")
	}
	for _, s := range config.RestartRequired(old, nc) {
		d.log.Warn("reload ignores a setting that needs a restart", "setting", s)
	}

	if d.front != nil {
		// Runs after d.mu is released.
		defer d.front.SetPolicy(nc.Policy())
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.runCtx == nil {
		d.cfg.Store(nc)
		return nil
	}
	for path, hk := range d.hostKeys {
		if err := hk.Reload(); err != nil {
			d.log.Error("reload host keys", "file", path, "err", err)
		}
	}
	want := make(map[string]bool, len(nc.Nodes()))
	for _, n := range nc.Nodes() {
		want[n.Name] = true
	}
	// Removed consoles write their last output with the old file paths.
	var gone []*console
	for name, c := range d.consoles {
		if !want[name] {
			gone = append(gone, c)
		}
	}
	d.remove(gone)
	d.cfg.Store(nc)

	var added, changed int
	for _, n := range nc.Nodes() {
		c, ok := d.consoles[n.Name]
		switch {
		case !ok:
			added++
			d.add(n)
		case !reflect.DeepEqual(c.node, n):
			changed++
			c.stop()
			if d.kafka != nil && n.Protocol != c.node.Protocol {
				// The proto header is set per console when it is added.
				d.kafka.Remove(n.Name)
				d.addKafka(n.Name, string(n.Protocol), c)
			}
			d.start(c, n)
		}
	}
	d.setNames()
	d.log.Info("config reloaded", "consoles", len(d.consoles), "added", added, "removed", len(gone), "changed", changed)
	return nil
}

// add creates and starts a console. The sinks attach before the
// supervisor starts, so they read its first output. d.mu is held for
// writing.
func (d *Daemon) add(n config.Node) {
	c := &console{ring: ring.New(int(d.cfg.Load().Console.Scrollback))}
	if d.files != nil {
		name := n.Name
		path := func(vars map[string]any) (string, error) { return d.cfg.Load().FilePath(name)(vars) }
		if err := d.files.Add(name, path, c.ring.Cursor(0)); err != nil {
			d.log.Error("file sink", "console", name, "err", err)
		}
	}
	if d.kafka != nil {
		d.addKafka(n.Name, string(n.Protocol), c)
	}
	d.start(c, n)
	d.consoles[n.Name] = c
}

func (d *Daemon) addKafka(name, proto string, c *console) {
	if err := d.kafka.Add(name, proto, c.ring.Cursor(0)); err != nil {
		d.log.Error("kafka sink", "console", name, "err", err)
	}
}

// remove stops consoles, writes their remaining output, and closes their
// rings, which ends attached sessions. d.mu is held for writing.
func (d *Daemon) remove(cs []*console) {
	for _, c := range cs {
		c.cancel()
	}
	for _, c := range cs {
		<-c.done
		if d.files != nil {
			d.files.Remove(c.node.Name)
		}
		if d.kafka != nil {
			d.kafka.Remove(c.node.Name)
		}
		c.ring.Close()
		delete(d.consoles, c.node.Name)
	}
}

// start runs a supervisor for n that writes to c's ring. d.mu is held for
// writing.
func (d *Daemon) start(c *console, n config.Node) {
	sup, err := collector.New(collector.Config{
		Name:         n.Name,
		BMC:          n.BMC,
		Dialer:       d.dialer(n),
		Output:       ringOutput{c.ring},
		Limiter:      d.limiter,
		ReconnectMin: n.ReconnectMin,
		ReconnectMax: n.ReconnectMax,
	})
	if err != nil {
		panic(err) // Dialer and Output are always set.
	}
	ctx, cancel := context.WithCancel(d.runCtx)
	done := make(chan struct{})
	c.node, c.cancel, c.done = n, cancel, done
	c.sup.Store(sup)
	go func() {
		defer close(done)
		_ = sup.Run(ctx)
	}()
}

func (d *Daemon) setNames() {
	d.names = slices.Sorted(maps.Keys(d.consoles))
}

// console is one collected console. Reload can replace its supervisor and
// keep the ring, so sinks and attached users continue.
type console struct {
	ring *ring.Ring
	sup  atomic.Pointer[collector.Supervisor]

	// Guarded by Daemon.mu.
	node   config.Node
	cancel context.CancelFunc
	done   chan struct{}
}

func (c *console) stop() {
	c.cancel()
	<-c.done
}

func (c *console) Ring() *ring.Ring                { return c.ring }
func (c *console) Write(p []byte) (int, error)     { return c.sup.Load().Write(p) }
func (c *console) Break(ctx context.Context) error { return c.sup.Load().Break(ctx) }
func (c *console) Status() collector.Status        { return c.sup.Load().Status() }
func (c *console) Reconnect()                      { c.sup.Load().Reconnect() }

// ringOutput writes collector output to a ring.
type ringOutput struct{ r *ring.Ring }

func (o ringOutput) Data(t time.Time, p []byte) { o.r.Write(t, p) }

func (o ringOutput) Event(e collector.Event) {
	o.r.Event(e.Time, ring.Event{Type: string(e.Type), Reason: e.Reason})
}
