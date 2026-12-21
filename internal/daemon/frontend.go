package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/node_inventory/secret"
	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/config"
	"github.com/bensallen/conforward/pkg/feed"
	"github.com/bensallen/conforward/pkg/frontend"
	"github.com/bensallen/conforward/pkg/history"
	"github.com/bensallen/conforward/pkg/sshauth"
)

// minExpandLimit is the smallest cap on names in one user expression.
// The cap is the inventory size when that is larger, so a user can name
// every node.
const minExpandLimit = 1 << 16

// Frontend is the frontend process. It serves SSH users and mirrors the
// collector's consoles over the feed socket. It reads the config and the
// inventory. It resolves only the history.kafka secrets, never inventory
// secrets. Create it with NewFrontend.
type Frontend struct {
	path    string
	version string
	log     *slog.Logger

	cfg   atomic.Pointer[config.Config]
	feed  *feed.Client
	vault secret.VaultBackend
	srv   *frontend.Server
	ln    net.Listener
	hist  *history.Reader // nil without history
}

// NewFrontend loads the config, creates the SSH server, and listens on
// console.listen. It fails with console.mode off.
func NewFrontend(opts Options) (*Frontend, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	cs := cfg.Console
	if cs.Mode == "off" {
		return nil, errors.New("console.mode is off; the frontend has nothing to serve")
	}
	f := &Frontend{path: opts.ConfigPath, version: opts.Version, log: opts.Logger}
	if f.vault, err = newVaultBackend(cfg); err != nil {
		return nil, err
	}
	f.cfg.Store(cfg)
	key, created, err := sshauth.LoadOrCreateHostKey(cs.HostKey)
	if err != nil {
		return nil, fmt.Errorf("console.host_key: %w", err)
	}
	if created {
		f.log.Info("created ssh host key", "path", cs.HostKey, "fingerprint", ssh.FingerprintSHA256(key.PublicKey()))
	}
	auth, err := sshauth.New(sshauth.Config{
		TrustedUserCAKeys:     cs.TrustedUserCAKeys,
		AuthorizedKeysFile:    cs.AuthorizedKeysFile,
		AuthorizedKeysCommand: cs.AuthorizedKeysCommand,
		Logger:                f.log,
	})
	if err != nil {
		return nil, err
	}
	socket := cfg.Feed.Socket
	f.feed = feed.NewClient(feed.ClientConfig{
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		Scrollback: int(cs.Scrollback),
		Logger:     f.log,
	})
	fc := frontend.Config{
		HostKey:                key,
		Auth:                   auth.Authenticate,
		Backend:                mirrors{f},
		Policy:                 cfg.Policy(),
		RWExclusive:            cs.RWExclusive,
		MaxChannelsPerConn:     cs.MaxChannelsPerConn,
		MaxChannelsPerUser:     cs.MaxChannelsPerUser,
		HistoryMaxBytes:        int64(cfg.History.MaxScanBytes),
		HistoryMaxTailBytes:    int64(cfg.History.MaxTailBytes),
		HistoryMaxReads:        cfg.History.MaxReads,
		HistoryMaxReadsPerUser: cfg.History.MaxReadsPerUser,
		AuditLevel:             auditLevel(cfg),
		Logger:                 f.log,
	}
	if cfg.History.Enabled {
		hc, err := historyConfig(cfg.History.Kafka, f.log, f.vault)
		if err != nil {
			return nil, fmt.Errorf("history.kafka: %w", err)
		}
		if f.hist, err = history.New(hc); err != nil {
			return nil, err
		}
		fc.History = f.hist
	}
	if f.srv, err = frontend.New(fc); err != nil {
		f.closeHistory()
		return nil, err
	}
	if f.ln, err = net.Listen("tcp", cs.Listen); err != nil {
		f.closeHistory()
		return nil, fmt.Errorf("console.listen: %w", err)
	}
	return f, nil
}

// Addr returns the SSH listen address.
func (f *Frontend) Addr() net.Addr { return f.ln.Addr() }

// Close releases what NewFrontend created, for a Frontend that never runs.
func (f *Frontend) Close() {
	f.ln.Close()
	f.closeHistory()
}

func (f *Frontend) closeHistory() {
	if f.hist != nil {
		f.hist.Close()
	}
}

// Run connects to the collector and serves SSH until ctx is done or the
// listener fails. Users connect before the collector does; until then,
// every console shows as not collected. Call Run once.
func (f *Frontend) Run(ctx context.Context) error {
	f.log.Info("frontend starting", "version", f.version, "instance", f.cfg.Load().Instance, "group_lookup", GroupLookup)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fed := make(chan struct{})
	go func() {
		defer close(fed)
		f.feed.Run(ctx)
	}()
	err := f.srv.Serve(ctx, f.ln)
	cancel()
	<-fed
	f.closeHistory()
	if err != nil {
		err = fmt.Errorf("console.listen: %w", err)
	}
	f.log.Info("frontend stopped")
	return err
}

// Reload reads the config again and applies the policy and the audit
// level. An invalid config, or one that changes shard or Vault, leaves the
// running config in effect. Other settings that need a restart are
// logged and ignored.
func (f *Frontend) Reload() error {
	nc, err := config.Load(f.path)
	if err != nil {
		return err
	}
	old := f.cfg.Load()
	if !reflect.DeepEqual(old.Shard, nc.Shard) {
		return errors.New("shard changed; restart to apply it")
	}
	if !reflect.DeepEqual(old.Vault, nc.Vault) {
		return errors.New("vault changed; restart to apply it")
	}
	if nc.Console.Mode == "off" {
		return errors.New("console.mode is off; stop the frontend to apply it")
	}
	for _, s := range config.FrontendRestartRequired(old, nc) {
		f.log.Warn("reload ignores a setting that needs a restart", "setting", s)
	}
	f.cfg.Store(nc)
	f.srv.SetPolicy(nc.Policy())
	f.srv.SetAuditLevel(auditLevel(nc))
	f.log.Info("config reloaded")
	return nil
}

// auditLevel returns the config's audit level, which config.Load has
// validated.
func auditLevel(c *config.Config) frontend.AuditLevel {
	l, _ := frontend.ParseAuditLevel(c.Audit.Level)
	return l
}

// mirrors is the Frontend's frontend.Backend.
type mirrors struct{ f *Frontend }

func (m mirrors) Expand(expr string) ([]string, error) {
	cfg := m.f.cfg.Load()
	p := nodeset.Parser{Groups: cfg.Inv().Group, Limit: max(cfg.InventorySize(), minExpandLimit)}
	set, err := p.Parse(expr)
	if err != nil {
		return nil, err
	}
	return set.Nodes(), nil
}

func (m mirrors) Names() []string { return m.f.feed.Names() }

func (m mirrors) Locate(node string) frontend.Location {
	if c := m.f.feed.Console(node); c != nil {
		return frontend.Location{Console: c}
	}
	return frontend.Location{Owner: m.f.cfg.Load().Owner(node)}
}

func (m mirrors) Rekey(node string) error { return m.f.feed.Rekey(node) }

func (m mirrors) Info() frontend.Info {
	cfg := m.f.cfg.Load()
	info := frontend.Info{Instance: cfg.Instance, Version: m.f.version}
	if s := cfg.ShardMap(); s != nil {
		info.Fingerprint = s.Fingerprint()
	}
	return info
}

var _ frontend.Backend = mirrors{}
