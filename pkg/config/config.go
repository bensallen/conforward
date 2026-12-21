// Package config loads and validates the conforwardd YAML configuration and
// resolves it, with the node inventory, into per-node collector settings.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/shard"
	"github.com/bensallen/node_inventory/inventory"
	"github.com/bensallen/node_inventory/secret"
	"go.yaml.in/yaml/v3"
)

// Config is the top-level configuration file.
type Config struct {
	// Instance names this daemon in Kafka headers and logs. Defaults to the
	// host name.
	Instance string `yaml:"instance"`
	// AllowPlaintextSecrets permits inline secret strings.
	AllowPlaintextSecrets bool `yaml:"allow_plaintext_secrets"`
	// Vault resolves Vault secret references. Startup validates this client
	// configuration, but AppRole login waits until the first Vault reference.
	Vault *secret.VaultConfig `yaml:"vault"`

	// Inventory is the node inventory directory. A relative path is
	// relative to the config file.
	Inventory string `yaml:"inventory"`
	// Collect is a nodeset of the inventory nodes to collect.
	Collect string `yaml:"collect"`

	Shard     *Shard           `yaml:"shard"`
	Defaults  Settings         `yaml:"defaults"`
	BMCLimits map[string]Limit `yaml:"bmc_limits"`
	Sinks     Sinks            `yaml:"sinks"`
	Feed      Feed             `yaml:"feed"`
	Console   Console          `yaml:"console"`
	History   History          `yaml:"history"`
	Admin     Admin            `yaml:"admin"`
	Audit     Audit            `yaml:"audit"`
	Metrics   Metrics          `yaml:"metrics"`

	inv      *inventory.Inventory
	invSize  int
	filePath *inventory.Template
	nodes    []Node
	owners   map[string]string
	limits   limitTable
	policy   *authz.Policy
	shard    *shard.Map
}

// Shard assigns nodes to instances by weighted rendezvous hashing over
// Members (see pkg/shard).
type Shard struct {
	// Self is this instance's member name. Empty matches the host name
	// against Members.
	Self    string        `yaml:"self"`
	Members []ShardMember `yaml:"members"`
}

// ShardMember is one instance: a name string, or a mapping with name and
// optional weight and nodes.
type ShardMember struct {
	// Name is the client-facing address, e.g. cf1.example:2222.
	Name string
	// Weight is the relative share, default 1. Zero drains the member.
	Weight float64
	// Nodes limits the member to a nodeset. Empty allows every node.
	Nodes string
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (m *ShardMember) UnmarshalYAML(n *yaml.Node) error {
	out := ShardMember{Weight: 1}
	switch n.Kind {
	case yaml.ScalarNode:
		out.Name = n.Value
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: shard member %s must be a scalar", v.Line, k.Value)
			}
			var err error
			switch k.Value {
			case "name":
				out.Name = v.Value
			case "weight":
				err = v.Decode(&out.Weight)
			case "nodes":
				out.Nodes = v.Value
			default:
				return fmt.Errorf("line %d: field %s not found in shard member", k.Line, k.Value)
			}
			if err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("line %d: shard member must be a string or a mapping", n.Line)
	}
	*m = out
	return nil
}

// Limit applies to every console on one BMC.
type Limit struct {
	MaxSessions   int      `yaml:"max_sessions"`
	LoginInterval Duration `yaml:"login_interval"`
}

// Sinks configures output destinations.
type Sinks struct {
	File  FileSink  `yaml:"file"`
	Kafka KafkaSink `yaml:"kafka"`
}

// FileSink configures the file sink.
type FileSink struct {
	Enabled     bool   `yaml:"enabled"`
	Root        string `yaml:"root"`
	Path        string `yaml:"path"`
	Timestamps  string `yaml:"timestamps"`
	TimestampTZ string `yaml:"timestamp_tz"`
	Rotate      struct {
		MaxSize  Size     `yaml:"max_size"`
		Interval Duration `yaml:"interval"`
	} `yaml:"rotate"`
	Compress  string `yaml:"compress"`
	Retention struct {
		MaxFiles     int      `yaml:"max_files"`
		MaxAge       Duration `yaml:"max_age"`
		MaxTotalSize Size     `yaml:"max_total_size"`
	} `yaml:"retention"`
	OpenFiles int `yaml:"open_files"`
	// FlushMaxDelay is how long a compressed console's output may wait to
	// fill a frame. Unset means 30s. 0 writes every second.
	FlushMaxDelay *Duration `yaml:"flush_max_delay"`
}

// KafkaClient configures a Kafka connection.
type KafkaClient struct {
	Brokers  []string   `yaml:"brokers"`
	Topic    string     `yaml:"topic"`
	ClientID string     `yaml:"client_id"`
	TLS      *ClientTLS `yaml:"tls"`
	SASL     *SASL      `yaml:"sasl"`
}

// KafkaSink configures the Kafka producer.
type KafkaSink struct {
	Enabled          bool `yaml:"enabled"`
	KafkaClient      `yaml:",inline"`
	Compression      string   `yaml:"compression"`
	Linger           Duration `yaml:"linger"`
	MaxBufferedBytes Size     `yaml:"max_buffered_bytes"`
}

// History configures reads of past console output from Kafka in the
// frontend.
type History struct {
	Enabled bool `yaml:"enabled"`
	// Kafka is the connection. Unset brokers and topic default to
	// sinks.kafka's. TLS and SASL never default: give the frontend a
	// read-only principal.
	Kafka KafkaClient `yaml:"kafka"`
	// MaxScanBytes caps the Kafka bytes one grep reads. MaxTailBytes
	// caps the Kafka bytes one tail reads for output older than the
	// ring.
	MaxScanBytes Size `yaml:"max_scan_bytes"`
	MaxTailBytes Size `yaml:"max_tail_bytes"`
	// MaxReads caps history requests running at once, and
	// MaxReadsPerUser caps them per user.
	MaxReads        int `yaml:"max_reads"`
	MaxReadsPerUser int `yaml:"max_reads_per_user"`
}

// ClientTLS configures an outbound TLS connection.
type ClientTLS struct {
	CAFile             string     `yaml:"ca_file"`
	CertFile           string     `yaml:"cert_file"`
	KeyFile            secret.Ref `yaml:"key_file"`
	InsecureSkipVerify bool       `yaml:"insecure_skip_verify"`
}

// SASL configures Kafka authentication.
type SASL struct {
	Mechanism string     `yaml:"mechanism"`
	Username  string     `yaml:"username"`
	Password  secret.Ref `yaml:"password"`
	Token     secret.Ref `yaml:"token"`
	GSSAPI    struct {
		Realm       string `yaml:"realm"`
		Keytab      string `yaml:"keytab"`
		KRB5Conf    string `yaml:"krb5_conf"`
		ServiceName string `yaml:"service_name"`
	} `yaml:"gssapi"`
}

// Feed connects the collector to the frontend.
type Feed struct {
	// Socket is the Unix socket path. The collector listens on it and
	// the frontend connects to it.
	Socket string `yaml:"socket"`
	// Group is the socket's group. The collector user must be a member.
	// Empty keeps the group the socket gets at creation: the directory's
	// group if the directory is setgid, else the collector's primary group.
	Group string `yaml:"group"`
}

// Console configures the interactive SSH frontend.
type Console struct {
	Mode                  string       `yaml:"mode"`
	Listen                string       `yaml:"listen"`
	HostKey               string       `yaml:"host_key"`
	TrustedUserCAKeys     string       `yaml:"trusted_user_ca_keys"`
	AuthorizedKeysFile    string       `yaml:"authorized_keys_file"`
	AuthorizedKeysCommand string       `yaml:"authorized_keys_command"`
	Scrollback            Size         `yaml:"scrollback"`
	RWExclusive           bool         `yaml:"rw_exclusive"`
	MaxChannelsPerConn    int          `yaml:"max_channels_per_conn"`
	MaxChannelsPerUser    int          `yaml:"max_channels_per_user"`
	Policy                []PolicyRule `yaml:"policy"`
}

// PolicyRule grants access to nodes for users or groups.
type PolicyRule struct {
	Nodes  string   `yaml:"nodes"`
	Users  []string `yaml:"users"`
	Groups []string `yaml:"groups"`
	Access string   `yaml:"access"`
}

// Admin lists who may run admin commands.
type Admin struct {
	Users  []string `yaml:"users"`
	Groups []string `yaml:"groups"`
}

// Audit configures the frontend's audit records.
type Audit struct {
	// Level is off, basic, access, or all. Each level includes the ones
	// before it.
	Level string `yaml:"level"`
}

// Metrics configures the Prometheus and pprof listener.
type Metrics struct {
	Listen string     `yaml:"listen"`
	PProf  bool       `yaml:"pprof"`
	TLS    *ServerTLS `yaml:"tls"`
}

// ServerTLS configures an inbound TLS listener.
type ServerTLS struct {
	CertFile string     `yaml:"cert_file"`
	KeyFile  secret.Ref `yaml:"key_file"`
	ClientCA string     `yaml:"client_ca"`
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c, err := parse(b, filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return c, nil
}

var hostname = os.Hostname

// Parse decodes, defaults, validates, and resolves a config. Unknown keys
// are errors. A relative inventory path is relative to the working
// directory.
func Parse(b []byte) (*Config, error) { return parse(b, "") }

func parse(b []byte, dir string) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	path := c.Inventory
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	inv, err := inventory.Load(path, inventory.Options{})
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	if err := c.resolve(inv); err != nil {
		return nil, err
	}
	return c, nil
}

// Policy returns the console access policy.
func (c *Config) Policy() *authz.Policy { return c.policy }

// ShardMap returns the shard layout, or nil without a shard section.
func (c *Config) ShardMap() *shard.Map { return c.shard }

// InventorySize returns the number of nodes in the inventory.
func (c *Config) InventorySize() int { return c.invSize }

// Inv returns the loaded inventory.
func (c *Config) Inv() *inventory.Inventory { return c.inv }

func (c *Config) applyDefaults() {
	host, err := hostname()
	if err != nil {
		host = "localhost"
	}
	expandHost := func(s string) string { return strings.ReplaceAll(s, "${HOSTNAME}", host) }
	c.Instance = expandHost(c.Instance)
	if c.Instance == "" {
		c.Instance = host
	}

	f := &c.Sinks.File
	setDefault(&f.Root, "/var/log/conforward")
	setDefault(&f.Path, "{{ name }}/{{ year }}/{{ month }}/{{ name }}-{{ date }}.log")
	setDefault(&f.Timestamps, "rfc3339")
	setDefault(&f.TimestampTZ, "utc")
	setDefault(&f.Compress, "zstd")
	setDefault(&f.Rotate.MaxSize, 64<<20)
	setDefault(&f.OpenFiles, 4096)
	if f.FlushMaxDelay == nil {
		f.FlushMaxDelay = ptr(Duration(30e9))
	}

	k := &c.Sinks.Kafka
	setDefault(&k.Topic, "conforward.console")
	k.ClientID = expandHost(k.ClientID)
	setDefault(&k.ClientID, "conforward-"+host)
	setDefault(&k.Compression, "zstd")
	setDefault(&k.Linger, Duration(50e6))
	setDefault(&k.MaxBufferedBytes, 1<<30)
	if k.SASL != nil {
		setDefault(&k.SASL.GSSAPI.ServiceName, "kafka")
	}

	h := &c.History
	if len(h.Kafka.Brokers) == 0 {
		h.Kafka.Brokers = k.Brokers
	}
	setDefault(&h.Kafka.Topic, k.Topic)
	h.Kafka.ClientID = expandHost(h.Kafka.ClientID)
	setDefault(&h.Kafka.ClientID, "conforward-frontend-"+host)
	if h.Kafka.SASL != nil {
		setDefault(&h.Kafka.SASL.GSSAPI.ServiceName, "kafka")
	}
	setDefault(&h.MaxScanBytes, 256<<20)
	setDefault(&h.MaxTailBytes, 32<<20)
	setDefault(&h.MaxReads, 4)
	setDefault(&h.MaxReadsPerUser, 2)

	setDefault(&c.Feed.Socket, "/run/conforward/feed.sock")
	setDefault(&c.Audit.Level, "access")

	cs := &c.Console
	setDefault(&cs.Mode, "rw")
	setDefault(&cs.Listen, ":2222")
	setDefault(&cs.HostKey, "/var/lib/conforward-frontend/ssh_host_ed25519_key")
	setDefault(&cs.Scrollback, 64<<10)
	setDefault(&cs.MaxChannelsPerConn, 64)
	setDefault(&cs.MaxChannelsPerUser, 256)

	setDefault(&c.Metrics.Listen, "127.0.0.1:9180")
}

func setDefault[T comparable](p *T, v T) {
	var zero T
	if *p == zero {
		*p = v
	}
}
