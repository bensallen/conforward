package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/bensallen/node_inventory/secret"
)

func oneOf(field, v string, allowed ...string) error {
	if slices.Contains(allowed, v) {
		return nil
	}
	return fmt.Errorf("%s %q: want one of %s", field, v, strings.Join(allowed, ", "))
}

func (c *Config) checkSecret(field string, r secret.Ref) error {
	if r.IsPlain() && !c.AllowPlaintextSecrets {
		return fmt.Errorf("%s: inline secrets need allow_plaintext_secrets: true; use file, credential, env, or vault", field)
	}
	if r.Vault != "" && c.Vault == nil {
		return fmt.Errorf("%s: vault references require the vault configuration", field)
	}
	return nil
}

func checkPort(field string, p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%s %d: out of range", field, p)
	}
	return nil
}

// validate checks settings that do not depend on individual nodes.
func (c *Config) validate() error {
	var errs errList
	if c.Vault != nil {
		errs.add(c.Vault.Validate())
	}
	if c.Inventory == "" || c.Collect == "" {
		errs.addf("inventory and collect are required")
	}
	for key, l := range c.BMCLimits {
		if l.MaxSessions < 0 || l.LoginInterval < 0 {
			errs.addf("bmc_limits[%s]: values must not be negative", key)
		}
	}

	f := c.Sinks.File
	errs.add(oneOf("sinks.file.timestamps", f.Timestamps, "rfc3339", "none"))
	errs.add(oneOf("sinks.file.timestamp_tz", f.TimestampTZ, "utc", "local"))
	errs.add(oneOf("sinks.file.compress", f.Compress, "zstd", "gzip", "none"))
	if f.Rotate.Interval < 0 || f.Retention.MaxAge < 0 || f.Retention.MaxFiles < 0 || f.OpenFiles < 1 || *f.FlushMaxDelay < 0 {
		errs.addf("sinks.file: rotate, retention, open_files, and flush_max_delay values must not be negative")
	}

	k := c.Sinks.Kafka
	if k.Enabled {
		if len(k.Brokers) == 0 {
			errs.addf("sinks.kafka.brokers: required when kafka is enabled")
		}
		errs.add(oneOf("sinks.kafka.compression", k.Compression, "zstd", "lz4", "snappy", "gzip", "none"))
		errs.add(c.checkKafkaClient("sinks.kafka", k.KafkaClient))
	}

	h := c.History
	if h.Enabled {
		if len(h.Kafka.Brokers) == 0 {
			errs.addf("history.kafka.brokers: required when history is enabled")
		}
		errs.add(c.checkKafkaClient("history.kafka", h.Kafka))
		if h.MaxScanBytes < 1 || h.MaxTailBytes < 1 || h.MaxReads < 1 || h.MaxReadsPerUser < 1 {
			errs.addf("history: max_scan_bytes, max_tail_bytes, max_reads, and max_reads_per_user must be positive")
		}
	}

	if !filepath.IsAbs(c.Feed.Socket) || len(c.Feed.Socket) > maxSocketPath {
		errs.addf("feed.socket %q: want an absolute path of at most %d bytes", c.Feed.Socket, maxSocketPath)
	}

	cs := c.Console
	errs.add(oneOf("console.mode", cs.Mode, "off", "ro", "rw"))
	if cs.Mode != "off" && cs.TrustedUserCAKeys == "" && cs.AuthorizedKeysFile == "" && cs.AuthorizedKeysCommand == "" {
		errs.addf("console: set trusted_user_ca_keys, authorized_keys_file, or authorized_keys_command, or mode: off")
	}
	for i, p := range cs.Policy {
		field := fmt.Sprintf("console.policy[%d]", i)
		errs.add(oneOf(field+".access", p.Access, "ro", "rw"))
		if len(p.Users) == 0 && len(p.Groups) == 0 {
			errs.addf("%s: needs users or groups", field)
		}
	}

	errs.add(oneOf("audit.level", c.Audit.Level, "off", "basic", "access", "all"))

	if t := c.Metrics.TLS; t != nil {
		if t.CertFile == "" || t.KeyFile.IsZero() {
			errs.addf("metrics.tls: cert_file and key_file are required")
		}
		errs.add(c.checkSecret("metrics.tls.key_file", t.KeyFile))
	}
	return errs.err()
}

func (c *Config) checkClientTLS(field string, t *ClientTLS) error {
	if (t.CertFile == "") != t.KeyFile.IsZero() {
		return fmt.Errorf("%s: cert_file and key_file must be set together", field)
	}
	return c.checkSecret(field+".key_file", t.KeyFile)
}

func (c *Config) checkKafkaClient(field string, k KafkaClient) error {
	var errs errList
	if k.TLS != nil {
		errs.add(c.checkClientTLS(field+".tls", k.TLS))
	}
	if k.SASL != nil {
		errs.add(c.checkSASL(field+".sasl", k.SASL))
	}
	return errs.err()
}

func (c *Config) checkSASL(field string, s *SASL) error {
	switch s.Mechanism {
	case "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512":
		if s.Username == "" || s.Password.IsZero() {
			return fmt.Errorf("%s: %s needs username and password", field, s.Mechanism)
		}
		return c.checkSecret(field+".password", s.Password)
	case "OAUTHBEARER":
		if s.Token.IsZero() {
			return fmt.Errorf("%s: OAUTHBEARER needs token", field)
		}
		return c.checkSecret(field+".token", s.Token)
	case "GSSAPI":
		if s.Username == "" || s.GSSAPI.Realm == "" || s.GSSAPI.Keytab == "" {
			return fmt.Errorf("%s: GSSAPI needs username, gssapi.realm, and gssapi.keytab", field)
		}
		return nil
	}
	return oneOf(field+".mechanism", s.Mechanism, "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512", "OAUTHBEARER", "GSSAPI")
}

// validateNode checks a resolved node.
func (c *Config) validateNode(n *Node) error {
	var errs []error
	add := func(err error) { errs = append(errs, err) }
	switch {
	case n.SSH != nil:
		s := n.SSH
		add(checkPort("ssh.port", s.Port))
		if s.User == "" {
			add(errors.New("ssh.user is required"))
		}
		if s.Password.IsZero() && s.KeyFile == "" && !s.Agent {
			add(errors.New("ssh.auth: set password, key_file, or agent"))
		}
		add(c.checkSecret("ssh.auth.password", s.Password))
		add(oneOf("ssh.host_key_check", s.HostKeyCheck, "strict", "tofu", "off"))
		if s.HostKeyCheck == "strict" && s.KnownHosts == "" {
			add(errors.New("ssh.known_hosts is required with host_key_check: strict"))
		}
		if s.HostKeyCheck == "tofu" && s.TOFUFile == "" {
			add(errors.New("ssh.tofu_file is required with host_key_check: tofu"))
		}
	case n.IPMI != nil:
		s := n.IPMI
		add(checkPort("ipmi.port", s.Port))
		if s.Password.IsZero() {
			add(errors.New("ipmi.password is required"))
		}
		add(c.checkSecret("ipmi.password", s.Password))
	case n.Websocket != nil:
		s := n.Websocket
		add(checkPort("websocket.port", s.Port))
		if !strings.HasPrefix(s.Path, "/") {
			add(fmt.Errorf("websocket.path %q must start with /", s.Path))
		}
		mtls := s.ClientCert != "" || !s.ClientKey.IsZero()
		if mtls && (s.ClientCert == "" || s.ClientKey.IsZero()) {
			add(errors.New("websocket.auth: client_cert and client_key must be set together"))
		}
		basic := s.User != "" || !s.Password.IsZero()
		if basic && (s.User == "" || s.Password.IsZero()) {
			add(errors.New("websocket.auth: user and password must be set together"))
		}
		if !mtls && !basic {
			add(errors.New("websocket.auth: set client_cert/client_key or user/password"))
		}
		add(c.checkSecret("websocket.auth.password", s.Password))
		add(c.checkSecret("websocket.auth.client_key", s.ClientKey))
		if s.PinSHA256 != "" {
			if b, err := base64.StdEncoding.DecodeString(s.PinSHA256); err != nil || len(b) != 32 {
				add(errors.New("websocket.tls.pin_sha256: want base64 of a 32-byte SHA-256"))
			}
			if s.InsecureSkipVerify {
				add(errors.New("websocket.tls: pin_sha256 and insecure_skip_verify are exclusive"))
			}
		}
	}
	return errors.Join(errs...)
}

// maxSocketPath is the longest Unix socket path Linux accepts.
const maxSocketPath = 107

type changes []string

func (c *changes) check(name string, a, b any) {
	if !reflect.DeepEqual(a, b) {
		*c = append(*c, name)
	}
}

// RestartRequired lists collector settings that differ between old and
// new but only take effect on restart. A reload applies everything else.
func RestartRequired(old, new *Config) []string {
	var out changes
	out.check("instance", old.Instance, new.Instance)
	out.check("vault", old.Vault, new.Vault)
	out.check("shard", old.Shard, new.Shard)
	of, nf := old.Sinks.File, new.Sinks.File
	of.Path, nf.Path = "", ""
	out.check("sinks.file", of, nf)
	out.check("sinks.kafka", old.Sinks.Kafka, new.Sinks.Kafka)
	out.check("feed", old.Feed, new.Feed)
	// The feed runs unless console.mode is off.
	out.check("console.mode", old.Console.Mode == "off", new.Console.Mode == "off")
	out.check("metrics", old.Metrics, new.Metrics)
	return out
}

// FrontendRestartRequired lists frontend settings that differ between
// old and new but only take effect on restart. A reload applies the
// policy, the admin lists, the audit level, and changes between ro and
// rw.
func FrontendRestartRequired(old, new *Config) []string {
	var out changes
	out.check("instance", old.Instance, new.Instance)
	out.check("vault", old.Vault, new.Vault)
	out.check("shard", old.Shard, new.Shard)
	out.check("feed", old.Feed, new.Feed)
	out.check("history", old.History, new.History)
	oc, nc := old.Console, new.Console
	oc.Policy, nc.Policy = nil, nil
	if oc.Mode != "off" && nc.Mode != "off" {
		oc.Mode, nc.Mode = "", ""
	}
	out.check("console", oc, nc)
	return out
}
