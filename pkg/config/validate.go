package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/bensallen/conforward/pkg/bmcmap"
	"github.com/bensallen/conforward/pkg/secret"
)

func oneOf(field, v string, allowed ...string) error {
	if slices.Contains(allowed, v) {
		return nil
	}
	return fmt.Errorf("%s %q: want one of %s", field, v, strings.Join(allowed, ", "))
}

func (c *Config) checkSecret(field string, r secret.Ref) error {
	if r.IsPlain() && !c.AllowPlaintextSecrets {
		return fmt.Errorf("%s: inline secrets need allow_plaintext_secrets: true; use file, credential, or env", field)
	}
	return nil
}

func checkPort(field string, p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%s %d: out of range", field, p)
	}
	return nil
}

// validate checks settings that don't depend on individual nodes.
func (c *Config) validate() error {
	var errs errList
	if s := c.Shard; s != nil {
		if s.Count < 1 || s.Index < 0 || s.Index >= s.Count {
			errs.addf("shard: need 0 <= index < count, got index %d count %d", s.Index, s.Count)
		}
		if len(s.Members) > 0 && len(s.Members) != s.Count {
			errs.addf("shard: members lists %d instances, count is %d", len(s.Members), s.Count)
		}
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
	if _, err := bmcmap.Compile(f.Path); err != nil {
		errs.addf("sinks.file.path: %w", err)
	}
	if f.Rotate.Interval < 0 || f.Retention.MaxAge < 0 || f.Retention.MaxFiles < 0 || f.OpenFiles < 1 || *f.FlushMaxDelay < 0 {
		errs.addf("sinks.file: rotate, retention, open_files, and flush_max_delay values must not be negative")
	}

	k := c.Sinks.Kafka
	if k.Enabled {
		if len(k.Brokers) == 0 {
			errs.addf("sinks.kafka.brokers: required when kafka is enabled")
		}
		errs.add(oneOf("sinks.kafka.compression", k.Compression, "zstd", "lz4", "snappy", "gzip", "none"))
		if k.TLS != nil {
			errs.add(c.checkClientTLS("sinks.kafka.tls", k.TLS))
		}
		if k.SASL != nil {
			errs.add(c.checkSASL(k.SASL))
		}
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
		if p.Nodes != "*" {
			if _, err := expand(p.Nodes); err != nil {
				errs.addf("%s: %w", field, err)
			}
		}
	}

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

func (c *Config) checkSASL(s *SASL) error {
	const field = "sinks.kafka.sasl"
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

// RestartRequired lists settings that differ between old and new but only
// take effect on restart. A reload applies everything else.
func RestartRequired(old, new *Config) []string {
	var out []string
	check := func(name string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			out = append(out, name)
		}
	}
	check("instance", old.Instance, new.Instance)
	check("shard", old.Shard, new.Shard)
	check("console.listen", old.Console.Listen, new.Console.Listen)
	check("console.host_key", old.Console.HostKey, new.Console.HostKey)
	check("sinks.kafka", old.Sinks.Kafka, new.Sinks.Kafka)
	check("sinks.file.enabled", old.Sinks.File.Enabled, new.Sinks.File.Enabled)
	check("metrics", old.Metrics, new.Metrics)
	return out
}
