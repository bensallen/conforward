package config

import (
	"reflect"

	"github.com/bensallen/conforward/pkg/secret"
)

// Settings are the per-node collector settings. They appear in defaults,
// bmc_groups, and bmc_overrides. Unset (nil) fields inherit from earlier
// layers; see merge.
type Settings struct {
	Enabled   *bool   `yaml:"enabled"`
	Protocol  *string `yaml:"protocol"`
	BMC       *string `yaml:"bmc"`
	HostRegex *string `yaml:"host_regex"`
	Reconnect struct {
		Min *Duration `yaml:"min"`
		Max *Duration `yaml:"max"`
	} `yaml:"reconnect"`
	SSH       SSHSettings       `yaml:"ssh"`
	IPMI      IPMISettings      `yaml:"ipmi"`
	Websocket WebsocketSettings `yaml:"websocket"`
}

// SSHSettings configures the SSH collector.
type SSHSettings struct {
	Port *int    `yaml:"port"`
	User *string `yaml:"user"`
	Auth struct {
		Password *secret.Ref `yaml:"password"`
		KeyFile  *string     `yaml:"key_file"`
		Agent    *bool       `yaml:"agent"`
	} `yaml:"auth"`
	KnownHosts *string `yaml:"known_hosts"`
	// HostKeyCheck is strict, tofu, or off.
	HostKeyCheck *string `yaml:"host_key_check"`
	// TOFUFile holds keys learned in tofu mode. conforward never writes
	// known_hosts.
	TOFUFile *string `yaml:"tofu_file"`
	Command  *string `yaml:"command"`
}

// IPMISettings configures the IPMI SOL collector.
type IPMISettings struct {
	Port        *int        `yaml:"port"`
	User        *string     `yaml:"user"`
	Password    *secret.Ref `yaml:"password"`
	CipherSuite *string     `yaml:"cipher_suite"`
	Steal       *bool       `yaml:"steal"`
}

// WebsocketSettings configures the OpenBMC websocket collector.
type WebsocketSettings struct {
	Port *int    `yaml:"port"`
	Path *string `yaml:"path"`
	Auth struct {
		User       *string     `yaml:"user"`
		Password   *secret.Ref `yaml:"password"`
		ClientCert *string     `yaml:"client_cert"`
		ClientKey  *secret.Ref `yaml:"client_key"`
	} `yaml:"auth"`
	TLS struct {
		CAFile             *string `yaml:"ca_file"`
		PinSHA256          *string `yaml:"pin_sha256"`
		InsecureSkipVerify *bool   `yaml:"insecure_skip_verify"`
	} `yaml:"tls"`
}

// merge copies every set field of src over dst. Nested structs merge field
// by field; pointers, slices, and maps replace whole, so a secret reference
// in a later layer replaces the earlier one rather than mixing sources.
func merge(dst, src *Settings) {
	mergeValue(reflect.ValueOf(dst).Elem(), reflect.ValueOf(src).Elem())
}

func mergeValue(dst, src reflect.Value) {
	for i := range dst.NumField() {
		d, s := dst.Field(i), src.Field(i)
		if s.Kind() == reflect.Struct {
			mergeValue(d, s)
		} else if !s.IsNil() {
			d.Set(s)
		}
	}
}

func ptr[T any](v T) *T { return &v }

// builtinDefaults are applied beneath the configured defaults.
func builtinDefaults() Settings {
	var s Settings
	s.Enabled = ptr(true)
	s.Protocol = ptr(string(ProtocolSSH))
	s.Reconnect.Min = ptr(Duration(1e9))
	s.Reconnect.Max = ptr(Duration(300e9))
	s.SSH.Port = ptr(2200)
	s.SSH.Auth.Agent = ptr(false)
	s.SSH.HostKeyCheck = ptr("strict")
	s.SSH.TOFUFile = ptr("/var/lib/conforward/known_hosts.tofu")
	s.IPMI.Port = ptr(623)
	s.IPMI.CipherSuite = ptr("17")
	s.IPMI.Steal = ptr(false)
	s.Websocket.Port = ptr(443)
	s.Websocket.Path = ptr("/console0")
	s.Websocket.TLS.InsecureSkipVerify = ptr(false)
	return s
}

func deref[T any](p *T) T {
	if p == nil {
		var z T
		return z
	}
	return *p
}

func derefRef(p *secret.Ref) secret.Ref { return deref(p) }
