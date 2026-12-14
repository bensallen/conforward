package config

import (
	"reflect"

	"github.com/bensallen/node_inventory/secret"
)

// Settings are the per-node collector settings. They appear in defaults
// and in each node's conforward section of the inventory. Unset (nil)
// fields inherit from earlier layers; see merge.
type Settings struct {
	Enabled   *bool   `yaml:"enabled" inv:"enabled"`
	Protocol  *string `yaml:"protocol" inv:"protocol"`
	Reconnect struct {
		Min *Duration `yaml:"min" inv:"min"`
		Max *Duration `yaml:"max" inv:"max"`
	} `yaml:"reconnect" inv:"reconnect"`
	SSH       SSHSettings       `yaml:"ssh" inv:"ssh"`
	IPMI      IPMISettings      `yaml:"ipmi" inv:"ipmi"`
	Websocket WebsocketSettings `yaml:"websocket" inv:"websocket"`
}

// SSHSettings configures the SSH collector.
type SSHSettings struct {
	Port *int    `yaml:"port" inv:"port"`
	User *string `yaml:"user" inv:"user"`
	Auth struct {
		Password *secret.Ref `yaml:"password" inv:"password"`
		KeyFile  *string     `yaml:"key_file" inv:"key_file"`
		Agent    *bool       `yaml:"agent" inv:"agent"`
	} `yaml:"auth" inv:"auth"`
	KnownHosts *string `yaml:"known_hosts" inv:"known_hosts"`
	// HostKeyCheck is strict, tofu, or off.
	HostKeyCheck *string `yaml:"host_key_check" inv:"host_key_check"`
	// TOFUFile holds keys learned in tofu mode. conforward never writes
	// known_hosts.
	TOFUFile *string `yaml:"tofu_file" inv:"tofu_file"`
	Command  *string `yaml:"command" inv:"command"`
}

// IPMISettings configures the IPMI SOL collector.
type IPMISettings struct {
	Port        *int         `yaml:"port" inv:"port"`
	User        *string      `yaml:"user" inv:"user"`
	Password    *secret.Ref  `yaml:"password" inv:"password"`
	CipherSuite *CipherSuite `yaml:"cipher_suite" inv:"cipher_suite"`
	Steal       *bool        `yaml:"steal" inv:"steal"`
}

// WebsocketSettings configures the OpenBMC websocket collector.
type WebsocketSettings struct {
	Port *int    `yaml:"port" inv:"port"`
	Path *string `yaml:"path" inv:"path"`
	Auth struct {
		User       *string     `yaml:"user" inv:"user"`
		Password   *secret.Ref `yaml:"password" inv:"password"`
		ClientCert *string     `yaml:"client_cert" inv:"client_cert"`
		ClientKey  *secret.Ref `yaml:"client_key" inv:"client_key"`
	} `yaml:"auth" inv:"auth"`
	TLS struct {
		CAFile             *string `yaml:"ca_file" inv:"ca_file"`
		PinSHA256          *string `yaml:"pin_sha256" inv:"pin_sha256"`
		InsecureSkipVerify *bool   `yaml:"insecure_skip_verify" inv:"insecure_skip_verify"`
	} `yaml:"tls" inv:"tls"`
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
	s.IPMI.CipherSuite = ptr(CipherSuite("17"))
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
