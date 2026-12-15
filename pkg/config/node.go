package config

import (
	"time"

	"github.com/bensallen/node_inventory/secret"
)

// Protocol is a collector protocol.
type Protocol string

// Supported protocols.
const (
	ProtocolSSH       Protocol = "ssh"
	ProtocolIPMI      Protocol = "ipmi"
	ProtocolWebsocket Protocol = "websocket"
)

// Node is the fully resolved configuration for one console.
type Node struct {
	Name     string
	BMC      string
	Protocol Protocol
	// ReconnectMin and ReconnectMax bound the reconnect backoff.
	ReconnectMin time.Duration
	ReconnectMax time.Duration
	// Exactly one of SSH, IPMI, Websocket is set, matching Protocol.
	SSH       *SSH
	IPMI      *IPMI
	Websocket *Websocket
}

// SSH is a resolved SSH console endpoint.
type SSH struct {
	Port         int
	User         string
	Password     secret.Ref
	KeyFile      string
	Agent        bool
	KnownHosts   string
	HostKeyCheck string
	TOFUFile     string
	Command      string
}

// IPMI is a resolved IPMI SOL endpoint.
type IPMI struct {
	Port     int
	User     string
	Password secret.Ref
	// CipherSuite is a suite ID, or -1 for automatic negotiation.
	CipherSuite int
	Steal       bool
}

// Websocket is a resolved OpenBMC websocket console endpoint.
type Websocket struct {
	Port               int
	Path               string
	User               string
	Password           secret.Ref
	ClientCert         string
	ClientKey          secret.Ref
	CAFile             string
	PinSHA256          string
	InsecureSkipVerify bool
}

// Nodes returns the enabled nodes in collect, in nodeset order.
func (c *Config) Nodes() []Node { return c.nodes }

// Owner returns the shard member that collects a node in collect that
// this instance does not collect. It returns "" for a node no member
// collects, a disabled node, or a node outside collect.
func (c *Config) Owner(node string) string { return c.owners[node] }

// Limit returns the limit for a BMC endpoint: its own entry in bmc_limits,
// else the "default" entry, else no limit.
func (c *Config) Limit(bmc string) Limit {
	return c.limits.get(bmc)
}

type limitTable struct {
	byBMC map[string]Limit
	def   Limit
}

func (t limitTable) get(bmc string) Limit {
	if l, ok := t.byBMC[bmc]; ok {
		return l
	}
	return t.def
}
