package config

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"sync"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/shard"
	"github.com/bensallen/node_inventory/inventory"
	"github.com/bensallen/node_inventory/inventory/keys"
	"github.com/bensallen/node_inventory/secret"
	"github.com/bensallen/nodeset"
)

// Section is the inventory key holding a node's conforward settings.
const Section = "conforward"

// maxErrors caps per-node errors so a bad template over 100k nodes stays
// readable.
const maxErrors = 20

type errList struct {
	errs    []error
	dropped int
}

func (l *errList) add(err error) {
	if err == nil {
		return
	}
	if len(l.errs) < maxErrors {
		l.errs = append(l.errs, err)
		return
	}
	l.dropped++
}

func (l *errList) addf(format string, a ...any) { l.add(fmt.Errorf(format, a...)) }

func (l *errList) err() error {
	if l.dropped > 0 {
		l.errs = append(l.errs, fmt.Errorf("... and %d more errors", l.dropped))
	}
	return errors.Join(l.errs...)
}

// resolve builds c.nodes, c.limits and the file path template from inv.
func (c *Config) resolve(inv *inventory.Inventory) error {
	c.inv, c.invSize = inv, len(inv.Nodes())
	var errs errList
	names, err := inv.Expand(c.Collect)
	if err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	if c.filePath, err = inv.Compile("sinks.file.path", c.Sinks.File.Path); err != nil {
		errs.addf("sinks.file.path: %w", err)
	}
	if c.policy, err = c.buildPolicy(inv); err != nil {
		errs.add(err)
	}
	if c.shard, err = c.buildShard(inv); err != nil {
		return err
	}

	base := builtinDefaults()
	merge(&base, &c.Defaults)
	type result struct {
		n     Node
		ok    bool
		owner string
		err   error
	}
	results := make([]result, len(names))
	workers := min(runtime.GOMAXPROCS(0), len(names))
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := w; i < len(names); i += workers {
				r := &results[i]
				r.n, r.ok, r.owner, r.err = c.resolveNode(inv, names[i], &base)
			}
		})
	}
	wg.Wait()
	nodes := make([]Node, 0, len(names))
	owners := map[string]string{}
	for i, r := range results {
		switch {
		case r.err != nil:
			errs.add(fmt.Errorf("node %s: %w", names[i], r.err))
		case r.ok:
			nodes = append(nodes, r.n)
		case r.owner != "":
			owners[names[i]] = r.owner
		}
	}

	c.limits = limitTable{byBMC: map[string]Limit{}}
	for key, l := range c.BMCLimits {
		if key == "default" {
			c.limits.def = l
			continue
		}
		bmcs, err := inv.Expand(key)
		if err != nil {
			errs.addf("bmc_limits: %w", err)
			continue
		}
		for _, b := range bmcs {
			c.limits.byBMC[b] = l
		}
	}
	if err := errs.err(); err != nil {
		return err
	}
	c.nodes, c.owners = nodes, owners
	return nil
}

// resolveNode builds a node from its inventory keys over base. It returns
// false for a disabled node, and false with the owner for a node another
// shard member collects.
func (c *Config) resolveNode(inv *inventory.Inventory, name string, base *Settings) (Node, bool, string, error) {
	in, err := inv.Node(name)
	if err != nil {
		return Node{}, false, "", errors.New("in collect but not in the inventory")
	}
	var bmc keys.BMC
	if err := in.DecodeKeys(&bmc); err != nil {
		return Node{}, false, "", err
	}
	if c.shard != nil && bmc.Host != "" && !c.shard.Mine(name, bmc.Host) {
		owner, _ := c.shard.Owner(name, bmc.Host)
		return Node{}, false, owner, nil
	}
	s := *base
	if in.Has(Section) {
		var own Settings
		if err := in.Decode(Section, &own); err != nil {
			return Node{}, false, "", err
		}
		merge(&s, &own)
	}
	if !deref(s.Enabled) {
		return Node{}, false, "", nil
	}

	n := Node{
		Name:         name,
		BMC:          bmc.Host,
		Protocol:     Protocol(deref(s.Protocol)),
		ReconnectMin: deref(s.Reconnect.Min).D(),
		ReconnectMax: deref(s.Reconnect.Max).D(),
	}
	if n.BMC == "" {
		return Node{}, false, "", errors.New("bmc is not set")
	}
	if n.ReconnectMin <= 0 || n.ReconnectMax < n.ReconnectMin {
		return Node{}, false, "", fmt.Errorf("reconnect: need 0 < min <= max, got min %v max %v", n.ReconnectMin, n.ReconnectMax)
	}

	user := func(p *string) string {
		if p != nil {
			return *p
		}
		return bmc.User
	}
	password := func(p *secret.Ref) secret.Ref {
		if p != nil {
			return *p
		}
		return bmc.Password
	}
	switch n.Protocol {
	case ProtocolSSH:
		x := s.SSH
		n.SSH = &SSH{
			Port:         deref(x.Port),
			User:         user(x.User),
			Password:     password(x.Auth.Password),
			KeyFile:      deref(x.Auth.KeyFile),
			Agent:        deref(x.Auth.Agent),
			KnownHosts:   deref(x.KnownHosts),
			HostKeyCheck: deref(x.HostKeyCheck),
			TOFUFile:     deref(x.TOFUFile),
			Command:      deref(x.Command),
		}
	case ProtocolIPMI:
		x := s.IPMI
		n.IPMI = &IPMI{
			Port:     deref(x.Port),
			User:     user(x.User),
			Password: password(x.Password),
			Steal:    deref(x.Steal),
		}
		if n.IPMI.CipherSuite, err = parseCipherSuite(string(deref(x.CipherSuite))); err != nil {
			return Node{}, false, "", err
		}
	case ProtocolWebsocket:
		x := s.Websocket
		n.Websocket = &Websocket{
			Port:               deref(x.Port),
			Path:               deref(x.Path),
			ClientCert:         deref(x.Auth.ClientCert),
			ClientKey:          deref(x.Auth.ClientKey),
			CAFile:             deref(x.TLS.CAFile),
			PinSHA256:          deref(x.TLS.PinSHA256),
			InsecureSkipVerify: deref(x.TLS.InsecureSkipVerify),
		}
		// Basic auth falls back to the BMC credentials only when no client
		// certificate is set.
		if n.Websocket.ClientCert == "" && n.Websocket.ClientKey.IsZero() {
			n.Websocket.User, n.Websocket.Password = user(x.Auth.User), password(x.Auth.Password)
		} else {
			n.Websocket.User, n.Websocket.Password = deref(x.Auth.User), deref(x.Auth.Password)
		}
	default:
		return Node{}, false, "", fmt.Errorf("unknown protocol %q (want ssh, ipmi, or websocket)", n.Protocol)
	}
	if err := c.validateNode(&n); err != nil {
		return Node{}, false, "", err
	}
	return n, true, "", nil
}

// FilePath returns the file sink path function for a node: sinks.file.path
// rendered in the node's inventory context plus the date variables.
func (c *Config) FilePath(name string) func(vars map[string]any) (string, error) {
	return func(vars map[string]any) (string, error) {
		n, err := c.inv.Node(name)
		if err != nil {
			return "", err
		}
		v, err := n.Eval(c.filePath, vars)
		if err != nil {
			return "", err
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("sinks.file.path: rendered %T, want a string", v)
		}
		return s, nil
	}
}

var cipherSuites = map[int]bool{0: true, 1: true, 2: true, 3: true, 15: true, 16: true, 17: true}

func parseCipherSuite(s string) (int, error) {
	if s == "auto" {
		return -1, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || !cipherSuites[n] {
		return 0, fmt.Errorf("ipmi.cipher_suite %q: want auto or one of 0-3, 15-17", s)
	}
	return n, nil
}

// buildPolicy expands the console policy's nodesets.
func (c *Config) buildPolicy(inv *inventory.Inventory) (*authz.Policy, error) {
	var errs errList
	rules := make([]authz.Rule, len(c.Console.Policy))
	for i, p := range c.Console.Policy {
		r := authz.Rule{Users: p.Users, Groups: p.Groups}
		r.Access, _ = authz.ParseAccess(p.Access) // checked by validate
		if p.Nodes != "*" {
			names, err := inv.Expand(p.Nodes)
			if err != nil {
				errs.addf("console.policy[%d]: %w", i, err)
				continue
			}
			r.Nodes = nodeset.New(names...)
		}
		rules[i] = r
	}
	mode, _ := authz.ParseAccess(c.Console.Mode)
	return authz.New(mode, rules, authz.Admin{Users: c.Admin.Users, Groups: c.Admin.Groups}), errs.err()
}

// buildShard builds the shard map, expanding member nodesets.
func (c *Config) buildShard(inv *inventory.Inventory) (*shard.Map, error) {
	if c.Shard == nil {
		return nil, nil
	}
	members := make([]shard.Member, len(c.Shard.Members))
	for i, x := range c.Shard.Members {
		members[i] = shard.Member{Name: x.Name, Weight: x.Weight}
		if x.Nodes != "" {
			names, err := inv.Expand(x.Nodes)
			if err != nil {
				return nil, fmt.Errorf("shard.members[%d]: %w", i, err)
			}
			members[i].Nodes = nodeset.New(names...)
		}
	}
	self := c.Shard.Self
	if self == "" {
		host, err := hostname()
		if err != nil {
			return nil, fmt.Errorf("shard: %w; set shard.self", err)
		}
		if self, err = shard.MatchHost(members, host); err != nil {
			return nil, err
		}
	}
	return shard.New(members, self)
}
