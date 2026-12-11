package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/bmcmap"
	"github.com/bensallen/conforward/pkg/secret"
)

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

// expand returns the node names in a nodeset expression.
func expand(set string) ([]string, error) {
	var out []string
	for _, pat := range nodeset.SplitOnComma(set) {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if err := nodeset.Expand(pat, func(s string) error {
			out = append(out, s)
			return nil
		}); err != nil {
			return nil, fmt.Errorf("nodeset %q: %w", set, err)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nodeset %q is empty", set)
	}
	return out, nil
}

// resolver caches compiled templates and regexes across nodes.
type resolver struct {
	tmpls   map[string]*bmcmap.Template
	regexes map[string]*regexp.Regexp
}

func (r *resolver) tmpl(src string) (*bmcmap.Template, error) {
	if t, ok := r.tmpls[src]; ok {
		return t, nil
	}
	t, err := bmcmap.Compile(src)
	if err != nil {
		return nil, err
	}
	r.tmpls[src] = t
	return t, nil
}

func (r *resolver) regex(src string) (*regexp.Regexp, error) {
	if re, ok := r.regexes[src]; ok {
		return re, nil
	}
	re, err := bmcmap.CompileRegex(src)
	if err != nil {
		return nil, err
	}
	r.regexes[src] = re
	return re, nil
}

// exec expands a templated setting for d.
func (r *resolver) exec(p *string, d bmcmap.Data) (string, error) {
	if p == nil || *p == "" {
		return "", nil
	}
	t, err := r.tmpl(*p)
	if err != nil {
		return "", err
	}
	return t.Execute(d)
}

// execRef expands the file path of a secret reference.
func (r *resolver) execRef(p *secret.Ref, d bmcmap.Data) (secret.Ref, error) {
	ref := derefRef(p)
	if ref.File == "" {
		return ref, nil
	}
	f, err := r.exec(&ref.File, d)
	ref.File = f
	return ref, err
}

// resolve builds c.nodes and c.limits from the groups and overrides.
func (c *Config) resolve() error {
	var errs errList
	type entry struct {
		name   string
		groups []int
	}
	index := map[string]int{}
	var entries []entry
	for gi, g := range c.BMCGroups {
		names, err := expand(g.Nodes)
		if err != nil {
			errs.addf("bmc_groups[%d]: %w", gi, err)
			continue
		}
		for _, n := range names {
			i, ok := index[n]
			if !ok {
				i = len(entries)
				index[n] = i
				entries = append(entries, entry{name: n})
			}
			if gs := entries[i].groups; len(gs) == 0 || gs[len(gs)-1] != gi {
				entries[i].groups = append(entries[i].groups, gi)
			}
		}
	}

	override := map[string]string{}
	for key := range c.BMCOverrides {
		names, err := expand(key)
		if err != nil {
			errs.addf("bmc_overrides: %w", err)
			continue
		}
		for _, n := range names {
			if _, ok := index[n]; !ok {
				errs.addf("bmc_overrides[%s]: node %s is not in any bmc_groups entry", key, n)
				continue
			}
			if prev, ok := override[n]; ok {
				errs.addf("bmc_overrides: node %s is in both %q and %q", n, prev, key)
				continue
			}
			override[n] = key
		}
	}
	if err := errs.err(); err != nil {
		return err
	}

	base := builtinDefaults()
	merge(&base, &c.Defaults)
	merged := map[string]*Settings{}
	r := &resolver{tmpls: map[string]*bmcmap.Template{}, regexes: map[string]*regexp.Regexp{}}
	var sig strings.Builder
	nodes := make([]Node, 0, len(entries))
	for _, e := range entries {
		sig.Reset()
		for _, g := range e.groups {
			sig.WriteString(strconv.Itoa(g))
			sig.WriteByte(',')
		}
		ok := override[e.name]
		sig.WriteString(ok)
		s, found := merged[sig.String()]
		if !found {
			m := base
			for _, g := range e.groups {
				merge(&m, &c.BMCGroups[g].Settings)
			}
			if ok != "" {
				o := c.BMCOverrides[ok]
				merge(&m, &o)
			}
			s = &m
			merged[sig.String()] = s
		}
		if !deref(s.Enabled) {
			continue
		}
		n, err := c.resolveNode(r, e.name, s)
		if err != nil {
			errs.add(fmt.Errorf("node %s: %w", e.name, err))
			continue
		}
		nodes = append(nodes, n)
	}
	if err := errs.err(); err != nil {
		return err
	}
	c.nodes = nodes

	c.limits = limitTable{byBMC: map[string]Limit{}}
	for key, l := range c.BMCLimits {
		if key == "default" {
			c.limits.def = l
			continue
		}
		names, err := expand(key)
		if err != nil {
			return fmt.Errorf("bmc_limits: %w", err)
		}
		for _, n := range names {
			c.limits.byBMC[n] = l
		}
	}
	return nil
}

func (c *Config) resolveNode(r *resolver, name string, s *Settings) (Node, error) {
	re, err := r.regex(deref(s.HostRegex))
	if err != nil {
		return Node{}, err
	}
	d, err := bmcmap.NewData(name, re)
	if err != nil {
		return Node{}, err
	}
	n := Node{
		Name:         name,
		Protocol:     Protocol(deref(s.Protocol)),
		ReconnectMin: deref(s.Reconnect.Min).D(),
		ReconnectMax: deref(s.Reconnect.Max).D(),
	}
	if n.BMC, err = r.exec(s.BMC, d); err != nil {
		return Node{}, err
	}
	if n.BMC == "" {
		return Node{}, errors.New("bmc is not set")
	}
	if n.ReconnectMin <= 0 || n.ReconnectMax < n.ReconnectMin {
		return Node{}, fmt.Errorf("reconnect: need 0 < min <= max, got min %v max %v", n.ReconnectMin, n.ReconnectMax)
	}

	var errs []error
	str := func(p *string) string {
		v, err := r.exec(p, d)
		errs = append(errs, err)
		return v
	}
	ref := func(p *secret.Ref) secret.Ref {
		v, err := r.execRef(p, d)
		errs = append(errs, err)
		return v
	}
	switch n.Protocol {
	case ProtocolSSH:
		x := s.SSH
		n.SSH = &SSH{
			Port:         deref(x.Port),
			User:         str(x.User),
			Password:     ref(x.Auth.Password),
			KeyFile:      str(x.Auth.KeyFile),
			Agent:        deref(x.Auth.Agent),
			KnownHosts:   str(x.KnownHosts),
			HostKeyCheck: deref(x.HostKeyCheck),
			TOFUFile:     str(x.TOFUFile),
			Command:      str(x.Command),
		}
	case ProtocolIPMI:
		x := s.IPMI
		n.IPMI = &IPMI{
			Port:     deref(x.Port),
			User:     str(x.User),
			Password: ref(x.Password),
			Steal:    deref(x.Steal),
		}
		n.IPMI.CipherSuite, err = parseCipherSuite(deref(x.CipherSuite))
		errs = append(errs, err)
	case ProtocolWebsocket:
		x := s.Websocket
		n.Websocket = &Websocket{
			Port:               deref(x.Port),
			Path:               str(x.Path),
			User:               str(x.Auth.User),
			Password:           ref(x.Auth.Password),
			ClientCert:         str(x.Auth.ClientCert),
			ClientKey:          ref(x.Auth.ClientKey),
			CAFile:             str(x.TLS.CAFile),
			PinSHA256:          deref(x.TLS.PinSHA256),
			InsecureSkipVerify: deref(x.TLS.InsecureSkipVerify),
		}
	default:
		return Node{}, fmt.Errorf("unknown protocol %q (want ssh, ipmi, or websocket)", n.Protocol)
	}
	if err := errors.Join(errs...); err != nil {
		return Node{}, err
	}
	if err := c.validateNode(&n); err != nil {
		return Node{}, err
	}
	return n, nil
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
