package daemon

import (
	"errors"
	"net"
	"strconv"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/frontend"
)

// minExpandLimit is the smallest cap on names in one user expression.
// The cap is the inventory size when that is larger, so a user can name
// every node.
const minExpandLimit = 1 << 16

// backend is the Daemon's frontend.Backend.
type backend struct{ d *Daemon }

func (b backend) Expand(expr string) ([]string, error) {
	cfg := b.d.cfg.Load()
	p := nodeset.Parser{Groups: cfg.Inv().Group, Limit: max(cfg.InventorySize(), minExpandLimit)}
	set, err := p.Parse(expr)
	if err != nil {
		return nil, err
	}
	return set.Nodes(), nil
}

func (b backend) Names() []string {
	b.d.mu.RLock()
	defer b.d.mu.RUnlock()
	return b.d.names
}

func (b backend) Locate(node string) frontend.Location {
	b.d.mu.RLock()
	c, ok := b.d.consoles[node]
	b.d.mu.RUnlock()
	if ok {
		return frontend.Location{Console: c}
	}
	return frontend.Location{Owner: b.d.cfg.Load().Owner(node)}
}

// errNoTOFU is returned by Rekey for a console without learned host keys.
var errNoTOFU = errors.New("rekey needs an ssh console with host_key_check: tofu")

func (b backend) Rekey(node string) error {
	b.d.mu.RLock()
	defer b.d.mu.RUnlock()
	c, ok := b.d.consoles[node]
	if !ok {
		return errors.New("not collected")
	}
	n := c.node
	if n.SSH == nil || n.SSH.HostKeyCheck != string(sshcon.TOFU) {
		return errNoTOFU
	}
	hk := b.d.hostKeys[n.SSH.TOFUFile]
	if hk == nil {
		return errNoTOFU
	}
	if _, err := hk.Forget(net.JoinHostPort(n.BMC, strconv.Itoa(n.SSH.Port))); err != nil {
		return err
	}
	c.Reconnect()
	return nil
}

func (b backend) Info() frontend.Info {
	cfg := b.d.cfg.Load()
	info := frontend.Info{Instance: b.d.instance, Version: b.d.version}
	if m := cfg.ShardMap(); m != nil {
		info.Fingerprint = m.Fingerprint()
	}
	return info
}

var (
	_ frontend.Backend = backend{}
	_ frontend.Console = (*console)(nil)
)
