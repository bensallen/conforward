package daemon

import (
	"errors"
	"net"
	"strconv"

	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/feed"
)

// backend is the Daemon's feed.Backend.
type backend struct{ d *Daemon }

func (b backend) Names() []string {
	b.d.mu.RLock()
	defer b.d.mu.RUnlock()
	return b.d.names
}

func (b backend) Console(node string) feed.Console {
	b.d.mu.RLock()
	defer b.d.mu.RUnlock()
	if c, ok := b.d.consoles[node]; ok {
		return c
	}
	return nil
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

var (
	_ feed.Backend = backend{}
	_ feed.Console = (*console)(nil)
)
