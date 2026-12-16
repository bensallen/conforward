package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"time"
)

// listenFeed listens on the Unix socket path with mode 0660 and the
// given group. It removes a stale socket file, but fails if a process
// accepts connections on it. The socket directory must keep other users
// out until the mode is set.
func listenFeed(path, group string) (net.Listener, error) {
	gid := -1
	if group != "" {
		g, err := lookupGroup(group)
		if err != nil {
			return nil, fmt.Errorf("feed.group: %w", err)
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return nil, fmt.Errorf("feed.group %q: gid %q: %w", group, g.Gid, err)
		}
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, fmt.Errorf("feed.socket %s: another process listens on it", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("feed.socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("feed.socket: %w", err)
	}
	err = os.Chmod(path, 0o660)
	if err == nil {
		err = os.Chown(path, -1, gid)
	}
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("feed.socket: %w", err)
	}
	return ln, nil
}

// lookupGroup is a variable for tests.
var lookupGroup = user.LookupGroup
