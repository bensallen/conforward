// Package fleet runs many mock BMCs at once for integration and scale tests.
//
// Each node gets its own loopback IP (127.x.y.z), so every BMC can listen on
// its well-known port and connection tracking looks like a real fleet.
package fleet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/bensallen/nodeset"
	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/ipmibmc"
	"github.com/bensallen/conforward/pkg/mock/pki"
	"github.com/bensallen/conforward/pkg/mock/sshbmc"
	"github.com/bensallen/conforward/pkg/mock/wsbmc"
)

// Protocol selects which console endpoints a node exposes.
type Protocol string

const (
	SSH       Protocol = "ssh"
	IPMI      Protocol = "ipmi"
	Websocket Protocol = "websocket"
)

// Config configures a Fleet.
type Config struct {
	// Nodes is a nodeset expression such as "node[0001-1000]".
	Nodes string
	// Protocols to expose per node. Defaults to all.
	Protocols []Protocol
	// BaseIP is the first loopback address assigned. Defaults to 127.1.0.1.
	BaseIP netip.Addr
	// SSHPort, IPMIPort, and WSPort are listened on per node IP. Zero picks
	// a random port, which is required when BaseIP is shared.
	SSHPort  int
	IPMIPort int
	WSPort   int
	// User and Password are accepted by every endpoint. Defaults to
	// ADMIN/ADMIN.
	User     string
	Password string
	// AuthorizedKeys are accepted for User on the SSH endpoint.
	AuthorizedKeys []ssh.PublicKey
	// HostKey is shared across SSH endpoints. Generated when nil.
	HostKey ssh.Signer
	// CipherSuites for the IPMI endpoint.
	CipherSuites []uint8
	// TLSCertificate is shared across websocket endpoints. A self-signed
	// certificate is generated when empty.
	TLSCertificate tls.Certificate
	// ClientCAs enables mTLS on websocket endpoints. Client certificates
	// map to User by common name.
	ClientCAs *x509.CertPool
	// TLSStrict requires a client certificate on websocket endpoints.
	TLSStrict bool
	// Echo enables input echo on node consoles.
	Echo bool
	// Generator, when non-nil, is a template started per node with Host set
	// to the node name.
	Generator *console.Generator
}

var selfSigned = pki.SelfSigned

// Node is one simulated managed host and its BMC.
type Node struct {
	Name     string
	IP       netip.Addr
	Console  *console.Console
	SSH      *sshbmc.Server
	SSHAddr  string
	IPMI     *ipmibmc.Server
	IPMIAddr string
	WS       *wsbmc.Server
	WSAddr   string
}

// Fleet is a running set of mock nodes.
type Fleet struct {
	Nodes   []*Node
	HostKey ssh.PublicKey
	// TLSCertificate is the websocket endpoints' server certificate.
	TLSCertificate *x509.Certificate

	byName map[string]*Node
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Start brings up every node described by cfg.
func Start(cfg Config) (_ *Fleet, err error) {
	if cfg.Nodes == "" {
		return nil, errors.New("fleet: Nodes is required")
	}
	var names []string
	for _, pat := range nodeset.SplitOnComma(cfg.Nodes) {
		if err := nodeset.Expand(pat, func(s string) error {
			names = append(names, s)
			return nil
		}); err != nil {
			return nil, fmt.Errorf("fleet: %w", err)
		}
	}
	if len(cfg.Protocols) == 0 {
		cfg.Protocols = []Protocol{SSH, IPMI, Websocket}
	}
	if !cfg.BaseIP.IsValid() {
		cfg.BaseIP = netip.MustParseAddr("127.1.0.1")
	}
	if cfg.User == "" {
		cfg.User, cfg.Password = "ADMIN", "ADMIN"
	}
	if cfg.HostKey == nil {
		if cfg.HostKey, err = sshbmc.NewHostKey(); err != nil {
			return nil, fmt.Errorf("fleet: %w", err)
		}
	}
	var wantSSH, wantIPMI, wantWS bool
	for _, p := range cfg.Protocols {
		switch p {
		case SSH:
			wantSSH = true
		case IPMI:
			wantIPMI = true
		case Websocket:
			wantWS = true
		default:
			return nil, fmt.Errorf("fleet: unknown protocol %q", p)
		}
	}

	if wantWS && len(cfg.TLSCertificate.Certificate) == 0 {
		if cfg.TLSCertificate, err = selfSigned("mockbmc"); err != nil {
			return nil, fmt.Errorf("fleet: %w", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	f := &Fleet{HostKey: cfg.HostKey.PublicKey(), TLSCertificate: cfg.TLSCertificate.Leaf, byName: make(map[string]*Node, len(names)), cancel: cancel}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()

	ip := cfg.BaseIP
	for _, name := range names {
		if !ip.IsLoopback() {
			return nil, fmt.Errorf("fleet: ran out of loopback addresses at node %s", name)
		}
		n := &Node{Name: name, IP: ip, Console: console.New(console.WithEcho(cfg.Echo))}
		f.Nodes = append(f.Nodes, n)
		f.byName[name] = n
		ip = ip.Next()

		if wantSSH {
			srv, err := sshbmc.New(sshbmc.Config{
				Console:        n.Console,
				Passwords:      map[string]string{cfg.User: cfg.Password},
				AuthorizedKeys: map[string][]ssh.PublicKey{cfg.User: cfg.AuthorizedKeys},
				HostKey:        cfg.HostKey,
			})
			if err != nil {
				return nil, err
			}
			ln, err := net.Listen("tcp", net.JoinHostPort(n.IP.String(), strconv.Itoa(cfg.SSHPort)))
			if err != nil {
				return nil, fmt.Errorf("fleet: %s: %w", name, err)
			}
			n.SSH, n.SSHAddr = srv, ln.Addr().String()
			f.wg.Go(func() { _ = srv.Serve(ln) })
		}
		if wantIPMI {
			srv, err := ipmibmc.New(net.JoinHostPort(n.IP.String(), strconv.Itoa(cfg.IPMIPort)), ipmibmc.Config{
				Console:      n.Console,
				Users:        []ipmibmc.User{{Name: cfg.User, Password: cfg.Password}},
				CipherSuites: cfg.CipherSuites,
			})
			if err != nil {
				return nil, fmt.Errorf("fleet: %s: %w", name, err)
			}
			srv.Start()
			n.IPMI, n.IPMIAddr = srv, srv.Addr().String()
		}
		if wantWS {
			srv, err := wsbmc.New(wsbmc.Config{
				Console:     n.Console,
				Passwords:   map[string]string{cfg.User: cfg.Password},
				ClientCAs:   cfg.ClientCAs,
				TLSStrict:   cfg.TLSStrict,
				Certificate: cfg.TLSCertificate,
				Hostname:    name,
			})
			if err != nil {
				return nil, fmt.Errorf("fleet: %s: %w", name, err)
			}
			ln, err := net.Listen("tcp", net.JoinHostPort(n.IP.String(), strconv.Itoa(cfg.WSPort)))
			if err != nil {
				return nil, fmt.Errorf("fleet: %s: %w", name, err)
			}
			n.WS, n.WSAddr = srv, ln.Addr().String()
			f.wg.Go(func() { _ = srv.Serve(ln) })
		}
		if cfg.Generator != nil {
			g := *cfg.Generator
			g.Host = name
			c := n.Console
			f.wg.Go(func() { _, _ = g.Run(ctx, c) })
		}
	}
	return f, nil
}

// Node returns the named node or nil.
func (f *Fleet) Node(name string) *Node { return f.byName[name] }

// Close stops every node.
func (f *Fleet) Close() {
	f.cancel()
	for _, n := range f.Nodes {
		_ = n.Console.Close()
		if n.SSH != nil {
			_ = n.SSH.Close()
		}
		if n.IPMI != nil {
			_ = n.IPMI.Close()
		}
		if n.WS != nil {
			_ = n.WS.Close()
		}
	}
	f.wg.Wait()
}

// WaitAttached blocks until every node console has at least one attachment
// or the timeout elapses.
func (f *Fleet) WaitAttached(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for _, n := range f.Nodes {
		for n.Console.Attachments() == 0 {
			if time.Now().After(deadline) {
				return fmt.Errorf("fleet: %s not attached after %s", n.Name, timeout)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	return nil
}
