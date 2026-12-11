// Command mockbmc runs a fleet of mock BMCs exposing SSH (OpenBMC style),
// IPMI lanplus SOL, and OpenBMC websocket consoles, for development and load
// testing.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/fleet"
	"github.com/bensallen/conforward/pkg/mock/pki"
)

type options struct {
	nodes        string
	protocols    []string
	baseIP       string
	sshPort      int
	ipmiPort     int
	wsPort       int
	tlsCert      string
	tlsKey       string
	clientCA     string
	tlsStrict    bool
	user         string
	password     string
	authKeys     string
	hostKey      string
	cipherSuites []int
	echo         bool
	interval     time.Duration
	burst        int
	payload      string
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := pflag.NewFlagSet("mockbmc", pflag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVarP(&o.nodes, "nodes", "n", "node[1-4]", "nodeset of mock nodes")
	fs.StringSliceVar(&o.protocols, "protocols", []string{"ssh", "ipmi", "websocket"}, "console protocols to expose")
	fs.StringVar(&o.baseIP, "base-ip", "127.1.0.1", "first loopback IP; one IP per node")
	fs.IntVar(&o.sshPort, "ssh-port", 2200, "SSH console port per node (0 = random)")
	fs.IntVar(&o.ipmiPort, "ipmi-port", 6230, "IPMI UDP port per node (0 = random)")
	fs.IntVar(&o.wsPort, "ws-port", 8443, "websocket (wss) port per node (0 = random)")
	fs.StringVar(&o.tlsCert, "tls-cert", "", "websocket server certificate PEM (default: self-signed)")
	fs.StringVar(&o.tlsKey, "tls-key", "", "websocket server key PEM")
	fs.StringVar(&o.clientCA, "client-ca", "", "CA PEM enabling websocket mTLS (cert CN = --user)")
	fs.BoolVar(&o.tlsStrict, "tls-strict", false, "require a websocket client certificate")
	fs.StringVarP(&o.user, "user", "U", "ADMIN", "BMC user")
	fs.StringVarP(&o.password, "password", "P", "ADMIN", "BMC password")
	fs.StringVar(&o.authKeys, "authorized-keys", "", "authorized_keys file for SSH pubkey auth")
	fs.StringVar(&o.hostKey, "host-key", "", "SSH host private key file (default: generated)")
	fs.IntSliceVar(&o.cipherSuites, "cipher-suites", nil, "IPMI cipher suites (default 3,17)")
	fs.BoolVar(&o.echo, "echo", true, "echo console input")
	fs.DurationVar(&o.interval, "interval", time.Second, "synthetic output interval (0 disables)")
	fs.IntVar(&o.burst, "burst", 1, "lines per interval")
	fs.StringVar(&o.payload, "payload", "", "extra text appended to each line")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *options) fleetConfig() (fleet.Config, error) {
	ip, err := netip.ParseAddr(o.baseIP)
	if err != nil {
		return fleet.Config{}, fmt.Errorf("--base-ip: %w", err)
	}
	cfg := fleet.Config{
		Nodes:    o.nodes,
		BaseIP:   ip,
		SSHPort:  o.sshPort,
		IPMIPort: o.ipmiPort,
		WSPort:   o.wsPort,
		User:     o.user,
		Password: o.password,
		Echo:     o.echo,
	}
	for _, p := range o.protocols {
		cfg.Protocols = append(cfg.Protocols, fleet.Protocol(strings.ToLower(p)))
	}
	for _, cs := range o.cipherSuites {
		if cs < 0 || cs > 255 {
			return fleet.Config{}, fmt.Errorf("--cipher-suites: %d out of range", cs)
		}
		cfg.CipherSuites = append(cfg.CipherSuites, uint8(cs))
	}
	if o.authKeys != "" {
		b, err := os.ReadFile(o.authKeys)
		if err != nil {
			return fleet.Config{}, err
		}
		for len(b) > 0 {
			k, _, _, rest, err := ssh.ParseAuthorizedKey(b)
			if err != nil {
				break
			}
			cfg.AuthorizedKeys = append(cfg.AuthorizedKeys, k)
			b = rest
		}
		if len(cfg.AuthorizedKeys) == 0 {
			return fleet.Config{}, fmt.Errorf("--authorized-keys: no keys in %s", o.authKeys)
		}
	}
	if o.hostKey != "" {
		b, err := os.ReadFile(o.hostKey)
		if err != nil {
			return fleet.Config{}, err
		}
		if cfg.HostKey, err = ssh.ParsePrivateKey(b); err != nil {
			return fleet.Config{}, fmt.Errorf("--host-key: %w", err)
		}
	}
	if o.tlsCert != "" || o.tlsKey != "" {
		if cfg.TLSCertificate, err = tls.LoadX509KeyPair(o.tlsCert, o.tlsKey); err != nil {
			return fleet.Config{}, fmt.Errorf("--tls-cert/--tls-key: %w", err)
		}
	}
	if o.clientCA != "" {
		b, err := os.ReadFile(o.clientCA)
		if err != nil {
			return fleet.Config{}, err
		}
		cfg.ClientCAs = x509.NewCertPool()
		if !cfg.ClientCAs.AppendCertsFromPEM(b) {
			return fleet.Config{}, fmt.Errorf("--client-ca: no certificates in %s", o.clientCA)
		}
	}
	cfg.TLSStrict = o.tlsStrict
	if o.interval > 0 {
		cfg.Generator = &console.Generator{Interval: o.interval, Burst: o.burst, Payload: o.payload}
	}
	return cfg, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	cfg, err := o.fleetConfig()
	if err != nil {
		return err
	}
	f, err := fleet.Start(cfg)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintf(stdout, "host key: %s", ssh.MarshalAuthorizedKey(f.HostKey))
	if f.TLSCertificate != nil {
		fmt.Fprintf(stdout, "tls spki sha256: %s\n", pki.SPKIHash(f.TLSCertificate))
	}
	for _, n := range f.Nodes {
		fmt.Fprintf(stdout, "%s ssh=%s ipmi=%s ws=%s\n", n.Name, orDash(n.SSHAddr), orDash(n.IPMIAddr), orDash(n.WSAddr))
	}
	<-ctx.Done()
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if err != pflag.ErrHelp {
			fmt.Fprintln(os.Stderr, "mockbmc:", err)
		}
		os.Exit(exitCode(err))
	}
}

func exitCode(err error) int {
	if err == pflag.ErrHelp {
		return 0
	}
	return 1
}
