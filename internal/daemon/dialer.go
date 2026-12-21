package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/node_inventory/secret"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/collector/ipmisol"
	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/collector/wscon"
	"github.com/bensallen/conforward/pkg/config"
)

// newVaultBackend creates the configured lazy Vault client. No network calls
// happen until a caller resolves a Vault reference.
func newVaultBackend(cfg *config.Config) (secret.VaultBackend, error) {
	if cfg.Vault == nil {
		return nil, nil
	}
	return secret.NewVaultBackend(*cfg.Vault)
}

// resolveSecret resolves a reference with an optional Vault backend.
func resolveSecret(r secret.Ref, backend secret.VaultBackend) ([]byte, error) {
	return r.ResolveWithBackend(context.Background(), backend)
}

// failedDialer reports a setup error on every dial, so the console shows
// it in its status and retries with backoff after a reload fixes it.
type failedDialer struct{ err error }

func (f failedDialer) Dial(context.Context) (collector.Conn, error) { return nil, f.err }

// dialer builds the protocol dialer for n. d.mu is held for writing.
func (d *Daemon) dialer(n config.Node) collector.Dialer {
	var dl collector.Dialer
	var err error
	switch {
	case n.SSH != nil:
		dl, err = d.sshDialer(n)
	case n.IPMI != nil:
		dl, err = ipmisol.New(ipmisol.Config{
			Host:        n.BMC,
			Port:        n.IPMI.Port,
			User:        n.IPMI.User,
			Password:    resolver(n.IPMI.Password, d.vault),
			CipherSuite: n.IPMI.CipherSuite,
			Steal:       n.IPMI.Steal,
		})
	case n.Websocket != nil:
		dl, err = d.wsDialer(n)
	default:
		err = fmt.Errorf("no protocol settings")
	}
	if err != nil {
		d.log.Error("console setup failed", "console", n.Name, "err", err)
		return failedDialer{err}
	}
	return dl
}

func (d *Daemon) sshDialer(n config.Node) (collector.Dialer, error) {
	s := n.SSH
	mode := sshcon.HostKeyCheck(s.HostKeyCheck)
	tofu := ""
	if mode == sshcon.TOFU {
		tofu = s.TOFUFile
	}
	hk, err := d.hostKeyStore(tofu)
	if err != nil {
		return nil, err
	}
	cb, err := hk.Callback(mode, s.KnownHosts)
	if err != nil {
		return nil, err
	}
	var keyFile, agent func() ([]ssh.Signer, error)
	if s.KeyFile != "" {
		keyFile = sshcon.KeyFile(s.KeyFile)
	}
	if s.Agent {
		agent = d.agent
	}
	return sshcon.New(sshcon.Config{
		Addr:            net.JoinHostPort(n.BMC, strconv.Itoa(s.Port)),
		User:            s.User,
		Password:        resolver(s.Password, d.vault),
		Signers:         sshcon.Signers(keyFile, agent),
		HostKeyCallback: cb,
		Command:         s.Command,
	})
}

// hostKeyStore returns the shared HostKeys for a TOFU file, or for no TOFU
// file when tofu is empty. d.mu is held for writing.
func (d *Daemon) hostKeyStore(tofu string) (*sshcon.HostKeys, error) {
	if hk, ok := d.hostKeys[tofu]; ok {
		return hk, nil
	}
	hk, err := sshcon.NewHostKeys(tofu, d.log)
	if err != nil {
		return nil, err
	}
	d.hostKeys[tofu] = hk
	return hk, nil
}

func (d *Daemon) wsDialer(n config.Node) (collector.Dialer, error) {
	w := n.Websocket
	cfg := wscon.Config{
		URL:                "wss://" + net.JoinHostPort(n.BMC, strconv.Itoa(w.Port)) + w.Path,
		User:               w.User,
		Password:           resolver(w.Password, d.vault),
		PinSHA256:          w.PinSHA256,
		InsecureSkipVerify: w.InsecureSkipVerify,
	}
	if w.CAFile != "" {
		b, err := os.ReadFile(w.CAFile)
		if err != nil {
			return nil, fmt.Errorf("websocket.tls.ca_file: %w", err)
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("websocket.tls.ca_file: no certificates in %s", w.CAFile)
		}
	}
	if w.ClientCert != "" {
		cfg.ClientCert = clientCert(w.ClientCert, w.ClientKey, d.vault)
	}
	return wscon.New(cfg)
}

// clientCert returns a func that loads a TLS client certificate and
// resolves its key on each call, so a reconnect uses renewed files.
func clientCert(certFile string, key secret.Ref, backend secret.VaultBackend) func() (*tls.Certificate, error) {
	return func() (*tls.Certificate, error) {
		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			return nil, err
		}
		keyPEM, err := resolveSecret(key, backend)
		if err != nil {
			return nil, err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", certFile, err)
		}
		return &cert, nil
	}
}

// resolver returns a func that resolves r on each call, or nil when r is
// empty.
func resolver(r secret.Ref, backend secret.VaultBackend) func() ([]byte, error) {
	if r.IsZero() {
		return nil
	}
	return func() ([]byte, error) { return resolveSecret(r, backend) }
}
