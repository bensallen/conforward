package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"
	"golang.org/x/crypto/ssh"

	"github.com/bensallen/nodeset"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/conforward/pkg/frontend"
	"github.com/bensallen/conforward/pkg/mock/pki"
	"github.com/bensallen/conforward/pkg/sshauth"
)

const topic = "conforward.console"

func keys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ExitOnError)
	dir := fs.String("dir", "", "output directory")
	fs.Parse(args)
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	write := func(name string, b []byte) error { return os.WriteFile(filepath.Join(*dir, name), b, 0o600) }
	for _, name := range []string{"host", "user"} {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		blk, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			return err
		}
		if err := write(name+"_key", pem.EncodeToMemory(blk)); err != nil {
			return err
		}
		if name == "user" {
			pub, _ := ssh.NewPublicKey(priv.Public())
			if err := write("authorized_keys", ssh.MarshalAuthorizedKey(pub)); err != nil {
				return err
			}
		}
	}
	ca, err := pki.NewCA("bench CA")
	if err != nil {
		return err
	}
	srv, err := ca.Server("127.0.0.1", "localhost")
	if err != nil {
		return err
	}
	cl, err := ca.Client("frontend")
	if err != nil {
		return err
	}
	if err := write("ca.pem", ca.CertPEM()); err != nil {
		return err
	}
	for name, c := range map[string]tls.Certificate{"server": srv, "client": cl} {
		k, err := pki.KeyPEM(c)
		if err != nil {
			return err
		}
		if err := write(name+".pem", append(pki.CertPEM(c), k...)); err != nil {
			return err
		}
	}
	return nil
}

func broker(args []string) error {
	fs := flag.NewFlagSet("broker", flag.ExitOnError)
	port := fs.Int("port", 19092, "listen port")
	fs.Parse(args)
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.Ports(*port), kfake.SeedTopics(64, topic), kfake.BlackholeProduce())
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func tlsConfig(dir string, server bool) (*tls.Config, error) {
	name := "client.pem"
	if server {
		name = "server.pem"
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(b, b)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if server {
		cfg.ClientCAs, cfg.ClientAuth = pool, tls.RequireAndVerifyClientCert
	} else {
		cfg.RootCAs, cfg.ServerName = pool, "127.0.0.1"
	}
	return cfg, nil
}

// feedListen listens on unix:PATH or tls:HOST:PORT.
func feedListen(addr, keyDir string) (net.Listener, error) {
	kind, a, _ := strings.Cut(addr, ":")
	switch kind {
	case "unix":
		os.Remove(a)
		return net.Listen("unix", a)
	case "tls":
		cfg, err := tlsConfig(keyDir, true)
		if err != nil {
			return nil, err
		}
		return tls.Listen("tcp", a, cfg)
	}
	return nil, fmt.Errorf("feed address %q: want unix:PATH or tls:HOST:PORT", addr)
}

func feedDialer(addr, keyDir string) (func(context.Context) (net.Conn, error), error) {
	kind, a, _ := strings.Cut(addr, ":")
	switch kind {
	case "unix":
		return func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", a)
		}, nil
	case "tls":
		cfg, err := tlsConfig(keyDir, false)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) (net.Conn, error) {
			d := tls.Dialer{Config: cfg}
			return d.DialContext(ctx, "tcp", a)
		}, nil
	}
	return nil, fmt.Errorf("feed address %q: want unix:PATH or tls:HOST:PORT", addr)
}

// newFrontend builds a frontend server with the bench keys. The current
// user has rw on every node and is an admin. Authentication runs the
// authorized keys command and an NSS group lookup, as in production.
func newFrontend(keyDir string, b frontend.Backend) (*frontend.Server, error) {
	hk, err := os.ReadFile(filepath.Join(keyDir, "host_key"))
	if err != nil {
		return nil, err
	}
	key, err := ssh.ParsePrivateKey(hk)
	if err != nil {
		return nil, err
	}
	auth, err := sshauth.New(sshauth.Config{AuthorizedKeysCommand: "/usr/bin/cat " + filepath.Join(keyDir, "authorized_keys")})
	if err != nil {
		return nil, err
	}
	me, err := user.Current()
	if err != nil {
		return nil, err
	}
	pol := authz.New(authz.RW, []authz.Rule{{Users: []string{me.Username}, Access: authz.RW}}, authz.Admin{Users: []string{me.Username}})
	return frontend.New(frontend.Config{
		HostKey:            key,
		Auth:               auth.Authenticate,
		Backend:            b,
		Policy:             pol,
		MaxChannelsPerConn: 1024,
		MaxChannelsPerUser: 1 << 20,
		MaxHandshakes:      1024,
	})
}

func expand(expr string) ([]string, error) {
	s, err := nodeset.Parser{Limit: 1 << 20}.Parse(expr)
	if err != nil {
		return nil, err
	}
	return s.Nodes(), nil
}

func nodeName(i int) string { return fmt.Sprintf("node%05d", i) }

func serveSSH(ctx context.Context, srv *frontend.Server, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	err = srv.Serve(ctx, ln)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
