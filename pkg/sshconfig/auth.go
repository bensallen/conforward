package sshconfig

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Prompter asks the user for input. Implementations read from the
// terminal, not stdin.
type Prompter interface {
	// Password prints msg and reads a line without echo.
	Password(msg string) ([]byte, error)
	// Line prints msg and reads a line.
	Line(msg string) (string, error)
}

// ErrNoPrompt is returned by prompts in batch mode or without a terminal.
var ErrNoPrompt = errors.New("sshconfig: cannot prompt")

// passphraseTries is how many times Signers asks for a passphrase.
const passphraseTries = 3

// maxKeyFile caps a key or certificate file.
const maxKeyFile = 1 << 20

// Keys holds the signers for a host. Close it to close the agent
// connection.
type Keys struct {
	Signers []ssh.Signer
	conn    net.Conn
}

// Close closes the agent connection.
func (k *Keys) Close() error {
	if k.conn == nil {
		return nil
	}
	return k.conn.Close()
}

// Keys loads the signers, as ssh does: agent keys first, then
// IdentityFile keys the agent does not hold. With IdentitiesOnly, only
// agent keys that match an IdentityFile are used. Each key with a
// certificate (IdentityFile + "-cert.pub", or a CertificateFile) is
// offered as the certificate first. Missing files are skipped. An
// encrypted key asks p for its passphrase, unless BatchMode is set.
func (c *Config) Keys(p Prompter) (*Keys, error) {
	k := &Keys{}
	certs, err := c.loadCerts()
	if err != nil {
		return nil, err
	}
	var agentKeys []ssh.Signer
	if c.IdentityAgent != "" {
		// As in ssh, an unreachable agent is not an error.
		if nc, err := net.Dial("unix", c.IdentityAgent); err == nil {
			k.conn = nc
			if agentKeys, err = agent.NewClient(nc).Signers(); err != nil {
				nc.Close()
				return nil, fmt.Errorf("sshconfig: agent: %w", err)
			}
		}
	}
	type ident struct {
		path string
		pub  ssh.PublicKey
	}
	var idents []ident
	for _, f := range c.IdentityFiles {
		id := ident{path: f}
		if b, err := readFile(f + ".pub"); err == nil {
			id.pub, _, _, _, _ = ssh.ParseAuthorizedKey(b)
		}
		if cert, err := loadCert(f + "-cert.pub"); err == nil && cert != nil {
			certs = append(certs, cert)
			if id.pub == nil {
				id.pub = cert.Key
			}
		}
		idents = append(idents, id)
	}
	have := map[string]bool{}
	for _, s := range agentKeys {
		pub := s.PublicKey()
		// Agent keys are *agent.Key. Parse the blob to find certificates.
		cert, isCert := asCert(pub)
		if isCert {
			pub = cert.Key
		}
		if c.IdentitiesOnly && !matchesAny(pub, idents, func(i ident) ssh.PublicKey { return i.pub }) {
			continue
		}
		if isCert {
			k.add(s, nil, have)
		} else {
			k.add(s, certs, have)
		}
	}
	for _, id := range idents {
		if id.pub != nil && have[string(id.pub.Marshal())] {
			continue
		}
		s, err := c.loadKey(id.path, id.pub, p)
		if err != nil {
			k.Close()
			return nil, err
		}
		if s != nil {
			k.add(s, certs, have)
		}
	}
	return k, nil
}

// add appends s, preceded by a signer for each certificate of its key.
func (k *Keys) add(s ssh.Signer, certs []*ssh.Certificate, have map[string]bool) {
	key := string(s.PublicKey().Marshal())
	if have[key] {
		return
	}
	have[key] = true
	for _, cert := range certs {
		if string(cert.Key.Marshal()) != key {
			continue
		}
		if cs, err := ssh.NewCertSigner(cert, s); err == nil {
			k.Signers = append(k.Signers, cs)
		}
	}
	k.Signers = append(k.Signers, s)
}

func asCert(pub ssh.PublicKey) (*ssh.Certificate, bool) {
	p, err := ssh.ParsePublicKey(pub.Marshal())
	if err != nil {
		return nil, false
	}
	c, ok := p.(*ssh.Certificate)
	return c, ok
}

func matchesAny[T any](pub ssh.PublicKey, list []T, key func(T) ssh.PublicKey) bool {
	for _, v := range list {
		if p := key(v); p != nil && bytes.Equal(p.Marshal(), pub.Marshal()) {
			return true
		}
	}
	return false
}

func (c *Config) loadCerts() ([]*ssh.Certificate, error) {
	var out []*ssh.Certificate
	for _, f := range c.CertificateFiles {
		cert, err := loadCert(f)
		if err != nil {
			return nil, err
		}
		if cert != nil {
			out = append(out, cert)
		}
	}
	return out, nil
}

// loadCert reads a certificate file. A missing file returns nil, nil.
func loadCert(path string) (*ssh.Certificate, error) {
	b, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sshconfig: %w", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, fmt.Errorf("sshconfig: %s: %w", path, err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("sshconfig: %s: not a certificate", path)
	}
	return cert, nil
}

// loadKey reads a private key file. A missing file returns nil, nil. An
// encrypted key with a known public key returns a signer that asks for
// the passphrase when it first signs, so ssh asks only for keys the
// server accepts. Without a known public key, loadKey asks at once.
func (c *Config) loadKey(path string, pub ssh.PublicKey, p Prompter) (ssh.Signer, error) {
	b, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sshconfig: %w", err)
	}
	s, err := ssh.ParsePrivateKey(b)
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		if err != nil {
			return nil, fmt.Errorf("sshconfig: %s: %w", path, err)
		}
		return s, nil
	}
	if c.BatchMode || p == nil {
		return nil, nil
	}
	if missing.PublicKey != nil {
		pub = missing.PublicKey
	}
	ls := &lazySigner{path: path, pem: b, pub: pub, p: p}
	if pub != nil {
		return ls, nil
	}
	if err := ls.decrypt(); err != nil {
		if errors.Is(err, errSkipped) {
			return nil, nil
		}
		return nil, err
	}
	return ls.s, nil
}

// errSkipped is a passphrase prompt that the user skipped or could not
// answer.
var errSkipped = errors.New("sshconfig: key skipped")

// lazySigner decrypts an encrypted key when it first signs.
type lazySigner struct {
	path string
	pem  []byte
	pub  ssh.PublicKey
	p    Prompter

	mu  sync.Mutex
	s   ssh.AlgorithmSigner
	err error
}

func (l *lazySigner) PublicKey() ssh.PublicKey { return l.pub }

func (l *lazySigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return l.SignWithAlgorithm(rand, data, "")
}

func (l *lazySigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	l.mu.Lock()
	if l.s == nil && l.err == nil {
		l.err = l.decrypt()
	}
	s, err := l.s, l.err
	l.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.SignWithAlgorithm(rand, data, algorithm)
}

// decrypt asks for the passphrase up to passphraseTries times.
func (l *lazySigner) decrypt() error {
	for range passphraseTries {
		pw, err := l.p.Password(fmt.Sprintf("Enter passphrase for key '%s': ", l.path))
		switch {
		case errors.Is(err, ErrNoPrompt) || (err == nil && len(pw) == 0):
			return errSkipped
		case err != nil:
			return err
		}
		s, err := ssh.ParsePrivateKeyWithPassphrase(l.pem, pw)
		clear(pw)
		if errors.Is(err, x509.IncorrectPasswordError) {
			continue
		}
		if err != nil {
			return fmt.Errorf("sshconfig: %s: %w", l.path, err)
		}
		if l.pub != nil && !bytes.Equal(s.PublicKey().Marshal(), l.pub.Marshal()) {
			return fmt.Errorf("sshconfig: %s: key does not match its public key", l.path)
		}
		// x/crypto private key signers implement AlgorithmSigner.
		l.s, l.pub = s.(ssh.AlgorithmSigner), s.PublicKey()
		return nil
	}
	return fmt.Errorf("sshconfig: %s: incorrect passphrase", l.path)
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxKeyFile {
		return nil, fmt.Errorf("%s: over %d bytes", path, maxKeyFile)
	}
	return b, nil
}
