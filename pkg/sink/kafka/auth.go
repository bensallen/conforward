package kafka

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/kerberos"
	"github.com/twmb/franz-go/pkg/sasl/oauth"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

// TLSFiles names the files for a TLS client connection. Key is the PEM
// private key itself, already resolved from its secret.
type TLSFiles struct {
	CAFile             string
	CertFile           string
	Key                []byte
	InsecureSkipVerify bool
}

// ClientTLS builds a TLS client config. Without a CAFile the system roots
// are used.
func ClientTLS(f TLSFiles) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: f.InsecureSkipVerify}
	if f.CAFile != "" {
		b, err := os.ReadFile(f.CAFile)
		if err != nil {
			return nil, fmt.Errorf("kafka: tls: %w", err)
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("kafka: tls: no certificates in %s", f.CAFile)
		}
	}
	if f.CertFile != "" {
		b, err := os.ReadFile(f.CertFile)
		if err != nil {
			return nil, fmt.Errorf("kafka: tls: %w", err)
		}
		cert, err := tls.X509KeyPair(b, f.Key)
		if err != nil {
			return nil, fmt.Errorf("kafka: tls: %s: %w", f.CertFile, err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return tc, nil
}

// Auth is SASL configuration with secrets already resolved.
type Auth struct {
	// Mechanism is PLAIN, SCRAM-SHA-256, SCRAM-SHA-512, OAUTHBEARER, or
	// GSSAPI.
	Mechanism string
	Username  string
	Password  string
	Token     string
	// GSSAPI settings. KRB5Conf defaults to /etc/krb5.conf and Service to
	// "kafka".
	Realm    string
	Keytab   string
	KRB5Conf string
	Service  string
}

// Mechanism returns the SASL mechanism for a.
func Mechanism(a Auth) (sasl.Mechanism, error) {
	switch a.Mechanism {
	case "PLAIN":
		return plain.Auth{User: a.Username, Pass: a.Password}.AsMechanism(), nil
	case "SCRAM-SHA-256":
		return scram.Auth{User: a.Username, Pass: a.Password}.AsSha256Mechanism(), nil
	case "SCRAM-SHA-512":
		return scram.Auth{User: a.Username, Pass: a.Password}.AsSha512Mechanism(), nil
	case "OAUTHBEARER":
		return oauth.Oauth(func(context.Context) (oauth.Auth, error) {
			return oauth.Auth{Token: a.Token}, nil
		}), nil
	case "GSSAPI":
		return gssapi(a)
	}
	return nil, fmt.Errorf("kafka: unknown SASL mechanism %q", a.Mechanism)
}

var defaultKRB5Conf = "/etc/krb5.conf"

func gssapi(a Auth) (sasl.Mechanism, error) {
	if a.Username == "" || a.Realm == "" || a.Keytab == "" {
		return nil, errors.New("kafka: GSSAPI needs username, realm, and keytab")
	}
	if a.KRB5Conf == "" {
		a.KRB5Conf = defaultKRB5Conf
	}
	if a.Service == "" {
		a.Service = "kafka"
	}
	kt, err := keytab.Load(a.Keytab)
	if err != nil {
		return nil, fmt.Errorf("kafka: keytab %s: %w", a.Keytab, err)
	}
	conf, err := krbconfig.Load(a.KRB5Conf)
	if err != nil {
		return nil, fmt.Errorf("kafka: %s: %w", a.KRB5Conf, err)
	}
	cl := client.NewWithKeytab(a.Username, a.Realm, kt, conf, client.DisablePAFXFAST(true))
	return kerberos.Auth{Client: cl, Service: a.Service}.AsMechanismWithClose(), nil
}
