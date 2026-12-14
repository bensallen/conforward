package kafka

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/mock/pki"
	"github.com/bensallen/conforward/pkg/ring"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
)

func writeFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// roundTrip produces one record through a sink using cfg and reads it
// back with the consumer options.
func roundTrip(t *testing.T, c *kfake.Cluster, cfg Config, consumer ...kgo.Opt) {
	t.Helper()
	s, logs := newSink(t, c, cfg)
	r := ring.New(1 << 10)
	_ = s.Add("node01", "ssh", r.Cursor(0))
	r.Write(t0, []byte("secure"))
	s.Close(5 * time.Second)
	if st := s.Stats(); st.Records != 1 {
		t.Fatalf("stats %+v logs:\n%s", st, logs)
	}
	if v := string(consume(t, c, 1, consumer...)[0].Value); v != "secure" {
		t.Errorf("value %q", v)
	}
}

func TestTLS(t *testing.T) {
	ca, err := pki.NewCA("kafka-ca")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.Server("127.0.0.1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ca.Client("conforward")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.KeyPEM(cli)
	caFile := writeFile(t, "ca.pem", ca.CertPEM())
	certFile := writeFile(t, "cert.pem", pki.CertPEM(cli))
	c := cluster(t, kfake.TLS(&tls.Config{
		Certificates: []tls.Certificate{srv},
		ClientCAs:    ca.Pool(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}))
	tc, err := ClientTLS(TLSFiles{CAFile: caFile, CertFile: certFile, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, Config{TLS: tc}, kgo.DialTLSConfig(tc))
}

func TestClientTLSErrors(t *testing.T) {
	dir := t.TempDir()
	junk := writeFile(t, "junk.pem", []byte("junk"))
	tests := []struct {
		name string
		f    TLSFiles
		want string
	}{
		{"missing ca", TLSFiles{CAFile: filepath.Join(dir, "nope")}, "no such file"},
		{"bad ca", TLSFiles{CAFile: junk}, "no certificates"},
		{"missing cert", TLSFiles{CertFile: filepath.Join(dir, "nope")}, "no such file"},
		{"bad pair", TLSFiles{CertFile: junk, Key: []byte("junk")}, "junk.pem"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ClientTLS(tt.f); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
	tc, err := ClientTLS(TLSFiles{InsecureSkipVerify: true})
	if err != nil || !tc.InsecureSkipVerify || tc.RootCAs != nil || tc.MinVersion != tls.VersionTLS12 {
		t.Errorf("tc %+v err %v", tc, err)
	}
}

func TestSASL(t *testing.T) {
	for _, mech := range []string{"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"} {
		t.Run(mech, func(t *testing.T) {
			c := cluster(t, kfake.EnableSASL(), kfake.Superuser(mech, "cf", "pw"))
			m, err := Mechanism(Auth{Mechanism: mech, Username: "cf", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if m.Name() != mech {
				t.Errorf("name %s", m.Name())
			}
			roundTrip(t, c, Config{SASL: m}, kgo.SASL(m))
		})
	}
}

func TestMechanism(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("cf", "EXAMPLE.COM", "pw", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	ktb, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ktFile := writeFile(t, "cf.keytab", ktb)
	conf := writeFile(t, "krb5.conf", []byte("[libdefaults]\n default_realm = EXAMPLE.COM\n"))
	badConf := writeFile(t, "bad.conf", []byte("[libdefaults]\n default_realm\n"))
	defaultKRB5Conf = conf
	gss := Auth{Mechanism: "GSSAPI", Username: "cf", Realm: "EXAMPLE.COM", Keytab: ktFile, KRB5Conf: conf}
	with := func(f func(*Auth)) Auth { a := gss; f(&a); return a }
	tests := []struct {
		name string
		a    Auth
		want string // mechanism name, or error substring
	}{
		{"oauth", Auth{Mechanism: "OAUTHBEARER", Token: "tok"}, "OAUTHBEARER"},
		{"gssapi", gss, "GSSAPI"},
		{"gssapi missing", Auth{Mechanism: "GSSAPI"}, "needs username"},
		{"gssapi keytab", with(func(a *Auth) { a.Keytab = filepath.Join(t.TempDir(), "nope") }), "keytab"},
		{"gssapi conf", with(func(a *Auth) { a.KRB5Conf = badConf }), "bad.conf"},
		{"gssapi default conf", with(func(a *Auth) { a.KRB5Conf = "" }), ""},
		{"unknown", Auth{Mechanism: "NTLM"}, "unknown SASL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Mechanism(tt.a)
			switch {
			case err != nil:
				if tt.want == "" || !strings.Contains(err.Error(), tt.want) {
					t.Errorf("err = %v, want %q", err, tt.want)
				}
			case tt.want != "" && m.Name() != tt.want:
				t.Errorf("name %s, want %s", m.Name(), tt.want)
			}
			if m != nil && m.Name() == "OAUTHBEARER" {
				if _, init, err := m.Authenticate(context.Background(), "k:9092"); err != nil || !strings.Contains(string(init), "auth=Bearer tok") {
					t.Errorf("oauth init %q err %v", init, err)
				}
			}
		})
	}
}
