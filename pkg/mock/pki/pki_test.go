package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func mustCA(t *testing.T) *CA {
	t.Helper()
	ca, err := NewCA("test ca")
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestServerAndClient(t *testing.T) {
	ca := mustCA(t)
	tests := []struct {
		name  string
		issue func() (tls.Certificate, error)
		usage x509.ExtKeyUsage
		dns   []string
		ips   int
		upns  []string
		ok    bool
	}{
		{"server", func() (tls.Certificate, error) { return ca.Server("bmc1", "127.0.0.1") }, x509.ExtKeyUsageServerAuth, []string{"bmc1"}, 1, nil, true},
		{"client cn", func() (tls.Certificate, error) { return ca.Client("root") }, x509.ExtKeyUsageClientAuth, nil, 0, nil, true},
		{"client upn", func() (tls.Certificate, error) { return ca.Client("x", WithUPN("root@bmc1.example.com")) }, x509.ExtKeyUsageClientAuth, nil, 0, []string{"root@bmc1.example.com"}, true},
		{"client no auth", func() (tls.Certificate, error) { return ca.Client("root", WithoutClientAuth()) }, x509.ExtKeyUsageClientAuth, nil, 0, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := tt.issue()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Leaf.DNSNames, tt.dns) || len(c.Leaf.IPAddresses) != tt.ips {
				t.Fatalf("dns=%v ips=%v", c.Leaf.DNSNames, c.Leaf.IPAddresses)
			}
			if got := UPNs(c.Leaf); !slices.Equal(got, tt.upns) {
				t.Fatalf("UPNs = %v, want %v", got, tt.upns)
			}
			_, err = c.Leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{tt.usage}})
			if (err == nil) != tt.ok {
				t.Fatalf("verify err = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestSelfSignedAndEncoding(t *testing.T) {
	c, err := SelfSigned("bmc1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Leaf.Subject.CommonName != "bmc1" || c.Leaf.Issuer.CommonName != "bmc1" {
		t.Fatalf("subject=%v issuer=%v", c.Leaf.Subject, c.Leaf.Issuer)
	}
	c2, err := SelfSigned()
	if err != nil || c2.Leaf.Subject.CommonName != "" {
		t.Fatalf("empty hosts: %v", err)
	}
	kp, err := KeyPEM(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(CertPEM(c), kp); err != nil {
		t.Fatal(err)
	}
	ca := mustCA(t)
	if b, _ := pem.Decode(ca.CertPEM()); b == nil || b.Type != "CERTIFICATE" {
		t.Fatal("bad CA PEM")
	}
	if h := SPKIHash(c.Leaf); len(h) != 44 || h == SPKIHash(ca.Cert) {
		t.Fatalf("SPKIHash = %q", h)
	}
}

func TestKeyPEMErrors(t *testing.T) {
	tests := []struct {
		name string
		key  any
		want string
	}{
		{"nil", nil, "no private key"},
		{"unsupported", struct{}{}, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := KeyPEM(tls.Certificate{PrivateKey: tt.key})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRandFailures(t *testing.T) {
	ca := mustCA(t)
	tests := []struct {
		name    string
		badKey  bool
		badRand bool
		fn      func() error
	}{
		{"ca key", true, false, func() error { _, err := NewCA("x"); return err }},
		{"ca serial", false, true, func() error { _, err := NewCA("x"); return err }},
		{"issue key", true, false, func() error { _, err := ca.Client("x"); return err }},
		{"issue serial", false, true, func() error { _, err := ca.Server("x"); return err }},
		{"self key", true, false, func() error { _, err := SelfSigned("x"); return err }},
		{"self serial", false, true, func() error { _, err := SelfSigned("x"); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldR, oldK := randReader, newKey
			defer func() { randReader, newKey = oldR, oldK }()
			if tt.badRand {
				randReader = io.LimitReader(nil, 0)
			}
			if tt.badKey {
				newKey = func() (*ecdsa.PrivateKey, error) { return nil, errors.New("no entropy") }
			}
			if err := tt.fn(); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

type badSigner struct{ *ecdsa.PrivateKey }

func (badSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sign failed")
}

func TestCreateErrors(t *testing.T) {
	ca := mustCA(t)
	key, _ := genKey()
	tests := []struct {
		name string
		ca   *CA
	}{
		{"bad signature algorithm", nil},
		{"signer fails", &CA{Cert: ca.Cert, Key: badSigner{key}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpl := &x509.Certificate{}
			if tt.ca == nil {
				tmpl.SignatureAlgorithm = x509.PureEd25519
			}
			if _, _, err := create(tmpl, tt.ca, key); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestUPNsSkipsOthers(t *testing.T) {
	san := func(build func(b *cryptobyte.Builder)) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, build)
		return b.BytesOrPanic()
	}
	other := func(oid asn1.ObjectIdentifier, tag cbasn1.Tag, v string) func(b *cryptobyte.Builder) {
		return func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oid)
				b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					b.AddASN1(tag, func(b *cryptobyte.Builder) { b.AddBytes([]byte(v)) })
				})
			})
		}
	}
	tests := []struct {
		name string
		exts []pkix.Extension
		want []string
	}{
		{"dns then upn", []pkix.Extension{{Id: oidSAN, Value: san(func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(2).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte("host")) })
			other(OIDUPN, cbasn1.UTF8String, "a@b.c")(b)
		})}}, []string{"a@b.c"}},
		{"foreign other name", []pkix.Extension{{Id: oidSAN, Value: san(other(asn1.ObjectIdentifier{1, 2, 3}, cbasn1.UTF8String, "a@b.c"))}}, nil},
		{"not utf8string", []pkix.Extension{{Id: oidSAN, Value: san(other(OIDUPN, cbasn1.IA5String, "a@b.c"))}}, nil},
		{"truncated entry", []pkix.Extension{{Id: oidSAN, Value: []byte{0x30, 0x02, 0xa0, 0x05}}}, nil},
		{"bad san", []pkix.Extension{{Id: oidSAN, Value: []byte{0xff}}}, nil},
		{"other ext", []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2}, Value: []byte{0}}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := UPNs(&x509.Certificate{Extensions: tt.exts}); !slices.Equal(got, tt.want) {
				t.Fatalf("UPNs = %v, want %v", got, tt.want)
			}
		})
	}
}
