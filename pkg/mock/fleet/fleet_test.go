package fleet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/pki"
)

func TestStartErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"no nodes", Config{}, "Nodes is required"},
		{"bad nodeset", Config{Nodes: "n[1-"}, "fleet:"},
		{"bad protocol", Config{Nodes: "n1", Protocols: []Protocol{"telnet"}}, "unknown protocol"},
		{"non loopback", Config{Nodes: "n1", BaseIP: netip.MustParseAddr("10.0.0.1")}, "loopback"},
		{"loopback exhausted", Config{Nodes: "n[1-2]", BaseIP: netip.MustParseAddr("127.255.255.255"), Protocols: []Protocol{SSH}}, "loopback"},
		{"ssh port in use", Config{Nodes: "n[1-2]", BaseIP: netip.MustParseAddr("127.0.0.1"), SSHPort: 1, Protocols: []Protocol{SSH}}, "n1"},
		{"bad cipher suite", Config{Nodes: "n1", Protocols: []Protocol{IPMI}, CipherSuites: []uint8{99}}, "unsupported cipher"},
		{"ipmi port in use", Config{Nodes: "n1", BaseIP: netip.MustParseAddr("127.0.0.1"), IPMIPort: -1, Protocols: []Protocol{IPMI}}, "n1"},
		{"ws strict without CA", Config{Nodes: "n1", Protocols: []Protocol{Websocket}, TLSStrict: true}, "requires ClientCAs"},
		{"ws port in use", Config{Nodes: "n1", BaseIP: netip.MustParseAddr("127.0.0.1"), WSPort: -1, Protocols: []Protocol{Websocket}}, "n1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Start(tt.cfg)
			if err == nil {
				f.Close()
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestStartSSHPortConflict(t *testing.T) {
	base := netip.MustParseAddr("127.2.0.1")
	f, err := Start(Config{Nodes: "a1", BaseIP: base, SSHPort: 22022, Protocols: []Protocol{SSH}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, err = Start(Config{Nodes: "b1", BaseIP: base, SSHPort: 22022, Protocols: []Protocol{SSH}})
	if err == nil || !strings.Contains(err.Error(), "b1") {
		t.Fatalf("err = %v", err)
	}
}

func TestFleetSSH(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	f, err := Start(Config{
		Nodes:          "node[01-03],mgmt1",
		Protocols:      []Protocol{SSH},
		BaseIP:         netip.MustParseAddr("127.3.0.1"),
		AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()},
		Generator:      &console.Generator{Interval: 5 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if len(f.Nodes) != 4 || f.Node("mgmt1") == nil || f.Node("nope") != nil {
		t.Fatalf("nodes = %d", len(f.Nodes))
	}
	tests := []struct {
		node string
		ip   string
		auth ssh.AuthMethod
	}{
		{"node01", "127.3.0.1", ssh.Password("ADMIN")},
		{"node03", "127.3.0.3", ssh.PublicKeys(signer)},
		{"mgmt1", "127.3.0.4", ssh.Password("ADMIN")},
	}
	for _, tt := range tests {
		t.Run(tt.node, func(t *testing.T) {
			n := f.Node(tt.node)
			if n.IP.String() != tt.ip || n.IPMI != nil {
				t.Fatalf("ip=%s ipmi=%v", n.IP, n.IPMI)
			}
			c, err := ssh.Dial("tcp", n.SSHAddr, &ssh.ClientConfig{
				User: "ADMIN", Auth: []ssh.AuthMethod{tt.auth},
				HostKeyCallback: ssh.FixedHostKey(f.HostKey), Timeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			s, _ := c.NewSession()
			out, _ := s.StdoutPipe()
			if err := s.Shell(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(out).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			host, _, err := console.ParseLine(line)
			if err != nil || host != tt.node {
				t.Fatalf("line %q: host=%q err=%v", line, host, err)
			}
		})
	}
	if err := f.WaitAttached(time.Second); err == nil {
		t.Fatal("node02 was never attached; expected timeout")
	}
}

func TestFleetIPMI(t *testing.T) {
	f, err := Start(Config{Nodes: "n[1-2]", BaseIP: netip.MustParseAddr("127.4.0.1"), Echo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, n := range f.Nodes {
		if n.IPMI == nil || n.SSH == nil || n.WS == nil || !strings.HasPrefix(n.IPMIAddr, n.IP.String()+":") {
			t.Fatalf("%s: ipmi=%s ssh=%s ws=%s", n.Name, n.IPMIAddr, n.SSHAddr, n.WSAddr)
		}
	}
	for _, n := range f.Nodes {
		a, err := n.Console.Attach()
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
	}
	if err := f.WaitAttached(time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestStartCertError(t *testing.T) {
	old := selfSigned
	selfSigned = func(...string) (tls.Certificate, error) { return tls.Certificate{}, errors.New("boom") }
	defer func() { selfSigned = old }()
	if _, err := Start(Config{Nodes: "n1", Protocols: []Protocol{Websocket}}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
}

func TestFleetWebsocket(t *testing.T) {
	ca, _ := pki.NewCA("fleet client ca")
	admin, _ := ca.Client("ADMIN")
	f, err := Start(Config{
		Nodes:     "ws[1-2]",
		Protocols: []Protocol{Websocket},
		BaseIP:    netip.MustParseAddr("127.6.0.1"),
		ClientCAs: ca.Pool(),
		Generator: &console.Generator{Interval: 5 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	roots := x509.NewCertPool()
	roots.AddCert(f.TLSCertificate)
	tests := []struct {
		node   string
		header http.Header
		certs  []tls.Certificate
	}{
		{"ws1", http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("ADMIN:ADMIN"))}}, nil},
		{"ws2", nil, []tls.Certificate{admin}},
	}
	for _, tt := range tests {
		t.Run(tt.node, func(t *testing.T) {
			n := f.Node(tt.node)
			if n.SSH != nil || n.IPMI != nil || !strings.HasPrefix(n.WSAddr, n.IP.String()+":") {
				t.Fatalf("ssh=%v ipmi=%v ws=%s", n.SSH, n.IPMI, n.WSAddr)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			tc := &tls.Config{RootCAs: roots, ServerName: "mockbmc", Certificates: tt.certs}
			c, _, err := websocket.Dial(ctx, "wss://"+n.WSAddr+"/console0", &websocket.DialOptions{
				HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}},
				HTTPHeader: tt.header,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			var line []byte
			for !bytes.Contains(line, []byte("\n")) {
				_, p, err := c.Read(ctx)
				if err != nil {
					t.Fatal(err)
				}
				line = append(line, p...)
			}
			first := string(line[:bytes.IndexByte(line, '\n')+1])
			if host, _, err := console.ParseLine(first); err != nil || host != tt.node {
				t.Fatalf("line %q: host=%q err=%v", first, host, err)
			}
		})
	}
}
