package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/bensallen/node_inventory/secret"

	"github.com/bensallen/conforward/pkg/collector/sshcon"
	"github.com/bensallen/conforward/pkg/config"
	"github.com/bensallen/conforward/pkg/mock/fleet"
	"github.com/bensallen/conforward/pkg/mock/pki"
	"github.com/bensallen/conforward/pkg/wire"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestWebsocketTLS(t *testing.T) {
	ca, err := pki.NewCA("bmc-ca")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := ca.Server("127.81.4.1", "127.81.4.2", "127.81.4.3")
	client, _ := ca.Client("ADMIN")
	e := newEnv(t, "node[1-3]", "127.81.4.1", func(c *fleet.Config) {
		c.Protocols = []fleet.Protocol{fleet.Websocket}
		c.TLSCertificate, c.ClientCAs, c.TLSStrict = cert, ca.Pool(), true
	})
	keyPEM, _ := pki.KeyPEM(client)
	caFile := e.write("ca.pem", string(ca.CertPEM()))
	certFile := e.write("client.crt", string(pki.CertPEM(client)))
	keyFile := e.write("client.key", string(keyPEM))
	pin := pki.SPKIHash(e.fleet.TLSCertificate)
	e.write("inv/nodes.yaml", `'node[1-3]':
  bmc: '127.81.4.{{ nodenums[-1] }}'
  conforward:
    protocol: websocket
    websocket:
      auth: {client_cert: `+certFile+`, client_key: {file: `+keyFile+`}}
      tls: {ca_file: `+caFile+`}
node2:
  conforward: {websocket: {tls: {pin_sha256: '`+pin+`'}}}
node3:
  conforward: {websocket: {auth: {client_key: {file: `+filepath.Join(e.dir, "nope")+`}}}}
`)
	// The default websocket tls.insecure_skip_verify would hide CA errors.
	b, _ := os.ReadFile(e.config("node[1-3]", ""))
	e.write("conforward.yaml", strings.Replace(string(b), ", tls: {insecure_skip_verify: true}", "", 1))
	d := e.start()
	e.waitUp(d, "node1", "node2")
	waitFor(t, "node3 key error", func() bool {
		return strings.Contains(e.nodes(d)["node3"].LastError, "nope")
	})
}

func TestSSHKeys(t *testing.T) {
	_, filePriv, _ := ed25519.GenerateKey(rand.Reader)
	_, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	filePub, _ := ssh.NewPublicKey(filePriv.Public())
	agentPub, _ := ssh.NewPublicKey(agentPriv.Public())
	e := newEnv(t, "node[1-2]", "127.81.5.1", func(c *fleet.Config) {
		c.Protocols = []fleet.Protocol{fleet.SSH}
		c.AuthorizedKeys = []ssh.PublicKey{filePub, agentPub}
	})
	blk, _ := ssh.MarshalPrivateKey(filePriv, "")
	key := e.write("bmc_key", string(pem.EncodeToMemory(blk)))

	keyring := agent.NewKeyring()
	keyring.Add(agent.AddedKey{PrivateKey: agentPriv})
	sock := filepath.Join(e.dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, c)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)

	e.write("inv/nodes.yaml", `'node[1-2]':
  bmc: '127.81.5.{{ nodenums[-1] }}'
  bmcuser: ADMIN
  conforward: {protocol: ssh}
node1:
  conforward: {ssh: {auth: {key_file: `+key+`}}}
node2:
  conforward: {ssh: {auth: {agent: true}}}
`)
	e.config("node[1-2]", "")
	d := e.start()
	e.waitUp(d, "node1", "node2")
}

func TestDialerErrors(t *testing.T) {
	d := &Daemon{log: discard(), hostKeys: map[string]*sshcon.HostKeys{}}
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "junk")
	os.WriteFile(notPEM, []byte("junk"), 0o600)
	pw := secret.Ref{Plain: "pw"}
	tofuDir := filepath.Join(dir, "tofu")
	os.Mkdir(tofuDir, 0o700)
	ws := func(w config.Websocket) config.Node {
		w.Port = 443
		return config.Node{Name: "n", BMC: "bmc1", Websocket: &w}
	}
	tests := []struct {
		name string
		n    config.Node
		want string
	}{
		{"no protocol", config.Node{Name: "n"}, "no protocol"},
		{"ws ca missing", ws(config.Websocket{User: "u", Password: pw, CAFile: filepath.Join(dir, "nope")}), "ca_file"},
		{"ws ca empty", ws(config.Websocket{User: "u", Password: pw, CAFile: notPEM}), "no certificates"},
		{"ws bad pin", ws(config.Websocket{User: "u", Password: pw, PinSHA256: "x"}), "PinSHA256"},
		{"ssh tofu", config.Node{Name: "n", BMC: "bmc1", SSH: &config.SSH{Port: 22, User: "u", Password: pw, HostKeyCheck: "tofu", TOFUFile: tofuDir}}, "tofu"},
		{"ssh known_hosts", config.Node{Name: "n", BMC: "bmc1", SSH: &config.SSH{Port: 22, User: "u", Password: pw, HostKeyCheck: "strict"}}, "known"},
		{"ipmi", config.Node{Name: "n", IPMI: &config.IPMI{Port: 623, User: "u", Password: pw}}, "ost"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := d.dialer(tt.n).Dial(context.Background())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Dial err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestClientCert(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk")
	os.WriteFile(junk, []byte("junk"), 0o600)
	pw := secret.Ref{Plain: "pw"}
	for _, tt := range []struct {
		name, cert string
		key        secret.Ref
		want       string
	}{
		{"cert missing", filepath.Join(dir, "nope"), pw, "nope"},
		{"key unresolved", junk, secret.Ref{Env: "CONFORWARD_TEST_UNSET"}, "CONFORWARD_TEST_UNSET"},
		{"cert bad", junk, pw, "junk"},
	} {
		if _, err := clientCert(tt.cert, tt.key, nil)(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestFileConfig(t *testing.T) {
	var f config.FileSink
	f.Root, f.Timestamps, f.TimestampTZ, f.Compress = "/r", "rfc3339", "local", "zstd"
	f.Rotate.MaxSize, f.Rotate.Interval = 10, config.Duration(time.Hour)
	f.Retention.MaxFiles, f.Retention.MaxAge, f.Retention.MaxTotalSize = 3, config.Duration(time.Minute), 7
	delay := config.Duration(time.Second)
	f.OpenFiles, f.FlushMaxDelay = 5, &delay
	c := fileConfig(f, nil)
	if c.Root != "/r" || !c.Timestamps || c.Location != time.Local || c.Compress != "zstd" ||
		c.MaxSize != 10 || c.Interval != time.Hour || c.MaxFiles != 3 || c.MaxAge != time.Minute ||
		c.MaxTotalSize != 7 || c.OpenFiles != 5 || c.FlushMaxDelay != time.Second {
		t.Errorf("fileConfig = %+v", c)
	}
	f.Timestamps, f.TimestampTZ = "none", "utc"
	if c := fileConfig(f, nil); c.Timestamps || c.Location != time.UTC {
		t.Errorf("fileConfig none/utc = %+v", c)
	}
}

func TestKafkaConfig(t *testing.T) {
	ca, _ := pki.NewCA("kafka-ca")
	client, _ := ca.Client("cf")
	keyPEM, _ := pki.KeyPEM(client)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, b, 0o600)
		return p
	}
	caFile, certFile, keyFile := write("ca.pem", ca.CertPEM()), write("c.crt", pki.CertPEM(client)), write("c.key", keyPEM)
	unset := secret.Ref{Env: "CONFORWARD_TEST_UNSET"}
	base := config.KafkaSink{Brokers: []string{"k:9092"}, Topic: "t", ClientID: "c", Compression: "zstd",
		Linger: config.Duration(time.Millisecond), MaxBufferedBytes: 9}
	with := func(f func(*config.KafkaSink)) config.KafkaSink { k := base; f(&k); return k }
	tests := []struct {
		name string
		k    config.KafkaSink
		want string // SASL mechanism, or error substring
	}{
		{"plain", base, ""},
		{"tls", with(func(k *config.KafkaSink) {
			k.TLS = &config.ClientTLS{CAFile: caFile, CertFile: certFile, KeyFile: secret.Ref{File: keyFile}}
		}), ""},
		{"tls key unresolved", with(func(k *config.KafkaSink) { k.TLS = &config.ClientTLS{CertFile: certFile, KeyFile: unset} }), "CONFORWARD_TEST_UNSET"},
		{"tls bad ca", with(func(k *config.KafkaSink) { k.TLS = &config.ClientTLS{CAFile: keyFile} }), "no certificates"},
		{"scram", with(func(k *config.KafkaSink) {
			k.SASL = &config.SASL{Mechanism: "SCRAM-SHA-512", Username: "cf", Password: secret.Ref{Plain: "pw"}}
		}), "SCRAM-SHA-512"},
		{"oauth", with(func(k *config.KafkaSink) {
			k.SASL = &config.SASL{Mechanism: "OAUTHBEARER", Token: secret.Ref{Plain: "tok"}}
		}), "OAUTHBEARER"},
		{"password unresolved", with(func(k *config.KafkaSink) { k.SASL = &config.SASL{Mechanism: "PLAIN", Password: unset} }), "CONFORWARD_TEST_UNSET"},
		{"token unresolved", with(func(k *config.KafkaSink) { k.SASL = &config.SASL{Mechanism: "OAUTHBEARER", Token: unset} }), "CONFORWARD_TEST_UNSET"},
		{"mechanism", with(func(k *config.KafkaSink) { k.SASL = &config.SASL{Mechanism: "NTLM"} }), "unknown SASL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kc, err := kafkaConfig(tt.k, "cf1", nil, nil)
			switch {
			case err != nil:
				if tt.want == "" || !strings.Contains(err.Error(), tt.want) {
					t.Errorf("err = %v, want %q", err, tt.want)
				}
			case kc.Instance != "cf1" || kc.Topic != "t" || kc.Linger != time.Millisecond || kc.MaxBufferedBytes != 9:
				t.Errorf("kafkaConfig = %+v", kc)
			case tt.k.TLS != nil && (kc.TLS == nil || len(kc.TLS.Certificates) != 1):
				t.Errorf("TLS = %+v", kc.TLS)
			case tt.want != "" && (kc.SASL == nil || kc.SASL.Name() != tt.want):
				t.Errorf("SASL = %v, want %s", kc.SASL, tt.want)
			}
		})
	}
}

func TestHistoryConfig(t *testing.T) {
	k := config.KafkaClient{Brokers: []string{"k:1"}, Topic: "t", ClientID: "ro",
		SASL: &config.SASL{Mechanism: "SCRAM-SHA-256", Username: "ro", Password: secret.Ref{Plain: "pw"}}}
	hc, err := historyConfig(k, slog.Default(), nil)
	if err != nil || hc.Topic != "t" || hc.ClientID != "ro" || len(hc.Brokers) != 1 || hc.SASL.Name() != "SCRAM-SHA-256" || hc.TLS != nil || hc.Logger == nil {
		t.Errorf("historyConfig = %+v, %v", hc, err)
	}
}

func TestNewErrors(t *testing.T) {
	e := newEnv(t, "node1", "127.81.6.1", func(c *fleet.Config) { c.Protocols = []fleet.Protocol{fleet.SSH} })
	e.inventory(map[string]string{"node1": "ssh"})
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	os.Mkdir(filepath.Join(e.dir, "ro"), 0o500)
	feedBusy, err := net.Listen("unix", filepath.Join(e.dir, "busy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer feedBusy.Close()
	tests := []struct {
		name  string
		front bool
		edit  func(string) string
		want  string
	}{
		{"config", false, func(s string) string { return s + "bogus: 1\n" }, "bogus"},
		{"vault", false, func(s string) string { return s + "vault: {addr: http://vault.example}\n" }, "HTTPS root URL"},
		{"file sink", false, func(s string) string {
			return s + "sinks:\n  file: {enabled: true, compress: lz4}\n"
		}, "compress"},
		{"kafka secret", false, func(s string) string {
			return s + "sinks:\n  kafka: {enabled: true, brokers: ['k:1'], sasl: {mechanism: PLAIN, username: u, password: {env: CONFORWARD_TEST_UNSET}}}\n"
		}, "CONFORWARD_TEST_UNSET"},
		{"feed busy", false, func(s string) string {
			// Both sinks are open when the feed fails, so New closes them.
			s += "sinks:\n  file: {enabled: true, root: " + filepath.Join(e.dir, "logs") + "}\n  kafka: {enabled: true, brokers: ['127.0.0.1:1']}\n"
			return strings.Replace(s, filepath.Join(e.dir, "feed.sock"), filepath.Join(e.dir, "busy.sock"), 1)
		}, "another process"},
		{"feed dir", false, func(s string) string {
			return strings.Replace(s, filepath.Join(e.dir, "feed.sock"), filepath.Join(e.dir, "nodir", "feed.sock"), 1)
		}, "feed.socket"},
		{"feed group", false, func(s string) string {
			return strings.Replace(s, "feed: {", "feed: {group: conforward-test-nogroup, ", 1)
		}, "feed.group"},
		{"front config", true, func(s string) string { return s + "bogus: 1\n" }, "bogus"},
		{"history secret", true, func(s string) string {
			return s + "history: {enabled: true, kafka: {brokers: ['k:1'], sasl: {mechanism: PLAIN, username: u, password: {env: CONFORWARD_TEST_UNSET}}}}\n"
		}, "history.kafka"},
		{"host key", true, func(s string) string {
			return strings.Replace(s, filepath.Join(e.dir, "host_key"), filepath.Join(e.dir, "ro", "host_key"), 1)
		}, "console.host_key"},
		{"auth", true, func(s string) string {
			return strings.Replace(s, "  authorized_keys_file: "+filepath.Join(e.dir, "authorized_keys")+"\n", "  authorized_keys_command: relative\n", 1)
		}, "absolute"},
		{"listen", true, func(s string) string {
			return strings.Replace(s, "127.0.0.1:0", busy.Addr().String(), 1)
		}, "console.listen"},
	}
	base := ""
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if base == "" {
				b, _ := os.ReadFile(e.config("node1", ""))
				base = string(b)
			}
			e.write("conforward.yaml", tt.edit(base))
			opts := Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml")}
			var err error
			if tt.front {
				var f *Frontend
				if f, err = NewFrontend(opts); err == nil {
					f.Close()
					t.Fatal("NewFrontend succeeded")
				}
			} else {
				var d *Daemon
				if d, err = New(opts); err == nil {
					d.closeSinks()
					t.Fatal("New succeeded")
				}
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestModeOff runs without a frontend. The file sink and Kafka sink both
// start, and a listener failure cannot end Run.
func TestModeOff(t *testing.T) {
	e := newEnv(t, "node1", "127.81.7.1", func(c *fleet.Config) { c.Protocols = []fleet.Protocol{fleet.SSH} })
	e.inventory(map[string]string{"node1": "ssh"})
	b, _ := os.ReadFile(e.config("node1", "sinks:\n  file: {enabled: true, root: "+filepath.Join(e.dir, "logs")+"}\n"))
	e.write("conforward.yaml", strings.Replace(string(b), "console:\n", "console:\n  mode: off\n", 1))
	d := e.start()
	if d.FeedAddr() != nil || d.front != nil || d.Daemon.feed != nil {
		t.Fatal("feed listens with console.mode off")
	}
	if _, err := NewFrontend(Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml")}); err == nil || !strings.Contains(err.Error(), "console.mode is off") {
		t.Errorf("NewFrontend with console.mode off = %v", err)
	}
	waitFor(t, "node1 up", func() bool {
		c := (backend{d.Daemon}).Console("node1")
		return c != nil && c.Status().BytesIn > 0
	})
	if err := d.stop(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fileText(t, filepath.Join(e.dir, "logs")), "node1 seq=") {
		t.Error("no file output")
	}
}

// TestFilePathError logs a node whose file path leaves the root and
// collects it for the other sinks.
func TestFilePathError(t *testing.T) {
	e := newEnv(t, "node1", "127.81.10.1", func(c *fleet.Config) { c.Protocols = []fleet.Protocol{fleet.SSH} })
	e.inventory(map[string]string{"node1": "ssh"})
	e.config("node1", "sinks:\n  file: {enabled: true, root: "+filepath.Join(e.dir, "logs")+", path: '../{{ name }}'}\n")
	d := e.start()
	e.waitUp(d, "node1")
	if !strings.Contains(e.logs.String(), "must stay under the root") {
		t.Error("no file sink error logged")
	}
}

// TestServeFails ends Run when the feed listener or the frontend
// listener fails.
func TestServeFails(t *testing.T) {
	e := newEnv(t, "node1", "127.81.8.1", func(c *fleet.Config) { c.Protocols = []fleet.Protocol{fleet.SSH} })
	e.inventory(map[string]string{"node1": "ssh"})
	e.config("node1", "")
	d := e.start()
	e.waitUp(d, "node1")
	d.front.ln.Close()
	select {
	case err := <-d.front.done:
		d.front.done <- err
		if err == nil || !strings.Contains(err.Error(), "console.listen") {
			t.Errorf("frontend Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("frontend Run did not end after the listener closed")
	}
	d.ln.Close()
	select {
	case err := <-d.done:
		d.done <- err
		if err == nil || !strings.Contains(err.Error(), "feed.socket") {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end after the listener closed")
	}
}

// TestShard redirects a node another member collects, and reports the shard
// fingerprint in status.
func TestShard(t *testing.T) {
	e := newEnv(t, "node[1-8]", "127.81.9.1", func(c *fleet.Config) { c.Protocols = []fleet.Protocol{fleet.SSH} })
	protos := map[string]string{}
	for _, n := range e.fleet.Nodes {
		protos[n.Name] = "ssh"
	}
	e.inventory(protos)
	e.config("node[1-8]", "shard: {self: a:1, members: [a:1, b:1]}\n")
	d := e.start()
	cfg := d.cfg.Load()
	var remote string
	for _, n := range e.fleet.Nodes {
		if cfg.Owner(n.Name) == "b:1" {
			remote = n.Name
			break
		}
	}
	if remote == "" || len(cfg.Nodes()) == 0 {
		t.Fatalf("shard split: local %d, remote %q", len(cfg.Nodes()), remote)
	}
	out, err := e.ssh(d, "status")
	if err != nil || !strings.Contains(out, `"fingerprint":"`+cfg.ShardMap().Fingerprint()+`"`) {
		t.Errorf("status = %s, %v", out, err)
	}
	out, err = e.ssh(d, "nodes "+remote)
	var rs wire.NodeStatus
	if err != nil || json.Unmarshal([]byte(out), &rs) != nil {
		t.Fatalf("nodes %s = %s, %v", remote, out, err)
	}
	ns := map[string]wire.NodeStatus{remote: rs}
	if ns[remote].Owner != "b:1" || ns[remote].State != wire.StateRemote {
		t.Errorf("nodes %s = %+v", remote, ns[remote])
	}
	if _, err := e.ssh(d, "attach "+remote); err == nil || !strings.Contains(err.Error(), "b:1") {
		t.Errorf("attach %s = %v, want a redirect to b:1", remote, err)
	}
	// Expand is capped, and accepts the whole inventory.
	m := mirrors{d.front.Frontend}
	if names, err := m.Expand("node[1-8]"); err != nil || len(names) != 8 {
		t.Errorf("Expand = %v, %v", names, err)
	}
	if _, err := m.Expand("x[1-100000]"); err == nil {
		t.Error("Expand accepted 100000 names")
	}
}

func TestListenFeed(t *testing.T) {
	dir := t.TempDir()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	own, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "stale.sock"), nil, 0o600)
	os.MkdirAll(filepath.Join(dir, "full.sock", "x"), 0o700)
	tests := []struct {
		name, path, group, want string
	}{
		{"own group", "a.sock", own.Name, ""},
		{"stale", "stale.sock", "", ""},
		{"not a socket", "full.sock", "", "feed.socket"},
		{"no group", "b.sock", "conforward-test-nogroup", "feed.group"},
		{"bad gid", "c.sock", "badgid", "gid"},
	}
	if os.Getuid() != 0 {
		tests = append(tests, struct{ name, path, group, want string }{"foreign group", "d.sock", "root", "feed.socket"})
	}
	lookupGroup = func(name string) (*user.Group, error) {
		if name == "badgid" {
			return &user.Group{Gid: "x", Name: name}, nil
		}
		return user.LookupGroup(name)
	}
	defer func() { lookupGroup = user.LookupGroup }()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(dir, tt.path)
			ln, err := listenFeed(p, tt.group)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("err = %v, want %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			fi, err := os.Stat(p)
			if err != nil || fi.Mode().Perm() != 0o660 {
				t.Errorf("mode = %v, %v", fi.Mode(), err)
			}
		})
	}
}
