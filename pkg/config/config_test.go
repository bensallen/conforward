package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/authz"
	"github.com/bensallen/node_inventory/secret"
	"github.com/bensallen/nodeset"
)

func init() {
	hostname = func() (string, error) { return "cfhost", nil }
}

const tofuFile = "/var/lib/conforward/known_hosts.tofu"

func TestLoadExample(t *testing.T) {
	c, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Instance != "cf-cfhost" || c.Sinks.Kafka.ClientID != "conforward-cfhost" {
		t.Fatalf("instance %q client_id %q", c.Instance, c.Sinks.Kafka.ClientID)
	}
	if n := c.InventorySize(); n != len(c.Inv().Nodes()) || n == 0 {
		t.Errorf("InventorySize = %d", n)
	}
	want := []Node{
		{Name: "login01", BMC: "login01-ipmi", Protocol: ProtocolIPMI, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
			IPMI: &IPMI{Port: 623, User: "ADMIN", Password: secret.Ref{File: "/etc/conforward/creds/login01"}, CipherSuite: -1, Steal: true}},
		{Name: "node0001", BMC: "node0001-bmc", Protocol: ProtocolSSH, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
			SSH: &SSH{Port: 2200, User: "root", Password: secret.Ref{Credential: "openbmc-root"}, KnownHosts: "/var/lib/conforward/known_hosts", HostKeyCheck: "strict", TOFUFile: tofuFile}},
		{Name: "node0002", BMC: "10.1.2.2", Protocol: ProtocolSSH, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
			SSH: &SSH{Port: 2200, User: "root", Password: secret.Ref{Credential: "openbmc-root"}, KnownHosts: "/var/lib/conforward/known_hosts", HostKeyCheck: "strict", TOFUFile: tofuFile}},
		{Name: "node0003", BMC: "node0003.mgmt.example", Protocol: ProtocolWebsocket, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
			Websocket: &Websocket{Port: 443, Path: "/console0", ClientCert: "/etc/conforward/tls/bmc-client.crt",
				ClientKey: secret.Ref{Credential: "bmc-client-key"}, CAFile: "/etc/conforward/tls/bmc-ca.pem"}},
		{Name: "node0004", BMC: "node0004.mgmt.example", Protocol: ProtocolWebsocket, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
			Websocket: &Websocket{Port: 443, Path: "/console0", ClientCert: "/etc/conforward/tls/bmc-client.crt",
				ClientKey: secret.Ref{Credential: "bmc-client-key"}, CAFile: "/etc/conforward/tls/bmc-ca.pem"}},
	}
	for _, n := range []string{"x1000c0s0b0n0", "x1000c0s0b0n1", "x1000c0s1b0n0", "x1000c0s1b0n1"} {
		want = append(want, Node{Name: n, BMC: n[:len(n)-2], Protocol: ProtocolSSH, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
			SSH: &SSH{Port: 22, User: n[len(n)-2:], KeyFile: "/etc/conforward/keys/bmc_ed25519", KnownHosts: "/var/lib/conforward/known_hosts", HostKeyCheck: "strict", TOFUFile: tofuFile}})
	}

	got := c.Nodes()
	if len(got) != len(want) {
		t.Fatalf("got %d nodes, want %d", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("node %d:\n got %+v %+v %+v %+v\nwant %+v %+v %+v %+v", i,
				got[i], got[i].SSH, got[i].IPMI, got[i].Websocket, want[i], want[i].SSH, want[i].IPMI, want[i].Websocket)
		}
	}

	if l := c.Limit("x1000c0s1b0"); l.MaxSessions != 4 || l.LoginInterval.D() != 500*time.Millisecond {
		t.Errorf("limit = %+v", l)
	}
	if l := c.Limit("node0001-bmc"); l != (Limit{}) {
		t.Errorf("default limit = %+v", l)
	}
	f := c.Sinks.File
	if f.Retention.MaxAge.D() != 90*24*time.Hour || f.Retention.MaxTotalSize != 2<<30 || f.Timestamps != "rfc3339" || f.Root != "/var/log/conforward" || f.FlushMaxDelay.D() != 30*time.Second {
		t.Errorf("file sink = %+v", f)
	}
	path, err := c.FilePath("x1000c0s0b0n1")(map[string]any{"year": "2026", "date": "2026-12-11"})
	if err != nil || path != "x1000c0/x1000c0s0b0n1/2026/x1000c0s0b0n1-2026-12-11.log" {
		t.Errorf("FilePath = %q, %v", path, err)
	}
	if _, err := c.FilePath("nope")(nil); err == nil {
		t.Error("FilePath of unknown node succeeded")
	}
	if c.Inv() == nil {
		t.Error("Inv is nil")
	}
	if c.Console.Mode != "rw" || c.Console.Listen != ":2222" || c.Metrics.Listen != "127.0.0.1:9180" || c.Sinks.Kafka.SASL.GSSAPI.ServiceName != "kafka" {
		t.Errorf("defaults: console %+v metrics %+v", c.Console, c.Metrics)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
	p := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(p, []byte("bogus: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("err = %v", err)
	}
}

// parseT parses cfg with an inventory holding nodes. It adds the base
// console setting and collect: n1 unless cfg sets them.
func parseT(t *testing.T, cfg, nodes string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nodes.yaml"), []byte(nodes), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "console:") {
		cfg = base + cfg
	}
	if !strings.Contains(cfg, "collect:") {
		cfg += "\ncollect: n1"
	}
	if !strings.Contains(cfg, "inventory:") {
		cfg += "\ninventory: " + dir
	}
	return Parse([]byte(cfg))
}

func TestEmptyAndHostnameFallback(t *testing.T) {
	old := hostname
	hostname = func() (string, error) { return "", errors.New("no") }
	defer func() { hostname = old }()
	c, err := parseT(t, "", "n1: {conforward: {enabled: false}}")
	if err != nil {
		t.Fatal(err)
	}
	if c.Instance != "localhost" || len(c.Nodes()) != 0 {
		t.Fatalf("instance %q nodes %d", c.Instance, len(c.Nodes()))
	}
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "inventory and collect are required") {
		t.Fatalf("empty config: %v", err)
	}
}

func TestVaultConfig(t *testing.T) {
	c, err := parseT(t, "vault: {addr: https://vault.example, namespace: example, max_concurrent: 4}", "n1: {bmc: b, bmcuser: u, bmcpassword: {vault: app/data/bmc, key: password}, conforward: {protocol: ipmi}}")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.Nodes()[0].IPMI.Password, (secret.Ref{Vault: "app/data/bmc", Key: "password"}); got != want {
		t.Fatalf("password = %+v, want %+v", got, want)
	}
	if c.Vault == nil || c.Vault.Addr != "https://vault.example" || c.Vault.Namespace != "example" || c.Vault.MaxConcurrent != 4 {
		t.Fatalf("vault = %+v", c.Vault)
	}
	if _, err := parseT(t, "", "n1: {bmc: b, bmcpassword: {vault: app/data/bmc}, conforward: {protocol: ipmi}}"); err == nil || !strings.Contains(err.Error(), "require the vault configuration") {
		t.Fatalf("missing Vault configuration: %v", err)
	}
	if _, err := parseT(t, "vault: {addr: http://vault.example}", "n1: {conforward: {enabled: false}}"); err == nil || !strings.Contains(err.Error(), "HTTPS root URL") {
		t.Fatalf("invalid Vault address: %v", err)
	}
	if _, err := parseT(t, "vault: {addr: https://vault.example, unknown: true}", "n1: {conforward: {enabled: false}}"); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown Vault setting: %v", err)
	}
}

func TestRelativeInventory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "inv"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inv", "nodes.yaml"), []byte("n1: {conforward: {enabled: false}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(base+"inventory: inv\ncollect: n1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
}

const base = "console: {mode: off}\n"

const sshOK = `
defaults:
  protocol: ssh
  ssh: {user: root, known_hosts: /kh, auth: {key_file: /k}}
`

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"unknown key", "nope: 1", "field nope not found"},
		{"bad duration", "defaults: {reconnect: {min: soon}}", "invalid duration"},
		{"shard member key", "shard: {members: [{name: a, port: 1}]}", "field port not found in shard member"},
		{"shard member list", "shard: {members: [[a]]}", "must be a string or a mapping"},
		{"shard member nested", "shard: {members: [{name: [a]}]}", "must be a scalar"},
		{"shard weight", "shard: {members: [{name: a, weight: lots}]}", "cannot unmarshal"},
		{"negative limit", "bmc_limits: {default: {max_sessions: -1}}", "must not be negative"},
		{"timestamps", "sinks: {file: {timestamps: epoch}}", "sinks.file.timestamps"},
		{"tz", "sinks: {file: {timestamp_tz: mars}}", "timestamp_tz"},
		{"compress", "sinks: {file: {compress: lzma}}", "sinks.file.compress"},
		{"file path", "sinks: {file: {path: '{{ name '}}", "sinks.file.path"},
		{"file negative", "sinks: {file: {retention: {max_files: -1}}}", "must not be negative"},
		{"flush delay negative", "sinks: {file: {flush_max_delay: -1s}}", "flush_max_delay"},
		{"kafka brokers", "sinks: {kafka: {enabled: true}}", "brokers: required"},
		{"kafka compression", "sinks: {kafka: {enabled: true, brokers: [k], compression: brotli}}", "sinks.kafka.compression"},
		{"kafka tls pair", "sinks: {kafka: {enabled: true, brokers: [k], tls: {cert_file: /c}}}", "set together"},
		{"kafka tls plain key", "sinks: {kafka: {enabled: true, brokers: [k], tls: {cert_file: /c, key_file: pem}}}", "allow_plaintext_secrets"},
		{"sasl scram", "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: SCRAM-SHA-256}}}", "username and password"},
		{"sasl plain secret", "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: PLAIN, username: u, password: p}}}", "allow_plaintext_secrets"},
		{"sasl oauth", "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: OAUTHBEARER}}}", "needs token"},
		{"sasl oauth plain", "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: OAUTHBEARER, token: t}}}", "allow_plaintext_secrets"},
		{"sasl gssapi", "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: GSSAPI}}}", "gssapi.realm"},
		{"sasl mech", "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: NTLM}}}", "sasl.mechanism"},
		{"history brokers", "history: {enabled: true}", "history.kafka.brokers: required"},
		{"history sasl", "history: {enabled: true, kafka: {brokers: [k], sasl: {mechanism: NTLM}}}", "history.kafka.sasl.mechanism"},
		{"history tls", "history: {enabled: true, kafka: {brokers: [k], tls: {cert_file: /c}}}", "history.kafka.tls"},
		{"history limits", "history: {enabled: true, kafka: {brokers: [k]}, max_reads: -1}", "must be positive"},
		{"history unknown", "history: {kafka: {compression: zstd}}", "compression"},
		{"console mode", "console: {mode: maybe, trusted_user_ca_keys: /ca}", "console.mode"},
		{"feed relative", "feed: {socket: feed.sock}", "feed.socket"},
		{"audit level", "audit: {level: verbose}", "audit.level"},
		{"audit unknown", "audit: {file: /a}", "file"},
		{"feed long", "feed: {socket: /" + strings.Repeat("x", 107) + "}", "feed.socket"},
		{"policy access", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: '*', users: [a], access: admin}]}", "access"},
		{"policy who", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: '*', access: ro}]}", "needs users or groups"},
		{"policy nodes", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: 'n[1-', users: [a], access: ro}]}", "policy[0]"},
		{"policy group", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: '@nope', users: [a], access: ro}]}", "policy[0]"},
		{"metrics tls", "metrics: {tls: {cert_file: /c}}", "metrics.tls"},
		{"metrics tls plain", "metrics: {tls: {cert_file: /c, key_file: x}}", "allow_plaintext_secrets"},
		{"no inventory", "inventory: /nonexistent", "inventory:"},
		{"collect nodeset", "collect: 'n[1-'", "collect:"},
		{"collect group", "collect: '@nope'", "collect:"},
		{"limits nodeset", "bmc_limits: {'b[1-': {}}", "bmc_limits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseT(t, tt.yaml, "n1: {bmc: b}")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestNodeErrors(t *testing.T) {
	const ws = "n1: {bmc: b, conforward: {protocol: websocket, websocket: "
	tests := []struct {
		name  string
		cfg   string
		nodes string
		want  string
	}{
		{"not in inventory", sshOK, "n2: {bmc: b}", "node n1: in collect but not in the inventory"},
		{"no bmc", sshOK, "n1: {}", "bmc is not set"},
		{"bmc type", sshOK, "n1: {bmc: 1}", "want a string"},
		{"bad bmc template", sshOK, "n1: {bmc: '{{ nope }}'}", "node n1"},
		{"unknown key", sshOK, "n1: {bmc: b, conforward: {nope: 1}}", "conforward.nope"},
		{"wrong type", sshOK, "n1: {bmc: b, conforward: {ssh: {port: x}}}", "conforward.ssh.port"},
		{"section not map", sshOK, "n1: {bmc: b, conforward: 1}", "want a map"},
		{"duration type", sshOK, "n1: {bmc: b, conforward: {reconnect: {min: 1}}}", "duration must be a string"},
		{"duration value", sshOK, "n1: {bmc: b, conforward: {reconnect: {min: soon}}}", "invalid duration"},
		{"reconnect order", sshOK, "n1: {bmc: b, conforward: {reconnect: {min: 5s, max: 1s}}}", "min <= max"},
		{"protocol", sshOK, "n1: {bmc: b, conforward: {protocol: telnet}}", "unknown protocol"},
		{"ssh port", sshOK, "n1: {bmc: b, conforward: {ssh: {port: 0}}}", "ssh.port"},
		{"ssh user", "defaults: {protocol: ssh, ssh: {known_hosts: /kh, auth: {key_file: /k}}}", "n1: {bmc: b}", "ssh.user is required"},
		{"ssh auth", "defaults: {protocol: ssh, ssh: {user: u, known_hosts: /kh}}", "n1: {bmc: b}", "ssh.auth"},
		{"ssh plain", "defaults: {protocol: ssh, ssh: {user: u, known_hosts: /kh}}", "n1: {bmc: b, bmcpassword: pw}", "allow_plaintext_secrets"},
		{"ssh known_hosts", "defaults: {protocol: ssh, ssh: {user: u, auth: {agent: true}}}", "n1: {bmc: b}", "known_hosts is required"},
		{"ssh host_key_check", "defaults: {protocol: ssh, ssh: {user: u, auth: {agent: true}, host_key_check: maybe}}", "n1: {bmc: b}", "ssh.host_key_check"},
		{"ssh tofu_file", "defaults: {protocol: ssh, ssh: {user: u, auth: {agent: true}, host_key_check: tofu, tofu_file: \"\"}}", "n1: {bmc: b}", "tofu_file is required"},
		{"ipmi password", "", "n1: {bmc: b, conforward: {protocol: ipmi}}", "ipmi.password is required"},
		{"ipmi port", "", "n1: {bmc: b, bmcpassword: {env: X}, conforward: {protocol: ipmi, ipmi: {port: 70000}}}", "ipmi.port"},
		{"ipmi suite", "", "n1: {bmc: b, bmcpassword: {env: X}, conforward: {protocol: ipmi, ipmi: {cipher_suite: 4}}}", "cipher_suite"},
		{"ipmi suite text", "", "n1: {bmc: b, bmcpassword: {env: X}, conforward: {protocol: ipmi, ipmi: {cipher_suite: best}}}", "cipher_suite"},
		{"ipmi suite type", "", "n1: {bmc: b, bmcpassword: {env: X}, conforward: {protocol: ipmi, ipmi: {cipher_suite: 1.5}}}", "string or an integer"},
		{"ws none", "", ws + "{}}}", "set client_cert/client_key or user/password"},
		{"ws cert pair", "", ws + "{auth: {client_cert: /c}}}}", "client_cert and client_key"},
		{"ws basic pair", "", ws + "{auth: {user: root}}}}", "user and password"},
		{"ws path", "", "n1: {bmc: b, bmcuser: u, bmcpassword: {env: X}, conforward: {protocol: websocket, websocket: {path: console0}}}", "must start with /"},
		{"ws port", "", "n1: {bmc: b, bmcuser: u, bmcpassword: {env: X}, conforward: {protocol: websocket, websocket: {port: -1}}}", "websocket.port"},
		{"ws pin", "", "n1: {bmc: b, bmcuser: u, bmcpassword: {env: X}, conforward: {protocol: websocket, websocket: {tls: {pin_sha256: abc}}}}", "pin_sha256"},
		{"ws pin insecure", "", "n1: {bmc: b, bmcuser: u, bmcpassword: {env: X}, conforward: {protocol: websocket, websocket: {tls: {pin_sha256: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', insecure_skip_verify: true}}}}", "exclusive"},
		{"ws plain", "", ws + "{auth: {user: u, password: pw}}}}", "allow_plaintext_secrets"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseT(t, tt.cfg, tt.nodes)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestBuiltinDefaultWebsocket(t *testing.T) {
	c, err := parseT(t, "allow_plaintext_secrets: true", "n1: {bmc: bmc1, bmcuser: ADMIN, bmcpassword: pw}")
	if err != nil {
		t.Fatal(err)
	}
	n := c.Nodes()[0]
	if n.Protocol != ProtocolWebsocket || n.SSH != nil || n.IPMI != nil {
		t.Fatalf("default protocol = %q", n.Protocol)
	}
	w := n.Websocket
	if w.Port != 443 || w.Path != "/console0" || w.User != "ADMIN" || w.Password != (secret.Ref{Plain: "pw"}) {
		t.Errorf("websocket = %+v", w)
	}
}

func TestCredentialFallback(t *testing.T) {
	c, err := parseT(t, "allow_plaintext_secrets: true\ncollect: 'n[1-5]'\ndefaults: {ssh: {known_hosts: /kh}}", `
'n[1-5]': {bmc: '{{ name }}-bmc', bmcuser: root, bmcpassword: pw, conforward: {protocol: ssh}}
n2: {conforward: {ssh: {user: other, auth: {password: {env: N2}}}}}
n3: {conforward: {protocol: ipmi, ipmi: {cipher_suite: 3}}}
n4: {conforward: {protocol: websocket}}
n5: {conforward: {protocol: websocket, websocket: {auth: {client_cert: /c, client_key: {env: K}}}}}
`)
	if err != nil {
		t.Fatal(err)
	}
	got := c.Nodes()
	if s := got[0].SSH; s.User != "root" || s.Password != (secret.Ref{Plain: "pw"}) || got[0].BMC != "n1-bmc" {
		t.Errorf("n1 = %+v", s)
	}
	if s := got[1].SSH; s.User != "other" || s.Password != (secret.Ref{Env: "N2"}) {
		t.Errorf("n2 = %+v", s)
	}
	if s := got[2].IPMI; s.User != "root" || s.Password != (secret.Ref{Plain: "pw"}) || s.CipherSuite != 3 {
		t.Errorf("n3 = %+v", s)
	}
	if s := got[3].Websocket; s.User != "root" || s.Password != (secret.Ref{Plain: "pw"}) {
		t.Errorf("n4 = %+v", s)
	}
	if s := got[4].Websocket; s.User != "" || !s.Password.IsZero() || s.ClientKey != (secret.Ref{Env: "K"}) {
		t.Errorf("n5 = %+v", s)
	}
}

func TestGSSAPI(t *testing.T) {
	y := "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: GSSAPI, username: cf, gssapi: {realm: EXAMPLE, keytab: /kt}}}}"
	if _, err := parseT(t, y, "n1: {conforward: {enabled: false}}"); err != nil {
		t.Fatal(err)
	}
}

func TestManyNodeErrorsTruncated(t *testing.T) {
	_, err := parseT(t, sshOK+"collect: 'n[1-100]'", "'n[1-100]': {}")
	if err == nil || !strings.Contains(err.Error(), "and 80 more errors") {
		t.Fatalf("err = %v", err)
	}
}

func TestRestartRequired(t *testing.T) {
	old, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	same, _ := Load("testdata/example.yaml")
	if got := RestartRequired(old, same); len(got) != 0 {
		t.Fatalf("same config: %v", got)
	}
	changed, _ := Load("testdata/example.yaml")
	changed.Console.Listen = ":2223"
	changed.Sinks.Kafka.Brokers = []string{"other:9093"}
	changed.Shard.Self = "cf2.example:2222"
	changed.Console.Policy = nil
	changed.Console.Scrollback = 1 << 20
	if got, want := RestartRequired(old, changed), []string{"shard", "sinks.kafka"}; !slices.Equal(got, want) {
		t.Fatalf("collector: got %v, want %v", got, want)
	}
	if got, want := FrontendRestartRequired(old, changed), []string{"shard", "console"}; !slices.Equal(got, want) {
		t.Fatalf("frontend: got %v, want %v", got, want)
	}
	if got := FrontendRestartRequired(old, same); len(got) != 0 {
		t.Fatalf("frontend, same config: %v", got)
	}
	for _, tt := range []struct {
		name   string
		change func(c *Config)
		want   []string
	}{
		{"file path", func(c *Config) { c.Sinks.File.Path = "{{ name }}.log" }, nil},
		{"file retention", func(c *Config) { c.Sinks.File.Retention.MaxFiles = 7 }, []string{"sinks.file"}},
		{"ro", func(c *Config) { c.Console.Mode = "ro" }, nil},
		{"off", func(c *Config) { c.Console.Mode = "off" }, []string{"console.mode"}},
		{"feed", func(c *Config) { c.Feed.Socket = "/run/x.sock" }, []string{"feed"}},
		{"vault", func(c *Config) { c.Vault = &secret.VaultConfig{Addr: "https://vault.example"} }, []string{"vault"}},
		{"listen", func(c *Config) { c.Console.Listen = ":1" }, nil},
	} {
		changed, _ = Load("testdata/example.yaml")
		tt.change(changed)
		if got := RestartRequired(old, changed); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
	for _, tt := range []struct {
		name   string
		change func(c *Config)
		want   []string
	}{
		{"ro", func(c *Config) { c.Console.Mode = "ro" }, nil},
		{"off", func(c *Config) { c.Console.Mode = "off" }, []string{"console"}},
		{"policy", func(c *Config) { c.Console.Policy = nil }, nil},
		{"feed", func(c *Config) { c.Feed.Socket = "/run/x.sock" }, []string{"feed"}},
		{"kafka", func(c *Config) { c.Sinks.Kafka.Brokers = nil }, nil},
		{"history", func(c *Config) { c.History.MaxReads = 9 }, []string{"history"}},
		{"vault", func(c *Config) { c.Vault = &secret.VaultConfig{Addr: "https://vault.example"} }, []string{"vault"}},
	} {
		changed, _ = Load("testdata/example.yaml")
		tt.change(changed)
		if got := FrontendRestartRequired(old, changed); !slices.Equal(got, tt.want) {
			t.Errorf("frontend %s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestUnits(t *testing.T) {
	durs := []struct {
		in   string
		want time.Duration
		err  bool
	}{
		{"1s", time.Second, false},
		{"90d", 90 * 24 * time.Hour, false},
		{"1d12h", 36 * time.Hour, false},
		{"0", 0, false},
		{"xd", 0, true},
		{"-1d", 0, true},
		{"1dfoo", 0, true},
		{"soon", 0, true},
	}
	for _, tt := range durs {
		got, err := ParseDuration(tt.in)
		if (err != nil) != tt.err || got.D() != tt.want {
			t.Errorf("ParseDuration(%q) = %v, %v", tt.in, got, err)
		}
	}
	sizes := []struct {
		in   string
		want Size
		err  bool
	}{
		{"1024", 1024, false},
		{"64KiB", 64 << 10, false},
		{"64MiB", 64 << 20, false},
		{"2GiB", 2 << 30, false},
		{"1TiB", 1 << 40, false},
		{"5MB", 5e6, false},
		{"10 B", 10, false},
		{"KiB", 0, true},
		{"-1", 0, true},
		{"9999999TiB", 0, true},
	}
	for _, tt := range sizes {
		got, err := ParseSize(tt.in)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ParseSize(%q) = %v, %v", tt.in, got, err)
		}
	}
	if v, _ := Duration(time.Minute).MarshalYAML(); v != "1m0s" {
		t.Errorf("MarshalYAML = %v", v)
	}
	for _, y := range []string{"rotate: {interval: [1]}", "rotate: {max_size: [1]}", "rotate: {max_size: lots}"} {
		if _, err := parseT(t, "sinks: {file: {"+y+"}}", "n1: {}"); err == nil {
			t.Errorf("%s: expected error", y)
		}
	}
}

func TestHostKeyCheckOverride(t *testing.T) {
	c, err := parseT(t, "defaults: {protocol: ssh, ssh: {user: u, auth: {agent: true}, known_hosts: /kh}}\ncollect: 'n[1-2]'", `
'n[1-2]': {bmc: '{{ name }}-bmc'}
n2: {conforward: {ssh: {host_key_check: tofu, known_hosts: ""}}}
`)
	if err != nil {
		t.Fatal(err)
	}
	n := c.Nodes()
	if n[0].SSH.HostKeyCheck != "strict" || n[1].SSH.HostKeyCheck != "tofu" || n[1].SSH.TOFUFile != tofuFile {
		t.Fatalf("got %+v %+v", n[0].SSH, n[1].SSH)
	}
}

func TestFilePathErrors(t *testing.T) {
	for src, want := range map[string]string{"'{{ nope }}'": "undefined", "'{{ nodeindex }}'": "want a string"} {
		c, err := parseT(t, "sinks: {file: {path: "+src+"}}", "n1: {conforward: {enabled: false}}")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.FilePath("n1")(map[string]any{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", src, err, want)
		}
	}
}

func TestPolicy(t *testing.T) {
	y := `console:
  mode: rw
  authorized_keys_file: /a
  policy:
    - {nodes: '*', groups: [admins], access: rw}
    - {nodes: '@login', users: [alice], access: rw}
    - {nodes: 'n[1-2]', groups: [staff], access: ro}
admin: {users: [root]}
`
	c, err := parseT(t, y, "'n[1-4]': {conforward: {enabled: false}}")
	if err == nil || !strings.Contains(err.Error(), "console.policy[1]") {
		t.Fatalf("unknown group: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "groups.yaml"), []byte("login: 'n[3-4]'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nodes.yaml"), []byte("'n[1-4]': {conforward: {enabled: false}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = parseT(t, y+"inventory: "+dir+"\n", "")
	if err != nil {
		t.Fatal(err)
	}
	p := c.Policy()
	alice := authz.Identity{User: "alice", Groups: []string{"staff"}}
	tests := []struct {
		id   authz.Identity
		node string
		want authz.Access
	}{
		{authz.Identity{User: "x", Groups: []string{"admins"}}, "anything", authz.RW},
		{alice, "n3", authz.RW},
		{alice, "n1", authz.RO},
		{alice, "n5", authz.None},
	}
	for _, tt := range tests {
		if got := p.Access(tt.id, tt.node); got != tt.want {
			t.Errorf("Access(%s, %s) = %v, want %v", tt.id.User, tt.node, got, tt.want)
		}
	}
	if !p.Admin(authz.Identity{User: "root"}) || p.Admin(alice) {
		t.Error("admin")
	}

	c, err = parseT(t, "console: {mode: ro, authorized_keys_file: /a, policy: [{nodes: '*', users: [a], access: rw}]}", "n1: {conforward: {enabled: false}}")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Policy().Access(authz.Identity{User: "a"}, "n1"); got != authz.RO {
		t.Errorf("mode ro: %v", got)
	}
}

func TestShard(t *testing.T) {
	nodes := "'n[1-40]': {bmc: '{{ name }}-bmc'}\n"
	cf3, _ := nodeset.Parse("n[1-20]")
	all := map[string]bool{}
	for _, self := range []string{"cfhost:2222", "cf2:2222", "cf3:2222"} {
		y := sshOK + "shard:\n  self: " + self + "\n  members: [cfhost:2222, cf2:2222, {name: cf3:2222, weight: 2, nodes: 'n[1-20]'}]\ncollect: 'n[1-40]'\n"
		if self == "cfhost:2222" {
			y = strings.Replace(y, "  self: cfhost:2222\n", "", 1) // matched by host name
		}
		c, err := parseT(t, y, nodes)
		if err != nil {
			t.Fatal(err)
		}
		m := c.ShardMap()
		if m.Self() != self {
			t.Errorf("Self = %s, want %s", m.Self(), self)
		}
		for _, n := range c.Nodes() {
			if all[n.Name] {
				t.Errorf("%s collected twice", n.Name)
			}
			all[n.Name] = true
			if o, _ := m.Owner(n.Name, n.BMC); o != self {
				t.Errorf("%s: owner %s, collected by %s", n.Name, o, self)
			}
			if self == "cf3:2222" && !cf3.Contains(n.Name) {
				t.Errorf("%s collected by cf3 outside its nodes", n.Name)
			}
		}
		if len(c.Nodes()) == 0 {
			t.Errorf("%s collects nothing", self)
		}
		mine := map[string]bool{}
		for _, n := range c.Nodes() {
			mine[n.Name] = true
		}
		for i := 1; i <= 40; i++ {
			name := fmt.Sprintf("n%d", i)
			o, _ := m.Owner(name, name+"-bmc")
			if got := c.Owner(name); mine[name] && got != "" || !mine[name] && got != o {
				t.Errorf("%s: Owner(%s) = %q, shard owner %s", self, name, got, o)
			}
		}
	}
	if c, _ := parseT(t, sshOK+"collect: 'n[1-40]'", nodes); c.Owner("n1") != "" {
		t.Errorf("Owner without shard = %q", c.Owner("n1"))
	}
	if len(all) != 40 {
		t.Errorf("collected %d of 40 nodes", len(all))
	}

	c, err := parseT(t, sshOK+"collect: 'n[1-40]'", nodes)
	if err != nil || c.ShardMap() != nil || len(c.Nodes()) != 40 {
		t.Errorf("no shard section: %v %v", c.ShardMap(), err)
	}

	tests := []struct {
		name, yaml, want string
	}{
		{"bad nodes", "shard: {self: a, members: [a, {name: b, nodes: '@nope'}]}", "shard.members[1]"},
		{"no host match", "shard: {members: [a, b]}", "host cfhost matches no member"},
		{"not a member", "shard: {self: c, members: [a, b]}", `self "c" is not a member`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseT(t, tt.yaml, nodes); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}

	old := hostname
	hostname = func() (string, error) { return "", errors.New("no") }
	defer func() { hostname = old }()
	if _, err := parseT(t, "shard: {members: [a]}", nodes); err == nil || !strings.Contains(err.Error(), "set shard.self") {
		t.Errorf("hostname error: %v", err)
	}
}

func TestHistory(t *testing.T) {
	tests := []struct {
		name string
		y    string
		want History
	}{
		{"defaults from sink", "sinks: {kafka: {enabled: true, brokers: [k1, k2], topic: t1, sasl: {mechanism: GSSAPI, username: cf, gssapi: {realm: R, keytab: /kt}}}}\nhistory: {enabled: true}",
			History{Enabled: true, Kafka: KafkaClient{Brokers: []string{"k1", "k2"}, Topic: "t1", ClientID: "conforward-frontend-cfhost"},
				MaxScanBytes: 256 << 20, MaxTailBytes: 32 << 20, MaxReads: 4, MaxReadsPerUser: 2}},
		{"own connection", "history: {enabled: true, max_scan_bytes: 1GiB, max_tail_bytes: 8MiB, max_reads: 9, max_reads_per_user: 3, kafka: {brokers: [h], topic: t2, client_id: 'ro-${HOSTNAME}', sasl: {mechanism: GSSAPI, username: ro, gssapi: {realm: R, keytab: /kt}}}}",
			History{Enabled: true, Kafka: KafkaClient{Brokers: []string{"h"}, Topic: "t2", ClientID: "ro-cfhost",
				SASL: func() *SASL {
					s := &SASL{Mechanism: "GSSAPI", Username: "ro"}
					s.GSSAPI.Realm, s.GSSAPI.Keytab, s.GSSAPI.ServiceName = "R", "/kt", "kafka"
					return s
				}()},
				MaxScanBytes: 1 << 30, MaxTailBytes: 8 << 20, MaxReads: 9, MaxReadsPerUser: 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := parseT(t, tt.y, "n1: {conforward: {enabled: false}}")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c.History, tt.want) {
				t.Errorf("got %+v %+v, want %+v %+v", c.History, c.History.Kafka.SASL, tt.want, tt.want.Kafka.SASL)
			}
		})
	}
}
