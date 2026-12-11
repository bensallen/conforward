package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/secret"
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
	want := []Node{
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
	want = append(want, Node{Name: "login01", BMC: "login01-ipmi", Protocol: ProtocolIPMI, ReconnectMin: 2 * time.Second, ReconnectMax: 10 * time.Minute,
		IPMI: &IPMI{Port: 623, User: "ADMIN", Password: secret.Ref{File: "/etc/conforward/creds/login01"}, CipherSuite: -1, Steal: true}})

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

func TestEmptyAndHostnameFallback(t *testing.T) {
	old := hostname
	hostname = func() (string, error) { return "", errors.New("no") }
	defer func() { hostname = old }()
	c, err := Parse([]byte("console: {mode: off}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Instance != "localhost" || len(c.Nodes()) != 0 {
		t.Fatalf("instance %q nodes %d", c.Instance, len(c.Nodes()))
	}
	if _, err := Parse(nil); err == nil {
		t.Fatal("empty config should need console auth or mode: off")
	}
}

const base = "console: {mode: off}\n"

const sshOK = `
defaults:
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
		{"shard range", "shard: {index: 2, count: 2}", "0 <= index < count"},
		{"shard members", "shard: {index: 0, count: 2, members: [a]}", "members lists 1"},
		{"negative limit", "bmc_limits: {default: {max_sessions: -1}}", "must not be negative"},
		{"timestamps", "sinks: {file: {timestamps: epoch}}", "sinks.file.timestamps"},
		{"tz", "sinks: {file: {timestamp_tz: mars}}", "timestamp_tz"},
		{"compress", "sinks: {file: {compress: lzma}}", "sinks.file.compress"},
		{"file path", "sinks: {file: {path: '{{.Host'}}", "sinks.file.path"},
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
		{"console mode", "console: {mode: maybe, trusted_user_ca_keys: /ca}", "console.mode"},
		{"policy access", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: '*', users: [a], access: admin}]}", "access"},
		{"policy who", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: '*', access: ro}]}", "needs users or groups"},
		{"policy nodes", "console: {mode: rw, authorized_keys_file: /a, policy: [{nodes: 'n[1-', users: [a], access: ro}]}", "policy[0]"},
		{"metrics tls", "metrics: {tls: {cert_file: /c}}", "metrics.tls"},
		{"metrics tls plain", "metrics: {tls: {cert_file: /c, key_file: x}}", "allow_plaintext_secrets"},
		{"group nodeset", "bmc_groups: [{nodes: 'n[1-'}]", "bmc_groups[0]"},
		{"group empty nodeset", "bmc_groups: [{nodes: ' , '}]", "is empty"},
		{"override nodeset", sshOK + "bmc_groups: [{nodes: n1, bmc: b}]\nbmc_overrides: {'n[1-': {}}", "bmc_overrides"},
		{"override unknown node", sshOK + "bmc_groups: [{nodes: n1, bmc: b}]\nbmc_overrides: {n2: {}}", "not in any bmc_groups"},
		{"override overlap", sshOK + "bmc_groups: [{nodes: 'n[1-2]', bmc: b}]\nbmc_overrides: {'n[1-2]': {}, n1: {}}", "is in both"},
		{"limits nodeset", sshOK + "bmc_groups: [{nodes: n1, bmc: b}]\nbmc_limits: {'b[1-': {}}", "bmc_limits"},
		{"no bmc", sshOK + "bmc_groups: [{nodes: n1}]", "bmc is not set"},
		{"bad regex", sshOK + "bmc_groups: [{nodes: n1, bmc: b, host_regex: '('}]", "host_regex"},
		{"regex no match", sshOK + "bmc_groups: [{nodes: n1, bmc: b, host_regex: '^x$'}]", "does not match"},
		{"bad bmc template", sshOK + "bmc_groups: [{nodes: n1, bmc: '{{.Nope}}'}]", "node n1"},
		{"bad bmc parse", sshOK + "bmc_groups: [{nodes: n1, bmc: '{{'}]", "node n1"},
		{"reconnect order", sshOK + "bmc_groups: [{nodes: n1, bmc: b, reconnect: {min: 5s, max: 1s}}]", "min <= max"},
		{"protocol", sshOK + "bmc_groups: [{nodes: n1, bmc: b, protocol: telnet}]", "unknown protocol"},
		{"ssh user template", sshOK + "bmc_groups: [{nodes: n1, bmc: b, ssh: {user: '{{.Cap.x}}'}}]", "map has no entry"},
		{"ssh secret template", sshOK + "bmc_groups: [{nodes: n1, bmc: b, ssh: {auth: {password: {file: '{{.Cap.x}}'}}}}]", "map has no entry"},
		{"ssh port", sshOK + "bmc_groups: [{nodes: n1, bmc: b, ssh: {port: 0}}]", "ssh.port"},
		{"ssh user", "defaults: {ssh: {known_hosts: /kh, auth: {key_file: /k}}}\nbmc_groups: [{nodes: n1, bmc: b}]", "ssh.user is required"},
		{"ssh auth", "defaults: {ssh: {user: u, known_hosts: /kh}}\nbmc_groups: [{nodes: n1, bmc: b}]", "ssh.auth"},
		{"ssh plain", "defaults: {ssh: {user: u, known_hosts: /kh, auth: {password: pw}}}\nbmc_groups: [{nodes: n1, bmc: b}]", "allow_plaintext_secrets"},
		{"ssh known_hosts", "defaults: {ssh: {user: u, auth: {agent: true}}}\nbmc_groups: [{nodes: n1, bmc: b}]", "known_hosts is required"},
		{"ssh host_key_check", "defaults: {ssh: {user: u, auth: {agent: true}, host_key_check: maybe}}\nbmc_groups: [{nodes: n1, bmc: b}]", "ssh.host_key_check"},
		{"ssh tofu_file", "defaults: {ssh: {user: u, auth: {agent: true}, host_key_check: tofu, tofu_file: \"\"}}\nbmc_groups: [{nodes: n1, bmc: b}]", "tofu_file is required"},
		{"ipmi password", "bmc_groups: [{nodes: n1, bmc: b, protocol: ipmi}]", "ipmi.password is required"},
		{"ipmi port", "bmc_groups: [{nodes: n1, bmc: b, protocol: ipmi, ipmi: {port: 70000, password: {env: X}}}]", "ipmi.port"},
		{"ipmi suite", "bmc_groups: [{nodes: n1, bmc: b, protocol: ipmi, ipmi: {password: {env: X}, cipher_suite: '4'}}]", "cipher_suite"},
		{"ipmi suite text", "bmc_groups: [{nodes: n1, bmc: b, protocol: ipmi, ipmi: {password: {env: X}, cipher_suite: best}}]", "cipher_suite"},
		{"ws none", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket}]", "set client_cert/client_key or user/password"},
		{"ws cert pair", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {auth: {client_cert: /c}}}]", "client_cert and client_key"},
		{"ws basic pair", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {auth: {user: root}}}]", "user and password"},
		{"ws path", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {path: console0, auth: {user: u, password: {env: X}}}}]", "must start with /"},
		{"ws port", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {port: -1, auth: {user: u, password: {env: X}}}}]", "websocket.port"},
		{"ws pin", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {tls: {pin_sha256: abc}, auth: {user: u, password: {env: X}}}}]", "pin_sha256"},
		{"ws pin insecure", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {tls: {pin_sha256: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', insecure_skip_verify: true}, auth: {user: u, password: {env: X}}}}]", "exclusive"},
		{"ws plain", "bmc_groups: [{nodes: n1, bmc: b, protocol: websocket, websocket: {auth: {user: u, password: pw}}}]", "allow_plaintext_secrets"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			y := tt.yaml
			if !strings.Contains(y, "console:") {
				y = base + y
			}
			_, err := Parse([]byte(y))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestMergeLayers(t *testing.T) {
	y := base + sshOK + `
allow_plaintext_secrets: true
bmc_groups:
  - nodes: "n[1-3]"
    bmc: "{{.Host}}-bmc"
    ssh: {auth: {password: pw}}
  - nodes: "n[2-3]"
    ssh: {port: 22}
  - nodes: "n3"
    enabled: false
bmc_overrides:
  n2: {ssh: {auth: {password: {env: N2}}}}
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	got := c.Nodes()
	if len(got) != 2 {
		t.Fatalf("nodes = %+v", got)
	}
	if s := got[0].SSH; s.Port != 2200 || s.Password != (secret.Ref{Plain: "pw"}) || s.KeyFile != "/k" {
		t.Errorf("n1 = %+v", s)
	}
	if s := got[1].SSH; s.Port != 22 || s.Password != (secret.Ref{Env: "N2"}) {
		t.Errorf("n2 = %+v", s)
	}
}

func TestGSSAPI(t *testing.T) {
	y := base + "sinks: {kafka: {enabled: true, brokers: [k], sasl: {mechanism: GSSAPI, username: cf, gssapi: {realm: EXAMPLE, keytab: /kt}}}}"
	if _, err := Parse([]byte(y)); err != nil {
		t.Fatal(err)
	}
}

func TestManyNodeErrorsTruncated(t *testing.T) {
	_, err := Parse([]byte(base + sshOK + "bmc_groups: [{nodes: 'n[1-100]'}]"))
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
	changed.Shard.Index = 1
	changed.Console.Policy = nil
	got := RestartRequired(old, changed)
	want := []string{"shard", "console.listen", "sinks.kafka"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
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
		if _, err := Parse([]byte(base + "sinks: {file: {" + y + "}}")); err == nil {
			t.Errorf("%s: expected error", y)
		}
	}
}

func TestHostKeyCheckOverride(t *testing.T) {
	y := base + `
defaults: {ssh: {user: u, auth: {agent: true}, known_hosts: /kh}}
bmc_groups:
  - nodes: "n[1-2]"
    bmc: "{{.Host}}-bmc"
bmc_overrides:
  n2: {ssh: {host_key_check: tofu, known_hosts: ""}}
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	n := c.Nodes()
	if n[0].SSH.HostKeyCheck != "strict" || n[1].SSH.HostKeyCheck != "tofu" || n[1].SSH.TOFUFile != tofuFile {
		t.Fatalf("got %+v %+v", n[0].SSH, n[1].SSH)
	}
}
