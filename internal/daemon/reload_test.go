package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/bensallen/conforward/pkg/collector"
	"github.com/bensallen/conforward/pkg/frontend"
)

func TestReload(t *testing.T) {
	e := newEnv(t, "node[1-3]", "127.81.1.1")
	e.inventory(map[string]string{"node1": "ssh", "node2": "ssh", "node3": "websocket"})
	kc, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, topic))
	if err != nil {
		t.Fatal(err)
	}
	defer kc.Close()
	logs := filepath.Join(e.dir, "logs")
	sinks := fmt.Sprintf(`sinks:
  file: {enabled: true, root: %s, flush_max_delay: 0s}
  kafka: {enabled: true, brokers: [%s], linger: 10ms}
`, logs, kc.ListenAddrs()[0])
	e.config("node[1-2]", sinks)
	d := e.start()
	e.waitUp(d, "node1", "node2")
	ring1 := backend{d.Daemon}.Console("node1").Ring()

	// An invalid config leaves the running one in effect.
	e.config("node[1-2]", sinks+"bogus: 1\n")
	if err := d.Reload(); err == nil {
		t.Fatal("Reload accepted an invalid config")
	}
	e.config("node[1-2]", sinks+"shard: {self: a:1, members: [a:1, b:1]}\n")
	if err := d.Reload(); err == nil || !strings.Contains(err.Error(), "shard") {
		t.Fatalf("Reload with a shard change: %v", err)
	}
	e.config("node[1-2]", sinks+"vault: {addr: https://vault.example}\n")
	if err := d.Reload(); err == nil || !strings.Contains(err.Error(), "vault changed") {
		t.Fatalf("Reload with a Vault change: %v", err)
	}

	// Remove node2, move node1 to websocket, add node3, and change a setting
	// that needs a restart.
	e.inventory(map[string]string{"node1": "websocket", "node2": "ssh", "node3": "websocket"})
	e.config("node[1,3]", strings.Replace(sinks, "linger: 10ms", "linger: 20ms", 1))
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.logs.String(), "setting=sinks.kafka") {
		t.Error("no restart warning for sinks.kafka")
	}
	waitFor(t, "node1 on websocket", func() bool {
		ns := e.nodes(d)
		_, has2 := ns["node2"]
		return !has2 && ns["node1"].State == "up" && ns["node1"].Connects == 1 && ns["node3"].State == "up"
	})
	// The ring outlives the protocol change, so sinks and attached users
	// continue.
	if (backend{d.Daemon}).Console("node1").Ring() != ring1 {
		t.Error("node1 ring replaced on reload")
	}
	if c := (backend{d.Daemon}).Console("node2"); c != nil {
		t.Errorf("Console(node2) = %v", c)
	}

	// An unchanged config changes nothing. An unreadable TOFU file is
	// logged, and the learned keys stay in effect.
	tofu := filepath.Join(e.dir, "tofu")
	os.Remove(tofu)
	os.Mkdir(tofu, 0o700)
	defer os.Remove(tofu)
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.logs.String(), "added=0 removed=0 changed=0") {
		t.Error("an unchanged reload changed consoles")
	}
	if !strings.Contains(e.logs.String(), `msg="reload host keys"`) {
		t.Error("no log for the unreadable TOFU file")
	}
	if err := d.stop(); err != nil {
		t.Fatal(err)
	}
	text := fileText(t, filepath.Join(logs, "node2"))
	if !strings.HasSuffix(text, "[conforward disconnected: collector stopped]\n") {
		t.Errorf("node2 file does not end with the stop event:\n%s", text)
	}

	cl, _ := kgo.NewClient(kgo.SeedBrokers(kc.ListenAddrs()...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	protos := map[string]bool{}
	for !protos["websocket"] && ctx.Err() == nil {
		cl.PollFetches(ctx).EachRecord(func(r *kgo.Record) {
			if string(r.Key) == "node1" {
				protos[header(r, "proto")] = true
			}
		})
	}
	if !protos["ssh"] || !protos["websocket"] {
		t.Errorf("node1 kafka protos = %v, want ssh and websocket", protos)
	}
}

func header(r *kgo.Record, k string) string {
	for _, h := range r.Headers {
		if h.Key == k {
			return string(h.Value)
		}
	}
	return ""
}

func TestReloadBeforeRun(t *testing.T) {
	e := newEnv(t, "node1", "127.81.2.1")
	e.inventory(map[string]string{"node1": "ssh"})
	e.config("node1", "")
	d, err := New(Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml"), Logger: e.logger()})
	if err != nil {
		t.Fatal(err)
	}
	defer d.closeSinks()
	b, _ := os.ReadFile(filepath.Join(e.dir, "conforward.yaml"))
	e.write("conforward.yaml", strings.Replace(string(b), "console:\n", "console:\n  mode: ro\n", 1))
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	if d.cfg.Load().Console.Mode != "ro" || len(d.consoles) != 0 {
		t.Error("Reload before Run did not store the config, or started consoles")
	}
}

func TestRekey(t *testing.T) {
	e := newEnv(t, "node[1-2]", "127.81.3.1")
	e.inventory(map[string]string{"node1": "ssh", "node2": "websocket"})
	e.config("node[1-2]", "")
	d := e.start()
	e.waitUp(d, "node1", "node2")
	if out, err := e.ssh(d, "rekey node1"); err != nil || !strings.Contains(out, "node1") {
		t.Fatalf("rekey = %q, %v", out, err)
	}
	waitFor(t, "relearned key", func() bool {
		return strings.Count(e.logs.String(), "learned host key") == 2
	})
	b := backend{d.Daemon}
	if err := b.Rekey("node2"); !errors.Is(err, errNoTOFU) {
		t.Errorf("Rekey(websocket) = %v", err)
	}
	if err := b.Rekey("nope"); err == nil {
		t.Error("Rekey(nope) succeeded")
	}
	// A console whose TOFU store failed to load has no store to forget from.
	d.mu.Lock()
	hk := d.hostKeys[filepath.Join(e.dir, "tofu")]
	delete(d.hostKeys, filepath.Join(e.dir, "tofu"))
	d.mu.Unlock()
	if err := b.Rekey("node1"); !errors.Is(err, errNoTOFU) {
		t.Errorf("Rekey without a store = %v", err)
	}
	d.mu.Lock()
	d.hostKeys[filepath.Join(e.dir, "tofu")] = hk
	d.mu.Unlock()
	// Forget fails to write the TOFU file in a read-only directory.
	os.Remove(filepath.Join(e.dir, "tofu"))
	os.Mkdir(filepath.Join(e.dir, "tofu"), 0o500)
	if err := b.Rekey("node1"); err == nil {
		t.Error("Rekey with an unwritable TOFU file succeeded")
	}

	c := b.Console("node2")
	if err := c.Break(context.Background()); !errors.Is(err, collector.ErrUnsupported) {
		t.Errorf("websocket Break = %v", err)
	}
}

// TestFrontendReload applies a policy change in the frontend, and keeps
// the running config for a config the frontend rejects.
func TestFrontendReload(t *testing.T) {
	e := newEnv(t, "node1", "127.81.11.1")
	e.inventory(map[string]string{"node1": "ssh"})
	e.config("node1", "")
	d := e.start()
	if d.FeedAddr() == nil {
		t.Fatal("no feed address")
	}
	e.waitUp(d, "node1")
	f := d.front
	base, _ := os.ReadFile(filepath.Join(e.dir, "conforward.yaml"))
	tests := []struct {
		name, old, new, want string
	}{
		{"invalid", "", "bogus: 1\n", "bogus"},
		{"shard", "", "shard: {self: a:1, members: [a:1, b:1]}\n", "shard"},
		{"vault", "", "vault: {addr: https://vault.example}\n", "vault changed"},
		{"mode off", "console:\n", "console:\n  mode: off\n", "console.mode is off"},
	}
	for _, tt := range tests {
		s := string(base) + tt.new
		if tt.old != "" {
			s = strings.Replace(string(base), tt.old, tt.new, 1)
		}
		e.write("conforward.yaml", s)
		if err := f.Reload(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: Reload = %v, want %q", tt.name, err, tt.want)
		}
	}
	if _, err := e.ssh(d, "nodes"); err != nil {
		t.Fatalf("nodes after rejected reloads: %v", err)
	}

	// Alice loses console access, and the audit level changes. A listen
	// change needs a restart.
	if !f.srv.Auditing(frontend.AuditAccess) || f.srv.Auditing(frontend.AuditAll) {
		t.Error("default audit level is not access")
	}
	s := strings.Replace(string(base), "users: [alice], access: rw", "users: [bob], access: rw", 1)
	s = strings.Replace(s, "127.0.0.1:0", "127.0.0.1:1", 1) + "audit: {level: all}\n"
	e.write("conforward.yaml", s)
	if err := f.Reload(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.logs.String(), "setting=console") {
		t.Error("no restart warning for console")
	}
	if !f.srv.Auditing(frontend.AuditAll) {
		t.Error("reload did not apply the audit level")
	}
	if out, err := e.ssh(d, "tail -n 1 node1"); err == nil {
		t.Errorf("tail after revoke = %q", out)
	}
}

// TestFrontendFirst starts the frontend before the collector. Consoles
// appear once the collector listens on the feed socket.
func TestFrontendFirst(t *testing.T) {
	e := newEnv(t, "node1", "127.81.12.1")
	e.inventory(map[string]string{"node1": "ssh"})
	e.config("node1", "")
	f := e.startFront()
	d, err := New(Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml"), Logger: e.logger()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{Daemon: d, cancel: cancel, done: make(chan error, 1), front: f}
	go func() { r.done <- d.Run(ctx) }()
	defer r.stop()
	e.waitUp(r, "node1")

	g, err := NewFrontend(Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
}
