package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/crypto/ssh"

	mockconsole "github.com/bensallen/conforward/pkg/mock/console"
	"github.com/bensallen/conforward/pkg/mock/fleet"
	"github.com/bensallen/conforward/pkg/wire"
)

const topic = "conforward.console"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// env is a config directory, a mock fleet, and an SSH user key.
type env struct {
	t     *testing.T
	dir   string
	fleet *fleet.Fleet
	key   ssh.Signer
	logs  *syncBuf
	user  string
}

// newEnv starts a fleet with every protocol on fixed ports at base, one
// loopback IP per node. opts adjust the fleet config.
func newEnv(t *testing.T, nodes, base string, opts ...func(*fleet.Config)) *env {
	t.Helper()
	fc := fleet.Config{
		Nodes:     nodes,
		BaseIP:    netip.MustParseAddr(base),
		SSHPort:   2200,
		IPMIPort:  6230,
		WSPort:    8443,
		Generator: &mockconsole.Generator{Interval: 20 * time.Millisecond},
	}
	for _, o := range opts {
		o(&fc)
	}
	f, err := fleet.Start(fc)
	if err != nil {
		t.Skipf("mock fleet: %v", err)
	}
	t.Cleanup(f.Close)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(priv)
	e := &env{t: t, dir: t.TempDir(), fleet: f, key: key, logs: &syncBuf{}, user: "alice"}
	e.write("authorized_keys", string(ssh.MarshalAuthorizedKey(key.PublicKey())))
	e.write("password", "ADMIN")
	os.Mkdir(filepath.Join(e.dir, "inv"), 0o755)
	return e
}

func (e *env) write(name, data string) string {
	e.t.Helper()
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// inventory writes nodes.yaml. Each node uses its fleet IP and the BMC
// password file.
func (e *env) inventory(protos map[string]string) {
	var b strings.Builder
	for _, n := range e.fleet.Nodes {
		proto, ok := protos[n.Name]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "%s:\n  bmc: %s\n  bmcuser: ADMIN\n  bmcpassword: {file: %s}\n  conforward: {protocol: %s}\n",
			n.Name, n.IP, filepath.Join(e.dir, "password"), proto)
	}
	e.write("inv/nodes.yaml", b.String())
}

// config writes conforward.yaml with the given sections after a base that
// collects collect and enables the console.
func (e *env) config(collect, extra string) string {
	return e.write("conforward.yaml", fmt.Sprintf(`instance: cf-test
inventory: inv
collect: '%s'
defaults:
  reconnect: {min: 50ms, max: 200ms}
  ssh: {port: 2200, host_key_check: tofu, tofu_file: %s}
  ipmi: {port: 6230}
  websocket: {port: 8443, tls: {insecure_skip_verify: true}}
feed: {socket: %s}
console:
  listen: 127.0.0.1:0
  host_key: %s
  authorized_keys_file: %s
  scrollback: 64KiB
  policy:
    - {nodes: '*', users: [alice], access: rw}
admin: {users: [alice]}
%s`, collect, filepath.Join(e.dir, "tofu"), filepath.Join(e.dir, "feed.sock"), filepath.Join(e.dir, "host_key"), filepath.Join(e.dir, "authorized_keys"), extra))
}

func (e *env) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// running is a Daemon whose Run is in progress, with a Frontend whose
// Run is in progress unless console.mode is off.
type running struct {
	*Daemon
	cancel context.CancelFunc
	done   chan error
	front  *runningFront
}

// runningFront is a Frontend whose Run is in progress.
type runningFront struct {
	*Frontend
	cancel context.CancelFunc
	done   chan error
}

func (e *env) start() *running {
	e.t.Helper()
	d, err := New(Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml"), Version: "test", Logger: e.logger()})
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{Daemon: d, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- d.Run(ctx) }()
	if d.feed != nil {
		r.front = e.startFront()
	}
	e.t.Cleanup(func() { r.stop() })
	return r
}

func (e *env) startFront() *runningFront {
	e.t.Helper()
	f, err := NewFrontend(Options{ConfigPath: filepath.Join(e.dir, "conforward.yaml"), Version: "test", Logger: e.logger()})
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &runningFront{Frontend: f, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- f.Run(ctx) }()
	e.t.Cleanup(func() { r.stop() })
	return r
}

// Addr returns the frontend's SSH address.
func (r *running) Addr() net.Addr { return r.front.Addr() }

func (r *running) stop() error {
	if r.front != nil {
		if err := r.front.stop(); err != nil {
			return err
		}
	}
	r.cancel()
	return wait(r.done, "daemon")
}

func (r *runningFront) stop() error {
	r.cancel()
	return wait(r.done, "frontend")
}

func wait(done chan error, what string) error {
	select {
	case err := <-done:
		done <- err
		return err
	case <-time.After(15 * time.Second):
		panic(what + " did not stop")
	}
}

// ssh runs a frontend command and returns its stdout.
func (e *env) ssh(d *running, cmd string) (string, error) {
	e.t.Helper()
	c, err := ssh.Dial("tcp", d.Addr().String(), &ssh.ClientConfig{
		User:            e.user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(e.key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		return "", err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	var out, errb bytes.Buffer
	s.Stdout, s.Stderr = &out, &errb
	err = s.Run(cmd)
	if err != nil {
		return out.String(), fmt.Errorf("%w: %s", err, errb.String())
	}
	return out.String(), nil
}

func (e *env) nodes(d *running) map[string]wire.NodeStatus {
	e.t.Helper()
	out, err := e.ssh(d, "nodes")
	if err != nil {
		e.t.Fatal(err)
	}
	m := map[string]wire.NodeStatus{}
	dec := json.NewDecoder(strings.NewReader(out))
	for {
		var ns wire.NodeStatus
		if err := dec.Decode(&ns); err == io.EOF {
			return m
		} else if err != nil {
			e.t.Fatal(err)
		}
		m[ns.Name] = ns
	}
}

func (e *env) waitUp(d *running, names ...string) {
	e.t.Helper()
	waitFor(e.t, fmt.Sprint(names, " up"), func() bool {
		ns := e.nodes(d)
		for _, n := range names {
			if ns[n].State != "up" || ns[n].BytesIn == 0 {
				return false
			}
		}
		return true
	})
}

// fileText returns the decompressed contents of every file under dir.
func fileText(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	filepath.WalkDir(dir, func(p string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		z, err := zstd.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer z.Close()
		io.Copy(&b, z)
		return nil
	})
	return b.String()
}

func TestRunAllProtocols(t *testing.T) {
	e := newEnv(t, "node[1-3]", "127.81.0.1")
	e.inventory(map[string]string{"node1": "ssh", "node2": "ipmi", "node3": "websocket"})
	kc, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(4, topic))
	if err != nil {
		t.Fatal(err)
	}
	defer kc.Close()
	logs := filepath.Join(e.dir, "logs")
	e.config("node[1-3]", fmt.Sprintf(`sinks:
  file: {enabled: true, root: %s, flush_max_delay: 0s}
  kafka: {enabled: true, brokers: [%s], linger: 10ms}
history: {enabled: true}
`, logs, kc.ListenAddrs()[0]))
	d := e.start()
	e.waitUp(d, "node1", "node2", "node3")
	// The frontend reads the sink's records back from Kafka.
	waitFor(t, "grep", func() bool {
		out, err := e.ssh(d, "grep --since 1h seq= node2")
		return err == nil && strings.Contains(out, "seq=")
	})

	out, err := e.ssh(d, "status")
	if err != nil || !strings.Contains(out, `"instance":"cf-test"`) || !strings.Contains(out, `"consoles":3`) || !strings.Contains(out, `"version":"test"`) {
		t.Fatalf("status = %s, %v", out, err)
	}
	if out, err := e.ssh(d, "tail -n 1 node[1-3]"); err != nil || strings.Count(out, "seq=") != 3 {
		t.Fatalf("tail = %q, %v", out, err)
	}

	// Input reaches the console through the frontend.
	c, _ := ssh.Dial("tcp", d.Addr().String(), &ssh.ClientConfig{User: "alice", Auth: []ssh.AuthMethod{ssh.PublicKeys(e.key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	s, _ := c.NewSession()
	in, _ := s.StdinPipe()
	if err := s.Start("rw node1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "input", func() bool {
		in.Write([]byte("x"))
		return bytes.Contains(e.fleet.Node("node1").Console.Input(), []byte("x"))
	})
	c.Close()

	if err := d.stop(); err != nil {
		t.Fatal(err)
	}
	text := fileText(t, logs)
	for _, n := range []string{"node1", "node2", "node3"} {
		if !strings.Contains(text, " "+n+" seq=") {
			t.Errorf("files lack %s output", n)
		}
	}
	if strings.Count(text, "[conforward disconnected: collector stopped]") != 3 {
		t.Errorf("files lack the stop events:\n%s", text)
	}

	cl, _ := kgo.NewClient(kgo.SeedBrokers(kc.ListenAddrs()...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	defer cl.Close()
	protos := map[string]string{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for len(protos) < 3 && ctx.Err() == nil {
		cl.PollFetches(ctx).EachRecord(func(r *kgo.Record) {
			for _, h := range r.Headers {
				if h.Key == "proto" {
					protos[string(r.Key)] = string(h.Value)
				}
			}
		})
	}
	if protos["node1"] != "ssh" || protos["node2"] != "ipmi" || protos["node3"] != "websocket" {
		t.Errorf("kafka protos = %v", protos)
	}
}
