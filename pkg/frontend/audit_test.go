package frontend

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/sshauth"

	"github.com/bensallen/conforward/pkg/wire"
)

// auditSink collects the audit records of a JSON logger.
type auditSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (a *auditSink) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.Write(p)
}

func (a *auditSink) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(a, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// records returns the audit records. Other log lines are skipped.
func (a *auditSink) records(t testing.TB) []map[string]any {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []map[string]any
	for _, line := range bytes.Split(a.buf.Bytes(), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if m["log"] == "audit" {
			out = append(out, m)
		}
	}
	return out
}

func (a *auditSink) find(t testing.TB, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range a.records(t) {
		if r["msg"] == event {
			out = append(out, r)
		}
	}
	return out
}

func (a *auditSink) count(t testing.TB) map[string]int {
	t.Helper()
	m := map[string]int{}
	for _, r := range a.records(t) {
		m[r["msg"].(string)]++
	}
	return m
}

func TestParseAuditLevel(t *testing.T) {
	for i, name := range []string{"off", "basic", "access", "all"} {
		l, err := ParseAuditLevel(name)
		if err != nil || l != AuditLevel(i) || l.String() != name {
			t.Errorf("%s: %v, %v", name, l, err)
		}
	}
	if _, err := ParseAuditLevel("verbose"); err == nil {
		t.Error("unknown level accepted")
	}
	for _, l := range []AuditLevel{-1, 4} {
		if s := l.String(); !strings.HasPrefix(s, "AuditLevel(") {
			t.Errorf("String(%d) = %s", l, s)
		}
	}
}

// auditScenario runs commands that produce every audit event.
func auditScenario(t *testing.T, h *harness) {
	con := h.console("node0001")
	ac, bc, rc := h.dial("alice"), h.dial("bob"), h.dial("root")
	l := h.start(ac, "attach node0001", false)
	l.waitErr("mode (rw)")
	l.write("typed")
	waitFor(t, "input", func() bool { return con.input() == "typed" })
	if !l.req("break", nil) {
		t.Error("break refused")
	}
	if !l.req(wire.ReqMode, []byte(`{"mode":"ro"}`)) {
		t.Error("ro refused")
	}
	if l.req("break", nil) {
		t.Error("break accepted read-only")
	}
	if l.req(wire.ReqMode, []byte(`{"mode":"rw"}`)) == false {
		t.Error("rw refused")
	}
	b := h.start(bc, "attach node0001", false)
	b.waitErr("mode (ro)")
	if b.req(wire.ReqMode, []byte(`{"mode":"rw"}`)) {
		t.Error("rw accepted for bob")
	}
	r := h.start(rc, "attach node0001", false)
	r.waitErr("alice is writing")
	if !r.req(wire.ReqTakeover, nil) {
		t.Error("takeover refused")
	}
	for _, x := range []*live{l, b, r} {
		x.detach()
	}
	for _, c := range []*ssh.Client{ac, bc, rc} {
		c.Close()
	}

	runs := []struct {
		user, cmd string
		status    int
	}{
		{"eve", "attach node0001", wire.ExitDenied},
		{"bob", "rw node0001", wire.ExitDenied},
		{"alice", "tail node0001,node0003", 0},
		{"eve", "tail node0001", wire.ExitDenied},
		{"alice", "grep x node0001", 0},
		{"alice", "who", wire.ExitDenied},
		{"root", "who", 0},
		{"alice", "nodes", 0},
		{"alice", "status", 0},
		{"root", "reconnect node0001", 0},
		{"root", "kick --user bob node0002", 0},
		{"root", "rekey node0001", 0},
	}
	for _, x := range runs {
		if got := h.run(x.user, x.cmd); got.status != x.status {
			t.Errorf("%s %q: %+v", x.user, x.cmd, got)
		}
	}

	cfg := &ssh.ClientConfig{User: "mallory", Auth: []ssh.AuthMethod{ssh.PublicKeys(h.key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	if _, err := ssh.Dial("tcp", h.addr, cfg); err == nil {
		t.Error("mallory logged in")
	}
}

func TestAuditLevels(t *testing.T) {
	// The scenario's events and the level that first records them.
	events := map[string]struct {
		level AuditLevel
		n     int
	}{
		"attach":       {AuditBasic, 3},
		"detach":       {AuditBasic, 3},
		"break":        {AuditBasic, 1},
		"mode":         {AuditBasic, 2},
		"takeover":     {AuditBasic, 1},
		"reconnect":    {AuditBasic, 1},
		"kick":         {AuditBasic, 1},
		"rekey":        {AuditBasic, 1},
		"login":        {AuditAccess, 15},
		"logout":       {AuditAccess, 15},
		"login_failed": {AuditAccess, 1},
		// attach x2, break, mode, tail, who.
		"denied": {AuditAccess, 6},
		"tail":   {AuditAccess, 1},
		"grep":   {AuditAccess, 1},
		"who":    {AuditAll, 1},
		"nodes":  {AuditAll, 1},
		"status": {AuditAll, 1},
	}
	for _, level := range []AuditLevel{AuditOff, AuditBasic, AuditAccess, AuditAll} {
		t.Run(level.String(), func(t *testing.T) {
			sink := &auditSink{}
			h := historyHarness(t, &fakeHistory{}, func(c *Config) {
				c.Logger = sink.logger()
				c.AuditLevel = level
				c.RWExclusive = true
			})
			auditScenario(t, h)
			want := map[string]int{}
			for e, x := range events {
				if x.level <= level {
					want[e] = x.n
				}
			}
			waitFor(t, "audit records", func() bool { return maps.Equal(sink.count(t), want) })
		})
	}
}

func TestAuditRecords(t *testing.T) {
	sink := &auditSink{}
	h := historyHarness(t, &fakeHistory{}, func(c *Config) {
		c.Logger = sink.logger()
		c.AuditLevel = AuditAll
		c.RWExclusive = true
	})
	auditScenario(t, h)
	waitFor(t, "logouts", func() bool { return len(sink.find(t, "logout")) == 15 })

	check := func(event string, want map[string]any) {
		t.Helper()
		for _, r := range sink.find(t, event) {
			match := true
			for k, v := range want {
				if r[k] != v {
					match = false
				}
			}
			if match {
				return
			}
		}
		t.Errorf("no %s record with %v in %v", event, want, sink.find(t, event))
	}
	check("detach", map[string]any{"user": "alice", "node": "node0001", "bytes_in": float64(5)})
	check("attach", map[string]any{"user": "bob", "node": "node0001", "mode": "ro", "requested": "auto"})
	check("takeover", map[string]any{"user": "root", "node": "node0001", "from": "alice"})
	check("mode", map[string]any{"user": "alice", "mode": "ro"})
	check("denied", map[string]any{"user": "eve", "command": "attach", "nodes": "node0001"})
	check("denied", map[string]any{"user": "bob", "command": "attach", "mode": "rw"})
	check("denied", map[string]any{"user": "alice", "command": "break"})
	check("denied", map[string]any{"user": "bob", "command": "mode", "mode": "rw"})
	check("denied", map[string]any{"user": "eve", "command": "tail", "nodes": "node0001"})
	check("denied", map[string]any{"user": "alice", "command": "who"})
	check("tail", map[string]any{"user": "alice", "expr": "node0001,node0003", "nodes": "node[0001,0003]", "lines": float64(10)})
	check("grep", map[string]any{"user": "alice", "pattern": "x", "nodes": "node0001"})
	check("kick", map[string]any{"user": "root", "target_user": "bob", "nodes": "node0002"})
	check("login", map[string]any{"user": "root", "method": "cert"})
	check("login_failed", map[string]any{"user": "mallory", "attempts": float64(1)})

	fp := ssh.FingerprintSHA256(h.key.PublicKey())
	lf := sink.find(t, "login_failed")[0]
	if keys, _ := lf["refused"].([]any); len(keys) != 1 || keys[0] != fp {
		t.Errorf("login_failed refused %v, want [%s]", lf["refused"], fp)
	}
	check("login", map[string]any{"user": "alice", "fingerprint": fp, "failed_attempts": float64(0)})
	// Every record of a connection carries its ID, and IDs differ.
	ids := map[string]bool{}
	for _, r := range sink.find(t, "login") {
		ids[r["conn"].(string)] = true
	}
	if len(ids) != 15 {
		t.Errorf("%d distinct connection IDs, want 15", len(ids))
	}
	for _, r := range sink.records(t) {
		if r["msg"] == "login_failed" {
			continue
		}
		if !ids[r["conn"].(string)] || r["remote"] == "" {
			t.Errorf("record without a known connection: %v", r)
		}
	}
}

// TestAuditLoginKeys checks the fingerprints in login records: the
// accepted key, the refused keys, and the certified key of a
// certificate.
func TestAuditLoginKeys(t *testing.T) {
	good, bad := signer(t), signer(t)
	ca := signer(t)
	cert := &ssh.Certificate{Key: good.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"root"},
		ValidBefore: ssh.CertTimeInfinity, KeyId: "root-cert"}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, good)
	if err != nil {
		t.Fatal(err)
	}
	sink := &auditSink{}
	h := newHarness(t, func(c *Config) {
		c.Logger, c.AuditLevel = sink.logger(), AuditAccess
		c.Auth = func(cm ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if _, isCert := k.(*ssh.Certificate); isCert || bytes.Equal(k.Marshal(), good.PublicKey().Marshal()) {
				return sshauth.Permissions(&sshauth.Identity{User: cm.User(), Method: "key"}), nil
			}
			return nil, errors.New("key not authorized")
		}
	})
	dial := func(user string, keys ...ssh.Signer) error {
		c, err := ssh.Dial("tcp", h.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(keys...)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial("alice", bad, good); err != nil {
		t.Fatal(err)
	}
	if err := dial("root", certSigner); err != nil {
		t.Fatal(err)
	}
	if err := dial("mallory", bad); err == nil {
		t.Fatal("bad key accepted")
	}
	waitFor(t, "records", func() bool {
		return len(sink.find(t, "logout")) == 2 && len(sink.find(t, "login_failed")) == 1
	})

	goodFP, badFP := ssh.FingerprintSHA256(good.PublicKey()), ssh.FingerprintSHA256(bad.PublicKey())
	want := map[string][2]any{
		"alice": {goodFP, []any{badFP}},
		"root":  {goodFP, nil},
	}
	for _, r := range sink.find(t, "login") {
		w := want[r["user"].(string)]
		if r["fingerprint"] != w[0] || !reflect.DeepEqual(r["refused"], w[1]) {
			t.Errorf("login %v, want fingerprint %v refused %v", r, w[0], w[1])
		}
	}
	lf := sink.find(t, "login_failed")
	if len(lf) != 1 || !reflect.DeepEqual(lf[0]["refused"], []any{badFP}) || lf[0]["fingerprint"] != nil {
		t.Errorf("login_failed %v", lf)
	}
}

func TestAuditRefusedKeysCap(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, func(c *Config) { c.Logger, c.AuditLevel = sink.logger(), AuditAccess })
	keys := make([]ssh.Signer, maxRefusedKeys+2)
	for i := range keys {
		keys[i] = signer(t)
	}
	ssh.Dial("tcp", h.addr, &ssh.ClientConfig{User: "mallory", Auth: []ssh.AuthMethod{ssh.PublicKeys(keys...)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	waitFor(t, "login_failed", func() bool { return len(sink.find(t, "login_failed")) == 1 })
	if r := sink.find(t, "login_failed")[0]["refused"].([]any); len(r) != maxRefusedKeys {
		t.Errorf("%d refused keys, want %d", len(r), maxRefusedKeys)
	}
}

func TestSetAuditLevel(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, func(c *Config) { c.Logger = sink.logger() })
	h.run("alice", "status")
	h.srv.SetAuditLevel(AuditAll)
	h.run("alice", "status")
	waitFor(t, "records", func() bool { return len(sink.find(t, "logout")) >= 1 })
	if c := sink.count(t); c["status"] != 1 || c["login"] != 1 {
		t.Errorf("records %v", c)
	}
}

func TestConnID(t *testing.T) {
	if got := connID([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9}); got != "0102030405060708" {
		t.Errorf("connID = %s", got)
	}
	if got := connID([]byte{0xab}); got != "ab" {
		t.Errorf("short connID = %s", got)
	}
}
