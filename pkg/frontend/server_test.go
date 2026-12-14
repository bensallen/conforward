package frontend

import (
	"context"
	"errors"
	"net"
	"os/user"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bensallen/conforward/pkg/sshauth"
)

func TestLookupGroups(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := LookupGroups(cur.Username)
	if err != nil || len(g) == 0 {
		t.Errorf("LookupGroups(%s) = %v, %v", cur.Username, g, err)
	}

	defer func(u, i, g any) {
		lookupUser = u.(func(string) (*user.User, error))
		groupIDs = i.(func(*user.User) ([]string, error))
		lookupGroupID = g.(func(string) (*user.Group, error))
	}(lookupUser, groupIDs, lookupGroupID)

	errX := errors.New("x")
	lookupUser = func(string) (*user.User, error) { return nil, errX }
	if _, err := LookupGroups("u"); err != errX {
		t.Errorf("user lookup error: %v", err)
	}
	lookupUser = func(string) (*user.User, error) { return &user.User{}, nil }
	groupIDs = func(*user.User) ([]string, error) { return nil, errX }
	if _, err := LookupGroups("u"); err != errX {
		t.Errorf("group ids error: %v", err)
	}
	groupIDs = func(*user.User) ([]string, error) { return []string{"1", "2"}, nil }
	lookupGroupID = func(id string) (*user.Group, error) {
		if id == "2" {
			return nil, errX
		}
		return &user.Group{Name: "g" + id}, nil
	}
	if g, err := LookupGroups("u"); !reflect.DeepEqual(g, []string{"g1"}) || !errors.Is(err, errX) {
		t.Errorf("partial: %v, %v", g, err)
	}
}

func TestGroups(t *testing.T) {
	h := newHarness(t, func(c *Config) {
		c.Groups = func(u string) ([]string, error) {
			if u == "root" {
				return []string{"wheel", "admins"}, errors.New("partial")
			}
			return nil, errors.New("no such user")
		}
	})
	// root keeps its NSS groups despite the error, plus its cert group.
	if r := h.run("root", "who"); r.status != 0 {
		t.Errorf("root: %+v", r)
	}
	if r := h.run("bob", "status"); r.status != 0 {
		t.Errorf("bob: %+v", r)
	}
	got := h.srv.groups(&sshauth.Identity{User: "root", CertGroups: []string{"admins", "ops"}})
	if !reflect.DeepEqual(got, []string{"admins", "ops", "wheel"}) {
		t.Errorf("groups %v", got)
	}
}

func TestHandshakeFailures(t *testing.T) {
	noIdentity := func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return &ssh.Permissions{}, nil }
	h := newHarness(t, func(c *Config) { c.Auth = noIdentity })
	cfg := &ssh.ClientConfig{User: "alice", Auth: []ssh.AuthMethod{ssh.PublicKeys(h.key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
	c, err := ssh.Dial("tcp", h.addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The server drops the connection right after auth.
	if err := c.Wait(); err == nil {
		t.Error("connection without identity stayed open")
	}

	h2 := newHarness(t, nil)
	cfg.User = "mallory"
	if _, err := ssh.Dial("tcp", h2.addr, cfg); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("unknown user: %v", err)
	}
}

func TestHandshakeLimit(t *testing.T) {
	h := newTunedHarness(t, func(c *Config) { c.MaxHandshakes = 1 }, func(s *Server) { s.handshakeTimeout = time.Second })
	// A silent client holds the only handshake slot until it times out.
	idle, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	waitFor(t, "slot taken", func() bool { return len(h.srv.handshakes) == 1 })
	nc, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if n, err := nc.Read(buf); err == nil {
		t.Errorf("over-limit connection got %q", buf[:n])
	}
	nc.Close()
	// After the timeout the slot is free again.
	waitFor(t, "slot freed", func() bool { return len(h.srv.handshakes) == 0 })
	h.run("alice", "status")
}

func TestServeListenerError(t *testing.T) {
	s, err := New(Config{HostKey: signer(t), Auth: users{}.auth, Backend: &fakeBackend{}, Policy: defaultPolicy(), Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ln.Close()
	if err := s.Serve(context.Background(), ln); err == nil {
		t.Error("Serve on a closed listener returned nil")
	}
}

func TestKeepalive(t *testing.T) {
	h := newTunedHarness(t, nil, func(s *Server) { s.keepaliveInterval = 20 * time.Millisecond })
	c := h.dial("alice")
	// x/crypto clients answer keepalives with a failure reply, which counts
	// as alive.
	time.Sleep(100 * time.Millisecond)
	if _, _, err := c.SendRequest("ping", true, nil); err != nil {
		t.Fatalf("connection dropped while answering keepalives: %v", err)
	}
}

// TestKeepaliveTimeout uses a raw client that stops reading after auth,
// so keepalive replies never come.
func TestKeepaliveTimeout(t *testing.T) {
	h := newTunedHarness(t, nil, func(s *Server) { s.keepaliveInterval = 20 * time.Millisecond })
	nc, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	stalled := &stallConn{Conn: nc, stall: make(chan struct{})}
	cc, chans, reqs, err := ssh.NewClientConn(stalled, h.addr, &ssh.ClientConfig{User: "alice",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(h.key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	go ssh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	close(stalled.stall) // reads now block forever
	// The client's reader is parked, so read the socket directly until
	// the server hangs up.
	nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := nc.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("server kept the connection")
			}
			break
		}
	}
}

// stallConn blocks reads once stall is closed.
type stallConn struct {
	net.Conn
	stall chan struct{}
}

func (c *stallConn) Read(p []byte) (int, error) {
	select {
	case <-c.stall:
		select {} // the test's client goroutine leaks; acceptable in tests
	default:
	}
	return c.Conn.Read(p)
}
