package sshconfig

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var testEnv = Env{
	Home: "/home/u", LocalUser: "u", UID: "1000", Hostname: "ws1.example",
	Getenv: func(k string) string {
		return map[string]string{"SSH_AUTH_SOCK": "/run/agent", "MYSOCK": "/run/my"}[k]
	},
}

const baseOut = "user alice\nhostname 127.0.0.1\nport 2222\n"

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		out     string
		check   func(*testing.T, *Config)
		wantErr string
	}{
		{"defaults", baseOut, func(t *testing.T, c *Config) {
			if c.Addr() != "127.0.0.1:2222" || c.User != "alice" || c.Host != "fe" {
				t.Errorf("%+v", c)
			}
			if c.StrictHostKeyChecking != "ask" || c.IdentityAgent != "/run/agent" || c.ConnectTimeout != 0 {
				t.Errorf("%+v", c)
			}
		}, ""},
		{"full", baseOut + `identityfile ~/.ssh/id_%r_%h_%p
identityfile %d/k_%n_%u_%i_%L_%l_%%
certificatefile ~/c.pub
identityagent ~/agent
identitiesonly yes
stricthostkeychecking accept-new
userknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2
globalknownhostsfile /etc/ssh/ssh_known_hosts
hashknownhosts yes
batchmode yes
connecttimeout 5
hostkeyalias fe-alias
proxyjump none
proxycommand none
unknown value
`, func(t *testing.T, c *Config) {
			want := []string{"/home/u/.ssh/id_alice_127.0.0.1_2222", "/home/u/k_fe_u_1000_ws1_ws1.example_%"}
			if !slices.Equal(c.IdentityFiles, want) {
				t.Errorf("identities %q", c.IdentityFiles)
			}
			if !slices.Equal(c.CertificateFiles, []string{"/home/u/c.pub"}) || c.IdentityAgent != "/home/u/agent" {
				t.Errorf("%+v", c)
			}
			if !c.IdentitiesOnly || c.StrictHostKeyChecking != "accept-new" || !c.HashKnownHosts || !c.BatchMode {
				t.Errorf("%+v", c)
			}
			if len(c.UserKnownHostsFiles) != 2 || c.GlobalKnownHostsFiles[0] != "/etc/ssh/ssh_known_hosts" {
				t.Errorf("%+v", c)
			}
			if c.ConnectTimeout != 5*time.Second || c.HostKeyAlias != "fe-alias" {
				t.Errorf("%+v", c)
			}
		}, ""},
		{"strict yes", baseOut + "stricthostkeychecking true\n", func(t *testing.T, c *Config) {
			if c.StrictHostKeyChecking != "yes" {
				t.Error(c.StrictHostKeyChecking)
			}
		}, ""},
		{"strict no", baseOut + "stricthostkeychecking false\n", func(t *testing.T, c *Config) {
			if c.StrictHostKeyChecking != "no" {
				t.Error(c.StrictHostKeyChecking)
			}
		}, ""},
		{"agent none", baseOut + "identityagent none\n", func(t *testing.T, c *Config) {
			if c.IdentityAgent != "" {
				t.Error(c.IdentityAgent)
			}
		}, ""},
		{"agent env", baseOut + "identityagent SSH_AUTH_SOCK\n", func(t *testing.T, c *Config) {
			if c.IdentityAgent != "/run/agent" {
				t.Error(c.IdentityAgent)
			}
		}, ""},
		{"agent var", baseOut + "identityagent ${MYSOCK}\n", func(t *testing.T, c *Config) {
			if c.IdentityAgent != "/run/my" {
				t.Error(c.IdentityAgent)
			}
		}, ""},
		{"known hosts none", baseOut + "userknownhostsfile none\nglobalknownhostsfile none\n", func(t *testing.T, c *Config) {
			if c.UserKnownHostsFiles != nil || c.GlobalKnownHostsFiles != nil {
				t.Errorf("%+v", c)
			}
		}, ""},
		{"home only", baseOut + "identityfile ~\n", func(t *testing.T, c *Config) {
			if c.IdentityFiles[0] != "/home/u" {
				t.Error(c.IdentityFiles)
			}
		}, ""},
		{"bad port", "user a\nhostname h\nport x\n", nil, "bad port"},
		{"port range", "user a\nhostname h\nport 70000\n", nil, "bad port"},
		{"missing", "user a\n", nil, "lacks"},
		{"bad strict", baseOut + "stricthostkeychecking maybe\n", nil, "StrictHostKeyChecking"},
		{"bad timeout", baseOut + "connecttimeout -1\n", nil, "ConnectTimeout"},
		{"proxyjump", baseOut + "proxyjump bastion\n", nil, "proxyjump is not supported"},
		{"proxycommand", baseOut + "proxycommand nc %h %p\n", nil, "proxycommand is not supported"},
		{"bad token", baseOut + "identityfile ~/%C\n", nil, "unsupported token"},
		{"trailing percent", baseOut + "identityfile ~/a%\n", nil, "ends with"},
		{"bad agent token", baseOut + "identityagent /a/%z\n", nil, "unsupported token"},
		{"long line", baseOut + "x " + strings.Repeat("a", maxOutput) + "\n", nil, "too long"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse([]byte(tt.out), "fe", testEnv)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, c)
		})
	}
}

func TestEnvFill(t *testing.T) {
	e := Env{}.fill()
	if e.Home == "" || e.LocalUser == "" || e.UID == "" || e.Hostname == "" || e.Getenv == nil {
		t.Errorf("%+v", e)
	}
	if e := (Env{Home: "/x"}).fill(); e.Home != "/x" || e.LocalUser == "" {
		t.Errorf("%+v", e)
	}
	t.Setenv("HOME", "/h")
	old := currentUser
	currentUser = func() (*user.User, error) { return nil, errors.New("no user") }
	t.Cleanup(func() { currentUser = old })
	if e := (Env{}).fill(); e.Home != "/h" || e.LocalUser != "" {
		t.Errorf("%+v", e)
	}
}

func TestArgs(t *testing.T) {
	o := Options{ConfigFile: "/c", Options: []string{"Port=1", "User=b"}, User: "u", Port: 2, Identities: []string{"/k"}}
	want := []string{"-G", "-F", "/c", "-o", "Port=1", "-o", "User=b", "-l", "u", "-p", "2", "-i", "/k", "--", "h"}
	if got := o.Args("h"); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// fakeSSH writes a script that stands in for ssh.
func fakeSSH(t *testing.T, body string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := Command
	Command = p
	t.Cleanup(func() { Command = old })
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		script  string
		wantErr string
	}{
		{"ok", "fe", `[ "$1" = -G ] && [ "$3" = fe ] && printf 'user a\nhostname h\nport 1\n'`, ""},
		{"stderr", "fe", `echo "Bad port 'x'." >&2; exit 255`, "Bad port"},
		{"exit", "fe", `exit 3`, "exit status 3"},
		{"output cap", "fe", `head -c 2000000 /dev/zero`, "output over"},
		{"empty host", "", "", "invalid host"},
		{"option host", "-oProxyCommand=x", "", "invalid host"},
		{"shell host", "a;b", "", "invalid host"},
		{"space host", "a b", "", "invalid host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeSSH(t, tt.script)
			c, err := Resolve(context.Background(), tt.host, Options{})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Addr() != "h:1" {
				t.Error(c.Addr())
			}
		})
	}
}

// TestResolveOpenSSH checks Resolve against the installed ssh.
func TestResolveOpenSSH(t *testing.T) {
	if _, err := os.Stat("/usr/bin/ssh"); err != nil {
		t.Skip("no /usr/bin/ssh")
	}
	old := Command
	Command = "/usr/bin/ssh"
	t.Cleanup(func() { Command = old })
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte(`Host fe
  HostName 127.0.0.1
  Port 2299
  User bob
  IdentityFile ~/.ssh/fe_%r
  IdentitiesOnly yes
  StrictHostKeyChecking yes
  UserKnownHostsFile `+dir+`/kh
  IdentityAgent none
Match host 127.0.0.1
  ConnectTimeout 7
`), 0o600)
	c, err := Resolve(context.Background(), "fe", Options{ConfigFile: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr() != "127.0.0.1:2299" || c.User != "bob" || !c.IdentitiesOnly || c.StrictHostKeyChecking != "yes" ||
		c.IdentityAgent != "" || c.ConnectTimeout != 7*time.Second || !slices.Equal(c.UserKnownHostsFiles, []string{dir + "/kh"}) {
		t.Errorf("%+v", c)
	}
	if len(c.IdentityFiles) != 1 || !strings.HasSuffix(c.IdentityFiles[0], "/.ssh/fe_bob") {
		t.Errorf("%q", c.IdentityFiles)
	}
	c, err = Resolve(context.Background(), "fe", Options{ConfigFile: cfg, User: "carol", Port: 2300, Options: []string{"StrictHostKeyChecking=no"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.User != "carol" || c.Port != 2300 {
		t.Errorf("%+v", c)
	}
	if _, err := Resolve(context.Background(), "fe", Options{ConfigFile: cfg, Options: []string{"Port=abc"}}); err == nil {
		t.Error("bad port accepted")
	}
}
