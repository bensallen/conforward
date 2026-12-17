// Package sshconfig reads OpenSSH client settings for a host and builds
// x/crypto/ssh authentication and host key checks from them.
//
// Resolve runs "ssh -G", so ssh_config Host, Match, Include and defaults
// apply as they do for ssh. The package uses these keywords: HostName,
// User, Port, IdentityFile, CertificateFile, IdentityAgent,
// IdentitiesOnly, StrictHostKeyChecking, UserKnownHostsFile,
// GlobalKnownHostsFile, HashKnownHosts, BatchMode, ConnectTimeout and
// HostKeyAlias. ProxyJump and ProxyCommand are not supported, and Resolve
// rejects them.
package sshconfig

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"
)

// Command is the ssh binary that Resolve runs.
var Command = "ssh"

// Options are the ssh command line options that change settings.
type Options struct {
	ConfigFile string   // -F
	Options    []string // -o, each "Keyword=value"
	User       string   // -l
	Port       int      // -p, 0 means unset
	Identities []string // -i
}

// checkHost checks a host name from a user. The name must not look like
// an option, and must not hold characters that ssh rejects.
func checkHost(h string) error {
	if h == "" || strings.HasPrefix(h, "-") || strings.ContainsAny(h, "'`\"$\\;&<>|(){} \t\r\n") {
		return fmt.Errorf("sshconfig: invalid host %q", h)
	}
	return nil
}

// Args returns the ssh arguments that print the settings for host.
func (o Options) Args(host string) []string {
	args := []string{"-G"}
	if o.ConfigFile != "" {
		args = append(args, "-F", o.ConfigFile)
	}
	for _, opt := range o.Options {
		args = append(args, "-o", opt)
	}
	if o.User != "" {
		args = append(args, "-l", o.User)
	}
	if o.Port != 0 {
		args = append(args, "-p", strconv.Itoa(o.Port))
	}
	for _, i := range o.Identities {
		args = append(args, "-i", i)
	}
	return append(args, "--", host)
}

// Config is the resolved settings for one host.
type Config struct {
	// Host is the name as given. HostName is the name to connect to.
	Host     string
	HostName string
	User     string
	Port     int
	// IdentityFiles and CertificateFiles have tokens and ~ expanded.
	IdentityFiles    []string
	CertificateFiles []string
	// IdentityAgent is the agent socket path. Empty means no agent.
	IdentityAgent  string
	IdentitiesOnly bool
	// StrictHostKeyChecking is "yes", "ask", "accept-new", or "no".
	StrictHostKeyChecking string
	UserKnownHostsFiles   []string
	GlobalKnownHostsFiles []string
	HashKnownHosts        bool
	BatchMode             bool
	// ConnectTimeout is 0 when unset.
	ConnectTimeout time.Duration
	HostKeyAlias   string
}

// Addr returns HostName:Port.
func (c *Config) Addr() string { return net.JoinHostPort(c.HostName, strconv.Itoa(c.Port)) }

// maxOutput caps the ssh -G output.
const maxOutput = 1 << 20

// Resolve runs ssh -G for host and parses its output.
func Resolve(ctx context.Context, host string, o Options) (*Config, error) {
	if err := checkHost(host); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, Command, o.Args(host)...)
	var out, stderr bytes.Buffer
	stdout := &limitWriter{w: &out, n: maxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = &limitWriter{w: &stderr, n: 4096}
	err := cmd.Run()
	if stdout.over {
		return nil, fmt.Errorf("sshconfig: %s -G: output over %d bytes", Command, maxOutput)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("sshconfig: %s -G: %w", Command, err)
		}
		return nil, fmt.Errorf("sshconfig: %s -G: %s", Command, msg)
	}
	return Parse(out.Bytes(), host, Env{})
}

type limitWriter struct {
	w    *bytes.Buffer
	n    int
	over bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.w.Len()+len(p) > l.n {
		l.over = true
		return 0, errors.New("output too long")
	}
	return l.w.Write(p)
}

var currentUser = user.Current

// Env is the local information that token expansion uses. Zero fields
// are read from the process environment.
type Env struct {
	Home      string
	LocalUser string
	UID       string
	Hostname  string
	Getenv    func(string) string
}

func (e Env) fill() Env {
	if e.Getenv == nil {
		e.Getenv = os.Getenv
	}
	if e.Home == "" || e.LocalUser == "" || e.UID == "" {
		if u, err := currentUser(); err == nil {
			e.Home = cmp(e.Home, u.HomeDir)
			e.LocalUser = cmp(e.LocalUser, u.Username)
			e.UID = cmp(e.UID, u.Uid)
		}
	}
	if e.Home == "" {
		e.Home = e.Getenv("HOME")
	}
	if e.Hostname == "" {
		e.Hostname, _ = os.Hostname()
	}
	return e
}

func cmp(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Parse parses ssh -G output for host. env supplies values for token
// expansion.
func Parse(out []byte, host string, env Env) (*Config, error) {
	env = env.fill()
	c := &Config{Host: host, StrictHostKeyChecking: "ask"}
	agent := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(nil, maxOutput)
	for sc.Scan() {
		key, val, _ := strings.Cut(sc.Text(), " ")
		switch strings.ToLower(key) {
		case "hostname":
			c.HostName = val
		case "user":
			c.User = val
		case "port":
			p, err := strconv.Atoi(val)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("sshconfig: bad port %q", val)
			}
			c.Port = p
		case "identityfile":
			c.IdentityFiles = append(c.IdentityFiles, val)
		case "certificatefile":
			c.CertificateFiles = append(c.CertificateFiles, val)
		case "identityagent":
			agent = val
		case "identitiesonly":
			c.IdentitiesOnly = val == "yes"
		case "stricthostkeychecking":
			switch val {
			case "yes", "true":
				c.StrictHostKeyChecking = "yes"
			case "ask", "accept-new":
				c.StrictHostKeyChecking = val
			case "no", "false", "off":
				c.StrictHostKeyChecking = "no"
			default:
				return nil, fmt.Errorf("sshconfig: bad StrictHostKeyChecking %q", val)
			}
		case "userknownhostsfile":
			c.UserKnownHostsFiles = strings.Fields(val)
		case "globalknownhostsfile":
			c.GlobalKnownHostsFiles = strings.Fields(val)
		case "hashknownhosts":
			c.HashKnownHosts = val == "yes"
		case "batchmode":
			c.BatchMode = val == "yes"
		case "connecttimeout":
			if val != "none" {
				s, err := strconv.Atoi(val)
				if err != nil || s < 0 {
					return nil, fmt.Errorf("sshconfig: bad ConnectTimeout %q", val)
				}
				c.ConnectTimeout = time.Duration(s) * time.Second
			}
		case "hostkeyalias":
			c.HostKeyAlias = val
		case "proxyjump", "proxycommand":
			if val != "none" {
				return nil, fmt.Errorf("sshconfig: %s is not supported", key)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("sshconfig: %w", err)
	}
	if c.HostName == "" || c.User == "" || c.Port == 0 {
		return nil, errors.New("sshconfig: ssh -G output lacks hostname, user, or port")
	}
	t := tokens{c: c, env: env}
	var err error
	for _, list := range []*[]string{&c.IdentityFiles, &c.CertificateFiles, &c.UserKnownHostsFiles, &c.GlobalKnownHostsFiles} {
		for i, p := range *list {
			if (*list)[i], err = t.expand(p); err != nil {
				return nil, err
			}
		}
	}
	if c.UserKnownHostsFiles = dropNone(c.UserKnownHostsFiles); len(c.GlobalKnownHostsFiles) > 0 {
		c.GlobalKnownHostsFiles = dropNone(c.GlobalKnownHostsFiles)
	}
	switch {
	case agent == "none":
	case agent == "" || agent == "SSH_AUTH_SOCK":
		c.IdentityAgent = env.Getenv("SSH_AUTH_SOCK")
	case strings.HasPrefix(agent, "$"):
		c.IdentityAgent = env.Getenv(strings.Trim(agent[1:], "{}"))
	default:
		if c.IdentityAgent, err = t.expand(agent); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func dropNone(l []string) []string {
	if len(l) == 1 && l[0] == "none" {
		return nil
	}
	return l
}

type tokens struct {
	c   *Config
	env Env
}

// expand expands a leading ~/ and the ssh_config(5) tokens %%, %d, %h,
// %i, %L, %l, %n, %p, %r, and %u.
func (t tokens) expand(s string) (string, error) {
	if s == "~" {
		return t.env.Home, nil
	}
	if rest, ok := strings.CutPrefix(s, "~/"); ok {
		s = t.env.Home + "/" + rest
	}
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i++; i == len(s) {
			return "", fmt.Errorf("sshconfig: %q ends with %%", s)
		}
		switch s[i] {
		case '%':
			b.WriteByte('%')
		case 'd':
			b.WriteString(t.env.Home)
		case 'h':
			b.WriteString(t.c.HostName)
		case 'i':
			b.WriteString(t.env.UID)
		case 'L':
			h, _, _ := strings.Cut(t.env.Hostname, ".")
			b.WriteString(h)
		case 'l':
			b.WriteString(t.env.Hostname)
		case 'n':
			b.WriteString(t.c.Host)
		case 'p':
			b.WriteString(strconv.Itoa(t.c.Port))
		case 'r':
			b.WriteString(t.c.User)
		case 'u':
			b.WriteString(t.env.LocalUser)
		default:
			return "", fmt.Errorf("sshconfig: %q: unsupported token %%%c", s, s[i])
		}
	}
	return b.String(), nil
}
