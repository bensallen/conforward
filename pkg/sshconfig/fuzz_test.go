package sshconfig

import (
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		baseOut,
		baseOut + "identityfile ~/.ssh/id_%r@%h:%p\nidentityagent ${SSH_AUTH_SOCK}\n",
		baseOut + "userknownhostsfile none\nconnecttimeout 3\nproxyjump none\n",
		"user a\nhostname h\nport 0\n",
		baseOut + "identityfile %\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b, "fe", testEnv)
		if err != nil {
			return
		}
		if c.Port < 1 || c.Port > 65535 || c.HostName == "" || c.User == "" {
			t.Fatalf("%+v", c)
		}
		switch c.StrictHostKeyChecking {
		case "yes", "ask", "accept-new", "no":
		default:
			t.Fatalf("strict %q", c.StrictHostKeyChecking)
		}
		if c.ConnectTimeout < 0 {
			t.Fatal(c.ConnectTimeout)
		}
	})
}

func FuzzExpand(f *testing.F) {
	for _, s := range []string{"~/a", "~", "%d/%h_%p_%r_%u_%i_%L_%l_%n_%%", "%", "%z", "a%%b"} {
		f.Add(s)
	}
	tk := tokens{c: &Config{Host: "fe", HostName: "h", User: "r", Port: 22}, env: testEnv}
	f.Fuzz(func(t *testing.T, s string) {
		out, err := tk.expand(s)
		if err != nil {
			return
		}
		if !strings.Contains(s, "%") && !strings.HasPrefix(s, "~") && out != s {
			t.Fatalf("%q -> %q", s, out)
		}
	})
}

func FuzzCheckHost(f *testing.F) {
	for _, s := range []string{"fe1", "-oProxyCommand=x", "a b", "fe;ls", "[::1]", "x1000c0s0b0n0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		if checkHost(h) != nil {
			return
		}
		if h == "" || h[0] == '-' || strings.ContainsAny(h, " \t\n;$`") {
			t.Fatalf("%q accepted", h)
		}
	})
}
