package secret

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestUnmarshalYAML(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    Ref
		wantErr string
	}{
		{"plain", `s: hunter2`, Ref{Plain: "hunter2"}, ""},
		{"file", `s: {file: /x}`, Ref{File: "/x"}, ""},
		{"credential", `s: {credential: bmc}`, Ref{Credential: "bmc"}, ""},
		{"env", `s: {env: PW}`, Ref{Env: "PW"}, ""},
		{"empty map", `s: {}`, Ref{}, ""},
		{"sequence", `s: [a]`, Ref{}, "string or a mapping"},
		{"unknown key", `s: {vault: x}`, Ref{}, `unknown secret source "vault"`},
		{"non-scalar value", `s: {file: [a]}`, Ref{}, "must be a string"},
		{"two sources", `s: {file: /x, env: Y}`, Ref{}, "more than one"},
		{"bad credential", `s: {credential: a/b}`, Ref{}, "invalid credential name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v struct {
				S Ref `yaml:"s"`
			}
			err := yaml.Unmarshal([]byte(tt.in), &v)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if v.S != tt.want {
				t.Fatalf("got %+v, want %+v", v.S, tt.want)
			}
		})
	}
}

func TestStringAndPredicates(t *testing.T) {
	tests := []struct {
		r     Ref
		want  string
		zero  bool
		plain bool
	}{
		{Ref{}, "none", true, false},
		{Ref{File: "/x"}, "file:/x", false, false},
		{Ref{Credential: "c"}, "credential:c", false, false},
		{Ref{Env: "E"}, "env:E", false, false},
		{Ref{Plain: "secret"}, "plain:<redacted>", false, true},
	}
	for _, tt := range tests {
		if got := tt.r.String(); got != tt.want {
			t.Errorf("String = %q, want %q", got, tt.want)
		}
		if tt.r.IsZero() != tt.zero || tt.r.IsPlain() != tt.plain {
			t.Errorf("%v: IsZero=%v IsPlain=%v", tt.r, tt.r.IsZero(), tt.r.IsPlain())
		}
	}
}

func writeFile(t *testing.T, dir, name, data string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolve(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "good", "pw\n", 0o600)
	crlf := writeFile(t, dir, "crlf", "pw\r\n", 0o400)
	open := writeFile(t, dir, "open", "pw", 0o644)
	unreadable := writeFile(t, dir, "unreadable", "pw", 0o000)
	credDir := t.TempDir()
	writeFile(t, credDir, "bmc", "credpw\n", 0o600)
	t.Setenv("CONFORWARD_TEST_PW", "envpw")

	tests := []struct {
		name    string
		r       Ref
		creds   string
		uid     int
		want    string
		wantErr string
	}{
		{"file", Ref{File: good}, "", -1, "pw", ""},
		{"file crlf", Ref{File: crlf}, "", -1, "pw", ""},
		{"file missing", Ref{File: filepath.Join(dir, "nope")}, "", -1, "", "no such file"},
		{"file is dir", Ref{File: dir}, "", -1, "", "not a regular file"},
		{"file too open", Ref{File: open}, "", -1, "", "group or world"},
		{"file wrong owner", Ref{File: good}, "", 12345, "", "owned by uid"},
		{"file unreadable", Ref{File: unreadable}, "", -1, "", "permission denied"},
		{"credential", Ref{Credential: "bmc"}, credDir, -1, "credpw", ""},
		{"credential missing", Ref{Credential: "nope"}, credDir, -1, "", "does not exist"},
		{"credential no dir", Ref{Credential: "bmc"}, "", -1, "", "CREDENTIALS_DIRECTORY"},
		{"env", Ref{Env: "CONFORWARD_TEST_PW"}, "", -1, "envpw", ""},
		{"env unset", Ref{Env: "CONFORWARD_TEST_UNSET"}, "", -1, "", "not set"},
		{"plain", Ref{Plain: "p"}, "", -1, "p", ""},
		{"empty", Ref{}, "", -1, "", "no source"},
		{"invalid", Ref{File: "a", Env: "b"}, "", -1, "", "more than one"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "file unreadable" && os.Geteuid() == 0 {
				t.Skip("root reads any file")
			}
			t.Setenv("CREDENTIALS_DIRECTORY", tt.creds)
			if tt.creds == "" {
				os.Unsetenv("CREDENTIALS_DIRECTORY")
			}
			if tt.uid >= 0 {
				old := getuid
				getuid = func() int { return tt.uid }
				defer func() { getuid = old }()
			}
			got, err := tt.r.Resolve()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
