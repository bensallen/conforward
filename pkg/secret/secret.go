// Package secret resolves credential references from configuration.
//
// A Ref names where a secret lives instead of holding it: a file with strict
// permissions, a systemd credential, or an environment variable. A plain
// YAML string is accepted as an inline secret, which callers may reject.
package secret

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"go.yaml.in/yaml/v3"
)

// Ref is a reference to a secret. At most one field is set.
type Ref struct {
	// File is a path to a file readable only by its owner, who must be the
	// current user.
	File string `yaml:"file,omitempty"`
	// Credential is a systemd credential name under $CREDENTIALS_DIRECTORY.
	Credential string `yaml:"credential,omitempty"`
	// Env is an environment variable name.
	Env string `yaml:"env,omitempty"`
	// Plain is an inline secret, from a YAML string scalar.
	Plain string `yaml:"-"`
}

// IsZero reports whether r references nothing.
func (r Ref) IsZero() bool { return r == Ref{} }

// IsPlain reports whether r holds an inline secret.
func (r Ref) IsPlain() bool { return r.Plain != "" }

// String describes r without revealing an inline secret.
func (r Ref) String() string {
	switch {
	case r.File != "":
		return "file:" + r.File
	case r.Credential != "":
		return "credential:" + r.Credential
	case r.Env != "":
		return "env:" + r.Env
	case r.Plain != "":
		return "plain:<redacted>"
	}
	return "none"
}

// UnmarshalYAML accepts a string (inline secret) or a mapping with exactly
// one of file, credential, or env.
func (r *Ref) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*r = Ref{Plain: n.Value}
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: secret must be a string or a mapping", n.Line)
	}
	var out Ref
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			return fmt.Errorf("line %d: secret %s must be a string", v.Line, k.Value)
		}
		switch k.Value {
		case "file":
			out.File = v.Value
		case "credential":
			out.Credential = v.Value
		case "env":
			out.Env = v.Value
		default:
			return fmt.Errorf("line %d: unknown secret source %q", k.Line, k.Value)
		}
	}
	if err := out.Validate(); err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*r = out
	return nil
}

// Validate checks that at most one source is set and names are well formed.
func (r Ref) Validate() error {
	n := 0
	for _, s := range []string{r.File, r.Credential, r.Env, r.Plain} {
		if s != "" {
			n++
		}
	}
	if n > 1 {
		return errors.New("secret sets more than one of file, credential, env")
	}
	if r.Credential != "" && (strings.ContainsRune(r.Credential, '/') || r.Credential == "." || r.Credential == "..") {
		return fmt.Errorf("invalid credential name %q", r.Credential)
	}
	return nil
}

// ErrEmpty is returned when resolving a zero Ref.
var ErrEmpty = errors.New("secret: no source configured")

var getuid = os.Getuid

// Resolve returns the secret value. One trailing newline is removed from
// file and credential contents.
func (r Ref) Resolve() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	switch {
	case r.File != "":
		if err := checkFile(r.File); err != nil {
			return nil, err
		}
		return readTrim(r.File)
	case r.Credential != "":
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil, fmt.Errorf("secret: credential %q: CREDENTIALS_DIRECTORY is not set", r.Credential)
		}
		return readTrim(filepath.Join(dir, r.Credential))
	case r.Env != "":
		v, ok := os.LookupEnv(r.Env)
		if !ok {
			return nil, fmt.Errorf("secret: environment variable %s is not set", r.Env)
		}
		return []byte(v), nil
	case r.Plain != "":
		return []byte(r.Plain), nil
	}
	return nil, ErrEmpty
}

func checkFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("secret: %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("secret: %s has mode %v, must not be group or world accessible", path, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != getuid() {
		return fmt.Errorf("secret: %s is owned by uid %d, not the service user (uid %d)", path, st.Uid, getuid())
	}
	return nil
}

func readTrim(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("secret: %s does not exist", path)
		}
		return nil, fmt.Errorf("secret: %w", err)
	}
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n := len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	return b, nil
}
