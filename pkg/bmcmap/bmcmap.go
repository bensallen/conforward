// Package bmcmap derives per-node values, such as the BMC address or SSH
// user, from the node name using Go templates.
//
// Templates see a Data value: the full host name, its short name and domain,
// and named captures from an optional host regex. Helper functions cover
// adding, trimming, and replacing parts of the name, and prefix, which
// takes the first N bytes and is safe on shorter names.
package bmcmap

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"text/template"
)

// Data is the template input for one node.
type Data struct {
	// Host is the full node name.
	Host string
	// Short is Host up to the first dot.
	Short string
	// Domain is Host after the first dot, or empty.
	Domain string
	// Cap holds named captures from the host regex.
	Cap map[string]string
}

// NewData returns Data for host. When re is non-nil, host must match it and
// its named groups fill Cap.
func NewData(host string, re *regexp.Regexp) (Data, error) {
	d := Data{Host: host, Short: host, Cap: map[string]string{}}
	if i := strings.IndexByte(host, '.'); i >= 0 {
		d.Short, d.Domain = host[:i], host[i+1:]
	}
	if re == nil {
		return d, nil
	}
	m := re.FindStringSubmatch(host)
	if m == nil {
		return Data{}, fmt.Errorf("bmcmap: %s does not match host_regex %q", host, re.String())
	}
	for i, name := range re.SubexpNames() {
		if name != "" {
			d.Cap[name] = m[i]
		}
	}
	return d, nil
}

// CompileRegex compiles a host regex. An empty pattern returns nil.
func CompileRegex(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("bmcmap: host_regex: %w", err)
	}
	return re, nil
}

// Template is a compiled per-node template. The zero value expands to "".
type Template struct {
	src     string
	literal bool
	t       *template.Template
}

var regexCache sync.Map // pattern -> *regexp.Regexp or error

func cachedRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		if re, ok := v.(*regexp.Regexp); ok {
			return re, nil
		}
		return nil, v.(error)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		regexCache.Store(pattern, err)
		return nil, err
	}
	regexCache.Store(pattern, re)
	return re, nil
}

var funcs = template.FuncMap{
	"trimSuffix": func(suffix, s string) string { return strings.TrimSuffix(s, suffix) },
	"trimPrefix": func(prefix, s string) string { return strings.TrimPrefix(s, prefix) },
	"replace":    func(old, new, s string) string { return strings.ReplaceAll(s, old, new) },
	"prefix":     func(n int, s string) string { return s[:max(0, min(n, len(s)))] },
	"regexReplace": func(pattern, repl, s string) (string, error) {
		re, err := cachedRegex(pattern)
		if err != nil {
			return "", err
		}
		return re.ReplaceAllString(s, repl), nil
	},
}

// Compile parses src. Text without "{{" is returned as a literal.
func Compile(src string) (*Template, error) {
	if !strings.Contains(src, "{{") {
		return &Template{src: src, literal: true}, nil
	}
	t, err := template.New("").Funcs(funcs).Option("missingkey=error").Parse(src)
	if err != nil {
		return nil, fmt.Errorf("bmcmap: template %q: %w", src, err)
	}
	return &Template{src: src, t: t}, nil
}

// MustCompile is like Compile but panics on error.
func MustCompile(src string) *Template {
	t, err := Compile(src)
	if err != nil {
		panic(err)
	}
	return t
}

// String returns the template source.
func (t *Template) String() string {
	if t == nil {
		return ""
	}
	return t.src
}

// IsLiteral reports whether t has no template actions.
func (t *Template) IsLiteral() bool { return t == nil || t.literal }

// ErrEmpty is returned when a template expands to an empty string.
var ErrEmpty = errors.New("expands to an empty string")

// Execute expands t for d. An empty result from a non-empty template is an
// error, so a missing capture can't silently produce a blank address.
func (t *Template) Execute(d Data) (string, error) {
	return t.ExecuteWith(d.Host, d)
}

// ExecuteWith is like Execute with any template input, such as a struct
// that embeds Data and adds fields. host names the node in errors.
func (t *Template) ExecuteWith(host string, d any) (string, error) {
	if t == nil || t.src == "" {
		return "", nil
	}
	if t.literal {
		return t.src, nil
	}
	var b strings.Builder
	if err := t.t.Execute(&b, d); err != nil {
		return "", fmt.Errorf("bmcmap: template %q for %s: %w", t.src, host, err)
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("bmcmap: template %q for %s: %w", t.src, host, ErrEmpty)
	}
	return b.String(), nil
}
