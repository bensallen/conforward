package bmcmap

import (
	"errors"
	"strings"
	"testing"
)

func TestNewData(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		re      string
		want    Data
		wantErr string
	}{
		{"short", "node01", "", Data{Host: "node01", Short: "node01", Cap: map[string]string{}}, ""},
		{"fqdn", "node01.hpc.example", "", Data{Host: "node01.hpc.example", Short: "node01", Domain: "hpc.example", Cap: map[string]string{}}, ""},
		{"captures", "x1000c0s0b0n1", `^(?P<bmc>.+b\d+)(?P<node>n\d+)$`,
			Data{Host: "x1000c0s0b0n1", Short: "x1000c0s0b0n1", Cap: map[string]string{"bmc": "x1000c0s0b0", "node": "n1"}}, ""},
		{"unnamed groups ignored", "node01", `^(node)(?P<n>\d+)$`, Data{Host: "node01", Short: "node01", Cap: map[string]string{"n": "01"}}, ""},
		{"no match", "login01", `^node\d+$`, Data{}, "does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			re, err := CompileRegex(tt.re)
			if err != nil {
				t.Fatal(err)
			}
			got, err := NewData(tt.host, re)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Host != tt.want.Host || got.Short != tt.want.Short || got.Domain != tt.want.Domain || len(got.Cap) != len(tt.want.Cap) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			for k, v := range tt.want.Cap {
				if got.Cap[k] != v {
					t.Fatalf("Cap[%s] = %q, want %q", k, got.Cap[k], v)
				}
			}
		})
	}
}

func TestCompileRegexError(t *testing.T) {
	if _, err := CompileRegex("("); err == nil {
		t.Fatal("expected error")
	}
}

func TestExecute(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		re      string
		tmpl    string
		want    string
		wantErr string
	}{
		{"empty", "node01", "", "", "", ""},
		{"literal", "node01", "", "10.1.2.3", "10.1.2.3", ""},
		{"suffix", "node0001", "", "{{.Host}}-bmc", "node0001-bmc", ""},
		{"domain swap", "node01.hpc.example", "", "{{.Short}}.mgmt.example", "node01.mgmt.example", ""},
		{"domain field", "node01.hpc.example", "", "{{.Short}}-bmc.{{.Domain}}", "node01-bmc.hpc.example", ""},
		{"trim by capture", "x1000c0s0b0n0", `^(?P<bmc>.+b\d+)(?P<node>n\d+)$`, "{{.Cap.bmc}}", "x1000c0s0b0", ""},
		{"user by capture", "x1000c0s0b0n1", `^(?P<bmc>.+b\d+)(?P<node>n\d+)$`, "{{.Cap.node}}", "n1", ""},
		{"regexReplace", "x1000c0s0b0n0", "", `{{regexReplace "n\\d+$" "" .Host}}`, "x1000c0s0b0", ""},
		{"regexReplace cached", "x1000c0s0b0n7", "", `{{regexReplace "n\\d+$" "" .Host}}`, "x1000c0s0b0", ""},
		{"trimSuffix", "node01-ib", "", `{{trimSuffix "-ib" .Host}}-bmc`, "node01-bmc", ""},
		{"trimPrefix", "cn-node01", "", `{{trimPrefix "cn-" .Host}}`, "node01", ""},
		{"pipeline", "cn-node01", "", `{{.Host | trimPrefix "cn-" | printf "%s-bmc"}}`, "node01-bmc", ""},
		{"replace", "node01.hpc.example", "", `{{replace ".hpc." ".mgmt." .Host}}`, "node01.mgmt.example", ""},
		{"prefix", "x1000c0s0b0n0", "", `{{prefix 7 .Host}}/{{.Host}}`, "x1000c0/x1000c0s0b0n0", ""},
		{"prefix longer than name", "n1", "", `{{prefix 7 .Host}}`, "n1", ""},
		{"prefix negative", "n1", "", `{{prefix -1 .Host}}x`, "x", ""},
		{"missing capture", "node01", "", "{{.Cap.bmc}}", "", "map has no entry"},
		{"bad regexReplace", "node01", "", `{{regexReplace "(" "" .Host}}`, "", "missing closing"},
		{"bad regexReplace cached", "node02", "", `{{regexReplace "(" "" .Host}}`, "", "missing closing"},
		{"empty result", "node01", "", `{{trimPrefix "node01" .Host}}`, "", "empty string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			re, _ := CompileRegex(tt.re)
			d, err := NewData(tt.host, re)
			if err != nil {
				t.Fatal(err)
			}
			tp, err := Compile(tt.tmpl)
			if err != nil {
				t.Fatal(err)
			}
			if tp.String() != tt.tmpl {
				t.Fatalf("String = %q", tp.String())
			}
			got, err := tp.Execute(d)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEmptyIsErrEmpty(t *testing.T) {
	d, _ := NewData("x", nil)
	_, err := MustCompile(`{{trimPrefix "x" .Host}}`).Execute(d)
	if !errors.Is(err, ErrEmpty) {
		t.Fatalf("err = %v", err)
	}
}

func TestNilAndLiteral(t *testing.T) {
	var tp *Template
	if tp.String() != "" || !tp.IsLiteral() {
		t.Fatal("nil template")
	}
	if got, err := tp.Execute(Data{}); got != "" || err != nil {
		t.Fatalf("nil Execute = %q, %v", got, err)
	}
	if !MustCompile("bmc1").IsLiteral() || MustCompile("{{.Host}}").IsLiteral() {
		t.Fatal("IsLiteral")
	}
}

func TestCompileError(t *testing.T) {
	if _, err := Compile("{{.Host"); err == nil {
		t.Fatal("expected error")
	}
	if _, err := Compile("{{nope .Host}}"); err == nil {
		t.Fatal("expected error for unknown function")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("MustCompile did not panic")
		}
	}()
	MustCompile("{{")
}

func TestExecuteWith(t *testing.T) {
	d, _ := NewData("node01", nil)
	in := struct {
		Data
		Date string
	}{d, "2026-12-11"}
	got, err := MustCompile("{{.Host}}-{{.Date}}").ExecuteWith(d.Host, in)
	if err != nil || got != "node01-2026-12-11" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := MustCompile("{{.Nope}}").ExecuteWith("node01", in); err == nil || !strings.Contains(err.Error(), "node01") {
		t.Fatalf("err = %v", err)
	}
}
