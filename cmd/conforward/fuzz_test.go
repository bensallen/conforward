package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bensallen/conforward/pkg/wire"
)

// FuzzRecordWriter checks that prefixed output keeps each node's bytes
// in order, starts every line with a printable "node: " prefix, and
// loses nothing at flush.
func FuzzRecordWriter(f *testing.F) {
	f.Add([]byte("boot\npanic"), []byte("a\nb\n"), "node0001", uint8(3))
	f.Add([]byte("\n\n"), []byte(""), "n\x1b[2J", uint8(0))
	f.Fuzz(func(t *testing.T, d1, d2 []byte, name string, split uint8) {
		if name == "n2" {
			return
		}
		var out, errb bytes.Buffer
		a := &app{stdout: &out, stderr: &errb}
		w := a.records(&globals{}, "n[1-2]", false)
		n := int(split) % (len(d1) + 1)
		for _, r := range []wire.Record{{Node: name, Data: d1[:n]}, {Node: "n2", Data: d2}, {Node: name, Data: d1[n:]}} {
			if err := w.record(r); err != nil {
				t.Fatal(err)
			}
		}
		w.flush()
		got := map[string][]byte{}
		pn := wire.Printable(name)
		for _, line := range strings.SplitAfter(out.String(), "\n") {
			if line == "" {
				continue
			}
			var node string
			switch {
			case strings.HasPrefix(line, "n2: "):
				node = "n2"
			case strings.HasPrefix(line, pn+": "):
				node = pn
			default:
				t.Fatalf("line %q", line)
			}
			got[node] = append(got[node], strings.TrimPrefix(line, node+": ")...)
		}
		want := func(d []byte) []byte {
			if len(d) > 0 && d[len(d)-1] != '\n' {
				d = append(d, '\n')
			}
			return d
		}
		if pn == "n2" {
			return // the prefixes collide
		}
		if !bytes.Equal(got[pn], want(bytes.Clone(d1))) || !bytes.Equal(got["n2"], want(bytes.Clone(d2))) {
			t.Fatalf("got %q", got)
		}
	})
}

// FuzzCell checks that table cells hold no control characters or tabs.
func FuzzCell(f *testing.F) {
	f.Add("bmc\x1b[31m red\t\n")
	f.Fuzz(func(t *testing.T, s string) {
		c := cell(s)
		if c == "" || strings.ContainsFunc(c, func(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }) {
			t.Fatalf("%q -> %q", s, c)
		}
	})
}

// FuzzServerHost checks that accepted servers give a usable host and
// port.
func FuzzServerHost(f *testing.F) {
	for _, s := range []string{"fe1", "fe1:2222", "[::1]:22", "::1", "a:b:c]", ":22"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, p, err := serverHost(s)
		if err != nil {
			return
		}
		if h == "" || p < 0 || p > 65535 || strings.ContainsAny(h, "[]") {
			t.Fatalf("%q -> %q %d", s, h, p)
		}
	})
}
