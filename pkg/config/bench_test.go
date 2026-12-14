package config

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkParse100k(b *testing.B) {
	dir := b.TempDir()
	nodes := `
'node[000001-050000]':
  bmc: '{{ name }}-bmc'
'x[1000-1249]c[0-7]s[0-7]b0n[0-3]':
  bmc: '{{ name[:-2] }}'
  conforward:
    ssh: {user: 'n{{ nodenums[-1] }}'}
`
	if err := os.WriteFile(filepath.Join(dir, "nodes.yaml"), []byte(nodes), 0o600); err != nil {
		b.Fatal(err)
	}
	y := []byte(base + `
inventory: ` + dir + `
collect: 'node[000001-050000],x[1000-1249]c[0-7]s[0-7]b0n[0-3]'
defaults:
  ssh: {user: root, known_hosts: /kh, auth: {password: {credential: bmc}}}
`)
	b.ReportAllocs()
	for b.Loop() {
		c, err := Parse(y)
		if err != nil {
			b.Fatal(err)
		}
		if len(c.Nodes()) != 114000 {
			b.Fatal(len(c.Nodes()))
		}
	}
}
