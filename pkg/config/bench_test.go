package config

import (
	"os"
	"path/filepath"
	"runtime"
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
	var c *Config
	var before, after runtime.MemStats
	for b.Loop() {
		c = nil
		runtime.GC()
		runtime.ReadMemStats(&before)
		var err error
		if c, err = Parse(y); err != nil {
			b.Fatal(err)
		}
		if len(c.Nodes()) != 114000 {
			b.Fatal(len(c.Nodes()))
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/1e6, "retained-MB")
	runtime.KeepAlive(c)
}
