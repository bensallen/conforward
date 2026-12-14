package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func BenchmarkParse100k(b *testing.B) {
	b.Run("unsharded", func(b *testing.B) { benchParse(b, "", 114000) })
	b.Run("shard-1-of-10", func(b *testing.B) {
		benchParse(b, "shard: {self: cf1:2222, members: [cf1:2222, cf2:2222, cf3:2222, cf4:2222, cf5:2222, cf6:2222, cf7:2222, cf8:2222, cf9:2222, cf10:2222]}\n", 0)
	})
}

// benchParse parses 114k nodes; want is the expected node count, or 0 to
// skip the check.
func benchParse(b *testing.B, extra string, want int) {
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
` + extra)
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
		if want > 0 && len(c.Nodes()) != want {
			b.Fatal(len(c.Nodes()))
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/1e6, "retained-MB")
	runtime.KeepAlive(c)
}
