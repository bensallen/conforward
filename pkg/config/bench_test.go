package config

import "testing"

func BenchmarkParse100k(b *testing.B) {
	y := []byte(base + `
defaults:
  ssh: {user: root, known_hosts: /kh, auth: {password: {credential: bmc}}}
bmc_groups:
  - nodes: "node[000001-050000]"
    bmc: "{{.Host}}-bmc"
  - nodes: "x[1000-1249]c[0-7]s[0-7]b0n[0-3]"
    host_regex: '^(?P<bmc>.+b\d+)(?P<node>n\d+)$'
    bmc: "{{.Cap.bmc}}"
    ssh: {user: "{{.Cap.node}}"}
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
