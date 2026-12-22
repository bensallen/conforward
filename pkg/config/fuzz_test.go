package config

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func FuzzVaultConfig(f *testing.F) {
	for _, seed := range []string{
		`vault: {addr: https://vault.example}`,
		`vault: {addr: http://vault.example}`,
		`vault: {addr: https://vault.example, max_concurrent: 65}`,
		"vault: {addr: https://vault.example}\ndefaults: {ssh: {auth: {password: {vault: app/data/bmc, key: password}}}}\n",
		"vault: {addr: https://vault.example}\nsinks: {kafka: {enabled: false, sasl: {mechanism: PLAIN, username: u, password: {vault: app/data/kafka}}}}\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		c := &Config{}
		dec := yaml.NewDecoder(strings.NewReader(input))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil {
			return
		}
		c.applyDefaults()
		_ = c.validate()
	})
}
