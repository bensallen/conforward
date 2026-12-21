package daemon

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bensallen/node_inventory/secret"

	"github.com/bensallen/conforward/pkg/config"
	"github.com/bensallen/conforward/pkg/mock/fleet"
	"github.com/bensallen/conforward/pkg/mock/pki"
)

type vaultBackendFunc func(context.Context, string, string, string) ([]byte, error)

func (f vaultBackendFunc) ResolveVault(ctx context.Context, mount, path, key string) ([]byte, error) {
	return f(ctx, mount, path, key)
}

func TestVaultSecretConsumers(t *testing.T) {
	ca, err := pki.NewCA("test-ca")
	if err != nil {
		t.Fatal(err)
	}
	client, err := ca.Client("client")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := pki.KeyPEM(client)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(t.TempDir(), "client.pem")
	if err := os.WriteFile(certFile, pki.CertPEM(client), 0600); err != nil {
		t.Fatal(err)
	}
	backend := vaultBackendFunc(func(_ context.Context, mount, path, key string) ([]byte, error) {
		if mount != "app" || key != "password" {
			return nil, fmt.Errorf("unexpected lookup %q %q %q", mount, path, key)
		}
		switch path {
		case "bmc", "key":
			return keyPEM, nil
		case "kafka", "history":
			return []byte("pw"), nil
		default:
			return nil, fmt.Errorf("unexpected path %q", path)
		}
	})

	value, err := resolver(secret.Ref{Vault: "app/data/bmc", Key: "password"}, backend)()
	if err != nil || string(value) != string(keyPEM) {
		t.Fatalf("resolver = %q, %v", value, err)
	}
	cert, err := clientCert(certFile, secret.Ref{Vault: "app/data/key", Key: "password"}, backend)()
	if err != nil || cert == nil || len(cert.Certificate) != 1 {
		t.Fatalf("clientCert = %v, %v", cert, err)
	}
	kc, err := kafkaConfig(config.KafkaSink{KafkaClient: config.KafkaClient{SASL: &config.SASL{
		Mechanism: "PLAIN", Username: "writer", Password: secret.Ref{Vault: "app/data/kafka", Key: "password"},
	}}}, "instance", nil, backend)
	if err != nil || kc.SASL == nil || kc.SASL.Name() != "PLAIN" {
		t.Fatalf("kafkaConfig = %+v, %v", kc, err)
	}
	hc, err := historyConfig(config.KafkaClient{SASL: &config.SASL{
		Mechanism: "SCRAM-SHA-256", Username: "reader", Password: secret.Ref{Vault: "app/data/history", Key: "password"},
	}}, nil, backend)
	if err != nil || hc.SASL == nil || hc.SASL.Name() != "SCRAM-SHA-256" {
		t.Fatalf("historyConfig = %+v, %v", hc, err)
	}
	if _, err := resolver(secret.Ref{Vault: "app/data/bmc"}, nil)(); err == nil {
		t.Fatal("resolver accepted a Vault reference without a backend")
	}
}

type vaultServerCounts struct {
	logins, reads atomic.Int32
	invalid       atomic.Bool
}

func newDaemonVaultServer(t *testing.T) (addr, caFile string, counts *vaultServerCounts) {
	t.Helper()
	counts = &vaultServerCounts{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Vault-Namespace") != "example" {
			counts.invalid.Store(true)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["role_id"] != "role" || body["secret_id"] != "secret" {
				counts.invalid.Store(true)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			counts.logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": "test-token", "lease_duration": 300},
			})
		case "/v1/app/data/bmc":
			counts.reads.Add(1)
			if r.Header.Get("X-Vault-Token") != "test-token" {
				counts.invalid.Store(true)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"password": "vault-password"}},
			})
		default:
			counts.invalid.Store(true)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	caFile = filepath.Join(t.TempDir(), "vault-ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, certificate, 0600); err != nil {
		t.Fatal(err)
	}
	credentials := t.TempDir()
	for name, value := range map[string]string{"vault_role_id": "role\n", "vault_secret_id": "secret\n"} {
		if err := os.WriteFile(filepath.Join(credentials, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credentials)
	return server.URL, caFile, counts
}

func TestVaultConsoleAuthentication(t *testing.T) {
	for _, protocol := range []string{"ssh", "ipmi", "websocket"} {
		t.Run(protocol, func(t *testing.T) {
			addr, caFile, counts := newDaemonVaultServer(t)
			e := newEnv(t, "node[1-3]", "127.81.20.1", func(c *fleet.Config) {
				c.User, c.Password = "ADMIN", "vault-password"
			})
			var inventory strings.Builder
			for _, node := range e.fleet.Nodes {
				fmt.Fprintf(&inventory, "%s:\n  bmc: %s\n  bmcuser: ADMIN\n  bmcpassword: {vault: app/data/bmc, key: password}\n  conforward: {protocol: %s}\n", node.Name, node.IP, protocol)
			}
			e.write("inv/nodes.yaml", inventory.String())
			e.config("node[1-3]", fmt.Sprintf("vault: {addr: %s, ca_file: %s, namespace: example, max_concurrent: 2}\n", addr, caFile))
			d := e.start()
			e.waitUp(d, "node1", "node2", "node3")
			if got := counts.logins.Load(); got != 1 {
				t.Errorf("AppRole logins = %d, want 1", got)
			}
			if got := counts.reads.Load(); got < 1 {
				t.Errorf("KV reads = %d, want at least 1", got)
			}
			if counts.invalid.Load() {
				t.Error("mock Vault rejected request credentials or namespace")
			}
			if strings.Contains(e.logs.String(), "vault-password") {
				t.Error("logs contain the BMC password")
			}
		})
	}
}
