//go:build kafka

package kafka

// Integration tests against the apache/kafka image (KRaft) in podman.
// Run with: go test -tags kafka ./pkg/sink/kafka

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

const kafkaImage = "docker.io/apache/kafka:4.3.1"

type broker struct {
	name        string
	plain, sasl string // host:port
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func podman(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("podman", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("podman %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// startKafka runs a single-node KRaft broker with a PLAINTEXT listener and
// a SASL_PLAINTEXT listener for SCRAM-SHA-512 user cf / cfpass.
func startKafka(t *testing.T) *broker {
	t.Helper()
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman not found")
	}
	p1, p2 := freePort(t), freePort(t)
	b := &broker{
		name:  fmt.Sprintf("conforward-kafka-%d", os.Getpid()),
		plain: "127.0.0.1:" + strconv.Itoa(p1),
		sasl:  "127.0.0.1:" + strconv.Itoa(p2),
	}
	env := map[string]string{
		"KAFKA_NODE_ID":                        "1",
		"KAFKA_PROCESS_ROLES":                  "broker,controller",
		"KAFKA_CONTROLLER_QUORUM_VOTERS":       "1@localhost:9093",
		"KAFKA_CONTROLLER_LISTENER_NAMES":      "CONTROLLER",
		"KAFKA_LISTENERS":                      fmt.Sprintf("PLAINTEXT://:%d,SASL_PLAINTEXT://:%d,CONTROLLER://:9093", p1, p2),
		"KAFKA_ADVERTISED_LISTENERS":           fmt.Sprintf("PLAINTEXT://%s,SASL_PLAINTEXT://%s", b.plain, b.sasl),
		"KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT,SASL_PLAINTEXT:SASL_PLAINTEXT",
		"KAFKA_INTER_BROKER_LISTENER_NAME":     "PLAINTEXT",
		"KAFKA_SASL_ENABLED_MECHANISMS":        "SCRAM-SHA-512",
		// The image maps "__" to "_" and "___" to "-" in names.
		"KAFKA_LISTENER_NAME_SASL__PLAINTEXT_SCRAM___SHA___512_SASL_JAAS_CONFIG": "org.apache.kafka.common.security.scram.ScramLoginModule required;",
		// The image requires KAFKA_OPTS with a SASL listener; JAAS is set above.
		"KAFKA_OPTS":                                     "-Dconforward.test=1",
		"KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR":         "1",
		"KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1",
		"KAFKA_TRANSACTION_STATE_LOG_MIN_ISR":            "1",
		"KAFKA_NUM_PARTITIONS":                           "4",
	}
	args := []string{"run", "-d", "--rm", "--name", b.name, "-e", "CLUSTER_ID=conforward-test-0001", "--network", "host"}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	podman(t, append(args, kafkaImage)...)
	t.Cleanup(func() { exec.Command("podman", "rm", "-f", b.name).Run() })

	deadline := time.Now().Add(90 * time.Second)
	for {
		cl, err := kgo.NewClient(kgo.SeedBrokers(b.plain))
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err = cl.Ping(ctx)
			cancel()
			cl.Close()
		}
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("kafka did not start: %v\n%s", err, podman(t, "logs", b.name))
		}
		time.Sleep(time.Second)
	}
	b.cli(t, "kafka-configs.sh", "--bootstrap-server", "localhost:"+strconv.Itoa(p1), "--alter",
		"--add-config", "SCRAM-SHA-512=[password=cfpass]", "--entity-type", "users", "--entity-name", "cf")
	return b
}

// cli runs a Kafka CLI tool in the broker container.
func (b *broker) cli(t *testing.T, tool string, args ...string) string {
	t.Helper()
	return podman(t, append([]string{"exec", b.name, "/opt/kafka/bin/" + tool}, args...)...)
}

func createTopic(t *testing.T, seed, name string) {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(seed))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := kadm.NewClient(cl).CreateTopic(ctx, 4, 1, nil, name); err != nil {
		t.Fatal(err)
	}
}

func TestIntegration(t *testing.T) {
	b := startKafka(t)
	scram, err := Mechanism(Auth{Mechanism: "SCRAM-SHA-512", Username: "cf", Password: "cfpass"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cfg  Config
	}{
		{"plaintext", Config{Brokers: []string{b.plain}}},
		{"scram", Config{Brokers: []string{b.sasl}, SASL: scram}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			topic := "conforward." + tt.name
			createTopic(t, b.plain, topic)
			cfg := tt.cfg
			cfg.Topic = topic
			cfg.Instance = "cf1"
			s, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			rings := map[string]*ring.Ring{}
			for _, n := range []string{"node01", "node02", "x1000c0s0b0n0"} {
				rings[n] = ring.New(64 << 10)
				if err := s.Add(n, "ssh", rings[n].Cursor(0)); err != nil {
					t.Fatal(err)
				}
			}
			var want bytes.Buffer
			for i := range 50 {
				for n, r := range rings {
					line := fmt.Sprintf("%s line %d\n", n, i)
					r.Write(t0.Add(time.Duration(i)*time.Second), []byte(line))
					if n == "node01" {
						want.WriteString(line)
					}
				}
				if i%10 == 0 {
					s.Collect()
				}
			}
			rings["node01"].Event(t0.Add(time.Minute), ring.Event{Type: "disconnected", Reason: "eof"})
			s.Close(30 * time.Second)
			if st := s.Stats(); st.Failed != 0 || st.Records == 0 {
				t.Fatalf("stats %+v", st)
			}

			// Cross-check with the Kafka console consumer: keys, headers,
			// and node01's bytes in order.
			out := b.cli(t, "kafka-console-consumer.sh", "--bootstrap-server", b.plain,
				"--topic", topic, "--from-beginning", "--timeout-ms", "10000",
				"--max-messages", strconv.FormatInt(s.Stats().Records, 10),
				"--property", "print.key=true", "--property", "print.headers=true",
				"--property", "key.separator=|", "--property", "headers.separator=,",
				"--property", "null.literal=")
			var got bytes.Buffer
			var sawEvent bool
			for _, l := range strings.Split(out, "\n") {
				// headers|key|value
				f := strings.SplitN(l, "|", 3)
				if len(f) != 3 || f[1] != "node01" {
					continue
				}
				if !strings.Contains(f[0], "instance:cf1") || !strings.Contains(f[0], "proto:ssh") || !strings.Contains(f[0], "ts:2026-12-14T") {
					t.Errorf("headers %q", f[0])
				}
				if strings.Contains(f[0], "event:disconnected") {
					sawEvent = strings.Contains(f[0], "reason:eof") && f[2] == ""
					continue
				}
				got.WriteString(f[2] + "\n")
			}
			if got.String() != want.String() {
				t.Errorf("node01 via console consumer:\n%s\nwant:\n%s", got.String(), want.String())
			}
			if !sawEvent {
				t.Error("disconnected event not seen")
			}
		})
	}
}
