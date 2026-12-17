//go:build kafka

// Package kafkatest runs an apache/kafka broker (KRaft) in podman for
// integration tests. Build tag: kafka.
package kafkatest

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

const kafkaImage = "docker.io/apache/kafka:4.3.1"

type Broker struct {
	Name string
	// Plain and SASL are host:port of the PLAINTEXT listener and of the
	// SASL_PLAINTEXT listener for SCRAM-SHA-512 user cf / cfpass.
	Plain, SASL string
}

func freePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func podman(t testing.TB, args ...string) string {
	t.Helper()
	out, err := exec.Command("podman", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("podman %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// Start runs a single-node KRaft broker with a PLAINTEXT listener and
// a SASL_PLAINTEXT listener for SCRAM-SHA-512 user cf / cfpass.
func Start(t testing.TB) *Broker {
	t.Helper()
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman not found")
	}
	p1, p2, p3 := freePort(t), freePort(t), freePort(t)
	b := &Broker{
		Name:  fmt.Sprintf("conforward-kafka-%d", os.Getpid()),
		Plain: "127.0.0.1:" + strconv.Itoa(p1),
		SASL:  "127.0.0.1:" + strconv.Itoa(p2),
	}
	env := map[string]string{
		"KAFKA_NODE_ID":                        "1",
		"KAFKA_PROCESS_ROLES":                  "broker,controller",
		"KAFKA_CONTROLLER_QUORUM_VOTERS":       fmt.Sprintf("1@localhost:%d", p3),
		"KAFKA_CONTROLLER_LISTENER_NAMES":      "CONTROLLER",
		"KAFKA_LISTENERS":                      fmt.Sprintf("PLAINTEXT://:%d,SASL_PLAINTEXT://:%d,CONTROLLER://:%d", p1, p2, p3),
		"KAFKA_ADVERTISED_LISTENERS":           fmt.Sprintf("PLAINTEXT://%s,SASL_PLAINTEXT://%s", b.Plain, b.SASL),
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
	args := []string{"run", "-d", "--rm", "--name", b.Name, "-e", "CLUSTER_ID=conforward-test-0001", "--network", "host"}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	podman(t, append(args, kafkaImage)...)
	t.Cleanup(func() { exec.Command("podman", "rm", "-f", b.Name).Run() })

	deadline := time.Now().Add(90 * time.Second)
	for {
		cl, err := kgo.NewClient(kgo.SeedBrokers(b.Plain))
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
			t.Fatalf("kafka did not start: %v\n%s", err, podman(t, "logs", b.Name))
		}
		time.Sleep(time.Second)
	}
	b.CLI(t, "kafka-configs.sh", "--bootstrap-server", "localhost:"+strconv.Itoa(p1), "--alter",
		"--add-config", "SCRAM-SHA-512=[password=cfpass]", "--entity-type", "users", "--entity-name", "cf")
	return b
}

// CLI runs a Kafka CLI tool in the broker container.
func (b *Broker) CLI(t testing.TB, tool string, args ...string) string {
	t.Helper()
	return podman(t, append([]string{"exec", b.Name, "/opt/kafka/bin/" + tool}, args...)...)
}

// CreateTopic creates topic name with partitions partitions.
func CreateTopic(t testing.TB, seed, name string, partitions int32) {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(seed))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := kadm.NewClient(cl).CreateTopic(ctx, partitions, 1, nil, name); err != nil {
		t.Fatal(err)
	}
}

// CPU returns the CPU time the broker container has used.
func (b *Broker) CPU(t testing.TB) time.Duration {
	t.Helper()
	path := strings.TrimSpace(podman(t, "inspect", "--format", "{{.State.CgroupPath}}", b.Name))
	data, err := os.ReadFile("/sys/fs/cgroup" + path + "/cpu.stat")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "usage_usec "); ok {
			us, _ := strconv.ParseInt(v, 10, 64)
			return time.Duration(us) * time.Microsecond
		}
	}
	t.Fatal("cpu.stat: no usage_usec")
	return 0
}
