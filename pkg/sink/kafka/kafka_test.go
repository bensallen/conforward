package kafka

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl"
)

const topic = "conforward.console"

var t0 = time.Date(2026, 12, 14, 10, 0, 0, 123456789, time.UTC)

func cluster(t *testing.T, opts ...kfake.Opt) *kfake.Cluster {
	t.Helper()
	c, err := kfake.NewCluster(append([]kfake.Opt{kfake.NumBrokers(1), kfake.SeedTopics(4, topic)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newSink(t *testing.T, c *kfake.Cluster, cfg Config) (*Sink, *syncBuf) {
	t.Helper()
	logs := &syncBuf{}
	cfg.Brokers = c.ListenAddrs()
	if cfg.Topic == "" {
		cfg.Topic = topic
	}
	cfg.Instance = "cf1"
	cfg.Logger = slog.New(slog.NewTextHandler(logs, nil))
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, logs
}

// consume reads n records from topic.
func consume(t *testing.T, c *kfake.Cluster, n int, opts ...kgo.Opt) []*kgo.Record {
	t.Helper()
	cl, err := kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(c.ListenAddrs()...),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var recs []*kgo.Record
	for len(recs) < n {
		f := cl.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			t.Fatalf("got %d of %d records: %v", len(recs), n, err)
		}
		f.EachRecord(func(r *kgo.Record) { recs = append(recs, r) })
	}
	return recs
}

func header(r *kgo.Record, k string) string {
	for _, h := range r.Headers {
		if h.Key == k {
			return string(h.Value)
		}
	}
	return "<none>"
}

// describe summarizes a record for comparison.
func describe(r *kgo.Record) string {
	s := string(r.Key) + " off=" + header(r, HeaderOffset) + " " + header(r, HeaderProto) + " " + header(r, HeaderInstance)
	if e := header(r, HeaderEvent); e != "<none>" {
		return s + " event=" + e + " reason=" + header(r, HeaderReason) + " len=" + strconv.Itoa(len(r.Value))
	}
	return s + " " + strings.TrimSpace(string(r.Value))
}

func byKey(recs []*kgo.Record) map[string][]string {
	m := map[string][]string{}
	for _, r := range recs {
		m[string(r.Key)] = append(m[string(r.Key)], describe(r))
	}
	return m
}

func TestProduce(t *testing.T) {
	c := cluster(t)
	s, _ := newSink(t, c, Config{})
	r1, r2 := ring.New(1<<10), ring.New(1<<10)
	if err := s.Add("node01", "ssh", r1.Cursor(0)); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("node02", "ipmi", r2.Cursor(0)); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("node01", "ssh", r1.Cursor(0)); err == nil {
		t.Error("duplicate Add succeeded")
	}
	r1.Event(t0, ring.Event{Type: "connected"})
	r1.Write(t0, []byte("hello\n"))
	r2.Write(t0, []byte("abc\n"))
	r1.Write(t0.Add(time.Second), []byte("world\n"))
	r1.Event(t0.Add(2*time.Second), ring.Event{Type: "disconnected", Reason: "eof"})
	s.Collect()
	s.Close(5 * time.Second)

	recs := consume(t, c, 5)
	got := byKey(recs)
	want := map[string][]string{
		"node01": {
			"node01 off=0 ssh cf1 event=connected reason=<none> len=0",
			"node01 off=0 ssh cf1 hello",
			"node01 off=6 ssh cf1 world",
			"node01 off=12 ssh cf1 event=disconnected reason=eof len=0",
		},
		"node02": {"node02 off=0 ipmi cf1 abc"},
	}
	for k, w := range want {
		if strings.Join(got[k], "\n") != strings.Join(w, "\n") {
			t.Errorf("%s:\n got %q\nwant %q", k, got[k], w)
		}
	}
	for _, r := range recs {
		if string(r.Key) == "node01" && string(r.Value) == "world\n" {
			if ts := header(r, HeaderTime); ts != "2026-12-14T10:00:01.123456789Z" || !r.Timestamp.Equal(t0.Add(time.Second).Truncate(time.Millisecond)) {
				t.Errorf("ts %s, timestamp %v", ts, r.Timestamp)
			}
		}
	}
	st := s.Stats()
	if st.Records != 5 || st.Bytes != 16 || st.Failed != 0 || st.Lost != 0 || st.Consoles != 2 {
		t.Errorf("stats %+v", st)
	}
}

func TestRemove(t *testing.T) {
	c := cluster(t)
	s, _ := newSink(t, c, Config{})
	r := ring.New(1 << 10)
	if err := s.Add("node01", "ssh", r.Cursor(0)); err != nil {
		t.Fatal(err)
	}
	r.Write(t0, []byte("bye\n"))
	s.Remove("node01")
	s.Remove("node01")
	r.Write(t0, []byte("late\n"))
	s.Collect()
	s.Close(5 * time.Second)
	recs := consume(t, c, 1)
	if len(recs) != 1 || string(recs[0].Value) != "bye\n" {
		t.Errorf("records %v", byKey(recs))
	}
	if n := s.Stats().Consoles; n != 0 {
		t.Errorf("consoles %d", n)
	}
	// Collecting after Remove started skips the removed console.
	c2 := cluster(t)
	s2, _ := newSink(t, c2, Config{})
	defer s2.Close(time.Second)
	_ = s2.Add("n", "ssh", r.Cursor(0))
	cn := s2.consoles["n"]
	cn.removed = true
	r.Write(t0, []byte("x"))
	s2.collect(true)
	if s2.Stats().Records != 0 {
		t.Error("removed console produced")
	}
}

func TestLost(t *testing.T) {
	c := cluster(t)
	s, _ := newSink(t, c, Config{})
	r := ring.New(16)
	if err := s.Add("node01", "websocket", r.Cursor(0)); err != nil {
		t.Fatal(err)
	}
	r.Write(t0, []byte("0123456789"))
	r.Write(t0.Add(time.Second), []byte("abcdefghij"))
	s.Collect()
	// A batch with only loss has no entry to take the time from.
	s.produce(&console{name: "x", proto: kgo.RecordHeader{Key: HeaderProto}}, ring.Batch{Lost: 16})
	s.Close(5 * time.Second)

	got := byKey(consume(t, c, 4))
	want := []string{
		"node01 off=4 websocket cf1 event=lost reason=4 bytes: kafka sink fell behind len=0",
		"node01 off=4 websocket cf1 456789",
		"node01 off=10 websocket cf1 abcdefghij",
	}
	if strings.Join(got["node01"], "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q\nwant %q", got["node01"], want)
	}
	if len(got["x"]) != 1 || !strings.Contains(got["x"][0], "off=0") || !strings.Contains(got["x"][0], "reason=16 bytes") {
		t.Errorf("x: %q", got["x"])
	}
	if st := s.Stats(); st.Lost != 20 {
		t.Errorf("lost %d", st.Lost)
	}
}

// TestBackpressure checks that a full producer buffer leaves output in the
// ring, which then reports loss, and that the sink recovers.
func TestBackpressure(t *testing.T) {
	c := cluster(t)
	var (
		mu      sync.Mutex
		blocked = true
		wake    = make(chan struct{})
	)
	c.ControlKey(int16(kmsg.Produce), func(kmsg.Request) (kmsg.Response, error, bool) {
		c.KeepControl()
		mu.Lock()
		b := blocked
		mu.Unlock()
		if b {
			c.SleepControl(func() { <-wake })
		}
		return nil, nil, false
	})
	s, logs := newSink(t, c, Config{MaxBufferedBytes: 64, Linger: time.Hour})
	r := ring.New(64)
	if err := s.Add("node01", "ssh", r.Cursor(0)); err != nil {
		t.Fatal(err)
	}
	r.Write(t0, bytes.Repeat([]byte("a"), 60))
	s.Collect()
	// Wait for the record to be in flight, then fill the producer buffer.
	deadline := time.Now().Add(5 * time.Second)
	for s.Stats().Buffered < 60 {
		if time.Now().After(deadline) {
			t.Fatal("record not buffered")
		}
		time.Sleep(time.Millisecond)
	}
	full := s.Stats().Buffered
	r.Write(t0.Add(time.Second), bytes.Repeat([]byte("b"), 30))
	s.Collect()
	r.Write(t0.Add(2*time.Second), bytes.Repeat([]byte("c"), 64))
	s.Collect()
	if st := s.Stats(); st.Buffered != full {
		t.Errorf("buffered %d while full, want %d", st.Buffered, full)
	}
	mu.Lock()
	blocked = false
	mu.Unlock()
	close(wake)
	for s.Stats().Buffered > 0 {
		if time.Now().After(deadline) {
			t.Fatal("buffer did not drain")
		}
		time.Sleep(time.Millisecond)
	}
	s.Collect()
	s.Close(5 * time.Second)
	got := byKey(consume(t, c, 3))["node01"]
	if len(got) != 3 || !strings.Contains(got[1], "event=lost reason=30 bytes") || !strings.HasSuffix(got[2], strings.Repeat("c", 64)) {
		t.Errorf("records %q", got)
	}
	if st := s.Stats(); st.Lost != 30 || st.Failed != 0 {
		t.Errorf("stats %+v", st)
	}
	if logs.String() != "" {
		t.Errorf("logs:\n%s", logs)
	}
}

func TestFailures(t *testing.T) {
	c := cluster(t)
	s, logs := newSink(t, c, Config{Topic: "missing", Opts: []kgo.Opt{kgo.UnknownTopicRetries(0)}})
	r := ring.New(1 << 10)
	_ = s.Add("node01", "ssh", r.Cursor(0))
	r.Write(t0, []byte("x"))
	s.Collect()
	_ = s.cl.Flush(context.Background())
	r.Write(t0, []byte("y"))
	s.Collect()
	_ = s.cl.Flush(context.Background())
	if st := s.Stats(); st.Failed != 2 || st.Records != 0 {
		t.Errorf("stats %+v", st)
	}
	if n := strings.Count(logs.String(), "records failing"); n != 1 {
		t.Errorf("logged %d failures:\n%s", n, logs)
	}
	if err := c.CreateTopic("missing", 1, nil); err != nil {
		t.Fatal(err)
	}
	r.Write(t0, []byte("z"))
	s.Collect()
	s.Close(5 * time.Second)
	if st := s.Stats(); st.Records != 1 || !strings.Contains(logs.String(), "delivered again") {
		t.Errorf("stats %+v logs:\n%s", st, logs)
	}
}

func TestCloseTimeout(t *testing.T) {
	c := cluster(t, kfake.BlackholeProduce())
	c.ControlKey(int16(kmsg.Produce), func(kmsg.Request) (kmsg.Response, error, bool) {
		return nil, errors.New("drop"), true
	})
	s, logs := newSink(t, c, Config{})
	r := ring.New(1 << 10)
	_ = s.Add("node01", "ssh", r.Cursor(0))
	r.Write(t0, []byte("x"))
	s.Close(50 * time.Millisecond)
	if !strings.Contains(logs.String(), "undelivered") {
		t.Errorf("logs:\n%s", logs)
	}
}

func TestRun(t *testing.T) {
	c := cluster(t)
	s, _ := newSink(t, c, Config{Linger: time.Millisecond})
	r := ring.New(1 << 10)
	_ = s.Add("node01", "ssh", r.Cursor(0))
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		s.Run(done, 5*time.Second)
		close(finished)
	}()
	r.Write(t0, []byte("tick\n"))
	recs := consume(t, c, 1)
	r.Write(t0, []byte("last\n"))
	close(done)
	<-finished
	recs = consume(t, c, 2)
	if string(recs[0].Value) != "tick\n" || string(recs[1].Value) != "last\n" {
		t.Errorf("records %v", byKey(recs))
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"no brokers", Config{Topic: "t"}, "Brokers and Topic"},
		{"no topic", Config{Brokers: []string{"k:9092"}}, "Brokers and Topic"},
		{"compression", Config{Brokers: []string{"k:9092"}, Topic: "t", Compression: "brotli"}, "unknown compression"},
		{"client error", Config{Brokers: []string{"k:9092"}, Topic: "t", Opts: []kgo.Opt{kgo.MaxBufferedRecords(0)}}, "max buffered records"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.cfg); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
	for _, comp := range []string{"", "zstd", "lz4", "snappy", "gzip", "none"} {
		s, err := New(Config{Brokers: []string{"k:9092"}, Topic: "t", Compression: comp, ClientID: "id",
			TLS: &tls.Config{}, SASL: sasl.Mechanism(nil)})
		if err != nil {
			t.Fatalf("%q: %v", comp, err)
		}
		s.cl.Close()
	}
}

func TestCompression(t *testing.T) {
	for _, comp := range []string{"zstd", "lz4", "snappy", "gzip", "none"} {
		t.Run(comp, func(t *testing.T) {
			c := cluster(t)
			s, _ := newSink(t, c, Config{Compression: comp})
			r := ring.New(1 << 10)
			_ = s.Add("node01", "ssh", r.Cursor(0))
			r.Write(t0, []byte(comp))
			s.Close(5 * time.Second)
			if v := string(consume(t, c, 1)[0].Value); v != comp {
				t.Errorf("value %q", v)
			}
		})
	}
}

func TestLogger(t *testing.T) {
	var b bytes.Buffer
	l := logger{slog.New(slog.NewTextHandler(&b, nil))}
	if l.Level() != kgo.LogLevelWarn {
		t.Error("level")
	}
	l.Log(kgo.LogLevelWarn, "w", "k", 1)
	l.Log(kgo.LogLevelError, "e")
	if s := b.String(); !strings.Contains(s, `level=WARN msg="kafka: w" k=1`) || !strings.Contains(s, `level=ERROR msg="kafka: e"`) {
		t.Errorf("logs:\n%s", s)
	}
}
