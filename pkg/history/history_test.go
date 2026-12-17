package history

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl/plain"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sink/kafka"
)

const topic = "conforward.console"

var t0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func cluster(t *testing.T, opts ...kfake.Opt) *kfake.Cluster {
	t.Helper()
	c, err := kfake.NewCluster(append([]kfake.Opt{kfake.NumBrokers(2), kfake.SeedTopics(4, topic)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// produce writes each ring through the Kafka sink.
func produce(t *testing.T, c *kfake.Cluster, rings map[string]*ring.Ring) {
	t.Helper()
	s, err := kafka.New(kafka.Config{Brokers: c.ListenAddrs(), Topic: topic, Instance: "cf1", Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	for n, r := range rings {
		if err := s.Add(n, "ssh", r.Cursor(-1)); err != nil {
			t.Fatal(err)
		}
	}
	s.Close(10 * time.Second)
	if st := s.Stats(); st.Failed > 0 || st.Buffered > 0 {
		t.Fatalf("produce: %+v", st)
	}
}

func reader(t *testing.T, c *kfake.Cluster) *Reader {
	t.Helper()
	r, err := New(Config{Brokers: c.ListenAddrs(), Topic: topic, ClientID: "test", Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

// fleet writes lines "nodeN line I" a second apart, with events, to n
// nodes.
func fleet(n, lines int) map[string]*ring.Ring {
	rings := map[string]*ring.Ring{}
	for i := range n {
		name := fmt.Sprintf("node%02d", i)
		r := ring.New(1 << 20)
		r.Event(t0, ring.Event{Type: "connected"})
		for j := range lines {
			r.Write(t0.Add(time.Duration(j)*time.Second), fmt.Appendf(nil, "%s line %d\n", name, j))
		}
		r.Event(t0.Add(time.Duration(lines)*time.Second), ring.Event{Type: "disconnected", Reason: "eof"})
		rings[name] = r
	}
	return rings
}

func text(recs []Record) string {
	var b strings.Builder
	for _, r := range recs {
		if r.Event != nil {
			fmt.Fprintf(&b, "<%s>", r.Event.Type)
			continue
		}
		b.Write(r.Data)
	}
	return b.String()
}

func TestScan(t *testing.T) {
	c := cluster(t)
	rings := fleet(8, 20)
	produce(t, c, rings)
	r := reader(t, c)
	ctx := context.Background()
	tests := []struct {
		name         string
		nodes        []string
		since, until time.Time
		want         map[string]string
		err          error
		budget       int64
	}{
		{"window", []string{"node01", "node05"}, t0.Add(3 * time.Second), t0.Add(5 * time.Second),
			map[string]string{"node01": "node01 line 3\nnode01 line 4\n", "node05": "node05 line 3\nnode05 line 4\n"}, nil, 1 << 30},
		{"events", []string{"node02"}, t0.Add(19 * time.Second), t0.Add(time.Hour),
			map[string]string{"node02": "node02 line 19\n<disconnected>"}, nil, 1 << 30},
		{"unknown node", []string{"node99"}, t0, t0.Add(time.Hour), map[string]string{}, nil, 1 << 30},
		{"empty range", []string{"node01"}, t0.Add(time.Hour), t0.Add(2 * time.Hour), map[string]string{}, nil, 1 << 30},
		{"budget", []string{"node01"}, t0, t0.Add(time.Hour), nil, ErrLimit, 300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := map[string][]Record{}
			st, err := r.Scan(ctx, Query{Nodes: tt.nodes, Since: tt.since, Until: tt.until, MaxBytes: tt.budget}, func(rec Record) error {
				if rec.Instance != "cf1" || rec.Epoch != rings[rec.Node].Epoch() {
					t.Errorf("record %+v: instance or epoch", rec)
				}
				got[rec.Node] = append(got[rec.Node], rec)
				return nil
			})
			if !errors.Is(err, tt.err) {
				t.Fatalf("err %v, want %v", err, tt.err)
			}
			if st.Bytes > tt.budget || st.Partitions == 0 {
				t.Errorf("stats %+v", st)
			}
			if tt.want == nil {
				return
			}
			if len(got) != len(tt.want) {
				t.Errorf("nodes %d, want %d", len(got), len(tt.want))
			}
			for n, w := range tt.want {
				if g := text(got[n]); g != w {
					t.Errorf("%s: %q, want %q", n, g, w)
				}
			}
		})
	}
	stop := errors.New("stop")
	if _, err := r.Scan(ctx, Query{Nodes: []string{"node01"}, Since: t0, Until: t0.Add(time.Hour), MaxBytes: 1 << 30},
		func(Record) error { return stop }); err != stop {
		t.Errorf("callback error: %v", err)
	}
}

func TestLast(t *testing.T) {
	c := cluster(t)
	rings := fleet(4, 50)
	produce(t, c, rings)
	r := reader(t, c)
	defer func(w int64) { firstWindow = w }(firstWindow)
	firstWindow = 2
	ctx := context.Background()
	ep := rings["node01"].Epoch()
	// node01's ring offsets: each line is "node01 line N\n".
	off := func(line int) int64 {
		var n int64
		for i := range line {
			n += int64(len(fmt.Sprintf("node01 line %d\n", i)))
		}
		return n
	}
	tests := []struct {
		name string
		want Want
		text string
	}{
		{"lines", Want{Node: "node01", Lines: 2}, "node01 line 48\nnode01 line 49\n<disconnected>"},
		{"bytes", Want{Node: "node01", Bytes: 8}, "line 49\n<disconnected>"},
		{"before", Want{Node: "node01", Epoch: ep, Before: off(10), Lines: 2}, "node01 line 8\nnode01 line 9\n"},
		{"before mid record", Want{Node: "node01", Epoch: ep, Before: off(10) + 4, Bytes: 7}, " 9\nnode"},
		{"other epoch", Want{Node: "node01", Epoch: ep + 1, Before: 0, Lines: 1}, "node01 line 49\n<disconnected>"},
		{"all", Want{Node: "node02", Lines: 1000}, "<connected>" + func() string {
			var b strings.Builder
			for i := range 50 {
				fmt.Fprintf(&b, "node02 line %d\n", i)
			}
			return b.String()
		}() + "<disconnected>"},
		{"unknown", Want{Node: "node99", Lines: 10}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, st, err := r.Last(ctx, []Want{tt.want}, 1<<30)
			if err != nil {
				t.Fatal(err)
			}
			if g := text(out[tt.want.Node]); g != tt.text {
				t.Errorf("got %q, want %q (stats %+v)", g, tt.text, st)
			}
		})
	}
	t.Run("several", func(t *testing.T) {
		out, _, err := r.Last(ctx, []Want{{Node: "node00", Lines: 1}, {Node: "node03", Lines: 1}}, 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		if text(out["node00"]) != "node00 line 49\n<disconnected>" || text(out["node03"]) != "node03 line 49\n<disconnected>" {
			t.Errorf("got %q %q", text(out["node00"]), text(out["node03"]))
		}
	})
	t.Run("budget", func(t *testing.T) {
		// One node, so the budget goes to its own records.
		c := cluster(t)
		produce(t, c, fleet(1, 50))
		r := reader(t, c)
		full, _, err := r.Last(ctx, []Want{{Node: "node00", Lines: 1000}}, 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		out, st, err := r.Last(ctx, []Want{{Node: "node00", Lines: 1000}}, 3000)
		if !errors.Is(err, ErrLimit) || st.Bytes > 3000 {
			t.Fatalf("err %v stats %+v", err, st)
		}
		// The partial output is the newest output, without gaps.
		if g := text(out["node00"]); g == "" || !strings.HasSuffix(text(full["node00"]), g) {
			t.Errorf("partial %q stats %+v", g, st)
		}
	})
}

func TestTrim(t *testing.T) {
	d := func(off int64, s string) Record { return Record{Offset: off, Data: []byte(s)} }
	ev := Record{Event: &ring.Event{Type: "e"}}
	tests := []struct {
		name         string
		recs         []Record
		lines, bytes int
		want         string
		off          int64
	}{
		{"lines across", []Record{d(0, "a\nb"), d(3, "\nc\n")}, 2, 0, "b\nc\n", 2},
		{"no final newline", []Record{d(0, "a\nb\nc")}, 2, 0, "b\nc", 2},
		{"fewer lines", []Record{d(0, "a\n")}, 5, 0, "a\n", 0},
		{"event at cut", []Record{d(0, "a\n"), ev, d(2, "b\n")}, 1, 0, "<e>b\n", 2},
		{"event before cut", []Record{d(0, "a"), ev, d(1, "\nb\n")}, 1, 0, "b\n", 2},
		{"event after cut", []Record{d(0, "a\n"), d(2, "b"), ev, d(3, "\n")}, 1, 0, "b<e>\n", 2},
		{"bytes", []Record{d(0, "abc"), d(3, "def")}, 0, 4, "cdef", 2},
		{"bytes all", []Record{ev, d(0, "ab")}, 0, 10, "<e>ab", 0},
		{"empty", nil, 1, 0, "", 0},
		{"events only", []Record{ev}, 1, 0, "<e>", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Trim(tt.recs, tt.lines, tt.bytes)
			if g := text(got); g != tt.want {
				t.Fatalf("got %q, want %q", g, tt.want)
			}
			for _, r := range got {
				if r.Event == nil {
					if r.Offset != tt.off {
						t.Errorf("offset %d, want %d", r.Offset, tt.off)
					}
					break
				}
			}
		})
	}
}

func TestLastLines(t *testing.T) {
	tests := []struct {
		data string
		n    int
		want string
	}{
		{"", 3, ""},
		{"a\nb\nc\n", 2, "b\nc\n"},
		{"a\nb\nc", 2, "b\nc"},
		{"a\nb\nc\n", 5, "a\nb\nc\n"},
		{"a\nb\nc\n", 1, "c\n"},
		{"\n\n", 1, "\n"},
		{"abc", 1, "abc"},
	}
	for _, tt := range tests {
		if got := tt.data[LastLines([]byte(tt.data), tt.n):]; got != tt.want {
			t.Errorf("LastLines(%q, %d) = %q, want %q", tt.data, tt.n, got, tt.want)
		}
	}
}

func TestDecode(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	h := func(kv ...string) []kgo.RecordHeader {
		var out []kgo.RecordHeader
		for i := 0; i < len(kv); i += 2 {
			out = append(out, kgo.RecordHeader{Key: kv[i], Value: []byte(kv[i+1])})
		}
		return out
	}
	tests := []struct {
		name string
		rec  kgo.Record
		want Record
	}{
		{"data", kgo.Record{Key: []byte("n1"), Value: []byte("x"), Headers: h("ts", ts.Format(time.RFC3339Nano), "offset", "7", "epoch", "9", "instance", "cf1")},
			Record{Node: "n1", Time: ts, Offset: 7, Epoch: 9, Data: []byte("x"), Instance: "cf1"}},
		{"defaults", kgo.Record{Key: []byte("n1"), Value: []byte("x"), Timestamp: ts, Headers: h("ts", "bad", "offset", "-5", "epoch", "x")},
			Record{Node: "n1", Time: ts, Data: []byte("x")}},
		{"event", kgo.Record{Key: []byte("n1"), Headers: h("reason", "eof", "event", "disconnected")},
			Record{Node: "n1", Event: &ring.Event{Type: "disconnected", Reason: "eof"}}},
		{"reason only", kgo.Record{Key: []byte("n1"), Value: []byte("x"), Headers: h("reason", "eof")},
			Record{Node: "n1", Data: []byte("x")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Decode(&tt.rec)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"no brokers", Config{Topic: topic}, false},
		{"no topic", Config{Brokers: []string{"x:1"}}, false},
		{"bad option", Config{Brokers: []string{"x:1"}, Topic: topic, Opts: []kgo.Opt{kgo.RequestTimeoutOverhead(-1)}}, false},
		{"tls and sasl", Config{Brokers: []string{"x:1"}, Topic: topic, ClientID: "c", TLS: &tls.Config{},
			SASL: plain.Auth{User: "u", Pass: "p"}.AsMechanism()}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := New(tt.cfg)
			if (err == nil) != tt.ok {
				t.Fatalf("err %v", err)
			}
			if r != nil {
				r.Close()
			}
		})
	}
}

func TestLogger(t *testing.T) {
	var b strings.Builder
	l := logger{slog.New(slog.NewTextHandler(&b, nil))}
	if l.Level() != kgo.LogLevelWarn {
		t.Error("level")
	}
	l.Log(kgo.LogLevelWarn, "w", "k", 1)
	l.Log(kgo.LogLevelError, "e")
	if g := b.String(); !strings.Contains(g, "level=WARN msg=\"history: kafka: w\" k=1") || !strings.Contains(g, "level=ERROR") {
		t.Errorf("log %q", g)
	}
}

// fetchError answers one Fetch with code on the partition, or on the
// response when top is set, or without the partition when code is 0, or
// with no records when code is -1.
func fetchError(code int16, top bool) func(kmsg.Request) (kmsg.Response, error, bool) {
	return func(kr kmsg.Request) (kmsg.Response, error, bool) {
		req := kr.(*kmsg.FetchRequest)
		resp := req.ResponseKind().(*kmsg.FetchResponse)
		if top {
			resp.ErrorCode = code
			return resp, nil, true
		}
		rt := kmsg.NewFetchResponseTopic()
		rt.Topic, rt.TopicID = req.Topics[0].Topic, req.Topics[0].TopicID
		if code != 0 {
			rp := kmsg.NewFetchResponseTopicPartition()
			rp.Partition, rp.ErrorCode = req.Topics[0].Partitions[0].Partition, max(code, 0)
			rt.Partitions = append(rt.Partitions, rp)
		}
		resp.Topics = append(resp.Topics, rt)
		return resp, nil, true
	}
}

// listOffsets answers ListOffsets requests for timestamp ts (-2 start,
// -1 end, or a time in milliseconds) with off, or with code when it is
// set. Other requests pass through. It stays installed until the test
// ends.
func listOffsets(t *testing.T, c *kfake.Cluster, ts int64, off int64, code int16) {
	var done atomic.Bool
	t.Cleanup(func() { done.Store(true) })
	c.ControlKey(int16(kmsg.ListOffsets), func(kr kmsg.Request) (kmsg.Response, error, bool) {
		c.KeepControl()
		req := kr.(*kmsg.ListOffsetsRequest)
		if done.Load() {
			c.DropControl()
			return nil, nil, false
		}
		if req.Topics[0].Partitions[0].Timestamp != ts {
			return nil, nil, false
		}
		resp := req.ResponseKind().(*kmsg.ListOffsetsResponse)
		for _, rt := range req.Topics {
			st := kmsg.NewListOffsetsResponseTopic()
			st.Topic = rt.Topic
			for _, rp := range rt.Partitions {
				sp := kmsg.NewListOffsetsResponseTopicPartition()
				sp.Partition, sp.Offset, sp.ErrorCode = rp.Partition, off, code
				st.Partitions = append(st.Partitions, sp)
			}
			resp.Topics = append(resp.Topics, st)
		}
		return resp, nil, true
	})
}

// metadataError answers the nth Metadata request with code on the topic
// and parts partitions led by broker 0. Another topic comes first.
func metadataError(t *testing.T, c *kfake.Cluster, nth int, code int16, parts int) {
	var done atomic.Bool
	t.Cleanup(func() { done.Store(true) })
	seen := 0
	c.ControlKey(int16(kmsg.Metadata), func(kr kmsg.Request) (kmsg.Response, error, bool) {
		c.KeepControl()
		req := kr.(*kmsg.MetadataRequest)
		if done.Load() {
			c.DropControl()
			return nil, nil, false
		}
		if len(req.Topics) == 0 || req.Topics[0].Topic == nil || *req.Topics[0].Topic != topic {
			return nil, nil, false
		}
		if seen++; seen != nth {
			return nil, nil, false
		}
		resp := req.ResponseKind().(*kmsg.MetadataResponse)
		for i, addr := range c.ListenAddrs() {
			host, port, _ := net.SplitHostPort(addr)
			p, _ := strconv.Atoi(port)
			b := kmsg.NewMetadataResponseBroker()
			b.NodeID, b.Host, b.Port = int32(i), host, int32(p)
			resp.Brokers = append(resp.Brokers, b)
		}
		other := kmsg.NewMetadataResponseTopic()
		other.Topic = kmsg.StringPtr("other")
		rt := kmsg.NewMetadataResponseTopic()
		rt.Topic, rt.ErrorCode = kmsg.StringPtr(topic), code
		for i := range parts {
			mp := kmsg.NewMetadataResponseTopicPartition()
			mp.Partition = int32(i)
			rt.Partitions = append(rt.Partitions, mp)
		}
		resp.Topics = append(resp.Topics, other, rt)
		return resp, nil, true
	})
}

func TestErrors(t *testing.T) {
	c := cluster(t)
	rings := fleet(1, 20)
	produce(t, c, rings)
	r := reader(t, c)
	q := Query{Nodes: []string{"node00"}, Since: t0, Until: t0.Add(time.Hour), MaxBytes: 1 << 30}
	scan := func(ctx context.Context) (string, error) {
		// A new Reader has no cached metadata.
		r := reader(t, c)
		var recs []Record
		_, err := r.Scan(ctx, q, func(rec Record) error { recs = append(recs, rec); return nil })
		return text(recs), err
	}
	all := "<connected>"
	for j := range 20 {
		all += fmt.Sprintf("node00 line %d\n", j)
	}
	all += "<disconnected>"
	// node00's records are on one partition: 22 records from offset 0.
	tests := []struct {
		name  string
		setup func(t *testing.T)
		want  string
		err   string
	}{
		{"retry", func(t *testing.T) {
			c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.NotLeaderForPartition.Code, false))
		}, all, ""},
		{"retry top level", func(t *testing.T) { c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.UnknownTopicID.Code, true)) }, all, ""},
		{"retries exhausted", func(t *testing.T) {
			n := 0
			c.ControlKey(int16(kmsg.Fetch), func(kr kmsg.Request) (kmsg.Response, error, bool) {
				c.KeepControl()
				if n++; n > maxRetries {
					c.DropControl()
				}
				return fetchError(kerr.NotLeaderForPartition.Code, false)(kr)
			})
		}, "", "NOT_LEADER"},
		{"fatal", func(t *testing.T) {
			c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.TopicAuthorizationFailed.Code, false))
		}, "", "TOPIC_AUTHORIZATION_FAILED"},
		{"missing partition", func(t *testing.T) { c.ControlKey(int16(kmsg.Fetch), fetchError(0, false)) }, "", "missing from fetch response"},
		{"out of range", func(t *testing.T) { c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.OffsetOutOfRange.Code, false)) }, "", "OFFSET_OUT_OF_RANGE"},
		{"retention", func(t *testing.T) {
			c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.OffsetOutOfRange.Code, false))
			listOffsets(t, c, -2, 20, 0)
		}, "node00 line 19\n<disconnected>", ""},
		{"retention list fails", func(t *testing.T) {
			c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.OffsetOutOfRange.Code, false))
			listOffsets(t, c, -2, 0, kerr.UnknownServerError.Code)
		}, "", "list offsets"},
		{"until list fails", func(t *testing.T) { listOffsets(t, c, q.Until.Add(skew).UnixMilli(), 0, kerr.UnknownServerError.Code) }, "", "list offsets"},
		{"metadata fails", func(t *testing.T) { metadataError(t, c, 1, kerr.UnknownServerError.Code, 0) }, "", "UNKNOWN_SERVER_ERROR"},
		{"no partitions", func(t *testing.T) { metadataError(t, c, 1, 0, 0) }, "", "no partitions"},
		{"relayout fails", func(t *testing.T) {
			c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.NotLeaderForPartition.Code, false))
			metadataError(t, c, 2, kerr.UnknownServerError.Code, 0)
		}, "", "UNKNOWN_SERVER_ERROR"},
		{"partition count changed", func(t *testing.T) {
			c.ControlKey(int16(kmsg.Fetch), fetchError(kerr.NotLeaderForPartition.Code, false))
			metadataError(t, c, 2, 0, 1)
		}, "", "partition count changed"},
		{"empty fetch", func(t *testing.T) { c.ControlKey(int16(kmsg.Fetch), fetchError(-1, false)) }, "", ""},
		{"list offsets", func(t *testing.T) { listOffsets(t, c, q.Since.Add(-skew).UnixMilli(), 0, kerr.UnknownServerError.Code) }, "", "list offsets"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			got, err := scan(ctx)
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Fatalf("err %v, want %q", err, tt.err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("unknown topic", func(t *testing.T) {
		r2, err := New(Config{Brokers: c.ListenAddrs(), Topic: "nope", Logger: quiet()})
		if err != nil {
			t.Fatal(err)
		}
		defer r2.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := r2.Scan(ctx, q, nil); err == nil || !strings.Contains(err.Error(), "topic nope") {
			t.Errorf("scan: %v", err)
		}
		if _, _, err := r2.Last(ctx, []Want{{Node: "n", Lines: 1}}, 1<<20); err == nil {
			t.Error("last: no error")
		}
	})
	t.Run("last list fails", func(t *testing.T) {
		for _, ts := range []int64{-2, -1} {
			t.Run(strconv.FormatInt(ts, 10), func(t *testing.T) {
				listOffsets(t, c, ts, 0, kerr.UnknownServerError.Code)
				if _, _, err := reader(t, c).Last(context.Background(), []Want{{Node: "node00", Lines: 1}}, 1<<20); err == nil || !strings.Contains(err.Error(), "list offsets") {
					t.Errorf("err %v", err)
				}
			})
		}
	})
	t.Run("canceled between fetches", func(t *testing.T) {
		defer func(b int32) { fetchBytes = b }(fetchBytes)
		fetchBytes = 1
		c := cluster(t)
		// Two produce runs give node00 two record batches.
		produce(t, c, fleet(1, 2))
		produce(t, c, fleet(1, 2))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_, err := reader(t, c).Scan(ctx, q, func(Record) error { cancel(); return nil })
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err %v", err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := scan(ctx); err == nil {
			t.Error("no error")
		}
		if _, _, err := r.Last(ctx, []Want{{Node: "node00", Lines: 1}}, 1<<20); err == nil {
			t.Error("last: no error")
		}
	})
}

// FuzzDecode decodes records with fuzzed headers, as a broker or another
// producer could send them, and trims the result.
func FuzzDecode(f *testing.F) {
	f.Add([]byte("node0001"), []byte("boot\nok\n"), "ts", []byte("2026-01-02T03:04:05Z"), "offset", []byte("12"), "event", []byte(""), 1, 0)
	f.Add([]byte("n"), []byte(""), "event", []byte("disconnected"), "reason", []byte("eof"), "epoch", []byte("-9"), 0, 3)
	f.Add([]byte("n"), []byte("x"), "offset", []byte("-5"), "ts", []byte("bad"), "instance", []byte("cf1"), 2, 1)
	f.Fuzz(func(t *testing.T, key, value []byte, k1 string, v1 []byte, k2 string, v2 []byte, k3 string, v3 []byte, lines, nbytes int) {
		rec := &kgo.Record{Key: key, Value: value, Timestamp: t0, Headers: []kgo.RecordHeader{{Key: k1, Value: v1}, {Key: k2, Value: v2}, {Key: k3, Value: v3}}}
		r := Decode(rec)
		if r.Node != string(key) || r.Offset < 0 {
			t.Fatalf("decoded %+v", r)
		}
		if r.Event != nil && (r.Event.Type == "" || r.Data != nil) {
			t.Fatalf("event %+v data %q", r.Event, r.Data)
		}
		if r.Event == nil && !bytes.Equal(r.Data, value) {
			t.Fatalf("data %q", r.Data)
		}
		out := Trim([]Record{r, r}, lines%64, nbytes%64)
		var data []byte
		for _, o := range out {
			data = append(data, o.Data...)
		}
		if !bytes.HasSuffix(append(slices.Clone(r.Data), r.Data...), data) {
			t.Fatalf("trim %q of %q", data, r.Data)
		}
	})
}
