// Package history reads past console output from the topic the Kafka
// sink writes.
//
// The Reader uses no consumer group and commits nothing. It finds a
// node's partition as the producer does, from the murmur2 hash of the
// node name, so a topic must keep its partition count. It maps times to
// offsets with ListOffsets and sends Fetch requests to the partition
// leaders. A query reads partitions one at a time and stops at its byte
// budget. The caller's callback paces the reads: the next fetch waits for
// it.
package history

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/bensallen/conforward/pkg/sink/kafka"
)

// ErrLimit is returned when a query reaches its byte budget.
var ErrLimit = errors.New("history: scan limit reached")

// Variables for tests.
var (
	fetchBytes  int32 = 1 << 20
	firstWindow int64 = 1 << 10
	maxWindow   int64 = 1 << 20
	maxRetries        = 3
	// skew widens the offset range of a time query. Record times can run
	// out of order on a partition, for example while a collector catches
	// up after a Kafka outage.
	skew = time.Minute
)

// Config configures a Reader.
type Config struct {
	Brokers  []string
	Topic    string
	ClientID string
	// TLS enables TLS when non-nil.
	TLS    *tls.Config
	SASL   sasl.Mechanism
	Logger *slog.Logger
	// Opts are extra franz-go options, applied last.
	Opts []kgo.Opt
}

// Reader reads console history. It is safe for concurrent use.
type Reader struct {
	topic string
	cl    *kgo.Client
	adm   *kadm.Client
}

// New returns a Reader. It does not contact the brokers.
func New(cfg Config) (*Reader, error) {
	if len(cfg.Brokers) == 0 || cfg.Topic == "" {
		return nil, errors.New("history: Brokers and Topic are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.WithLogger(logger{cfg.Logger}),
	}
	if cfg.ClientID != "" {
		opts = append(opts, kgo.ClientID(cfg.ClientID))
	}
	if cfg.TLS != nil {
		opts = append(opts, kgo.DialTLSConfig(cfg.TLS))
	}
	if cfg.SASL != nil {
		opts = append(opts, kgo.SASL(cfg.SASL))
	}
	cl, err := kgo.NewClient(append(opts, cfg.Opts...)...)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	return &Reader{topic: cfg.Topic, cl: cl, adm: kadm.NewClient(cl)}, nil
}

// Close closes the Kafka client.
func (r *Reader) Close() { r.cl.Close() }

// Record is one console record.
type Record struct {
	Node string
	Time time.Time
	// Epoch and Offset are the ring epoch and the ring offset of the
	// first byte. Epoch is 0 for records without an epoch header.
	Epoch, Offset int64
	// Data is nil for events.
	Data  []byte
	Event *ring.Event
	// Instance is the collector instance that produced the record.
	Instance string
}

// Decode decodes a record the Kafka sink produced. Missing or malformed
// headers take defaults: the Kafka timestamp, offset and epoch 0. A
// record with an event header is an event. Data aliases rec.Value.
func Decode(rec *kgo.Record) Record {
	r := Record{Node: string(rec.Key), Time: rec.Timestamp, Data: rec.Value}
	var ev *ring.Event
	for _, h := range rec.Headers {
		switch h.Key {
		case kafka.HeaderTime:
			if t, err := time.Parse(time.RFC3339Nano, string(h.Value)); err == nil {
				r.Time = t
			}
		case kafka.HeaderOffset:
			r.Offset, _ = strconv.ParseInt(string(h.Value), 10, 64)
		case kafka.HeaderEpoch:
			r.Epoch, _ = strconv.ParseInt(string(h.Value), 10, 64)
		case kafka.HeaderInstance:
			r.Instance = string(h.Value)
		case kafka.HeaderEvent:
			if ev == nil {
				ev = &ring.Event{}
			}
			ev.Type = string(h.Value)
		case kafka.HeaderReason:
			if ev == nil {
				ev = &ring.Event{}
			}
			ev.Reason = string(h.Value)
		}
	}
	r.Offset = max(r.Offset, 0)
	if ev != nil && ev.Type != "" {
		r.Event, r.Data = ev, nil
	}
	return r
}

// Stats describe the work of one query.
type Stats struct {
	// Bytes and Records count what the query read from Kafka, including
	// records of other nodes on the same partitions.
	Bytes, Records int64
	Partitions     int
}

type budget struct {
	max int64
	st  Stats
}

func (b *budget) take(rec *kgo.Record) bool {
	n := int64(len(rec.Key) + len(rec.Value))
	for _, h := range rec.Headers {
		n += int64(len(h.Key) + len(h.Value))
	}
	if b.st.Bytes+n > b.max {
		return false
	}
	b.st.Bytes += n
	b.st.Records++
	return true
}

// layout is the topic's partitions and their leaders.
type layout struct {
	id      [16]byte
	leaders []int32
}

// layout reads the topic's layout from a broker. It skips the client's
// metadata cache, so a retry after a leader change sees the new leader.
func (r *Reader) layout(ctx context.Context) (*layout, error) {
	req := kmsg.NewPtrMetadataRequest()
	rt := kmsg.NewMetadataRequestTopic()
	rt.Topic = kmsg.StringPtr(r.topic)
	req.Topics = []kmsg.MetadataRequestTopic{rt}
	resp, err := req.RequestWith(ctx, r.cl)
	if err != nil {
		return nil, fmt.Errorf("history: metadata: %w", err)
	}
	for _, t := range resp.Topics {
		if t.Topic == nil || *t.Topic != r.topic {
			continue
		}
		if err := kerr.ErrorForCode(t.ErrorCode); err != nil {
			return nil, fmt.Errorf("history: topic %s: %w", r.topic, err)
		}
		l := &layout{id: t.TopicID, leaders: make([]int32, len(t.Partitions))}
		for i := range l.leaders {
			l.leaders[i] = -1
		}
		for _, p := range t.Partitions {
			if p.Partition >= 0 && int(p.Partition) < len(l.leaders) {
				l.leaders[p.Partition] = p.Leader
			}
		}
		if len(l.leaders) > 0 {
			return l, nil
		}
	}
	return nil, fmt.Errorf("history: topic %s: no partitions", r.topic)
}

// group maps nodes to partitions. It returns the partitions in order.
func (l *layout) group(nodes []string) ([]int32, map[int32]map[string]bool) {
	tp := kgo.StickyKeyPartitioner(nil).ForTopic("")
	m := map[int32]map[string]bool{}
	for _, n := range nodes {
		p := int32(tp.Partition(&kgo.Record{Key: []byte(n)}, len(l.leaders)))
		if m[p] == nil {
			m[p] = map[string]bool{}
		}
		m[p][n] = true
	}
	ps := make([]int32, 0, len(m))
	for p := range m {
		ps = append(ps, p)
	}
	slices.Sort(ps)
	return ps, m
}

// offsets returns each partition's offset from a list call.
func (r *Reader) offsets(lo kadm.ListedOffsets, err error) (map[int32]int64, error) {
	if err == nil {
		err = lo.Error()
	}
	if err != nil {
		return nil, fmt.Errorf("history: list offsets: %w", err)
	}
	m := map[int32]int64{}
	for p, o := range lo[r.topic] {
		m[p] = o.Offset
	}
	return m, nil
}

// fetch reads partition p from lo up to hi and calls fn for each record
// whose key is in keys. Records of other keys count against b.
func (r *Reader) fetch(ctx context.Context, l *layout, p int32, lo, hi int64, keys map[string]bool, b *budget, fn func(*kgo.Record) error) error {
	retries := 0
	for lo < hi {
		if err := ctx.Err(); err != nil {
			return err
		}
		req := kmsg.NewPtrFetchRequest()
		req.MinBytes = 1
		req.MaxBytes = fetchBytes
		rt := kmsg.NewFetchRequestTopic()
		rt.Topic, rt.TopicID = r.topic, l.id
		rp := kmsg.NewFetchRequestTopicPartition()
		rp.Partition, rp.FetchOffset, rp.PartitionMaxBytes = p, lo, fetchBytes
		rt.Partitions = []kmsg.FetchRequestTopicPartition{rp}
		req.Topics = []kmsg.FetchRequestTopic{rt}
		resp, err := r.cl.Broker(int(l.leaders[p])).RetriableRequest(ctx, req)
		if err == nil {
			err = kerr.ErrorForCode(resp.(*kmsg.FetchResponse).ErrorCode)
		}
		var part *kmsg.FetchResponseTopicPartition
		if err == nil {
			part = findPartition(resp.(*kmsg.FetchResponse), p)
			if part == nil {
				err = fmt.Errorf("partition %d missing from fetch response", p)
			}
		}
		var fp kgo.FetchPartition
		next := lo
		if err == nil {
			fp, next = kgo.ProcessFetchPartition(kgo.ProcessFetchPartitionOpts{Offset: lo, Topic: r.topic, Partition: p},
				part, kgo.DefaultDecompressor(), nil)
			err = fp.Err
		}
		switch {
		case err == nil:
		case errors.Is(err, kerr.OffsetOutOfRange):
			// Retention deleted the start of the range.
			start, serr := r.offsets(r.adm.ListStartOffsets(ctx, r.topic))
			if serr != nil {
				return serr
			}
			if start[p] <= lo {
				return fmt.Errorf("history: partition %d: %w", p, err)
			}
			lo = start[p]
			continue
		case retries < maxRetries && (kerr.IsRetriable(err) || errors.Is(err, kerr.UnknownTopicID)):
			retries++
			nl, lerr := r.layout(ctx)
			if lerr != nil {
				return lerr
			}
			if len(nl.leaders) != len(l.leaders) {
				return fmt.Errorf("history: topic %s: partition count changed", r.topic)
			}
			*l = *nl
			continue
		default:
			return fmt.Errorf("history: partition %d: %w", p, err)
		}
		retries = 0
		for _, rec := range fp.Records {
			if rec.Offset >= hi {
				return nil
			}
			if !b.take(rec) {
				return ErrLimit
			}
			if keys[string(rec.Key)] {
				if err := fn(rec); err != nil {
					return err
				}
			}
		}
		if next <= lo {
			return nil
		}
		lo = next
	}
	return nil
}

func findPartition(resp *kmsg.FetchResponse, p int32) *kmsg.FetchResponseTopicPartition {
	for i := range resp.Topics {
		for j := range resp.Topics[i].Partitions {
			if resp.Topics[i].Partitions[j].Partition == p {
				return &resp.Topics[i].Partitions[j]
			}
		}
	}
	return nil
}

// Query selects records by node and time.
type Query struct {
	Nodes []string
	// Since and Until bound record times: Since <= time < Until.
	Since, Until time.Time
	// MaxBytes is the byte budget.
	MaxBytes int64
}

// Scan calls fn for each record of q.Nodes in q's time range, in Kafka
// order per partition. Partitions are read one after another, so records
// of nodes on different partitions do not interleave in time. An error
// from fn stops Scan and is returned. At the budget, Scan returns
// ErrLimit.
func (r *Reader) Scan(ctx context.Context, q Query, fn func(Record) error) (Stats, error) {
	b := &budget{max: q.MaxBytes}
	l, err := r.layout(ctx)
	if err != nil {
		return b.st, err
	}
	parts, keys := l.group(q.Nodes)
	b.st.Partitions = len(parts)
	los, err := r.offsets(r.adm.ListOffsetsAfterMilli(ctx, q.Since.Add(-skew).UnixMilli(), r.topic))
	if err != nil {
		return b.st, err
	}
	his, err := r.offsets(r.adm.ListOffsetsAfterMilli(ctx, q.Until.Add(skew).UnixMilli(), r.topic))
	if err != nil {
		return b.st, err
	}
	for _, p := range parts {
		err := r.fetch(ctx, l, p, los[p], his[p], keys[p], b, func(rec *kgo.Record) error {
			hr := Decode(rec)
			if hr.Time.Before(q.Since) || !hr.Time.Before(q.Until) {
				return nil
			}
			return fn(hr)
		})
		if err != nil {
			return b.st, err
		}
	}
	return b.st, nil
}

// Want asks Last for a node's newest output.
type Want struct {
	Node string
	// Records of epoch Epoch at or past offset Before are left out: the
	// caller holds that output.
	Epoch, Before int64
	// Lines or Bytes is how much output to return. Lines wins.
	Lines, Bytes int
}

// Last returns each wanted node's newest output, oldest first. A node's
// records hold its last Lines lines, or its last Bytes bytes, and the
// events among them. Last reads each partition backward in growing
// windows until every wanted node on it has enough output. At the budget,
// it returns what it found with ErrLimit.
func (r *Reader) Last(ctx context.Context, wants []Want, maxBytes int64) (map[string][]Record, Stats, error) {
	b := &budget{max: maxBytes}
	out := map[string][]Record{}
	l, err := r.layout(ctx)
	if err != nil {
		return out, b.st, err
	}
	byNode := make(map[string]*Want, len(wants))
	nodes := make([]string, 0, len(wants))
	for i := range wants {
		if byNode[wants[i].Node] == nil {
			nodes = append(nodes, wants[i].Node)
		}
		byNode[wants[i].Node] = &wants[i]
	}
	parts, keys := l.group(nodes)
	b.st.Partitions = len(parts)
	starts, err := r.offsets(r.adm.ListStartOffsets(ctx, r.topic))
	if err != nil {
		return out, b.st, err
	}
	ends, err := r.offsets(r.adm.ListEndOffsets(ctx, r.topic))
	if err != nil {
		return out, b.st, err
	}
	defer func() {
		for n, recs := range out {
			w := byNode[n]
			out[n] = Trim(recs, w.Lines, w.Bytes)
		}
	}()
	for _, p := range parts {
		pending := keys[p]
		hi, window := ends[p], firstWindow
		for hi > starts[p] && len(pending) > 0 {
			lo := max(starts[p], hi-window)
			chunk := map[string][]Record{}
			err := r.fetch(ctx, l, p, lo, hi, pending, b, func(rec *kgo.Record) error {
				hr, ok := byNode[string(rec.Key)].keep(Decode(rec))
				if ok {
					hr.Data = bytes.Clone(hr.Data)
					chunk[hr.Node] = append(chunk[hr.Node], hr)
				}
				return nil
			})
			if err != nil {
				// A partial chunk holds the window's oldest records, which
				// do not join the newer output.
				return out, b.st, err
			}
			for n, c := range chunk {
				out[n] = append(c, out[n]...)
				if w := byNode[n]; w.enough(out[n]) {
					out[n] = Trim(out[n], w.Lines, w.Bytes)
					delete(pending, n)
				}
			}
			hi, window = lo, min(2*window, maxWindow)
		}
	}
	return out, b.st, nil
}

// keep cuts the output the caller holds from rec.
func (w *Want) keep(rec Record) (Record, bool) {
	if rec.Epoch != w.Epoch || w.Epoch == 0 {
		return rec, true
	}
	if rec.Offset >= w.Before {
		return rec, false
	}
	if end := rec.Offset + int64(len(rec.Data)); end > w.Before {
		rec.Data = rec.Data[:w.Before-rec.Offset]
	}
	return rec, true
}

// enough reports whether recs hold the output w asks for. For lines, it
// needs one newline more than Lines, which marks where the first line
// starts.
func (w *Want) enough(recs []Record) bool {
	n := 0
	for _, r := range recs {
		if w.Lines > 0 {
			n += bytes.Count(r.Data, []byte{'\n'})
		} else {
			n += len(r.Data)
		}
	}
	if w.Lines > 0 {
		return n > w.Lines
	}
	return n >= w.Bytes
}

// Trim keeps the last lines lines, or the last nbytes bytes, of recs'
// data and the events after the cut.
func Trim(recs []Record, lines, nbytes int) []Record {
	var data []byte
	for _, r := range recs {
		data = append(data, r.Data...)
	}
	cut := max(0, len(data)-nbytes)
	if lines > 0 {
		cut = LastLines(data, lines)
	}
	pos := 0
	for i, r := range recs {
		if pos+len(r.Data) <= cut && (r.Event == nil || pos < cut) {
			pos += len(r.Data)
			continue
		}
		out := recs[i:]
		if d := cut - pos; d > 0 {
			out[0].Data = r.Data[d:]
			out[0].Offset += int64(d)
		}
		return out
	}
	return nil
}

// LastLines returns the index in data where its last n lines start. A
// final newline ends the last line rather than starting a new one.
func LastLines(data []byte, n int) int {
	i := len(data)
	if i > 0 && data[i-1] == '\n' {
		i--
	}
	for ; n > 0; n-- {
		j := bytes.LastIndexByte(data[:i], '\n')
		if j < 0 {
			return 0
		}
		i = j
	}
	return i + 1
}

// logger adapts slog to franz-go, which logs at warn and above.
type logger struct{ l *slog.Logger }

func (logger) Level() kgo.LogLevel { return kgo.LogLevelWarn }

func (l logger) Log(level kgo.LogLevel, msg string, kv ...any) {
	lv := slog.LevelWarn
	if level == kgo.LogLevelError {
		lv = slog.LevelError
	}
	l.l.Log(context.Background(), lv, "history: kafka: "+msg, kv...)
}
