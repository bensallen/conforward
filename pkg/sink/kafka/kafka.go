// Package kafka produces console output to a Kafka topic.
//
// Every Linger the sink reads each console's ring cursor and produces one
// record per ring entry, keyed by node name so a node stays on one
// partition in order. The value is the console bytes exactly as received.
// Headers carry the arrival time (ts, RFC 3339 with nanoseconds), the
// ring offset of the first byte, the ring epoch, the instance and the
// protocol. Offsets compare only between records of one epoch. Events,
// such as connected and disconnected, are records with an empty value and
// event and reason headers.
//
// The ring is the buffer. While the producer holds MaxBufferedBytes, for
// example during a Kafka outage, the sink stops reading cursors. The rings
// then drop their oldest output, and the sink reports the loss as a "lost"
// event once it catches up. Collection and other sinks never wait on Kafka.
package kafka

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
)

// Source is a console's output, normally a *ring.Cursor.
type Source interface {
	TryRead() (ring.Batch, error)
	// Epoch names the offset space of the Source's offsets.
	Epoch() int64
}

// Header keys.
const (
	HeaderTime     = "ts"
	HeaderOffset   = "offset"
	HeaderEpoch    = "epoch"
	HeaderInstance = "instance"
	HeaderProto    = "proto"
	HeaderEvent    = "event"
	HeaderReason   = "reason"
)

// EventLost is the event type for output the sink skipped.
const EventLost = "lost"

// Config configures a Sink.
type Config struct {
	Brokers  []string
	Topic    string
	ClientID string
	// Instance is sent in every record's instance header.
	Instance string
	// TLS enables TLS when non-nil.
	TLS  *tls.Config
	SASL sasl.Mechanism
	// Compression is "zstd", "lz4", "snappy", "gzip", or "none".
	Compression string
	// Linger is how often the sink reads consoles. Defaults to 50ms.
	Linger time.Duration
	// MaxBufferedBytes defaults to 1 GiB.
	MaxBufferedBytes int64
	// Workers defaults to GOMAXPROCS.
	Workers int
	Logger  *slog.Logger
	// Opts are extra franz-go options, applied last.
	Opts []kgo.Opt
}

// Stats are cumulative counters.
type Stats struct {
	// Records and Bytes count delivered records and their value bytes.
	Records, Bytes int64
	// Lost counts bytes skipped because the sink fell behind its rings.
	Lost int64
	// Failed counts records Kafka did not accept.
	Failed   int64
	Buffered int64
	Consoles int
}

// Sink produces consoles to Kafka. Create it with New.
type Sink struct {
	cfg     Config
	cl      *kgo.Client
	log     *slog.Logger
	headers []kgo.RecordHeader // instance header, shared by all records

	mu       sync.Mutex
	consoles map[string]*console
	order    []*console

	records, bytes, lost, failed atomic.Int64
	// buffered is the size of records produced and not yet acknowledged,
	// counted as franz-go counts it for MaxBufferedBytes.
	buffered atomic.Int64
	failing  atomic.Bool
}

type console struct {
	name    string
	proto   kgo.RecordHeader
	epoch   kgo.RecordHeader
	src     Source
	mu      sync.Mutex
	removed bool
}

func compression(name string) (kgo.CompressionCodec, error) {
	switch name {
	case "", "zstd":
		return kgo.ZstdCompression(), nil
	case "lz4":
		return kgo.Lz4Compression(), nil
	case "snappy":
		return kgo.SnappyCompression(), nil
	case "gzip":
		return kgo.GzipCompression(), nil
	case "none":
		return kgo.NoCompression(), nil
	}
	return kgo.CompressionCodec{}, fmt.Errorf("kafka: unknown compression %q", name)
}

// slack lets each worker's in-progress read finish past MaxBufferedBytes
// before TryProduce starts failing records.
const slack = 1 << 20

// New returns a Sink. It does not contact the brokers. Call Run to start
// producing.
func New(cfg Config) (*Sink, error) {
	if len(cfg.Brokers) == 0 || cfg.Topic == "" {
		return nil, errors.New("kafka: Brokers and Topic are required")
	}
	codec, err := compression(cfg.Compression)
	if err != nil {
		return nil, err
	}
	if cfg.Linger <= 0 {
		cfg.Linger = 50 * time.Millisecond
	}
	if cfg.MaxBufferedBytes <= 0 {
		cfg.MaxBufferedBytes = 1 << 30
	}
	if cfg.Workers < 1 {
		cfg.Workers = runtime.GOMAXPROCS(0)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.DefaultProduceTopic(cfg.Topic),
		kgo.ProducerBatchCompression(codec),
		kgo.MaxBufferedBytes(int(cfg.MaxBufferedBytes) + cfg.Workers*slack),
		kgo.MaxBufferedRecords(1 << 30),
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
		return nil, fmt.Errorf("kafka: %w", err)
	}
	return &Sink{
		cfg:      cfg,
		cl:       cl,
		log:      cfg.Logger,
		headers:  []kgo.RecordHeader{{Key: HeaderInstance, Value: []byte(cfg.Instance)}},
		consoles: map[string]*console{},
	}, nil
}

// Add registers a console. Its output is produced from the next read.
func (s *Sink) Add(name, proto string, src Source) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.consoles[name]; ok {
		return fmt.Errorf("kafka: console %s already added", name)
	}
	c := &console{name: name, src: src,
		proto: kgo.RecordHeader{Key: HeaderProto, Value: []byte(proto)},
		epoch: kgo.RecordHeader{Key: HeaderEpoch, Value: strconv.AppendInt(nil, src.Epoch(), 10)}}
	s.consoles[name] = c
	s.order = append(s.order, c)
	return nil
}

// Remove produces a console's pending output and unregisters it.
func (s *Sink) Remove(name string) {
	s.mu.Lock()
	c, ok := s.consoles[name]
	if ok {
		delete(s.consoles, name)
		s.order = slices.DeleteFunc(s.order, func(x *console) bool { return x == c })
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.drain(c, true)
	c.removed = true
}

// Stats returns a snapshot.
func (s *Sink) Stats() Stats {
	s.mu.Lock()
	n := len(s.consoles)
	s.mu.Unlock()
	return Stats{
		Records: s.records.Load(), Bytes: s.bytes.Load(), Lost: s.lost.Load(),
		Failed: s.failed.Load(), Buffered: s.buffered.Load(), Consoles: n,
	}
}

// Run reads consoles every Linger until done is closed. It then reads
// what remains, waits up to flushTimeout for Kafka to accept it, and
// closes the client.
func (s *Sink) Run(done <-chan struct{}, flushTimeout time.Duration) {
	t := time.NewTicker(s.cfg.Linger)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.Collect()
		case <-done:
			s.Close(flushTimeout)
			return
		}
	}
}

// Close reads all pending output, waits up to timeout for delivery, and
// closes the client. It drops records still buffered after timeout.
func (s *Sink) Close(timeout time.Duration) {
	s.collect(true)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := s.cl.Flush(ctx); err != nil {
		s.log.Warn("kafka sink: closing with undelivered records", "buffered", s.cl.BufferedProduceBytes(), "err", err)
	}
	s.cl.Close()
}

// Collect reads every console with pending output once, unless the
// producer buffer is full.
func (s *Sink) Collect() { s.collect(false) }

func (s *Sink) collect(all bool) {
	s.mu.Lock()
	cs := slices.Clone(s.order)
	s.mu.Unlock()
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(s.cfg.Workers, len(cs)) {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(cs) {
					return
				}
				c := cs[i]
				c.mu.Lock()
				if !c.removed {
					s.drain(c, all)
				}
				c.mu.Unlock()
			}
		})
	}
	wg.Wait()
}

// drain produces c's pending output. Unless all is set, it stops while the
// producer holds MaxBufferedBytes. c.mu is held.
func (s *Sink) drain(c *console, all bool) {
	for all || s.buffered.Load() < s.cfg.MaxBufferedBytes {
		b, _ := c.src.TryRead()
		if len(b.Entries) == 0 && b.Lost == 0 {
			return
		}
		s.produce(c, b)
	}
}

func (s *Sink) produce(c *console, b ring.Batch) {
	if b.Lost > 0 {
		s.lost.Add(b.Lost)
		t := time.Now()
		var off int64
		if len(b.Entries) > 0 {
			t, off = b.Entries[0].Time, b.Entries[0].Offset
		}
		s.cl.TryProduce(context.Background(), s.record(c, t, off, nil, EventLost, strconv.FormatInt(b.Lost, 10)+" bytes: kafka sink fell behind"), s.done)
	}
	// One allocation holds every value in the batch. Entry data is valid
	// only until the next read, and Kafka holds values until delivery.
	n := 0
	for _, e := range b.Entries {
		n += len(e.Data)
	}
	buf := make([]byte, 0, n)
	for _, e := range b.Entries {
		if e.Event != nil {
			s.cl.TryProduce(context.Background(), s.record(c, e.Time, e.Offset, nil, e.Event.Type, e.Event.Reason), s.done)
			continue
		}
		v := buf[len(buf) : len(buf)+len(e.Data) : len(buf)+len(e.Data)]
		buf = append(buf, e.Data...)
		s.cl.TryProduce(context.Background(), s.record(c, e.Time, e.Offset, v, "", ""), s.done)
	}
}

func (s *Sink) record(c *console, t time.Time, off int64, v []byte, event, reason string) *kgo.Record {
	h := make([]kgo.RecordHeader, 0, 7)
	h = append(h,
		kgo.RecordHeader{Key: HeaderTime, Value: t.UTC().AppendFormat(nil, time.RFC3339Nano)},
		kgo.RecordHeader{Key: HeaderOffset, Value: strconv.AppendInt(nil, off, 10)},
		c.epoch, s.headers[0], c.proto)
	if event != "" {
		h = append(h, kgo.RecordHeader{Key: HeaderEvent, Value: []byte(event)})
		if reason != "" {
			h = append(h, kgo.RecordHeader{Key: HeaderReason, Value: []byte(reason)})
		}
	}
	r := &kgo.Record{Key: []byte(c.name), Value: v, Headers: h, Timestamp: t}
	s.buffered.Add(size(r))
	return r
}

func size(r *kgo.Record) int64 {
	n := int64(len(r.Key) + len(r.Value))
	for _, h := range r.Headers {
		n += int64(len(h.Key) + len(h.Value))
	}
	return n
}

// done is the produce promise.
func (s *Sink) done(r *kgo.Record, err error) {
	s.buffered.Add(-size(r))
	if err != nil {
		s.failed.Add(1)
		if !s.failing.Swap(true) {
			s.log.Warn("kafka sink: records failing", "topic", r.Topic, "err", err)
		}
		return
	}
	s.records.Add(1)
	s.bytes.Add(int64(len(r.Value)))
	if s.failing.Swap(false) {
		s.log.Info("kafka sink: records delivered again", "topic", r.Topic)
	}
}

// logger adapts slog to franz-go, which logs at warn and above.
type logger struct{ l *slog.Logger }

func (logger) Level() kgo.LogLevel { return kgo.LogLevelWarn }

func (l logger) Log(level kgo.LogLevel, msg string, kv ...any) {
	lv := slog.LevelWarn
	if level == kgo.LogLevelError {
		lv = slog.LevelError
	}
	l.l.Log(context.Background(), lv, "kafka: "+msg, kv...)
}
