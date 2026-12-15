package daemon

import (
	"log/slog"
	"time"

	"github.com/bensallen/node_inventory/secret"

	"github.com/bensallen/conforward/pkg/config"
	"github.com/bensallen/conforward/pkg/sink/file"
	"github.com/bensallen/conforward/pkg/sink/kafka"
)

func fileConfig(f config.FileSink, log *slog.Logger) file.Config {
	loc := time.UTC
	if f.TimestampTZ == "local" {
		loc = time.Local
	}
	return file.Config{
		Root:          f.Root,
		Timestamps:    f.Timestamps == "rfc3339",
		Location:      loc,
		Compress:      f.Compress,
		MaxSize:       int64(f.Rotate.MaxSize),
		Interval:      f.Rotate.Interval.D(),
		MaxFiles:      f.Retention.MaxFiles,
		MaxAge:        f.Retention.MaxAge.D(),
		MaxTotalSize:  int64(f.Retention.MaxTotalSize),
		OpenFiles:     f.OpenFiles,
		FlushMaxDelay: f.FlushMaxDelay.D(),
		Logger:        log,
	}
}

// kafkaConfig resolves the Kafka sink's secrets and builds its TLS and
// SASL settings.
func kafkaConfig(k config.KafkaSink, instance string, log *slog.Logger) (kafka.Config, error) {
	kc := kafka.Config{
		Brokers:          k.Brokers,
		Topic:            k.Topic,
		ClientID:         k.ClientID,
		Instance:         instance,
		Compression:      k.Compression,
		Linger:           k.Linger.D(),
		MaxBufferedBytes: int64(k.MaxBufferedBytes),
		Logger:           log,
	}
	if t := k.TLS; t != nil {
		files := kafka.TLSFiles{CAFile: t.CAFile, CertFile: t.CertFile, InsecureSkipVerify: t.InsecureSkipVerify}
		if !t.KeyFile.IsZero() {
			key, err := t.KeyFile.Resolve()
			if err != nil {
				return kc, err
			}
			files.Key = key
		}
		tc, err := kafka.ClientTLS(files)
		if err != nil {
			return kc, err
		}
		kc.TLS = tc
	}
	if s := k.SASL; s != nil {
		a := kafka.Auth{
			Mechanism: s.Mechanism,
			Username:  s.Username,
			Realm:     s.GSSAPI.Realm,
			Keytab:    s.GSSAPI.Keytab,
			KRB5Conf:  s.GSSAPI.KRB5Conf,
			Service:   s.GSSAPI.ServiceName,
		}
		var err error
		if a.Password, err = resolveString(s.Password); err != nil {
			return kc, err
		}
		if a.Token, err = resolveString(s.Token); err != nil {
			return kc, err
		}
		m, err := kafka.Mechanism(a)
		if err != nil {
			return kc, err
		}
		kc.SASL = m
	}
	return kc, nil
}

// resolveString resolves r, or returns "" when r is empty.
func resolveString(r secret.Ref) (string, error) {
	if r.IsZero() {
		return "", nil
	}
	b, err := r.Resolve()
	return string(b), err
}
