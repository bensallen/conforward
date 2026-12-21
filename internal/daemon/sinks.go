package daemon

import (
	"crypto/tls"
	"log/slog"
	"time"

	"github.com/bensallen/node_inventory/secret"
	"github.com/twmb/franz-go/pkg/sasl"

	"github.com/bensallen/conforward/pkg/config"
	"github.com/bensallen/conforward/pkg/history"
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
func kafkaConfig(k config.KafkaSink, instance string, log *slog.Logger, backend secret.VaultBackend) (kafka.Config, error) {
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
	var err error
	kc.TLS, kc.SASL, err = kafkaAuth(k.KafkaClient, backend)
	return kc, err
}

// historyConfig resolves the history reader's secrets.
func historyConfig(k config.KafkaClient, log *slog.Logger, backend secret.VaultBackend) (history.Config, error) {
	hc := history.Config{Brokers: k.Brokers, Topic: k.Topic, ClientID: k.ClientID, Logger: log}
	var err error
	hc.TLS, hc.SASL, err = kafkaAuth(k, backend)
	return hc, err
}

// kafkaAuth resolves a Kafka connection's secrets and builds its TLS and
// SASL settings. Each is nil when not configured.
func kafkaAuth(k config.KafkaClient, backend secret.VaultBackend) (*tls.Config, sasl.Mechanism, error) {
	var tc *tls.Config
	if t := k.TLS; t != nil {
		files := kafka.TLSFiles{CAFile: t.CAFile, CertFile: t.CertFile, InsecureSkipVerify: t.InsecureSkipVerify}
		if !t.KeyFile.IsZero() {
			key, err := resolveSecret(t.KeyFile, backend)
			if err != nil {
				return nil, nil, err
			}
			files.Key = key
		}
		var err error
		if tc, err = kafka.ClientTLS(files); err != nil {
			return nil, nil, err
		}
	}
	s := k.SASL
	if s == nil {
		return tc, nil, nil
	}
	a := kafka.Auth{
		Mechanism: s.Mechanism,
		Username:  s.Username,
		Realm:     s.GSSAPI.Realm,
		Keytab:    s.GSSAPI.Keytab,
		KRB5Conf:  s.GSSAPI.KRB5Conf,
		Service:   s.GSSAPI.ServiceName,
	}
	var err error
	if a.Password, err = resolveString(s.Password, backend); err != nil {
		return nil, nil, err
	}
	if a.Token, err = resolveString(s.Token, backend); err != nil {
		return nil, nil, err
	}
	m, err := kafka.Mechanism(a)
	if err != nil {
		return nil, nil, err
	}
	return tc, m, nil
}

// resolveString resolves r, or returns "" when r is empty.
func resolveString(r secret.Ref, backend secret.VaultBackend) (string, error) {
	if r.IsZero() {
		return "", nil
	}
	b, err := resolveSecret(r, backend)
	return string(b), err
}
