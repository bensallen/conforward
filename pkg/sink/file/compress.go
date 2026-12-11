package file

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// codec compresses each flush into one self-contained frame, so a file is a
// series of frames that standard tools read as one stream.
type codec interface {
	ext() string
	encode(dst, src []byte) []byte
}

func newCodec(name string) (codec, error) {
	switch name {
	case "", "none":
		return plain{}, nil
	case "zstd":
		return zstdCodec{}, nil
	case "gzip":
		return gzipCodec{}, nil
	}
	return nil, fmt.Errorf("file: unknown compression %q", name)
}

type plain struct{}

func (plain) ext() string                    { return "" }
func (plain) encode(dst, src []byte) []byte { return append(dst, src...) }

// One encoder is safe for concurrent EncodeAll calls.
var zstdEncoder, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))

type zstdCodec struct{}

func (zstdCodec) ext() string                    { return ".zst" }
func (zstdCodec) encode(dst, src []byte) []byte { return zstdEncoder.EncodeAll(src, dst) }

var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

type gzipCodec struct{}

func (gzipCodec) ext() string { return ".gz" }

func (gzipCodec) encode(dst, src []byte) []byte {
	b := bytes.NewBuffer(dst)
	w := gzipWriters.Get().(*gzip.Writer)
	w.Reset(b)
	_, _ = w.Write(src) // writes to a bytes.Buffer don't fail
	_ = w.Close()
	gzipWriters.Put(w)
	return b.Bytes()
}
