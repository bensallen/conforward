// Package feed connects a frontend process to a collector process.
//
// The collector serves its consoles over any net.Conn: a Unix socket on
// one host, or TLS between hosts. The frontend subscribes once per
// console, however many users watch it, and keeps a mirror Ring with the
// collector's offsets. The collector reads each subscribed ring once per
// interval and never waits on the frontend. A frontend that falls behind
// loses the oldest output, as a slow viewer does.
//
// Frames are a 4-byte big-endian length, a type byte and a payload. Data
// frames are binary. Rare control frames are JSON.
package feed

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/bensallen/conforward/pkg/collector"
)

// Frame types.
const (
	// Collector to frontend.
	tNames  byte = 1 // JSON []string
	tData   byte = 2 // id, offset, time, bytes
	tEvent  byte = 3 // id, offset, time, type length, type, reason
	tSynced byte = 4 // id, head
	tGone   byte = 5 // id
	tReply  byte = 6 // JSON reply
	tEpoch  byte = 7 // id, epoch

	// Frontend to collector.
	tSub   byte = 16 // id, node
	tUnsub byte = 17 // id
	tCall  byte = 18 // JSON call
)

const (
	// maxServerFrame caps frames the collector reads.
	maxServerFrame = 128 << 10
	// maxClientFrame caps frames the frontend reads. A names frame for a
	// large instance is the largest.
	maxClientFrame = 64 << 20
	// maxInput caps one input call.
	maxInput = 64 << 10
)

var errFrame = errors.New("feed: malformed frame")

func readFrame(r *bufio.Reader, buf []byte, limit int) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(h[:4]))
	if n < 1 || n > limit {
		return 0, nil, fmt.Errorf("feed: frame of %d bytes", n)
	}
	n--
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return h[4], buf, nil
}

// appendFrame appends a frame header for a payload of n bytes.
func appendFrame(b []byte, typ byte, n int) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(n+1))
	return append(b, typ)
}

// entry is a decoded tData or tEvent payload.
type entry struct {
	id     uint32
	off    int64
	t      int64
	data   []byte
	typ    string
	reason string
}

func appendData(b []byte, id uint32, off, t int64, p []byte) []byte {
	b = appendFrame(b, tData, 20+len(p))
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint64(b, uint64(off))
	b = binary.BigEndian.AppendUint64(b, uint64(t))
	return append(b, p...)
}

func appendEvent(b []byte, id uint32, off, t int64, typ, reason string) []byte {
	typ = typ[:min(len(typ), 0xffff)]
	b = appendFrame(b, tEvent, 22+len(typ)+len(reason))
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint64(b, uint64(off))
	b = binary.BigEndian.AppendUint64(b, uint64(t))
	b = binary.BigEndian.AppendUint16(b, uint16(len(typ)))
	return append(append(b, typ...), reason...)
}

func decodeEntry(typ byte, p []byte) (entry, error) {
	if len(p) < 20 {
		return entry{}, errFrame
	}
	e := entry{
		id:  binary.BigEndian.Uint32(p),
		off: int64(binary.BigEndian.Uint64(p[4:])),
		t:   int64(binary.BigEndian.Uint64(p[12:])),
	}
	if e.off < 0 {
		return entry{}, errFrame
	}
	p = p[20:]
	if typ == tData {
		e.data = p
		return e, nil
	}
	if len(p) < 2 {
		return entry{}, errFrame
	}
	n := int(binary.BigEndian.Uint16(p))
	if len(p)-2 < n {
		return entry{}, errFrame
	}
	e.typ, e.reason = string(p[2:2+n]), string(p[2+n:])
	return e, nil
}

// appendID appends a frame whose payload is an id and an optional int64.
func appendID(b []byte, typ byte, id uint32, v ...int64) []byte {
	b = appendFrame(b, typ, 4+8*len(v))
	b = binary.BigEndian.AppendUint32(b, id)
	for _, x := range v {
		b = binary.BigEndian.AppendUint64(b, uint64(x))
	}
	return b
}

func decodeID(p []byte) (uint32, error) {
	if len(p) < 4 {
		return 0, errFrame
	}
	return binary.BigEndian.Uint32(p), nil
}

// decodeIDValue decodes a frame of an id and an int64.
func decodeIDValue(p []byte) (uint32, int64, error) {
	if len(p) != 12 {
		return 0, 0, errFrame
	}
	return binary.BigEndian.Uint32(p), int64(binary.BigEndian.Uint64(p[4:])), nil
}

func decodeSynced(p []byte) (uint32, int64, error) {
	id, head, err := decodeIDValue(p)
	if err != nil || head < 0 {
		return 0, 0, errFrame
	}
	return id, head, nil
}

func appendSub(b []byte, id uint32, node string) []byte {
	b = appendFrame(b, tSub, 4+len(node))
	b = binary.BigEndian.AppendUint32(b, id)
	return append(b, node...)
}

func decodeSub(p []byte) (uint32, string, error) {
	if len(p) < 5 {
		return 0, "", errFrame
	}
	return binary.BigEndian.Uint32(p), string(p[4:]), nil
}

func appendJSON(b []byte, typ byte, j []byte) []byte {
	return append(appendFrame(b, typ, len(j)), j...)
}

// call is a request from the frontend.
type call struct {
	Seq  uint64 `json:"seq"`
	Op   string `json:"op"`
	Node string `json:"node,omitempty"`
	Data []byte `json:"data,omitempty"`
}

// Call operations.
const (
	opInput     = "input"
	opBreak     = "break"
	opReconnect = "reconnect"
	opRekey     = "rekey"
	opStatus    = "status"
)

// reply answers a call.
type reply struct {
	Seq uint64 `json:"seq"`
	Err string `json:"err,omitempty"`
	N   int    `json:"n,omitempty"`
	// Statuses answers opStatus, by node.
	Statuses map[string]collector.Status `json:"statuses,omitempty"`
}
