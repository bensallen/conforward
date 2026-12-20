package main

import (
	"bytes"
	"io"
	"strconv"
	"testing"
)

type benchSink struct{ n int }

func (s *benchSink) Write(p []byte) (int, error) {
	s.n += len(p)
	return len(p), nil
}

func benchPayload(kind string) []byte {
	var line []byte
	switch kind {
	case "plain":
		line = []byte("[  OK  ] Started slurmd.service - Slurm node daemon.\r\n")
	case "sgr":
		line = []byte("\x1b[0;32m[  OK  ]\x1b[0m Started \x1b[0;1;39mslurmd.service - Slurm node daemon\x1b[0m.\r\n")
	case "probe":
		line = []byte("\x1b[!p\x1b]104\a\x1b[?7h\x1b[6n\x1b[32766;32766H\x1b[6npecans-r05s02 login: ")
	default:
		panic(kind)
	}
	return bytes.Repeat(line, max(1, (64<<10)/len(line)))
}

func BenchmarkConsoleFilter(b *testing.B) {
	for _, kind := range []string{"plain", "sgr", "probe"} {
		data := benchPayload(kind)
		for _, size := range []int{80, 4096, len(data)} {
			for _, raw := range []bool{false, true} {
				name := kind + "/filtered"
				if raw {
					name = kind + "/raw"
				}
				b.Run(name+"/size="+strconv.Itoa(size), func(b *testing.B) {
					b.SetBytes(int64(len(data)))
					sink := &benchSink{}
					var writer io.Writer = sink
					if !raw {
						writer = newTerminalFilter(sink)
					}
					b.ReportAllocs()
					b.ResetTimer()
					total := 0
					for b.Loop() {
						for start := 0; start < len(data); start += size {
							end := min(start+size, len(data))
							if _, err := writer.Write(data[start:end]); err != nil {
								b.Fatal(err)
							}
						}
						total += sink.n
						sink.n = 0
					}
					if raw && total != b.N*len(data) {
						b.Fatalf("wrote %d bytes, want %d", total, b.N*len(data))
					}
				})
			}
		}
	}
}
