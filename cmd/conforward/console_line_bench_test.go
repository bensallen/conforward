package main

import (
	"io"
	"strconv"
	"testing"

	"github.com/bensallen/conforward/internal/termline"
)

// BenchmarkConsoleLine times each full payload. size controls its chunking.
func BenchmarkConsoleLine(b *testing.B) {
	for _, kind := range []string{"plain", "sgr", "probe"} {
		data := benchPayload(kind)
		for _, size := range []int{80, 4096, len(data)} {
			for _, coordinated := range []bool{false, true} {
				name := kind + "/direct"
				if coordinated {
					name = kind + "/coordinated"
				}
				b.Run(name+"/size="+strconv.Itoa(size), func(b *testing.B) {
					sink := &benchSink{}
					cio := &consoleIO{a: &app{stdout: sink, stderr: sink}}
					if coordinated {
						cio.term = termline.New(sink, sink, nil)
					}
					var writer io.Writer = cio
					b.ReportAllocs()
					b.ResetTimer()
					var total int64
					for b.Loop() {
						for start := 0; start < len(data); start += size {
							end := min(start+size, len(data))
							n, err := writer.Write(data[start:end])
							if err != nil {
								b.Fatal(err)
							}
							total += int64(n)
						}
					}
					if want := int64(b.N) * int64(len(data)); total != want {
						b.Fatalf("wrote %d bytes, want %d", total, want)
					}
				})
			}
		}
	}
}

func BenchmarkConsoleNotice(b *testing.B) {
	for _, raw := range []bool{false, true} {
		for _, coordinated := range []bool{false, true} {
			for _, partial := range []bool{false, true} {
				name := "direct"
				if coordinated {
					name = "coordinated"
				}
				name += "/raw=" + strconv.FormatBool(raw) + "/partial=" + strconv.FormatBool(partial)
				b.Run(name, func(b *testing.B) {
					sink := &benchSink{}
					cio := &consoleIO{a: &app{stdout: sink, stderr: sink}}
					cio.raw.Store(raw)
					if coordinated {
						cio.term = termline.New(sink, sink, cio.raw.Load)
					}
					b.ReportAllocs()
					b.ResetTimer()
					for b.Loop() {
						if partial {
							if _, err := cio.Write([]byte("login: ")); err != nil {
								b.Fatal(err)
							}
						}
						cio.msg("[conforward] node0001: end of replay\n")
					}
				})
			}
		}
	}
}
