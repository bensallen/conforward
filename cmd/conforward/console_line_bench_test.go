package main

import (
	"strconv"
	"testing"
)

func BenchmarkConsoleNotice(b *testing.B) {
	for _, raw := range []bool{false, true} {
		for _, coordinated := range []bool{false, true} {
			name := "direct/raw=" + strconv.FormatBool(raw)
			if coordinated {
				name = "coordinated/raw=" + strconv.FormatBool(raw)
			}
			b.Run(name, func(b *testing.B) {
				sink := &benchSink{}
				cio := &consoleIO{a: &app{stdout: sink, stderr: sink}, coordinated: coordinated}
				cio.raw.Store(raw)
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					if _, err := cio.Write([]byte("login: ")); err != nil {
						b.Fatal(err)
					}
					cio.msg("[conforward] node0001: end of replay\n")
				}
			})
		}
	}
}
