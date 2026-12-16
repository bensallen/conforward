package main

import (
	"os"
	"runtime/pprof"
	"runtime/trace"
	"time"
)

// startProfile writes a CPU profile to prefix.cpu, an execution trace
// of the first 5s to prefix.trace, and a heap profile at the end to
// prefix.heap. An empty prefix does nothing.
// Call the returned function at the end of the measured window.
func startProfile(prefix string) (stop func(), err error) {
	if prefix == "" {
		return func() {}, nil
	}
	cf, err := os.Create(prefix + ".cpu")
	if err != nil {
		return nil, err
	}
	tf, err := os.Create(prefix + ".trace")
	if err != nil {
		cf.Close()
		return nil, err
	}
	pprof.StartCPUProfile(cf)
	trace.Start(tf)
	t := time.AfterFunc(5*time.Second, trace.Stop)
	return func() {
		pprof.StopCPUProfile()
		if t.Stop() {
			trace.Stop()
		}
		cf.Close()
		tf.Close()
		if hf, err := os.Create(prefix + ".heap"); err == nil {
			pprof.WriteHeapProfile(hf)
			hf.Close()
		}
	}, nil
}
