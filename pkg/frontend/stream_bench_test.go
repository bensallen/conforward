package frontend

import (
	"bytes"
	"io"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type benchChannel struct{}

func (benchChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (benchChannel) Write(p []byte) (int, error) { return len(p), nil }
func (benchChannel) CloseWrite() error           { return nil }
func (benchChannel) Close() error                { return nil }
func (benchChannel) SendRequest(string, bool, []byte) (bool, error) {
	return true, nil
}
func (benchChannel) Stderr() io.ReadWriter { return benchStderr{} }

type benchStderr struct{}

func (benchStderr) Read([]byte) (int, error)    { return 0, io.EOF }
func (benchStderr) Write(p []byte) (int, error) { return len(p), nil }

var _ ssh.Channel = benchChannel{}

func streamBenchPayload(kind string) []byte {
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

// BenchmarkStreamWrite times each full payload. size controls its chunking.
func BenchmarkStreamWrite(b *testing.B) {
	for _, kind := range []string{"plain", "sgr", "probe"} {
		data := streamBenchPayload(kind)
		for _, size := range []int{80, 4096, len(data)} {
			for _, pty := range []bool{false, true} {
				b.Run(kind+"/pty="+strconv.FormatBool(pty)+"/size="+strconv.Itoa(size), func(b *testing.B) {
					c := &conn{srv: &Server{now: time.Now, drainTimeout: 10 * time.Millisecond}}
					st := c.newStream(benchChannel{}, false, pty)
					b.Cleanup(func() { st.exit(nil) })
					b.ReportAllocs()
					b.ResetTimer()
					var total int64
					for b.Loop() {
						for start := 0; start < len(data); start += size {
							end := min(start+size, len(data))
							n, err := st.Write(data[start:end])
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
