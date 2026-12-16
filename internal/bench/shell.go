package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bensallen/conforward/pkg/ring"
)

// shell is a mock serial console shell for trying latency by hand. It
// echoes each byte and runs a few commands. Replies wait delay, to model
// the BMC round trip.
type shell struct {
	name  string
	r     *ring.Ring
	delay time.Duration

	mu   sync.Mutex
	line []byte
}

func newShell(name string, r *ring.Ring, delay time.Duration) *shell {
	s := &shell{name: name, r: r, delay: delay}
	s.out("\r\n" + s.banner() + s.prompt())
	return s
}

func (s *shell) banner() string {
	return "Mock console " + s.name + ". Commands: help, date, seq N, flood N, lat N.\r\n"
}

func (s *shell) prompt() string { return s.name + ":~# " }

func (s *shell) out(p string) {
	if s.delay <= 0 {
		s.r.Write(time.Now(), []byte(p))
		return
	}
	time.AfterFunc(s.delay, func() { s.r.Write(time.Now(), []byte(p)) })
}

func (s *shell) input(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var echo bytes.Buffer
	for _, c := range p {
		switch {
		case c == '\r' || c == '\n':
			echo.WriteString("\r\n")
			s.out(echo.String())
			echo.Reset()
			s.run(string(s.line))
			s.line = s.line[:0]
		case c == 0x7f || c == 0x08:
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
				echo.WriteString("\b \b")
			}
		case c == 0x03:
			s.line = s.line[:0]
			echo.WriteString("^C\r\n" + s.prompt())
		case c >= 0x20 && c < 0x7f:
			s.line = append(s.line, c)
			echo.WriteByte(c)
		}
	}
	if echo.Len() > 0 {
		s.out(echo.String())
	}
}

// run runs one command line. Output goes out in one reply after the
// delay, except flood and lat, which write over time.
func (s *shell) run(line string) {
	f := strings.Fields(line)
	n := 0
	if len(f) > 1 {
		n, _ = strconv.Atoi(f[1])
	}
	var b strings.Builder
	switch {
	case len(f) == 0:
	case f[0] == "help":
		b.WriteString(s.banner())
		b.WriteString("  seq N    print N lines at once\r\n")
		b.WriteString("  flood N  print N lines over N ms\r\n")
		b.WriteString("  lat N    print a timestamp every 100 ms, N times\r\n")
	case f[0] == "date":
		b.WriteString(time.Now().Format(time.RFC3339Nano) + "\r\n")
	case f[0] == "seq":
		for i := 1; i <= min(n, 1000000); i++ {
			fmt.Fprintf(&b, "%d\r\n", i)
		}
	case f[0] == "flood" || f[0] == "lat":
		go s.stream(f[0], min(n, 100000))
		return
	default:
		b.WriteString(f[0] + ": command not found\r\n")
	}
	b.WriteString(s.prompt())
	s.out(b.String())
}

func (s *shell) stream(cmd string, n int) {
	every := time.Millisecond
	if cmd == "lat" {
		every = 100 * time.Millisecond
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for i := 1; i <= n; i++ {
		<-t.C
		s.r.Write(time.Now(), []byte(fmt.Sprintf("%s %d %s\r\n", cmd, i, time.Now().Format("15:04:05.000000"))))
	}
	s.r.Write(time.Now(), []byte(s.prompt()))
}
