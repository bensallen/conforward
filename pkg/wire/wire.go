// Package wire defines the requests and replies exchanged between the
// conforward SSH frontend and its clients.
//
// A request is either an exec command string from a stock ssh client
// (ParseCommand) or a typed channel opened by the client library, named
// by Command.Channel with the command as JSON in the open payload
// (DecodeChannel). Both produce the same Command values.
package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/pflag"
)

// Namespace is the suffix of conforward's SSH channel and request names.
const Namespace = "@conforward.github.io"

// Channel types opened by the client library.
const (
	ChanAttach    = "attach" + Namespace
	ChanTail      = "tail" + Namespace
	ChanGrep      = "grep" + Namespace
	ChanNodes     = "nodes" + Namespace
	ChanStatus    = "status" + Namespace
	ChanWho       = "who" + Namespace
	ChanReconnect = "reconnect" + Namespace
	ChanKick      = "kick" + Namespace
	ChanRekey     = "rekey" + Namespace
)

// Channel requests on an attach channel.
const (
	// ReqMode switches between ro and rw. The payload is a ModeRequest.
	ReqMode = "mode" + Namespace
	// ReqTakeover makes the channel the console's writer under
	// rw_exclusive.
	ReqTakeover = "takeover" + Namespace
)

// Exit statuses reported in exit-status.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitRedirect = 3
	ExitDenied   = 4
	ExitKicked   = 5
)

// RedirectPrefix starts the reason of a channel open rejected because
// another instance collects the node. A JSON Redirect follows.
const RedirectPrefix = "redirect "

// Redirect names the instance that collects a node.
type Redirect struct {
	Node  string `json:"node"`
	Owner string `json:"owner"`
}

// Limits on untrusted input.
const (
	// MaxFollow caps the consoles one tail -f follows.
	MaxFollow = 10000
	// MaxRequest caps exec command strings and channel open payloads.
	MaxRequest = 4096
	// MaxReplay caps a requested replay. The ring caps it further.
	MaxReplay = 1 << 30
	// MaxPattern caps a grep pattern.
	MaxPattern = 1024
)

// Mode is a requested console access mode.
type Mode string

// Modes. ModeAuto takes the most the policy allows.
const (
	ModeAuto Mode = ""
	ModeRO   Mode = "ro"
	ModeRW   Mode = "rw"
)

// Command is a parsed request.
type Command interface {
	// Channel is the library channel type for the command.
	Channel() string
	validate() error
}

// Attach attaches to one console.
type Attach struct {
	Node string `json:"node"`
	Mode Mode   `json:"mode,omitempty"`
	// Replay is how many bytes of scrollback to send first.
	Replay int `json:"replay,omitempty"`
}

// Tail prints recent output from one or more consoles.
type Tail struct {
	Nodes string `json:"nodes"`
	// Lines or Bytes chooses how much retained output to print first.
	// Lines wins when both are set. Neither means 10 lines, as in tail(1).
	Lines  int  `json:"lines,omitempty"`
	Bytes  int  `json:"bytes,omitempty"`
	Follow bool `json:"follow,omitempty"`
}

// Grep prints the lines of past console output that match Pattern, an
// RE2 regular expression. Zero Until means now. Zero Since means 24
// hours before Until.
type Grep struct {
	Pattern string    `json:"pattern"`
	Nodes   string    `json:"nodes"`
	Since   time.Time `json:"since,omitzero"`
	Until   time.Time `json:"until,omitzero"`
}

// Nodes reports console status. Empty Nodes means this instance's nodes.
type Nodes struct {
	Nodes string `json:"nodes,omitempty"`
}

// Status reports instance status.
type Status struct{}

// Who lists attached users. Admin only.
type Who struct {
	Nodes string `json:"nodes,omitempty"`
}

// Reconnect reconnects consoles now. Admin only.
type Reconnect struct {
	Nodes string `json:"nodes"`
}

// Kick detaches users from consoles, or only User when set. Admin only.
type Kick struct {
	Nodes string `json:"nodes"`
	User  string `json:"user,omitempty"`
}

// Rekey forgets learned BMC host keys and reconnects. Admin only.
type Rekey struct {
	Nodes string `json:"nodes"`
}

// Help prints usage. It has no library channel.
type Help struct{}

func (Attach) Channel() string    { return ChanAttach }
func (Tail) Channel() string      { return ChanTail }
func (Grep) Channel() string      { return ChanGrep }
func (Nodes) Channel() string     { return ChanNodes }
func (Status) Channel() string    { return ChanStatus }
func (Who) Channel() string       { return ChanWho }
func (Reconnect) Channel() string { return ChanReconnect }
func (Kick) Channel() string      { return ChanKick }
func (Rekey) Channel() string     { return ChanRekey }
func (Help) Channel() string      { return "" }

func (a Attach) validate() error {
	if err := checkName("node", a.Node, true); err != nil {
		return err
	}
	switch a.Mode {
	case ModeAuto, ModeRO, ModeRW:
	default:
		return fmt.Errorf("mode %q: want ro or rw", a.Mode)
	}
	if a.Replay < 0 || a.Replay > MaxReplay {
		return fmt.Errorf("replay %d: want 0 to %d", a.Replay, MaxReplay)
	}
	return nil
}

func (t Tail) validate() error {
	if t.Lines < 0 || t.Bytes < 0 || t.Lines > MaxReplay || t.Bytes > MaxReplay {
		return fmt.Errorf("lines and bytes: want 0 to %d", MaxReplay)
	}
	return checkName("nodes", t.Nodes, true)
}

func (g Grep) validate() error {
	if g.Pattern == "" || len(g.Pattern) > MaxPattern {
		return fmt.Errorf("pattern: want 1 to %d bytes", MaxPattern)
	}
	if err := checkName("pattern", g.Pattern, true); err != nil {
		return err
	}
	if _, err := regexp.Compile(g.Pattern); err != nil {
		return fmt.Errorf("pattern: %w", err)
	}
	if !g.Since.IsZero() && !g.Until.IsZero() && !g.Since.Before(g.Until) {
		return errors.New("since must be before until")
	}
	return checkName("nodes", g.Nodes, true)
}

func (n Nodes) validate() error     { return checkName("nodes", n.Nodes, false) }
func (Status) validate() error      { return nil }
func (w Who) validate() error       { return checkName("nodes", w.Nodes, false) }
func (r Reconnect) validate() error { return checkName("nodes", r.Nodes, true) }
func (r Rekey) validate() error     { return checkName("nodes", r.Nodes, true) }
func (Help) validate() error        { return nil }

func (k Kick) validate() error {
	if err := checkName("user", k.User, false); err != nil {
		return err
	}
	return checkName("nodes", k.Nodes, true)
}

// checkName rejects empty required values and control or non-printing
// characters, which have no place in node names or nodesets and could
// spoof log lines.
func checkName(field, s string, required bool) error {
	if s == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return fmt.Errorf("%s %q: invalid character", field, s)
		}
	}
	return nil
}

// ErrUnknownChannel is returned by DecodeChannel for channel types it
// does not know.
var ErrUnknownChannel = errors.New("unknown channel type")

// DecodeChannel decodes a library channel's open payload.
func DecodeChannel(channel string, payload []byte) (Command, error) {
	if len(payload) > MaxRequest {
		return nil, fmt.Errorf("request over %d bytes", MaxRequest)
	}
	var cmd Command
	switch channel {
	case ChanAttach:
		cmd = &Attach{}
	case ChanTail:
		cmd = &Tail{}
	case ChanGrep:
		cmd = &Grep{}
	case ChanNodes:
		cmd = &Nodes{}
	case ChanStatus:
		cmd = &Status{}
	case ChanWho:
		cmd = &Who{}
	case ChanReconnect:
		cmd = &Reconnect{}
	case ChanKick:
		cmd = &Kick{}
	case ChanRekey:
		cmd = &Rekey{}
	default:
		return nil, fmt.Errorf("%w %q", ErrUnknownChannel, channel)
	}
	if len(bytes.TrimSpace(payload)) > 0 {
		d := json.NewDecoder(bytes.NewReader(payload))
		d.DisallowUnknownFields()
		if err := d.Decode(cmd); err != nil {
			return nil, fmt.Errorf("%s: %w", channel, err)
		}
		if _, err := d.Token(); err != io.EOF {
			return nil, fmt.Errorf("%s: trailing data", channel)
		}
	}
	cmd = deref(cmd)
	if err := cmd.validate(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// Encode returns cmd's channel open payload.
func Encode(cmd Command) []byte {
	b, _ := json.Marshal(cmd)
	return b
}

func deref(c Command) Command {
	switch v := c.(type) {
	case *Attach:
		return *v
	case *Tail:
		return *v
	case *Grep:
		return *v
	case *Nodes:
		return *v
	case *Status:
		return *v
	case *Who:
		return *v
	case *Reconnect:
		return *v
	case *Kick:
		return *v
	case *Rekey:
		return *v
	case *Help:
		return *v
	}
	return c
}

// Usage is the exec command help.
const Usage = `usage: ssh [-t] HOST COMMAND
  NODE                         attach; the policy decides ro or rw
  ro NODE | rw NODE            attach read-only or read-write
  attach [--ro|--rw] [--replay SIZE] NODE
  tail [-n LINES|-c BYTES] [-f] NODESET
  grep [--since TIME] [--until TIME] PATTERN NODESET
                               search past output; PATTERN is RE2
                               without spaces (use \s); TIME is RFC 3339,
                               YYYY-MM-DD, or a duration ago (90m, 2h, 7d)
  nodes [NODESET]              console status, JSON lines
  status                       instance status, JSON
admin:
  who [NODESET]
  reconnect NODESET
  kick [--user USER] NODESET
  rekey NODESET
`

// ParseCommand parses an exec command string. Spaces separate words.
// There is no quoting, because nodesets do not need it.
func ParseCommand(s string) (Command, error) {
	if len(s) > MaxRequest {
		return nil, fmt.Errorf("command over %d bytes", MaxRequest)
	}
	args := strings.Fields(s)
	if len(args) == 0 {
		return Help{}, nil
	}
	cmd, err := parseArgs(args[0], args[1:])
	if err != nil {
		return nil, err
	}
	if err := cmd.validate(); err != nil {
		return nil, err
	}
	// JSON escapes can make the library form longer than s.
	if cmd.Channel() != "" && len(Encode(cmd)) > MaxRequest {
		return nil, fmt.Errorf("command over %d bytes when encoded", MaxRequest)
	}
	return cmd, nil
}

func parseArgs(name string, args []string) (Command, error) {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.SortFlags = false
	var cmd Command
	var post func() error
	operand := func(dst *string, required bool) func() error {
		return func() error {
			switch n := fs.NArg(); {
			case n == 1:
				*dst = fs.Arg(0)
			case n > 1:
				return fmt.Errorf("%s: unexpected arguments %q", name, fs.Args()[1:])
			case required:
				return fmt.Errorf("%s: missing operand", name)
			}
			return nil
		}
	}
	switch name {
	case "help", "-h", "--help":
		cmd = &Help{}
	case "attach", "ro", "rw", "console":
		a := &Attach{}
		cmd = a
		ro := fs.Bool("ro", name == "ro", "")
		rw := fs.Bool("rw", name == "rw", "")
		replay := fs.String("replay", "0", "")
		node := operand(&a.Node, true)
		post = func() error {
			if *ro && *rw {
				return errors.New("attach: --ro and --rw conflict")
			}
			switch {
			case *ro:
				a.Mode = ModeRO
			case *rw:
				a.Mode = ModeRW
			}
			n, err := ParseSize(*replay)
			if err != nil {
				return fmt.Errorf("attach: --replay: %w", err)
			}
			a.Replay = n
			return node()
		}
	case "tail":
		t := &Tail{}
		cmd = t
		fs.IntVarP(&t.Lines, "lines", "n", 0, "")
		fs.IntVarP(&t.Bytes, "bytes", "c", 0, "")
		fs.BoolVarP(&t.Follow, "follow", "f", false, "")
		post = operand(&t.Nodes, true)
	case "grep":
		g := &Grep{}
		cmd = g
		since := fs.String("since", "", "")
		until := fs.String("until", "", "")
		post = func() error {
			if fs.NArg() != 2 {
				return errors.New("grep: want PATTERN NODESET")
			}
			g.Pattern, g.Nodes = fs.Arg(0), fs.Arg(1)
			var err error
			t := now()
			if g.Since, err = ParseTime(*since, t); err != nil {
				return fmt.Errorf("grep: --since: %w", err)
			}
			if g.Until, err = ParseTime(*until, t); err != nil {
				return fmt.Errorf("grep: --until: %w", err)
			}
			return nil
		}
	case "nodes":
		n := &Nodes{}
		cmd, post = n, operand(&n.Nodes, false)
	case "status":
		cmd, post = &Status{}, operand(new(string), false)
		post = func() error {
			if fs.NArg() > 0 {
				return errors.New("status: takes no arguments")
			}
			return nil
		}
	case "who":
		w := &Who{}
		cmd, post = w, operand(&w.Nodes, false)
	case "reconnect":
		r := &Reconnect{}
		cmd, post = r, operand(&r.Nodes, true)
	case "kick":
		k := &Kick{}
		cmd = k
		fs.StringVar(&k.User, "user", "", "")
		post = operand(&k.Nodes, true)
	case "rekey":
		r := &Rekey{}
		cmd, post = r, operand(&r.Nodes, true)
	default:
		if len(args) > 0 || strings.HasPrefix(name, "-") {
			return nil, fmt.Errorf("unknown command %q", name)
		}
		return Attach{Node: name}, nil
	}
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if post != nil {
		if err := post(); err != nil {
			return nil, err
		}
	}
	return deref(cmd), nil
}

var now = time.Now

// ParseTime parses an RFC 3339 time, a UTC date or date and time, or a
// duration before now with an optional d (24h) unit. Empty is zero.
func ParseTime(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	d, err := parseAgo(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("time %q: want RFC 3339, YYYY-MM-DD, or a duration such as 90m, 2h, or 7d", s)
	}
	return now.Add(-d).UTC(), nil
}

func parseAgo(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 || n > 100000 {
			return 0, errors.New("bad days")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err == nil && d < 0 {
		err = errors.New("negative")
	}
	return d, err
}

// ParseSize parses a byte count with an optional K, KiB, M, or MiB
// suffix (powers of 1024), capped at MaxReplay.
func ParseSize(s string) (int, error) {
	mult := 1
	num := s
	for _, u := range []struct {
		suffix string
		mult   int
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"K", 1 << 10}, {"M", 1 << 20}} {
		if strings.HasSuffix(s, u.suffix) {
			mult, num = u.mult, strings.TrimSuffix(s, u.suffix)
			break
		}
	}
	n, err := strconv.Atoi(num)
	if err != nil || n < 0 || n > MaxReplay/mult {
		return 0, fmt.Errorf("size %q: want 0 to %d bytes", s, MaxReplay)
	}
	return n * mult, nil
}

// Event is a service event on an attach or tail channel. On library
// channels, events are JSON lines on stderr. Exec sessions get text.
type Event struct {
	Time time.Time `json:"time"`
	Type string    `json:"type"`
	Node string    `json:"node,omitempty"`
	// Reason or message, depending on Type.
	Message string `json:"message,omitempty"`
	// Lost is the byte count of a "lost" event.
	Lost int64 `json:"lost,omitempty"`
	// Owner and Nodes describe a "redirect" event.
	Owner string `json:"owner,omitempty"`
	Nodes string `json:"nodes,omitempty"`
}

// Text returns e as one line of text, with control characters replaced
// by spaces. Messages can carry BMC or user text.
func (e Event) Text() string {
	var msg string
	switch e.Type {
	case EventError, EventNotice, EventDenied:
		msg = e.Message
	case EventRedirect:
		msg = fmt.Sprintf("%s is served by %s", e.Node, e.Owner)
	case EventLost:
		msg = fmt.Sprintf("%s: %d bytes lost (output too slow)", e.Node, e.Lost)
	case EventReplayEnd:
		msg = fmt.Sprintf("%s: end of replay", e.Node)
	default:
		msg = e.Node + ": " + e.Type
		if e.Message != "" {
			msg += " (" + e.Message + ")"
		}
	}
	return Printable(msg)
}

// Printable returns s with each rune that is not graphic, including
// control characters and invalid UTF-8, replaced by a space.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsGraphic(r) {
			return ' '
		}
		return r
	}, s)
}

// Event types.
const (
	EventConnected    = "connected"
	EventDisconnected = "disconnected"
	EventLost         = "lost"
	EventReplayEnd    = "replay-end"
	EventMode         = "mode"
	EventRedirect     = "redirect"
	EventDenied       = "denied"
	EventNotice       = "notice"
	// EventError carries the message of a command that failed.
	EventError = "error"
)

// Record is one entry of a library tail channel, as a JSON line.
type Record struct {
	Node string    `json:"node"`
	Time time.Time `json:"time"`
	// Epoch names the offset space: offsets compare only within one
	// epoch. It is 0 for Kafka records without an epoch header.
	Epoch  int64  `json:"epoch,omitempty"`
	Offset int64  `json:"offset"`
	Data   []byte `json:"data,omitempty"`
	Event  *Event `json:"event,omitempty"`
}

// NodeStatus is one line of the nodes command.
type NodeStatus struct {
	Name string `json:"name"`
	// Owner is set for nodes another instance collects.
	Owner     string    `json:"owner,omitempty"`
	State     string    `json:"state"`
	Since     time.Time `json:"since,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	Connects  uint64    `json:"connects,omitempty"`
	BytesIn   uint64    `json:"bytes_in,omitempty"`
	LastData  time.Time `json:"last_data,omitzero"`
	Sessions  int       `json:"sessions,omitempty"`
}

// States in NodeStatus besides the collector's.
const (
	StateRemote       = "remote"
	StateNotCollected = "not-collected"
)

// InstanceStatus is the status command's reply.
type InstanceStatus struct {
	Instance    string         `json:"instance,omitempty"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	Version     string         `json:"version,omitempty"`
	Consoles    int            `json:"consoles"`
	States      map[string]int `json:"states"`
	Sessions    int            `json:"sessions"`
}

// Session is one line of the who command.
type Session struct {
	Node   string    `json:"node"`
	User   string    `json:"user"`
	Mode   Mode      `json:"mode"`
	Writer bool      `json:"writer,omitempty"`
	Since  time.Time `json:"since"`
	Remote string    `json:"remote"`
}

// Result is one line of reconnect, kick, and rekey.
type Result struct {
	Node  string `json:"node"`
	Owner string `json:"owner,omitempty"`
	// Count is the number of sessions kicked.
	Count int    `json:"count,omitempty"`
	Error string `json:"error,omitempty"`
}

// ModeRequest is the payload of ReqMode.
type ModeRequest struct {
	Mode Mode `json:"mode"`
}
