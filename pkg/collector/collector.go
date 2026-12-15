// Package collector defines the console connection interfaces and the
// supervisor that keeps one console connected, with backoff and per-BMC
// limits.
//
// Protocol packages (sshcon, ipmisol, wscon) implement Dialer. A Dialer
// logs in and returns a Conn. The supervisor runs the Conn until it fails,
// then reconnects.
package collector

import (
	"context"
	"errors"
	"io"
	"time"
)

// Dialer opens one console session. Dial returns once the session is
// logged in and console output can flow.
type Dialer interface {
	Dial(ctx context.Context) (Conn, error)
}

// Conn is a live console session.
type Conn interface {
	// Run copies console output to w until the session ends or ctx is
	// done. It always returns a non-nil error.
	Run(ctx context.Context, w io.Writer) error
	// Write sends input to the host console.
	io.Writer
	// Break sends a serial break. It returns ErrUnsupported when the
	// protocol has none.
	Break(ctx context.Context) error
	// Close ends the session and unblocks Run.
	io.Closer
}

// Errors that Dial and Run wrap to classify failures.
var (
	// ErrAuth means the BMC rejected the credentials. The supervisor
	// waits the maximum backoff to avoid locking out the account.
	ErrAuth = errors.New("authentication failed")
	// ErrHostKey means the BMC's SSH host key or TLS certificate did not
	// verify. Handled like ErrAuth.
	ErrHostKey = errors.New("host verification failed")
	// ErrHostKeyChanged means the BMC presented a different key than the
	// one on record. The supervisor stops retrying until Reconnect.
	ErrHostKeyChanged = errors.New("host key changed")
	// ErrBusy means the BMC refused because its console or session slots
	// are in use.
	ErrBusy = errors.New("console busy")
	// ErrUnsupported is returned by Break on protocols without a break.
	ErrUnsupported = errors.ErrUnsupported
	// ErrNotConnected is returned by Supervisor.Write and Break while no
	// session is up.
	ErrNotConnected = errors.New("console not connected")
)

// State is a supervisor state.
type State string

// Supervisor states.
const (
	StateConnecting State = "connecting"
	StateUp         State = "up"
	StateBackoff    State = "backoff"
	StateAuthFailed State = "auth-failed"
	StateBusy       State = "busy"
	// StateHostKeyChanged waits for Reconnect, such as after an admin
	// rekey or a known_hosts fix.
	StateHostKeyChanged State = "host-key-changed"
	StateStopped        State = "stopped"
)

// EventType is the kind of an Event.
type EventType string

// Event types.
const (
	EventConnected    EventType = "connected"
	EventDisconnected EventType = "disconnected"
)

// Event marks a change in the console stream, for sinks to record.
type Event struct {
	Time   time.Time
	Type   EventType
	Reason string
}

// Output receives a console's data and events. Calls for one console are
// sequential. Implementations must not block for long and must not keep p
// after returning.
type Output interface {
	Data(t time.Time, p []byte)
	Event(e Event)
}
