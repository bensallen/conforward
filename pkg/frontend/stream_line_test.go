package frontend

import (
	"context"
	"testing"

	"github.com/bensallen/conforward/pkg/wire"
)

func TestStreamCoordinatorScope(t *testing.T) {
	tests := []struct {
		name string
		lib  bool
		pty  bool
		want bool
	}{
		{name: "stock without PTY", want: false},
		{name: "stock with PTY", pty: true, want: true},
		{name: "library", lib: true, want: false},
		{name: "library with PTY", lib: true, pty: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := testStream(newFakeChannel(), tt.lib, tt.pty)
			if (st.term != nil) != tt.want {
				t.Fatalf("coordinator present %v, want %v", st.term != nil, tt.want)
			}
			st.exit(nil)
		})
	}
}

func TestStreamNoticeLines(t *testing.T) {
	ch := newFakeChannel()
	st := testStream(ch, false, true)
	if _, err := st.Write([]byte("login: ")); err != nil {
		t.Fatal(err)
	}
	st.event(context.Background(), wire.Event{Type: wire.EventReplayEnd, Node: "node0001"})
	st.event(context.Background(), wire.Event{Type: wire.EventNotice, Message: "next"})
	st.exit(nil)
	if got := ch.stdout.String(); got != "login: " {
		t.Fatalf("stdout %q", got)
	}
	want := "\r\n[conforward] node0001: end of replay\r\n[conforward] next\r\n"
	if got := ch.errs(); got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
}
