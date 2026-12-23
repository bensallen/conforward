package frontend

import (
	"context"
	"testing"

	"github.com/bensallen/conforward/pkg/wire"
)

func TestStreamNoticeLines(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   string
	}{
		{name: "partial line", output: "login: ", want: "\r\n[conforward] node0001: end of replay\r\n[conforward] next\r\n"},
		{name: "existing CRLF", output: "login: \r\n", want: "[conforward] node0001: end of replay\r\n[conforward] next\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch := newFakeChannel()
			st := testStream(ch, false, true)
			if _, err := st.Write([]byte(tt.output)); err != nil {
				t.Fatal(err)
			}
			st.event(context.Background(), wire.Event{Type: wire.EventReplayEnd, Node: "node0001"})
			st.event(context.Background(), wire.Event{Type: wire.EventNotice, Message: "next"})
			st.exit(nil)
			if got := ch.errs(); got != tt.want {
				t.Fatalf("stderr %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStreamNoticeWithoutPTYPreservesOutput(t *testing.T) {
	ch := newFakeChannel()
	st := testStream(ch, false, false)
	if _, err := st.Write([]byte("login: ")); err != nil {
		t.Fatal(err)
	}
	st.event(context.Background(), wire.Event{Type: wire.EventReplayEnd, Node: "node0001"})
	st.exit(nil)
	want := "[conforward] node0001: end of replay\n"
	if got := ch.errs(); got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
}
