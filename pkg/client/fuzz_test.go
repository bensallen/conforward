package client

import (
	"net"
	"strings"
	"testing"
	"unicode"

	"github.com/bensallen/nodeset"
)

func FuzzParseRedirect(f *testing.F) {
	for _, s := range []string{
		`redirect {"node":"n1","owner":"cf2.example:2222"}`,
		`redirect {"node":"n1","owner":"[::1]:2222"}`,
		`redirect {"node":"n1","owner":"a b:1"}`,
		`n1: access denied`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, msg string) {
		r, ok := parseRedirect(msg, "n1")
		if !ok {
			return
		}
		if r.Node != "n1" {
			t.Fatalf("node %q", r.Node)
		}
		host, port, err := net.SplitHostPort(r.Owner)
		if err != nil || host == "" || port == "" || strings.IndexFunc(r.Owner, unicode.IsSpace) >= 0 {
			t.Fatalf("owner %q accepted", r.Owner)
		}
	})
}

func FuzzDecodeRecord(f *testing.F) {
	for _, s := range []string{
		`{"node":"n1","time":"2026-01-01T00:00:00Z","offset":3,"data":"YQ=="}`,
		`{"node":"n1","event":{"type":"connected"}}`,
		`{"offset":3}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := decodeRecord(b)
		if err != nil {
			return
		}
		if r.Node == "" || (r.Event != nil && r.Event.Node == "") {
			t.Fatalf("record %+v", r)
		}
	})
}

func FuzzSplit(f *testing.F) {
	for _, s := range []string{"n[1-10]", "a,b,c", "n[1-100000]", "[", "x[1-3]y[1-3]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, set string) {
		sets, err := split(set)
		if err != nil {
			return
		}
		for _, s := range sets {
			if len(s) <= maxSet {
				continue
			}
			// Only a single long name may exceed maxSet.
			if p, err := nodeset.Parse(s); err != nil || p.Len() != 1 {
				t.Fatalf("set of %d bytes", len(s))
			}
		}
	})
}
