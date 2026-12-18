// Command bench measures how user load on the frontend affects the
// collector, with the frontend in the collector process (single) or in
// its own process over pkg/feed (split).
//
// Roles:
//
//	bench keys -dir D                 write SSH and TLS keys
//	bench broker -addr A              Kafka broker that discards records
//	bench collector ...               synthetic consoles, sinks, and either
//	                                  the frontend (single) or a feed server
//	bench frontend ...                frontend over a feed client
//	bench load ...                    user load against the frontend
//	bench protobmc ...                mock SSH or websocket endpoints
//	bench protoclient ...             protocol connection benchmark
//
// run.sh runs the frontend scenario matrix. proto.sh runs the protocol
// benchmark with separate mock BMC and client processes.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bench keys|broker|collector|frontend|load|protobmc|protoclient [flags]")
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "keys":
		err = keys(args)
	case "broker":
		err = broker(args)
	case "collector":
		err = collect(args)
	case "frontend":
		err = front(args)
	case "load":
		err = load(args)
	case "protobmc":
		err = protoBMC(args)
	case "protoclient":
		err = protoClient(args)
	default:
		err = fmt.Errorf("unknown role %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}
