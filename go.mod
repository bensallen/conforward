module github.com/bensallen/conforward

go 1.27.4

require (
	github.com/bensallen/node_inventory v0.0.0
	github.com/bensallen/nodeset v0.0.0-20260928174813-dd1052c7fdcd
	github.com/bougou/go-ipmi v0.9.2
	github.com/coder/websocket v1.8.16
	github.com/creack/pty v1.1.24
	github.com/klauspost/compress v1.20.1
	github.com/spf13/pflag v1.0.10
	go.yaml.in/yaml/v3 v3.0.4
	golang.org/x/crypto v0.59.0
)

require (
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/google/uuid v1.1.2 // indirect
	github.com/kr/pretty v0.3.0 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/mitsuhiko/minijinja/minijinja-go/v3 v3.1.0 // indirect
	github.com/rogpeppe/go-internal v1.6.1 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/term v0.48.0 // indirect
)

replace github.com/bensallen/node_inventory => ../node_inventory

replace github.com/bensallen/nodeset => ../nodeset
