module github.com/bensallen/conforward

go 1.27.4

require (
	github.com/bensallen/node_inventory v0.0.0-20261215201656-0590c57b2eb2
	github.com/bensallen/nodeset v0.0.0-20261214224807-1e67ddf772aa
	github.com/bougou/go-ipmi v0.9.4-0.20261218033158-50a0921ec476
	github.com/coder/websocket v1.8.16
	github.com/creack/pty v1.1.24
	github.com/jcmturner/gokrb5/v8 v8.4.4
	github.com/klauspost/compress v1.20.5
	github.com/spf13/pflag v1.0.10
	github.com/systemd/slog-journal v0.1.2
	github.com/twmb/franz-go v1.22.4
	github.com/twmb/franz-go/pkg/kadm v1.18.0
	github.com/twmb/franz-go/pkg/kfake v0.0.0-20261211165111-71d1224d973d
	github.com/twmb/franz-go/pkg/kmsg v1.15.2
	github.com/twmb/franz-go/pkg/sasl/kerberos v1.1.1
	go.yaml.in/yaml/v3 v3.0.4
	golang.org/x/crypto v0.59.0
	golang.org/x/term v0.48.0
)

require (
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/google/uuid v1.1.2 // indirect
	github.com/hashicorp/go-uuid v1.0.4 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
	github.com/jcmturner/dnsutils/v2 v2.0.0 // indirect
	github.com/jcmturner/gofork v1.7.6 // indirect
	github.com/jcmturner/rpc/v2 v2.0.3 // indirect
	github.com/kr/pretty v0.3.0 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/mitsuhiko/minijinja/minijinja-go/v3 v3.1.0 // indirect
	github.com/pierrec/lz4/v4 v4.1.34 // indirect
	github.com/rogpeppe/go-internal v1.6.1 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/bougou/go-ipmi => github.com/bensallen/go-ipmi v0.9.3-0.20261219014047-0b97272d40e3
