# conforward

Scalable out-of-band serial console collector and forwarder (IPMI SOL, SSH,
OpenBMC websocket) with file and Kafka sinks and a multi-user interactive
console.

Status: design review. See [DESIGN.md](DESIGN.md). Only the mock BMCs are
implemented so far.

## Mock BMCs

```sh
go run ./cmd/mockbmc -n 'node[1-4]' --interval 1s
ssh -p 2200 ADMIN@127.1.0.1                      # password ADMIN
ipmitool -I lanplus -H 127.1.0.1 -p 6230 -U ADMIN -P ADMIN -C 17 sol activate
ipmiconsole -h 127.1.0.1:6230 -u ADMIN -p ADMIN -I 17
websocat -k -b --basic-auth ADMIN:ADMIN wss://127.1.0.1:8443/console0
```

For websocket mTLS, pass `--client-ca ca.pem` (add `--tls-strict` to require
a cert). Client certs whose CN matches `--user` are accepted:

```sh
websocat -k -b --client-pkcs12-der admin.p12 --client-pkcs12-passwd '' wss://127.1.0.1:8443/console0
```

To only watch, add `-U -n`. That stops stdin from reaching the console, and
keeps EOF on stdin from closing the session.

Each node gets its own loopback IP starting at `--base-ip` (default
`127.1.0.1`). Run `mockbmc --help` for the full list of options.

## CLI

`conforward` reads the server's ssh_config settings through `ssh -G`:

```sh
export CONFORWARD_SERVER=conforward.example       # or -s HOST[:PORT]
conforward console node0001                        # ~. detaches, ~? for help
conforward tail -n 50 'node[0001-0004]'
conforward grep --since 2h panic 'node[0001-0512]'
conforward --json nodes 'node[0001-0512]'
```

Run `conforward --help` for all commands.

## Building

```sh
CGO_ENABLED=1 go build -tags netgo ./...   # RPM default: groups via glibc NSS (sssd/LDAP)
CGO_ENABLED=0 go build ./...               # pure Go, static: groups from /etc/group only
```

cgo is used only for user and group lookups. With the pure-Go build, get
groups from SSH certificates (`groups@conforward.github.io`) or local files.
See "Build and cgo" in [DESIGN.md](DESIGN.md).

## RPM packages

Install zig and goreleaser. The builds were tested with zig 0.16.0 and
goreleaser 2.20.6.

```sh
go install github.com/goreleaser/goreleaser/v2@v2.20.6
make snapshot       # build both architectures and all distributions into dist/
make test-rpm       # also install-test the native architecture in podman
```

`make test-rpm` tests SLES 15 SP7 (BCI), openSUSE Leap 16.0, and RHEL 10
(UBI). It runs the native architecture only. An aarch64 build needs an
aarch64 host for the same runtime test.

The build produces `conforward` and `conforward-mockbmc` RPMs for x86_64
and aarch64, with release suffixes `.sles15`, `.suse16`, and `.el10`.
Both package architectures use cgo and glibc NSS. Zig targets glibc 2.34,
which is older than the glibc in all three targets. goreleaser builds local
artifacts only; it does not publish a release. The RPMs are unsigned.

Install the main package, then replace the disabled example inventory and
set `collect` in `/etc/conforward/conforward.yaml`:

```sh
sudo zypper install ./dist/conforward-VERSION-1.sles15.x86_64.rpm  # or dnf
sudo conforwardd --check
sudo systemctl enable --now conforwardd.service conforwardd-frontend.service
```

The package does not enable or start the services, and it sets no CPU
quota. Set collector CPU policy for the site. For example,
`/etc/systemd/system/conforwardd.service.d/cpu.conf` can contain
`[Service]` and `CPUQuota=300%`, the setting used for the 25k-console
measurements in DESIGN.md. Go1.25 and later sizes runtime threads from that
quota.

The default config passes
through `%config(noreplace)`. Logs, state, users, and changed configuration
remain after package removal.

## Tests

```sh
go test -race -cover ./...
CONFORWARD_SCALE_NODES=20000 go test -run TestScaleSSH -v ./pkg/mock/fleet/
CONFORWARD_SCALE_NODES=25000 go test -timeout 300s -run TestScaleDaemon -v ./internal/daemon
```

The Kafka integration tests start `apache/kafka` (KRaft) in podman:

```sh
go test -tags kafka ./pkg/sink/kafka ./pkg/history
CONFORWARD_HISTORY_COST=10000 go test -tags kafka -run TestCost -v ./pkg/history
```

The interop tests against `ipmitool`, `ipmiconsole`, and `websocat` run when
those tools are installed (or `WEBSOCAT=/path/to/websocat`).

## License

BSD-3-Clause
