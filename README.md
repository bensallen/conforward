# conforward

conforward collects BMC serial consoles over IPMI SOL, SSH, and OpenBMC
websocket. It writes console output to nested, compressed files and/or
Kafka. Its SSH frontend gives multiple users read-only or read-write
access, with per-user and per-group authorization.

Collectors, sinks, history, the frontend, the Go client and CLI, and RPM
packaging are implemented. Metrics remain unfinished. See
[DESIGN.md](DESIGN.md) for protocol and format details.

## Components

- `conforwardd collector`: collectors, rings, file and Kafka sinks, and the feed socket.
- `conforwardd frontend`: SSH console, authorization, attach, tail, and
  history. It reads the collector over a local socket, so user work does not
  run in the collector process.
- `conforward`: user CLI built on `pkg/client`. It uses OpenSSH settings and
  follows redirects to the instance that owns a node.
- `mockbmc`: mock SSH, IPMI, and websocket BMCs for testing.

The same YAML file configures both daemon processes. `conforwardd collector
--check` validates it and the inventory without opening BMC connections.
The `collector` and `frontend` subcommands are required.

## Mock BMCs

Run four mock nodes, then connect with standard tools:

```sh
go run ./cmd/mockbmc -n 'node[0001-0004]' --interval 1s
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

To only watch, add `-U -n`. That stops stdin from reaching the console and
keeps EOF on stdin from closing the session.

Each node gets its own loopback IP starting at `--base-ip` (default
`127.1.0.1`). Run `mockbmc --help` for all options.

## Configuration

The inventory is [node_inventory](https://github.com/bensallen/node_inventory)
YAML. Collector settings layer in this order:

1. Built-in defaults.
2. `defaults` in `conforward.yaml`.
3. Each node's `conforward:` section.

Nodesets select nodes everywhere. Unknown keys are errors. Inline plaintext
secrets are rejected by default.

### Minimal deployment

This example collects 512 OpenBMC websocket consoles, writes compressed
files with retention, and enables the interactive frontend with read-only
and read-write groups.

`/etc/conforward/conforward.yaml`:

```yaml
inventory: inventory                  # relative to this config file
collect: 'node[0001-0512]'

defaults:
  websocket:
    auth:
      user: ADMIN
      password: {credential: openbmc-password}
    tls:
      ca_file: /etc/conforward/tls/openbmc-ca.pem

sinks:
  file:
    enabled: true
    root: /var/log/conforward
    path: '{{ name }}/{{ year }}/{{ month }}/{{ name }}-{{ date }}.log'
    timestamps: rfc3339
    timestamp_tz: utc
    compress: zstd
    rotate: {max_size: 64MiB}
    retention: {max_files: 30, max_age: 90d, max_total_size: 2GiB}
    flush_max_delay: 30s

console:
  listen: :2222
  mode: rw                           # off, ro, or rw; caps policy access
  authorized_keys_file: /etc/conforward/authorized_keys
  rw_exclusive: true                 # one writer per console; others observe
  policy:
    - {nodes: '*', groups: [hpc-readers], access: ro}
    - {nodes: 'node[0001-0512]', groups: [hpc-operators], access: rw}

admin:
  groups: [hpc-admins]               # does not grant console access

# off | basic | access | all; each level includes the preceding levels
audit:
  level: access
```

`/etc/conforward/inventory/nodes.yaml`:

```yaml
'node[0001-0512]':
  bmc: '{{ name }}-bmc'
```

Create `authorized_keys` in the usual OpenSSH format, one public key per
line. `authorized_keys_command` and `trusted_user_ca_keys` are alternatives.
Groups come from glibc NSS in the cgo build; SSH certificates can also carry
`groups@conforward.github.io`.

Keep the per-host part of the file path. Configurations that put thousands
of nodes in one directory make rollover checks expensive. File rotation and
retention operate independently for each console.

### Protocol-specific inventory

Websocket is the default protocol and does not support serial break. Use SSH
or IPMI where break is required; `conforward ~B` works for both.

**SSH with password and TOFU.** The key is learned on first connection and
changed keys require an administrator `rekey`:

```yaml
node0001:
  bmc: bmc1
  bmcuser: ADMIN
  bmcpassword: {credential: openbmc-password}
  conforward:
    protocol: ssh
    ssh:
      port: 2200
      host_key_check: tofu       # strict, tofu, or off
      tofu_file: /var/lib/conforward/known_hosts.tofu
```

**SSH with a private key and strict host verification:**

```yaml
x1000c0s0b0n0:
  bmc: x1000c0s0b0
  bmcuser: n0
  conforward:
    protocol: ssh
    ssh:
      port: 22
      auth: {key_file: /etc/conforward/keys/bmc_ed25519}
      known_hosts: /var/lib/conforward/known_hosts
      host_key_check: strict
```

`auth: {agent: true}` uses the collector's SSH agent. Per-BMC limits prevent
too many logins or sessions on shared endpoints:

```yaml
# conforward.yaml
bmc_limits:
  default: {max_sessions: 4, login_interval: 500ms}
```

Keys in `bmc_limits` are BMC addresses or nodesets of BMC addresses.

**IPMI lanplus with cipher selection:**

```yaml
node0001:
  bmc: bmc1
  bmcuser: ADMIN
  bmcpassword: {credential: ipmi-password}
  conforward:
    protocol: ipmi
    ipmi:
      port: 623
      cipher_suite: 17          # 0-3, 15-17, or auto
      steal: false              # true deactivates another SOL session once
```

**OpenBMC websocket with Basic auth and a CA bundle:**

```yaml
node0001:
  bmc: bmc1
  bmcuser: ADMIN
  bmcpassword: {credential: openbmc-password}
  conforward:
    protocol: websocket
    websocket:
      port: 443
      path: /console0
      tls:
        ca_file: /etc/conforward/tls/openbmc-ca.pem
```

When `client_cert` and `client_key` are both unset, an omitted
`websocket.auth.user` or `password` falls back to `bmcuser` or
`bmcpassword`. With mTLS, these inventory credentials are not added
automatically. To combine mTLS with Basic auth, specify both authentication
methods explicitly under `websocket.auth`.

**OpenBMC websocket with mTLS:**

```yaml
node0001:
  bmc: bmc1
  conforward:
    protocol: websocket
    websocket:
      auth:
        client_cert: /etc/conforward/tls/bmc-client.crt
        client_key: {credential: bmc-client-key}
      tls:
        ca_file: /etc/conforward/tls/openbmc-ca.pem
```

For mTLS, enable bmcweb TLS authentication through
`Oem.OpenBMC.AuthMethods.TLS`. The certificate needs the `clientAuth`
extended key usage. bmcweb maps its CN to a BMC user that must have the
`hostconsole` privilege. Images with the web UI need
`RespondToUnauthenticatedClients: false` before they request a client
certificate. `tls.pin_sha256` can pin the server SPKI hash instead of using a
CA bundle. Use `tls.insecure_skip_verify` only for controlled tests.

### Secrets

Password fields, websocket `client_key`, and TLS `key_file` secrets accept
one of these references. SSH `auth.key_file` is a filesystem path instead.

```yaml
password: {credential: openbmc-password}   # systemd credential
password: {file: /etc/conforward/secrets/openbmc}
password: {env: CONFORWARD_BMC_PASSWORD}
password: {vault: app/data/bmc/openbmc, key: password}
```

`credential` is recommended for the packaged services. Create credentials
with `systemd-creds encrypt` and give the collector access through a drop-in:

```ini
# /etc/systemd/system/conforward-collector.service.d/credentials.conf
[Service]
LoadCredentialEncrypted=openbmc-password:/etc/conforward/credstore/openbmc-password.cred
```

Give each process only the credentials it needs. Collector BMC and Kafka
producer credentials belong to `conforward-collector.service`; history reader
credentials belong to `conforward-frontend.service` through its own
`LoadCredentialEncrypted` drop-in.

Use `file` references with ownership that lets only the intended process
read the secret. `env` references are convenient for development. Inline
secrets require `allow_plaintext_secrets: true` and are not recommended for
production.

Vault references use KV v2 paths in the form `mount/data/path/to/secret`. The
`key` field defaults to `value`. Add a top-level `vault` section when any
secret uses a Vault reference:

```yaml
vault:
  addr: https://vault.example.com
  # namespace: example                 # optional Vault Enterprise namespace
  # ca_file: /etc/conforward/tls/vault-ca.pem
  max_concurrent: 8                   # default 8, maximum 64
  timeout_seconds: 10                 # default 10, maximum 3600
```

AppRole credentials come from `vault_role_id` and `vault_secret_id` in the
service's `$CREDENTIALS_DIRECTORY`. Create them as systemd encrypted
credentials and load them only into processes that resolve Vault secrets:

```ini
[Service]
LoadCredentialEncrypted=vault_role_id:/etc/conforward/credstore/vault-role-id.cred
LoadCredentialEncrypted=vault_secret_id:/etc/conforward/credstore/vault-secret-id.cred
```

The Vault client uses HashiCorp's Go API. It caches the AppRole token until
90% of its lease, deduplicates identical concurrent reads, and reads secret
values on each resolution instead of caching them. A rejected token causes
one fresh login and one retry. Errors omit Vault response bodies. Ambient
`VAULT_*` settings do not override these fields: valid values are cleared or
replaced, and malformed values can make the HashiCorp client constructor fail.
Changing the `vault` configuration requires a restart; reload keeps the old
config.

### Kafka and history

This example uses SCRAM-SHA-512 over TLS. Enable the file sink, Kafka sink,
or both. The frontend reads history through its own read-only principal;
users never receive Kafka credentials.

```yaml
sinks:
  kafka:
    enabled: true
    brokers: [kafka1:9093, kafka2:9093]
    topic: conforward.console
    client_id: conforward-${HOSTNAME}
    compression: zstd
    linger: 50ms
    max_buffered_bytes: 1GiB
    tls:
      ca_file: /etc/conforward/tls/kafka-ca.pem
      # Optional client certificate:
      # cert_file: /etc/conforward/tls/kafka-client.crt
      # key_file: {credential: conforward-kafka-client-key}
    sasl:
      mechanism: SCRAM-SHA-512
      username: conforward
      password: {credential: conforward-kafka-password}

history:
  enabled: true
  kafka:
    # brokers and topic default to sinks.kafka.
    # TLS and SASL do not: repeat them with a read-only principal.
    tls:
      ca_file: /etc/conforward/tls/kafka-ca.pem
    sasl:
      mechanism: SCRAM-SHA-512
      username: conforward-ro
      password: {credential: conforward-kafka-ro-password}
  max_scan_bytes: 256MiB
  max_tail_bytes: 32MiB
  max_reads: 4
  max_reads_per_user: 2
```

Kafka also supports SCRAM-SHA-256, PLAIN, OAUTHBEARER, and GSSAPI. For
GSSAPI, set `username` and `gssapi.realm`, `gssapi.keytab`, and optionally
`gssapi.service_name` and `gssapi.krb5_conf`. History is required for `grep`
and for `tail` output older than the in-memory ring.

### Multiple instances

Every instance gets the same inventory, collect set, and `shard.members`.
Only `shard.self` differs. Weighted rendezvous hashing assigns owners. A
client asking the wrong instance is redirected to the owner.

```yaml
# cf1.example uses self: cf1.example:2222
# cf2.example uses self: cf2.example:2222
shard:
  self: cf1.example:2222
  members:
    - cf1.example:2222
    - cf2.example:2222
    # Start a third member drained, before assigning it weight:
    - {name: cf3.example:2222, weight: 0, nodes: 'node[0001-0512]'}
```

Change membership deliberately and restart the affected instances. Keep a
Kafka history available from all frontends when owners change. Dynamic
membership and proxying are outside v1.

### Service management

```sh
sudo conforwardd collector --check
sudo conforwardd frontend --check
sudo systemctl enable --now conforward-collector.service conforward-frontend.service

# Re-read config and inventory. Invalid replacements do not take effect.
sudo systemctl reload conforwardd     # also reloads the frontend
```

Reload applies node settings, file path changes, the console policy and
admin lists, the audit level, and `ro` to `rw` mode changes. Changes to
sharding, feed settings, Kafka, history, metrics, and other console fields
require a restart. Enabling the frontend from `mode: off` also requires a
restart.

The package does not enable the services or set a CPU quota. Set collector
CPU policy for the site. A three-thread runtime avoids scheduler overhead at
25k low-rate consoles, but faster input or more sinks need more capacity:

```ini
# /etc/systemd/system/conforward-collector.service.d/cpu.conf
[Service]
CPUQuota=300%
```

Go1.25 and later sizes runtime threads from the quota. Audit records are in
the normal service log stream. With the packaged journald format, select
them with:

```sh
journalctl -u conforwardd-frontend LOG=audit
journalctl -u conforwardd-frontend LOG=audit USER=alice
```

## Client usage

Set the frontend through `-s`, `$CONFORWARD_SERVER`, or an OpenSSH `Host`
entry. The CLI invokes `ssh -G`, so its `HostName`, `User`, `Port`,
`IdentityFile`, `CertificateFile`, `IdentityAgent`, known-hosts, and timeout
settings apply.

`~/.ssh/config` example:

```sshconfig
Host conforward
    HostName conforward.example
    Port 2222
    User alice
    IdentityFile ~/.ssh/id_ed25519
    CertificateFile ~/.ssh/id_ed25519-cert.pub
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/known_hosts
    ConnectTimeout 10
```

Use `StrictHostKeyChecking yes` after installing the frontend host key in
`known_hosts`. Then either export `CONFORWARD_SERVER=conforward` or pass `-s
conforward`.

### Interactive console

```sh
export CONFORWARD_SERVER=conforward
conforward console node0001                 # policy decides ro or rw
conforward console --ro node0001
conforward console --rw --replay 64K node0001
conforward -l bob console node0001          # override ssh_config User
```

Escapes work only directly after a newline:

| Escape | Action |
|--------|--------|
| `~.` | Detach. |
| `~?` | Show help. |
| `~m` | Toggle read-only/read-write, if authorized. |
| `~F` | Take over as writer under `rw_exclusive`. |
| `~B` | Send a serial break over SSH. |
| `~w` | List attached users. |

Wait for typed input to echo before changing mode or sending a break. Plain
OpenSSH also works:

```sh
ssh conforward node0001
ssh conforward ro node0001
ssh conforward 'tail -n 200 node[0001-0004]'
```

On a shared interactive terminal, `[conforward]` notices start on a fresh
line. Notices wait while a terminal operation is incomplete. Native redirected
output and separate output streams are unchanged. Stock SSH coordinates only
PTY streams.

### Tail and search

```sh
conforward tail 'node[0001-0004]'                  # last 10 lines per node
conforward tail -n 200 'node[0001-0512]'
conforward tail -c 65536 -f node0001               # last 64 KiB, then follow
conforward grep --since 2h 'panic|watchdog' 'node[0001-0512]'
conforward grep --since 2026-12-17 --until 2026-12-18 'error' node0001
conforward grep --since 90m --until 2026-12-18T16:00:00Z 'fail' node0001
```

On a terminal, `tail` and `grep` preserve text and SGR colors while removing
cursor movement, terminal reset, and status-query sequences. This prevents
old boot output from querying your terminal after the command exits. Output
to a pipe or file is unchanged. Add `--raw` to pass all control sequences
through. `conforward console` keeps raw terminal I/O.

Patterns use Go RE2 syntax. `--until` defaults to now, and `--since` to 24
hours before it. Durations such as `90m`, `2h`, and `7d` mean that long ago.
Multi-node text output has a `node: ` prefix. Add `--json` for JSON lines.

### Inventory, status, and admin commands

```sh
conforward nodes 'node[0001-0512]'
conforward --json nodes 'node[0001-0512]'
conforward status
conforward who 'node[0001-0010]'
conforward reconnect 'node[0001-0512]'
conforward kick --user bob node0001
conforward rekey 'node[0001-0512]'
```

`who`, `reconnect`, `kick`, and `rekey` require `admin.users` or
`admin.groups`. `reconnect` closes and reopens collector sessions. `kick`
detaches frontend users, optionally only one named user. `rekey` forgets a
TOFU SSH host key and reconnects. Run `conforward --help` for global options
or `conforward COMMAND --help` for command options.

## Building

```sh
CGO_ENABLED=1 go build -tags netgo ./...   # RPM default: groups via glibc NSS (sssd/LDAP)
CGO_ENABLED=0 go build ./...               # pure Go, static: groups from /etc/group only
```

cgo is used only for user and group lookups. With the pure-Go build, get
groups from SSH certificates (`groups@conforward.github.io`) or local files.
See "Build and cgo" in [DESIGN.md](DESIGN.md).

### RPM packages

Install zig and goreleaser. The builds were tested with zig 0.17.1 and
goreleaser 2.20.6.

```sh
go install github.com/goreleaser/goreleaser/v2@v2.20.6
make snapshot       # build generic Linux packages for both architectures into dist/
make test-rpm       # also install-test the native architecture in podman
```

`make test-rpm` tests SLES 15 SP7 (BCI), openSUSE Leap 16.0, and RHEL 10
(UBI). It runs the native architecture only. An aarch64 build needs an
aarch64 host for the same runtime test.

Snapshot versions include the UTC build time before the short commit. Newer
snapshots therefore have higher RPM versions and upgrade normally from a
development repository. Tagged releases keep their normal release versions.

The build produces one `conforward` RPM and one `conforward-mockbmc` RPM
per architecture for generic Linux. The same package works on SLES 15 SP7,
openSUSE 16, and RHEL 10. Both package architectures use cgo and glibc NSS.
Zig targets glibc 2.34,
which is older than the glibc in all three targets. goreleaser builds local
artifacts only; it does not publish a release. The RPMs are unsigned.

Install the main package, then replace the disabled example inventory and
set `collect` in `/etc/conforward/conforward.yaml`:

```sh
sudo zypper install ./dist/conforward-VERSION-1.x86_64.rpm  # or dnf
sudo conforwardd collector --check
sudo systemctl enable --now conforward-collector.service conforward-frontend.service
```

The default config passes `--check` with zero consoles. Configuration
changes survive package upgrades through `%config(noreplace)`. Logs, state,
users, and changed configuration remain after package removal.

## Tests

GitHub Actions runs both build modes, vet and formatting checks, Kafka and
interoperability tests, short fuzz runs, and the RPM build/install tests.
Fuzz every target locally with `.github/scripts/fuzz.sh 5s`.

```sh
go test -race -cover ./...
CONFORWARD_SCALE_NODES=20000 go test -run TestScaleSSH -v ./pkg/mock/fleet/
CONFORWARD_SCALE_NODES=25000 go test -timeout 300s -run TestScaleDaemon -v ./internal/daemon
```

The scale daemon test also accepts `CONFORWARD_SCALE_PROTOCOL=websocket`,
`CONFORWARD_SCALE_FILE=1`, `CONFORWARD_SCALE_SECONDS`, and
`CONFORWARD_SCALE_GMP`.

The Kafka integration tests start `apache/kafka` (KRaft) in podman:

```sh
go test -tags kafka ./pkg/sink/kafka ./pkg/history
CONFORWARD_HISTORY_COST=10000 go test -tags kafka -run TestCost -v ./pkg/history
```

The interop tests against `ipmitool`, `ipmiconsole`, and `websocat` run when
those tools are installed (or `WEBSOCAT=/path/to/websocat`).

## License

BSD-3-Clause
