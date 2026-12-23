# conforward design

Status: the design is agreed. Implementation is in progress.

- Implemented: the mock BMCs (`pkg/mock/...`, `cmd/mockbmc`),
  `pkg/config` (on `github.com/bensallen/node_inventory`), `pkg/collector`
  with the `sshcon`, `ipmisol` and `wscon` collectors, `pkg/ring`,
  `pkg/sink/file`, `pkg/sink/kafka`, `pkg/authz`, `pkg/shard`,
  `pkg/sshauth`, `pkg/frontend`, `pkg/feed`, `pkg/wire`, `pkg/client`,
  `cmd/conforwardd` with `internal/daemon` (collector and frontend
  processes), the `conforward` CLI, and the RPM build and packaging files
  in `packaging/` and `.goreleaser.yaml`.
- Not implemented: metrics.

Decisions and open questions are at the end.

## Goals

- Collect serial console output from BMCs over IPMI SOL (lanplus), SSH, and
  the OpenBMC websocket (OpenBMC first) for 100,000+ nodes.
- Write it to local files (templated paths, rotation, compression, retention)
  and/or Kafka.
- Provide an interactive console: multiple users per node, read-only observe
  mode, read-write controlled by per-user/group policy.
- Provide a Go client library and CLIs (tail, grep, console attach)
  built on that library.
- Accept nodeset syntax (`github.com/bensallen/nodeset`) everywhere a node
  list is taken.
- Pure-Go dependencies. conforward does not run `ipmitool` or `ssh`. The
  only cgo use is optional group lookup through glibc NSS (see Build and
  cgo).

Non-goals for v1: power control, SEL/sensor collection, a web UI.

## Components

```
                 +------------- conforwardd (collector) -------------+
 BMC (SSH)  <--> | collector (per console)  --> ring buffer --+--> file sink
 BMC (IPMI) <--> |   ssh | ipmisol | wscon | (later: tcp)    +--> kafka sink
 BMC (wss)  <--> |                                            |
                 |                              feed server <-+
                 +-----------------------------------|---------------+
                                  /run/conforward/feed.sock
                 +---------- conforwardd frontend ---|---------------+
                 |  feed client --> mirror rings (on demand)         |
                 |  ssh frontend (x/crypto/ssh server), authz        |
                 |  history reader (grep, tail) <------------------------ Kafka (read-only)
                 +---------------------------------------------------+
                        ^                         ^
             conforward console (RO/RW)      ssh -p 2222 svc node01
             conforward tail | grep
```

| Package                   | Purpose |
|---------------------------|---------|
| `pkg/config`              | YAML schema, defaults, validation; resolves nodes from the inventory |
| `pkg/collector`           | `Collector` interface plus supervisor (reconnect, backoff, state) |
| `pkg/collector/sshcon`    | SSH console client (OpenBMC, generic) |
| `pkg/collector/ipmisol`   | IPMI SOL client on go-ipmi |
| `pkg/collector/wscon`     | OpenBMC websocket console client (mTLS or Basic auth) |
| `pkg/ring`                | Per-console byte ring with timestamps, events, and absolute offsets |
| `pkg/sink/file`           | Templated paths, rotation, compression, retention |
| `pkg/sink/kafka`          | franz-go producer |
| `pkg/history`             | Kafka reader for grep and tail past the ring |
| `pkg/frontend`            | Embedded SSH server, authz, session multiplexing |
| `pkg/feed`                | Collector-to-frontend protocol: server over the rings, client with mirror rings |
| `pkg/sshauth`             | SSH public key and certificate auth, authorized_keys options, host key |
| `pkg/wire`                | Frontend commands, channel names, payloads, and replies shared with `pkg/client` |
| `pkg/authz`               | Policy evaluation (user/group × nodeset → none/ro/rw) |
| `pkg/client`              | Go client library (SSH transport) |
| `pkg/sshconfig`           | OpenSSH client settings from `ssh -G`: keys from the agent and files, `known_hosts` host key check |
| `pkg/shard`               | Node-to-instance assignment (weighted rendezvous hashing) |
| `cmd/conforwardd`, `internal/daemon` | Collector and frontend processes: flags and signals; wiring of collectors, rings, sinks, feed and frontend; reload |
| `cmd/conforward`          | User CLI: `console`, `tail`, `grep`, `status`, `nodes`, and admin commands |
| `pkg/mock/...`, `cmd/mockbmc` | Mock BMCs |

## Collector

Implemented in `pkg/collector`. Each protocol package provides a `Dialer`.
The supervisor owns the reconnect loop.

```go
type Dialer interface {
    Dial(ctx context.Context) (Conn, error) // returns once logged in
}

type Conn interface {
    Run(ctx context.Context, w io.Writer) error // console output until the session ends
    io.Writer                                    // input to the host
    Break(ctx context.Context) error             // ErrUnsupported if none
    io.Closer
}
```

`Dial` and `Run` wrap `ErrAuth`, `ErrHostKey` or `ErrBusy` to classify
failures. Each console has one supervisor. The supervisor reconnects with
jittered exponential backoff: 1s to 5m by default, with each wait drawn
from [d/2, d]. The backoff resets after a session stays up for 30s.

- States: `connecting`, `up`, `backoff`, `auth-failed`, `busy`,
  `host-key-changed`, `stopped`. After `ErrAuth` or `ErrHostKey` the
  supervisor waits the full maximum backoff, so a bad password does not
  lock out the BMC account. After `ErrHostKeyChanged` it does not retry
  until `Reconnect()`.
- Connect and disconnect events, with a reason, go to the `Output` as
  events, not as console bytes. `Status()` reports state, last error,
  connect count, bytes in and last data time.
- `Reconnect()` drops the session and skips the backoff (admin
  `reconnect`).
- A shared `Limiter` enforces `bmc_limits` per BMC endpoint: maximum
  concurrent sessions, and a minimum interval between login starts. The
  limiter reads the limits on each acquire, so a reload applies to later
  logins.
- The dialer reads credentials through functions on each dial. A rotated
  password file takes effect at the next connect.

### SSH

- `golang.org/x/crypto/ssh` client, with password, public key, and SSH agent
  auth. Host keys are checked per `ssh.host_key_check`, which can be set
  per group or override:
  - `strict` (default): only keys in `known_hosts`.
  - `tofu`: `known_hosts` is checked first. A host in neither
    `known_hosts` nor `tofu_file` (default
    `/var/lib/conforward/known_hosts.tofu`) has its key learned and
    appended to `tofu_file`. conforward never writes `known_hosts`, which
    stays operator-managed. The TOFU file is the one piece of runtime
    state outside the config files.
  - `off`: any key. Use only in labs.
  If a key differs from the key on record in either file, the collector
  does not connect and does not retry. Status shows `host-key-changed`
  with `host key changed: SHA256:old → SHA256:new`. The daemon logs and
  counts the event. `conforward rekey NODESET` removes the hosts from the
  TOFU file and reconnects. For a `known_hosts` entry, fix the file and
  run `reconnect`. A reload rereads both files.
- OpenBMC exposes the host console on port 2200 through
  `obmc-console-server` and dropbear. The first data after connect is the
  host console stream. The console does not need a PTY. The collector
  requests one so the BMC side does not line-buffer. Break is an RFC 4335
  `break` request. Generic SSH devices (terminal servers, iDRAC
  `console com2`, iLO `vsp`) get an optional `command:` and expect-style
  login steps.
- The collector sends `keepalive@openssh.com` every 30s and drops the
  connection after 3 unanswered keepalives.
- Errors: "unable to authenticate" is `ErrAuth`, a failed host key check is
  `ErrHostKey`, and a session channel refused for resource shortage or a
  connection closed during login is `ErrBusy`.
- obmc-console does not replay output to new clients. This applies to
  SSH, the websocket and IPMI SOL. Output written while the collector is
  disconnected is lost. For this reason reconnects must be fast, and
  sinks record each gap as disconnect and connect events.

### IPMI SOL

- `github.com/bougou/go-ipmi` (v0.9.3 plus the receive-loop stop fix, pinned by commit until the next tag), pure Go, lanplus with cipher suite
  selection. Supported suites: 0–3 and 15–17 (auth None/SHA1/SHA256,
  integrity None/SHA1-96/SHA256-128, crypt None/AES-128). The default is
  17, with 3 as the fallback. `cipher_suite: auto` negotiates.
- The collector uses `ActivatePayload` and `SOLStream(ctx, in, out)`. It
  does not use `SOLActivate`, because `SOLActivate` takes over the
  terminal and signals.
- Busy handling: `steal: true|false` per node or group. With
  `steal: true`, the collector sends `DeactivatePayload` and retries once.
  This matches FreeIPMI's default. Use `steal: false` (ipmitool's
  behavior) where admins take the console by hand.
- Cost per client in go-ipmi: one UDP socket, one receive goroutine and
  one keepalive goroutine (10s interval). At 100k nodes this is 200k
  goroutines and 100k file descriptors. When the 256-entry SOL channel
  overflows, go-ipmi drops data. The collector counts these drops for a
  metric.
- **IPMI break**: `Client.SOLBreak(ctx)` sends an empty Generate BREAK
  packet through the active stream's sequence and acknowledgement path.
  `Break()` delegates to it. A response acknowledges the SOL packet, not how
  the host handled the break. This API is included in upstream go-ipmi, so
  no fork replacement is needed.
- Errors: go-ipmi flattens per-suite connect errors with `%v`, so the
  collector matches the error text. RAKP mismatch, unauthorized name and
  role errors are `ErrAuth`. These are `ErrBusy`: "No resources to create
  session", and an activation refused because the payload is already
  active or at its limit. Close deactivates the payload, then closes the
  session.
- **Fallback if go-ipmi limits scale** (not v1): a SOL-only lanplus client
  that shares a small pool of UDP sockets, demultiplexes by session ID,
  and uses one timer wheel for keepalives and retransmits. Build it only
  if profiling at 25k+ consoles per instance shows go-ipmi is the limit.

### OpenBMC websocket

- bmcweb serves the console at `wss://BMC/console0` (console ID `default`)
  or `/console/<id>`. It uses the same obmc-console backend as SSH port
  2200, so the output is identical. It runs over HTTPS (443), so firewalls
  need no extra port. Verified on OpenBMC hardware with websocat.
- Library: `github.com/coder/websocket` on top of `crypto/tls`.
- Auth, in order of preference:
  - **mTLS**: a client certificate signed by a CA in the BMC truststore
    (`/redfish/v1/Managers/bmc/Truststore/Certificates`). The bmcweb
    feature `mutual-tls-auth` is enabled by default. At runtime,
    `AccountService` → `Oem.OpenBMC.AuthMethods.TLS` turns it on.
    `MultiFactorAuth.ClientCertificate.Enabled` shows the state and is
    read-only.
  - The username comes from the cert according to
    `CertificateMappingAttribute`: `CommonName` (the default) or
    `UserPrincipalName`. bmcweb does not support `Whole`. The user must
    exist on the BMC, local or LDAP, in the `hostconsole` group
    (privilege `OpenBMCHostConsole`). The cert needs EKU `clientAuth`.
  - bmcweb authenticates the TLS session before the websocket upgrade and
    checks the route privilege. The console routes accept any auth
    method, so mTLS protects `/console0` and Redfish the same way.
  - When the image includes the web UI, bmcweb requests a client cert
    only in strict mode (`RespondToUnauthenticatedClients: false`).
    Otherwise mTLS never starts. Only an mTLS session can set strict
    mode, so on such images enable it with an mTLS request (curl with the
    client cert) after the CA is installed.
  - Source: bmcweb master `http/mutual_tls.cpp`,
    `src/ssl_key_handler.cpp`, `features/serial/obmc_console.hpp`. Not
    verified on hardware.
  - **Basic auth** (verified). bmcweb's `basic-auth` feature is on by
    default.
  - `X-Auth-Token` from `POST /redfish/v1/SessionService/Sessions` is not
    planned. It adds a login round trip and session cleanup, and gives
    nothing over Basic auth. Cookie auth is excluded, because it requires
    the CSRF token in `Sec-WebSocket-Protocol`.
- The collector checks the server cert against a configured CA bundle.
  `tls.insecure_skip_verify` is allowed per group, because BMCs often ship
  self-signed certs. The daemon logs each use at startup. For self-signed
  fleets, pin by SPKI hash (`tls.pin_sha256`) instead.
- Output arrives as binary frames. The collector sends input as binary.
  bmcweb sends pings. The collector also pings every 30s and drops the
  connection when a ping is not answered within that interval.
- When bmcweb is full, it accepts the upgrade and then closes with "Max
  sessions are already connected". `Dial` waits 250ms (`Settle`) after the
  upgrade, so this case returns `ErrBusy` from `Dial`, not a session that
  drops immediately. A 401/403 is `ErrAuth`. A failed chain, name or pin
  check is `ErrHostKey`.
- No break: the bmcweb websocket has no break signal. `Break()` returns
  `ErrUnsupported`. Groups that need break must use SSH.
- Limit: bmcweb allows 32 websocket console sessions per BMC, across all
  consoles. Interactive users attach through conforward, so conforward
  holds one session per console.
- Cost: on the BMC, bmcweb already runs, and dropbear forks a process per
  SSH connection. This hardware effect is not measured. For collector
  measurements, see Profiling and benchmarks. Each console has one TLS
  connection and one reader goroutine, with no SSH channel windows. A
  one-entry TLS session cache per console supports TLS 1.3 resumption on
  reconnect.

### Bridged IPMI SOL (deferred)

Some multi-node chassis expose the console of every node through one BMC
address. IPMB bridging selects the node (`ipmitool -t <addr> [-b <chan>]
[-T <addr> -B <chan>] sol activate`). Example: HPE Apollo 80 (A64FX). HPE
Moonshot uses the double-bridged form.

- Only the setup commands are bridged. Send Message (single or double)
  wraps `Activate Payload` and SOL config reads, and the reply has two
  parts. SOL data packets then use the ordinary RMCP+ session.
- One RMCP+ session carries one active SOL payload, so N nodes means N
  sessions to the same BMC address, each with its own target.
- Gaps: the go-ipmi client does not wrap requests in Send Message and
  does not match the embedded reply. `WithResponderAddr` changes only
  rsAddr. The go-ipmi reference BMC rejects Send Message and allows one SOL
  instance. Fix: add bridging to go-ipmi upstream (estimate 150–250
  lines), with a local wrapper until then. The mock gets a "chassis" mode:
  one address, consoles keyed by target address, a per-BMC session limit,
  verified with `ipmitool -t/-b`. FreeIPMI cannot bridge.
- Not in v1. The v1 design keeps these properties so bridging needs no
  redesign:
  - Console endpoints are `{bmc, port, target?}`, where `target` is a
    reserved config key (`addr`, `channel`, `transit_addr`,
    `transit_channel`).
  - The supervisor groups consoles by BMC endpoint. Per-BMC
    `max_sessions`, login pacing, and shared backoff apply to every
    protocol. When the BMC is down, all its consoles show one cause.
  - Steal and deactivate are scoped to the console's own session and
    target, never "whatever SOL is active on this BMC".
  - Sharding uses the BMC endpoint as the key (see Scale-out), so consoles
    that share a BMC are always collected by the same instance.

### Additional protocols (proposed, not implemented)

| Protocol | Notes | Recommendation |
|----------|-------|----------------|
| DMTF Redfish `SerialConsole` (non-OpenBMC) | Vendor websocket consoles (iLO, iDRAC, XCC) differ in URL and auth | Add per vendor on top of the websocket collector when needed. |
| Raw TCP / telnet | Terminal servers (Opengear, Lantronix, Avocent), ser2net | **Next.** Telnet needs only basic option negotiation. No maintained Go library exists, so conforward implements it (estimate 200 lines). |
| RFC 2217 | Telnet COM port control | Only if needed for baud/break control. |
| Local serial (`/dev/ttyS*`, USB) | `go.bug.st/serial` (pure Go on Linux) | Optional, for lab and edge use. |
| IPMI v1.5 `lan` SOL | Not standardized (vendor-specific) | **No.** |
| HPE iLO VSP / Dell iDRAC `console com2` | Over SSH with a command | Covered by the SSH collector's `command:`. |
| conserver / conman upstream | Read from an existing aggregator | Migration aid. Low priority. |

## Data path and per-instance performance

- **One goroutine per console**, two with input. With Go's netpoller this
  is the simplest design that scales. An event loop uses less memory but
  adds complexity. Keep goroutines unless profiling shows memory is the
  limit.
- **Measured** (mock fleet, one process with the mock servers and the
  x/crypto/ssh clients): 20,000 SSH sessions attached in 2.3s, with 380k
  goroutines and a 1.9 GiB heap. That is 96 KiB per server and client
  pair. Estimate for a client-only daemon: half of that, so 100k consoles
  need 5 GiB. This fits on one host. conforward shards anyway (see
  Scale-out), to limit the effect of one failure and to keep CPU
  headroom.
- **One ring buffer per console** (`pkg/ring`, sized by
  `console.scrollback`, default 64 KiB). The collector writes output and
  events into the ring. Each sink and live viewer holds a cursor and reads
  at its own pace by absolute byte offset. A cursor that falls behind skips
  to the oldest retained byte, and the ring reports how many bytes it
  lost. The writer never blocks. A new viewer's cursor can start N bytes
  back for scrollback.
- **Entries**: the ring keeps `{offset, time, length}` entries next to the
  bytes. Writes less than 1ms apart merge into one entry, so the timestamp
  is the arrival time of the first byte. Events (connect, disconnect) are
  entries with no bytes, in order with the data. The entry count is
  capped at scrollback/16, minimum 64. If a console writes many small
  chunks, the ring drops the oldest output before the byte buffer is full.
  The sinks split lines for file timestamps and batch records for Kafka.
  The ring does neither.
- **Memory**: the ring allocates its buffer at 4 KiB on first output and
  doubles it up to the scrollback size. Measured: an idle ring with one
  cursor uses 225 B. A ring that has seen one line of output uses 4.4 KiB.
  Worst case at 100k consoles, all with a full 64 KiB: 6.4 GiB. Idle rings
  do not shrink. Add shrinking if profiling shows the need.
- **Speed** (measured, 16 B to 256 B writes): a write takes 23 ns with no
  allocations. A write plus a read takes 52 ns. One writer with 8 blocking
  readers sustains 2.4 GB/s. Reads copy into a buffer that the cursor
  owns, so steady-state reads do not allocate.
- Most consoles are idle. An idle console costs one blocked read goroutine
  and a small ring.

## Process split

conforwardd runs as two processes, each with its own systemd unit. User
work (attach, tail, grep, SSH logins) must not slow collection or the
sinks.

- `conforwardd` (the collector) runs the collectors, the rings, the
  sinks, and the feed server. It holds the BMC and Kafka producer
  credentials.
- `conforwardd frontend` runs the SSH server, authentication, policy,
  the user commands, and history reads from Kafka (see History). It runs
  as its own user. It holds no BMC or Kafka producer credentials. With
  `history.enabled`, it holds a read-only Kafka principal.
- The two processes share one `conforward.yaml`. Both load the config and
  the inventory. The frontend uses the inventory for `@group` expansion
  and shard owners, and resolves no secret references. A secret that is
  inline in the inventory (`allow_plaintext_secrets`) is visible to the
  frontend user. Use file, credential, or env references.
- They connect over the feed: a Unix socket at `feed.socket` (default
  `/run/conforward/feed.sock`), mode 0660, group `feed.group` or the
  directory's setgid group. Later, mTLS over TCP lets frontends run on
  other hosts (`pkg/feed` already accepts any `net.Conn`).
- With `console.mode: off`, the collector opens no feed socket and the
  frontend does not start.
- The frontend mirrors a console only while a user reads it. A mirror
  ring is subscribed on first use and dropped after 30s without users.
  Data frames are hand-written binary; control calls (status, rekey,
  reconnect) are JSON.
- The frontend starts without the collector and connects when the socket
  appears. It redials after a failure and closes all mirrors, because a
  restarted collector starts its offsets again.
- cgroups enforce the barrier: `CPUWeight=1000` for the collector and
  `CPUWeight=100` for the frontend, with optional `CPUQuota=` and
  `MemoryMax=` on the frontend.
- Measured (`internal/bench`, 10k consoles, frontend at 4 cores and 4
  GiB): with 10 users tailing all consoles, the frontend was CPU-bound,
  and the collector write p99 stayed at 5.6 µs.

## Scale-out

Assignment uses weighted rendezvous hashing (Schindelhauer and Schomaker's
logarithmic method) over a member list. Every member scores each node's BMC
endpoint, and the best score owns the node. The key is the BMC endpoint, so
consoles that share a BMC stay in one process with its session limits and
backoff.

- Adding, removing, or reweighting a member moves only nodes to or from that
  member. Member order doesn't matter. A failed member's nodes spread evenly
  over the rest.
- `weight` (default 1) sets a member's share. Lower it in steps to drain
  a member gradually. 0 drains it fully.
- `nodes` limits a member to a nodeset, for example the rows whose
  management network it can reach. Each node goes to the best-scoring
  member that may collect it, so moves stay minimal.
- The hash is fixed. Golden tests pin it. The key and each member name are
  hashed with FNV-1a 64, then finished with splitmix64. The score is
  `mix(key ^ member)`. With equal weights, scores compare as integers, so
  all architectures agree exactly. Otherwise the score is
  `-ln(u) / weight` with `u` in (0, 1).
- The layout fingerprint is a hash of members, weights and nodes. It
  appears in logs, metrics and Kafka connect events, so instances with
  different layouts are visible.
- Cost: 33 ns per lookup with 10 equal members, 95 ns weighted, no
  allocations. Each instance resolves only the nodes it owns. Loading 114k
  nodes as 1 of 10 members takes 0.11s and keeps 27 MB. Unsharded, it
  takes 0.14s and keeps 46 MB.

v1 is static. Every instance gets the same `shard` section, and a change
needs a restart. Dynamic membership (v2) feeds the same function a live
member list, from heartbeats on a compacted Kafka topic. Tinybird uses
the same method with Redis. A static change and a live failure then
behave the same. Live membership is eventually consistent, so two
instances can claim a node for a short time. Handover therefore needs a
grace period and "busy → do not steal", and `steal: true` must not be the
default in that mode. The ranked score list gives each node a defined
next owner, for failover or a warm standby.

Rejected alternatives:

- `hash % count`: a count change moves nearly every node.
- Jump hash: removing a middle member moves 60% of nodes.
- Hash rings: need 1000 points per member to balance.
- Maglev: moves some unrelated nodes.
- CARP weights: reweighting moves unrelated nodes.

Frontend routing (v1): redirect, no proxying. Every instance has the same
shard map in config (`shard.members`), so any instance can tell a client
which instance owns a node. Instances never authenticate to each other.

- Plain `ssh`: the session prints `node01 is served by cf2.example:2222` on
  stderr and exits with status 3.
- Library: the server rejects the channel open with a structured reason
  (`redirect {"node":"node01","owner":"cf2.example:2222"}`). `pkg/client`
  dials the owner with the same credentials and retries once. The user
  therefore needs access to every instance: the same SSH CA or keys, and
  the same policy.
- Multi-node `tail` and `nodes`/`status` fan out from the client to each
  owning instance, and the results are merged client-side.

```yaml
shard:
  self: cf2.example:2222     # optional; default: the member matching the host name
  members:
    - cf1.example:2222
    - {name: cf2.example:2222, weight: 0.5}
    - {name: cf3.example:2222, nodes: '@row1,@row2'}
```

Without `self`, the host name must match exactly one member, either fully
or by its first label when the host name has no domain.

Proxying (one hop through the instance the user connected to) is not in
v1. It needs authentication between instances: a service SSH key or
cert, with the user identity forwarded and trusted.

## Sinks

### File

```yaml
sinks:
  file:
    enabled: true
    root: /var/log/conforward
    path: "{{ name }}/{{ year }}/{{ month }}/{{ name }}-{{ date }}.log"   # default
    timestamps: rfc3339 | none   # default rfc3339 prefix per line
    timestamp_tz: utc            # utc | local; also the zone for date fields
    rotate:
      max_size: 64MiB
      interval: 0          # clock-aligned, e.g. 1h; files always roll at midnight
    compress: zstd | gzip | none   # default zstd, written compressed
    flush_max_delay: 30s # compressed only; 0 writes every second
    retention:             # per host
      max_files: 30
      max_age: 90d
      max_total_size: 2GiB
```

- **Path**: a Jinja template rendered with the node's inventory values
  and date fields `year`, `month`, `day`, `hour`, `date` (YYYY-MM-DD). The
  sink appends the compression extension (`.zst`, `.gz`). The default
  puts each host in its own directory and the host name in the file name,
  so a copied file keeps its context. For large fleets, split the top
  level with `{{ name[:7] }}/{{ name }}/...`. Slicing does not fail on
  shorter names. The sink takes a per-console path function and does not
  depend on the inventory.
- **Timestamps**: with `rfc3339`, each line starts with the time its first
  byte arrived, e.g. `2026-12-10T12:00:00.123Z `. A line that spans several
  reads is prefixed once. `none` writes the console bytes unchanged.
- **Events** (connect, disconnect, lost bytes) are written as their own
  line, after a newline if the console was mid-line:
  `2026-12-10T12:00:00.123Z [conforward disconnected: EOF]`, or with
  `timestamps: none`, `[conforward 2026-12-10T12:00:00.123Z disconnected: EOF]`.
- **Write path**: the sink has no goroutine or buffer per console. The
  ring is the buffer. Every second a worker pool drains each console that
  is due, formats the output, and appends it as one compressed frame (a
  zstd frame or gzip member). With compression, a console is due when it
  has 4 KiB pending or its oldest pending byte is `flush_max_delay` old.
  Quiet consoles therefore write fuller frames. Busy consoles write every
  second. Live viewers and Kafka read the ring and see no delay.
- **Failure modes**: a crash loses up to `flush_max_delay` of a quiet
  console's file output. It never corrupts earlier frames. Shutdown writes
  all pending output. A file is a series of frames that `zstdcat`,
  `zstdless` and `zcat` read as one stream. An LRU of open files
  (`open_files`, default 4096) limits file descriptors.
- **Rotation**: a new file starts when the rendered path changes (a date
  field rolled over), at clock-aligned `interval` boundaries in
  `timestamp_tz`, or when the file passes `max_size` (checked after each
  flush). A rotation that keeps the same path adds an index:
  `node01-2026-12-11.1.log.zst`. On startup the sink appends to the newest
  existing file for the current period, so no state is kept outside the
  log directory.
- **Retention**: per console, over the files under its host directory.
  The host directory is the part of the path above the first date field.
  Two background workers run retention after each rotation and once a
  day. They keep the newest files first and remove empty directories. The
  active file is never deleted. A path with no per-host directory (for
  example `{{ name }}.log`) skips retention and logs a warning, because
  listing one directory of 100k hosts per rotation costs too much.
- **Write errors**: the sink counts them, logs once per failing streak and
  drops the output of that flush. Writing resumes on the next success.
- **Measured** (10k consoles, one 56-byte line each per flush): 2.1 µs per
  line with zstd, so 21 ms per flush. The compression ratio depends on
  lines per frame: 1 line gives 0.87 (worse than raw, from frame
  overhead), 10 lines 5.3, 60 lines 17.6, 1000 lines 24. For 1k consoles
  that write one line a second, `flush_max_delay: 30s` raises the ratio
  from 0.86 to 11.8 and cuts flush CPU by 60%.
- Rotation and retention are conforward code, not lumberjack. lumberjack
  supports neither templated directories nor zstd, and it assumes one
  logger per file.
- zstd: `github.com/klauspost/compress/zstd` (pure Go).

### Kafka

- `github.com/twmb/franz-go` (pure Go). Supports SASL PLAIN, SCRAM-256/512,
  OAUTHBEARER, and GSSAPI (via `jcmturner/gokrb5`), plus TLS and mTLS.
- One topic, default `conforward.console`. The record key is the host
  name, so each host stays on one partition, in order. The value is the
  console bytes as received. The sink adds no timestamps or markers to the
  value. Headers: `ts`, `offset`, `epoch`, `instance`, `proto`. Connect and
  disconnect events are separate records with an empty value, an `event`
  header and a `reason` header. Consumers can use or ignore them.
- Retention and compaction are topic settings. Operators set them.
- Batching: every `linger` (50ms) the sink reads each console's ring
  cursor and produces one record per ring entry, with `zstd` compression
  and the idempotent producer. The ring is the buffer. When
  `max_buffered_bytes` are waiting for acknowledgement, for example during
  a Kafka outage, the sink stops reading cursors and the rings drop their
  oldest output. When the sink catches up, it produces a `lost` event with
  the byte count. A Kafka outage never stalls collection or the file sink.
- `ts` is RFC 3339 with nanoseconds, in UTC. The record timestamp is the
  same time, which Kafka truncates to milliseconds. `offset` is the ring
  offset of the first byte, so consumers can detect gaps. `epoch` is the
  ring's creation time in nanoseconds. Offsets compare only within one
  epoch: a collector restart or a console moved to another instance
  starts a new epoch.
- Measured (10k consoles with one line each, discarding broker): a
  collection pass costs 0.64 µs per record. One core keeps up with 100k
  consoles at 15 records/s each.

```yaml
sinks:
  kafka:
    enabled: true
    brokers: [kafka1:9093, kafka2:9093]
    topic: conforward.console
    client_id: conforward-${HOSTNAME}
    tls:
      ca_file: /etc/pki/tls/certs/ca.pem
      cert_file: ...
      key_file: ...
      insecure_skip_verify: false
    sasl:
      mechanism: SCRAM-SHA-512   # PLAIN | SCRAM-SHA-256 | SCRAM-SHA-512 | OAUTHBEARER | GSSAPI
      username: conforward
      password: { credential: conforward-kafka-password }   # see Credentials
    compression: zstd
    linger: 50ms
    max_buffered_bytes: 1GiB
```

Testing: unit tests run against franz-go's in-process `kfake` broker,
including SASL and TLS. Integration tests (build tag `kafka`) run against
the `apache/kafka` image (KRaft) in podman, and use its CLI tools to
cross-check what the sink wrote. `internal/kafkatest` starts the broker.

### History

The frontend reads past output from the Kafka topic for `grep`, and for
`tail` output older than the ring. History comes from Kafka only. File
sinks are an archive and are not read. Users get no Kafka credentials:
the frontend holds a read-only principal.

- `pkg/history.Reader` uses no consumer group and commits nothing. It
  finds a node's partition with the producer's murmur2 partitioner, so a
  topic must keep its partition count. It maps times to offsets with
  ListOffsets, widened by one minute for out-of-order record times, and
  sends Fetch requests to each partition leader. It reads partitions one
  at a time. The next fetch waits for the user's channel, so a slow
  reader slows only its own query.
- `grep` scans `[since, until)` for the requested nodes. It joins each
  node's records into lines, across records, and matches each line with
  the RE2 pattern. A line longer than 64 KiB is matched in pieces. A gap
  in offsets or a new epoch ends a partial line.
- `tail` reads history only when the ring holds less than asked. It
  reads backward from the oldest ring offset in windows that double, up
  to 1 MiB per partition fetch, until it has enough lines or bytes. When
  history is busy, fails, or reaches its budget, tail prints a notice and
  the ring's output.
- Budgets: each query counts every record it reads, including records of
  other nodes on the same partitions. `max_scan_bytes` (256 MiB) caps a
  grep and `max_tail_bytes` (32 MiB) caps a tail. `max_reads` (4) and
  `max_reads_per_user` (2) cap queries at once. A query over the budget
  ends with an error (grep) or a notice (tail). Each query logs its
  user, node count, bytes, records, and duration.
- Retries: a leader change or a retriable error rereads the layout, up to
  3 times. Retention that deleted the start of a range moves the query to
  the start offset.

```yaml
history:
  enabled: true
  kafka:                  # brokers and topic default to sinks.kafka's
    client_id: conforward-frontend-${HOSTNAME}
    tls: { ca_file: /etc/pki/tls/certs/ca.pem }
    sasl:                 # TLS and SASL never default
      mechanism: SCRAM-SHA-512
      username: conforward-ro
      password: { credential: conforward-kafka-ro-password }
  max_scan_bytes: 256MiB
  max_tail_bytes: 32MiB
  max_reads: 4
  max_reads_per_user: 2
```

Measured (`CONFORWARD_HISTORY_COST=10000 go test -tags kafka -run TestCost
./pkg/history`; apache/kafka in podman, 64 partitions, 10,000 consoles ×
200 lines, 2M records, 144 MiB):

| query | read | wall | frontend CPU | Kafka CPU |
|---|---|---|---|---|
| tail -n 10, 1 node | 0.5 MiB | 10 ms | 6 ms | 30 ms |
| tail -n 100, 1 node | 5 MiB | 89 ms | 170 ms | 101 ms |
| tail -n 10, quiet or never-seen node | 5 MiB | 78 ms | 148 ms | 20–60 ms |
| tail -n 10, 100 nodes | 27 MiB | 0.5 s | 0.7 s | 0.5 s |
| grep, all time, 1 node | 5 MiB | 235 ms | 33 ms | 511 ms |
| grep, 100+ nodes (256 MiB limit) | 256 MiB | 2 s | 2.7 s | 0.4 s |

Kafka's CPU stays under 1 s per query. Most of the cost is the
frontend decoding records of other nodes on the same partitions. A
quiet node's tail reads back to the start of the partition or to the
budget. A key filter in franz-go's batch decoder (proposed upstream as
`ProcessFetchPartitionOpts.KeepKey`) cuts the frontend's CPU and
allocations 2–3× for queries over few nodes.

## Configuration (BMC side)

Per-node BMC settings live in a shared, phoenix-compatible inventory read
through `github.com/bensallen/node_inventory` (see its DESIGN.md).
`conforward.yaml` holds the service settings: listeners, shard, sinks,
Kafka, policy, admin, `defaults` and `bmc_limits`. A minimal `nodes.yaml`
is required. There is no stand-alone mode.

```yaml
# conforward.yaml
inventory: /etc/phoenix          # relative paths are relative to this file
collect: '@compute,@login'       # nodeset; @groups come from groups.yaml

defaults:
  reconnect: { min: 1s, max: 5m }
  ssh:
    known_hosts: /var/lib/conforward/known_hosts
    host_key_check: strict       # strict | tofu | off; tofu learns into tofu_file

# Per BMC endpoint, applied across all consoles that share it.
bmc_limits:
  default: { max_sessions: 0, login_interval: 0s }   # 0 = unlimited / no pacing
  "x1000c0s[0-1]b0": { max_sessions: 4, login_interval: 500ms }
```

conforward reads two parts of each collected node, both strictly:

- The shared BMC keys `bmc`, `bmctype`, `bmcuser`, `bmcpassword`.
  `bmcpassword` is a secret ref, or a plain string with
  `allow_plaintext_secrets: true`. phoenix can read a plain string.
- Its own `conforward:` section: `enabled`, `protocol`, `reconnect`,
  `ssh`, `ipmi`, `websocket`. Protocol `user` and `password` default to
  `bmcuser` and `bmcpassword`. The section is not named `console:`,
  because phoenix uses top-level `console:` for the kernel console
  string.

### Node to BMC mapping

`bmc` and every other inventory value can be a Jinja template over the
node's values, including `name`, `nodeindex`, and `nodenums`.

| Case | Value |
|------|-------|
| Add a suffix | `bmc: '{{ name }}-bmc'` |
| Trim the node part (`x1000c0s0b0n0` → `x1000c0s0b0`) | `bmc: '{{ name[:-2] }}'` |
| Different domain (`node01` → `node01.mgmt.example`) | `bmc: '{{ name }}.mgmt.example'` |
| Fixed address | `node0042: { bmc: 10.1.2.42 }` |

When several nodes map to one BMC (the trim case), they share the BMC
endpoint. `bmc_limits`, backoff and sharding all group by it. Each node
still needs its own console on that BMC, selected by SSH user, port,
websocket path (`/console/<id>`) or IPMI target. The one known example
selects by SSH user name: `ssh n0@x1000c0s0b0` for `x1000c0s0b0n0`, `n1@`
for `n1`. The user differs per console, so each console has its own SSH
connection and login, as on single-console BMCs. This BMC has no
websocket console. It stays on SSH if websocket becomes the OpenBMC
default.

```yaml
# nodes.yaml
'@compute':
  bmc: '{{ name }}-bmc'
  bmcuser: root
  bmcpassword: { credential: openbmc-root }
  conforward:
    protocol: ssh
node0002:
  bmc: 10.1.2.2
'node[0003-0004]':
  bmc: '{{ name }}.mgmt.example'
  conforward:
    protocol: websocket
    websocket:
      path: /console0                # or /console/<id>
      auth:
        client_cert: /etc/conforward/tls/bmc-client.crt
        client_key: { credential: bmc-client-key }
      tls:
        ca_file: /etc/conforward/tls/bmc-ca.pem
        # pin_sha256: "base64 SPKI hash"
        # insecure_skip_verify: true
'x1000c0s[0-1]b0n[0-1]':
  bmc: '{{ name[:-2] }}'
  conforward:
    ssh:
      port: 22
      user: 'n{{ nodenums[-1] }}'
      auth: { key_file: /etc/conforward/keys/bmc_ed25519 }
'@login':
  bmc: '{{ name }}-ipmi'
  bmcuser: ADMIN
  bmcpassword: { file: '/etc/conforward/creds/{{ name }}' }
  conforward:
    protocol: ipmi
    ipmi: { cipher_suite: auto, steal: false }
login02:
  conforward: { enabled: false }
```

The file sink `path` is also a Jinja template, rendered with the node's
inventory values and `year`, `month`, `day`, `hour`, `date`. The default
is `{{ name }}/{{ year }}/{{ month }}/{{ name }}-{{ date }}.log`. Use
`{{ name[:7] }}` for a prefix directory.

### Config rules (implemented in `pkg/config`)

- Layers, lowest first: built-in defaults, `defaults` in
  `conforward.yaml`, then the node's `conforward:` section. The inventory
  layering has already merged that section. Fields merge one at a time. A
  secret reference replaces the earlier one as a whole.
- `collect`, `bmc_limits` keys, and console policy `nodes` are nodesets
  and may use inventory `@groups`. A collected node missing from the
  inventory is an error. `enabled: false` skips a node.
- Built-in defaults: protocol `websocket`, reconnect 1s–5m, SSH port 2200, IPMI
  port 623 with cipher suite 17, websocket port 443 at `/console0`.
- Required: `bmc`. Per protocol:
  - SSH needs a user, one of password, key_file or agent, and
    `known_hosts` (with `host_key_check: strict`, the default) or
    `tofu_file` (with `tofu`).
  - IPMI needs a password.
  - Websocket needs a cert and key, or a user and password. Basic auth
    falls back to `bmcuser` and `bmcpassword` only when no client cert is
    set.
- Inline secret strings are rejected unless `allow_plaintext_secrets: true`.
- Unknown keys are errors, in `conforward.yaml` and under `conforward:`.
  Per-node errors are capped at 20 with a count of the rest.
- `${HOSTNAME}` expands in `instance` and `sinks.kafka.client_id`.
- Loading and resolving 114k nodes takes 0.14s (`BenchmarkParse100k`).
  Nodes resolve in parallel.

### Reload

`SIGHUP` and `systemctl reload` re-read the config. Each process validates
the new config fully first. If it is invalid, the old config stays in
effect and the process logs the error. A reload of `conforward-collector.service`
also reloads `conforward-frontend.service` (`PropagatesReloadTo=`).

- Reload re-reads the inventory with `conforward.yaml`. Missing inventory
  files, template errors, or unknown keys fail the reload like any config
  error.
- Applied live:
  - nodes and groups: added consoles start, removed consoles stop, changed
    consoles reconnect;
  - BMC mapping;
  - credentials, re-read on the next connect;
  - `bmc_limits`;
  - console policy and admin groups (frontend): existing sessions are
    checked again, and sessions that lost access are closed or demoted to
    RO;
  - `console.mode` between `ro` and `rw` (frontend);
  - `console.scrollback`, for consoles added after the reload (collector);
  - file sink paths;
  - the TOFU file, read again.
- A changed console keeps its ring. Sinks and attached sessions continue
  across the reconnect.
- A reload that changes `shard` or `vault` fails. The old config stays in
  effect. This keeps all active secret resolvers on the same Vault backend.
- Needs a restart of the collector: `instance`, `vault`, `feed`, a change to or
  from `console.mode: off`, the other file sink settings, all Kafka sink
  settings, and `metrics`.
- Needs a restart of the frontend: `instance`, `vault`, `feed`, and the other
  `console` settings. A frontend reload to `console.mode: off` fails.
- A reload that changes a restart-only setting logs a warning and ignores
  it.

## Interactive console and authorization

Transport is an embedded SSH server (`x/crypto/ssh`), so stock `ssh` works:

```
ssh -p 2222 conforward.example node01          # attach, policy decides ro/rw
ssh -p 2222 conforward.example ro node01       # force read-only
ssh -p 2222 conforward.example 'tail -n 200 node[01-04]'
ssh -p 2222 conforward.example help            # all commands
```

`tail -n N` prints the last N lines (default 10). `-c N` prints the last
N bytes. `-f` then follows. Output older than the ring comes from Kafka
history (see History). With several nodes, each line has the prefix
`node: `.

`grep [--since T] [--until T] PATTERN NODESET` prints the lines of past
output that match the RE2 pattern. `--until` defaults to now and
`--since` to 24 hours before `--until`. T is RFC 3339, `YYYY-MM-DD`, or
a duration ago (`90m`, `2h`, `7d`).

On a terminal, `tail` and `grep` filter terminal control operations other
than SGR styling. Colors and bold text work, but cursor-position queries
cannot make the terminal answer after the command exits. The filter keeps
state across records, bounds an incomplete sequence, and drops incomplete
control strings at EOF. Pipe and file output is byte-for-byte unchanged.
`--raw` disables the check. Interactive `console` keeps raw terminal I/O,
so a live host can negotiate with the user's terminal.

On a shared interactive terminal, `[conforward]` notices start on a fresh line.
The native client coordinates only when stdout and stderr identify the same
terminal. Stock SSH coordinates only PTY streams and cannot detect client-side
redirection of those streams. Other streams and JSON events are unchanged.
SGR styling preserves line state; other terminal operations
conservatively force a protective newline. Up to 16 notices wait for an
incomplete operation. Saturation drops new notices, and session close drops
pending notices rather than splitting a terminal operation.

`conforward console node01` adds escape handling (`~.` detach, `~B`
break, `~m` ro/rw, `~?` help, `~w` who, `~F` takeover), a scrollback replay option and
structured error messages. As in ssh, an escape is recognized only
directly after a newline. `-e CHAR` changes the escape character, and
`-e none` disables it. When `conforward console` runs inside an ssh
session, `~~` passes a `~` to the inner client. Alternatively, use
`-e &` (the conman character).

- **Identity**: SSH public keys, from an `authorized_keys`-style file per
  user or an `AuthorizedKeysCommand`-style hook such as
  `sss_ssh_authorizedkeys`. Or **SSH CA certificates**, where principals
  are user names. For sites with an SSH CA, use certificates: they need no
  per-user key distribution. The daemon rereads the keys file (`%u` =
  user) on every login. If the host key is missing at first start, the
  daemon generates one (ed25519, mode 0600).
- **authorized_keys options**: the daemon never accepts a key with fewer
  restrictions than its line states. It enforces `from=`, `expiry-time=`,
  `no-pty`/`restrict`/`pty` and `no-touch-required`. `from=` takes
  addresses, wildcards and CIDR, but no host names, because the daemon
  does no DNS lookups. Options for features that conforward does not
  offer (forwarding, X11, tunnels, user rc, `environment=`) are accepted
  and have no effect. Any other option (`command=`, `verify-required`,
  `cert-authority`, unknown options) makes the line unusable and logs a
  warning. Certificates may carry the `source-address` critical option.
  The daemon refuses any other critical option, including
  `force-command`.
- **Groups**: the union of NSS groups (`os/user`, see Build and cgo) and,
  for certificate logins, the comma-separated
  `groups@conforward.github.io` cert extension. The daemon looks up groups
  once per SSH connection and does not cache them. NSS (for example sssd)
  does its own caching.
- **Policy**:

```yaml
feed:
  socket: /run/conforward/feed.sock   # collector to frontend
  group: ""           # socket group; empty keeps the directory's setgid group
console:
  mode: rw            # off | ro | rw  (global ceiling)
  listen: ":2222"
  host_key: /var/lib/conforward-frontend/ssh_host_ed25519_key
  trusted_user_ca_keys: /etc/conforward/user_ca.pub
  scrollback: 64KiB
  rw_exclusive: false # true: only one RW writer at a time, others become RO
  policy:
    - nodes: "*"
      groups: [hpc-admins]
      access: rw
    - nodes: "login[01-04]"
      users: [alice]
      access: rw
    - nodes: "*"
      groups: [hpc-staff]
      access: ro
  # default: none
```

```yaml
admin:
  groups: [hpc-admins]
  users: []
```

The most permissive matching rule wins, capped by `mode`. The daemon
expands rule nodesets, including inventory `@groups`, when the config
loads or reloads. A check scans the rules with a binary search per rule:
0.8 µs for 50 rules over 100k nodes, with no allocations. The frontend
writes audit records (see Audit).

Multiple users: all viewers read from the same ring. Keystrokes from RW
writers go to the collector's input. By default several writers are
allowed, as in conman. With `rw_exclusive`, the first writer wins and the
others observe. `~F` forces a takeover if policy allows.

Input and the `~m`, `~F` and `~B` escapes are not ordered against each
other. Keystrokes are channel data, and escapes are channel requests,
which the server handles on another goroutine. The client waits for the
reply to an escape, so input typed after an escape arrives after it.
Input sent just before an escape can arrive after it:

- Keys typed just before `~m` (rw to ro) can be dropped as read-only.
- A break from `~B` can reach the console before the keys typed just
  before it.
- Keys a writer sends while another user takes over can be sent or
  dropped.

Wait for typed input to echo before an escape. Plain `ssh` sessions
have no mode escapes, and OpenSSH's `~B` has the same race.

### Admin commands

Users in `admin.groups` or `admin.users` can run these commands. They are
control commands on the same SSH connection: exec for plain ssh, one
channel per command for the library. They take nodesets. The audit log
records each one (see Audit).

| Command | Effect |
|---------|--------|
| `conforward reconnect NODESET` | Drop and reconnect the BMC sessions now, skipping backoff |
| `conforward who [NODESET]` | List attached users with mode, start time, and source address |
| `conforward kick NODESET [--user U]` | Detach users from the console |
| `conforward rekey NODESET` | Forget learned (TOFU) host keys and reconnect, accepting the BMC's current key |

Admin rights do not give console access. Console access comes only from
`policy`.

There is no runtime state outside the config files. To stop collecting a
node, remove it from the config, or set `enabled: false` on a group or
override, and reload.

### Audit

The frontend writes audit records to its log, with the attribute
`log=audit`. They go to journald with the other log lines (see
Observability). Select them with `journalctl LOG=audit`, or with
`jq 'select(.log == "audit")'` on JSON output. The record message is
the event name. Records that come from a connection have
`user`, `remote` and `conn`. `conn` is the first 8 bytes of the SSH
session ID in hex, and it links the records of one connection.

```yaml
audit:
  level: access   # off, basic, access (default), or all
```

Each level includes the levels before it. A reload applies a level
change.

| Level | Events |
|-------|--------|
| basic | `attach` (node, mode, requested), `detach` (node, duration, bytes_in), `mode`, `takeover` (from), `break` (err), `reconnect`, `kick` (target_user), `rekey` (expr, nodes) |
| access | `login` (method, fingerprint, key_id, serial, groups, failed_attempts, refused), `logout` (duration), `login_failed` (user, attempts, refused, err), `denied` (command, nodes, mode), `tail` (expr, nodes, lines, bytes, follow), `grep` (expr, nodes, pattern, since, until) |
| all | `nodes`, `status`, `who` (expr) |

- `duration` is in nanoseconds, in JSON output and in the journal
  `DURATION` field. The journal message shows it as text, for example
  `1.5s`.
- Records hold byte counts, never console input or output. Users type
  passwords at console login prompts.
- Login records carry SHA256 key fingerprints in the `ssh-keygen -l`
  format. `fingerprint` is the key the client proved it holds by signing.
  `refused` lists the keys the server refused, at most 8. For a
  certificate, both name the certified key, as sshd logs it; `key_id` and
  `serial` name the certificate.
- `login_failed` covers one connection that ended without a login.
  Clients offer several keys before one works, so `login` also reports
  the earlier failures as `failed_attempts` and `refused`.
- `denied` records an attach, rw, break or admin command that the policy
  refuses, and the nodes of a tail or grep that the user may not read.
- The log is as durable as journald. For a central copy, forward
  journald.

## Client library (`pkg/client`)

The CLI uses only this library, so the project uses its own API.

```go
c, err := client.Dial(ctx, "conforward.example:2222", client.Config{
	User:            "alice",
	Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(agent.Signers)},
	HostKeyCallback: knownHosts,
})
defer c.Close()

nodes, _ := c.Nodes(ctx, "node[001-100]")  // state, owner instance, last data time
s, _ := c.Attach(ctx, "node001", client.AttachOptions{Mode: wire.ModeRO, Replay: 16 << 10})
io.Copy(os.Stdout, s)                       // s implements io.ReadWriteCloser
s.Break(ctx)
c.Tail(ctx, "node[001-004]", client.TailOptions{Follow: true}, func(r wire.Record) error { ... })
c.Grep(ctx, `panic|MCE`, "node[001-004]", client.GrepOptions{Since: t0}, func(r wire.Record) error { ... })
```

The caller supplies the SSH authentication methods and the host key
check. The CLI builds them from the SSH agent, key files and
`known_hosts`.

Redirects and fan-out:

- `Attach` follows a redirect rejection to the owner, once. A second
  redirect returns a `RedirectError`.
- `Tail` and `Grep` start the command on each owner named by a redirect
  event from the dialed instance, and merge the records. Calls to the callback do not
  overlap.
- `Nodes` and the admin commands send the request to the dialed
  instance, then send it again to each owner for that owner's nodes. When
  an owner fails, its nodes keep state `remote` and the call returns the
  other results with an error.
- `Who` asks the dialed instance, then each owner found through `nodes`.
- The client follows one hop only. It caps a fan-out at 256 owners,
  splits nodesets to fit the 4 KiB request limit, and accepts only
  `host:port` owners. Every owner connection passes the same host key
  check.

### SSH transport details

- One SSH connection per instance per `client.Client`, and one channel
  per `Attach` or `Tail`. A multi-node attach or tail authenticates once. The daemon
  checks authz each time a channel opens.
- Two channel types, served by the same handler:
  - `session` (stock OpenSSH): `exec`/`shell` with a command string
    (`node01`, `ro node01`, `tail ...`). Words split on spaces with no
    quoting; nodesets don't need it.
  - `attach@conforward.github.io` (library): JSON open payload
    `{node, mode, replay}`. It supports channel requests
    `mode@conforward.github.io` (`{"mode":"ro"|"rw"}`) and
    `takeover@conforward.github.io`.
- RFC 4335 `break` is the serial break. OpenSSH's `~B` sends it, so plain
  `ssh` users have break with no extra tool.
- Console bytes go on stdout. Service events (BMC lost, user joined, mode
  changed, replay boundary) go on extended data (stderr): text lines with
  the prefix `[conforward]` for plain ssh, JSON lines for the library.
  This keeps `ssh svc node01 > file` clean. `exit-status` reports why a
  session ended: 0 ok, 1 error, 2 usage, 3 redirect, 4 denied, 5 kicked.
  EOF on input does not detach, so `ssh svc ro node01 </dev/null` keeps
  streaming.
- A policy reload closes sessions and `tail -f` streams that lost access
  (status 4), and demotes writers that lost RW. If a client stops reading,
  a kick or revoke closes its channel after 5s.
- Each channel has its own window, so a stalled viewer stalls only its own
  channel. Its ring cursor falls behind and drops old data. The collector
  never blocks.
- Limits:
  - channels per connection and per user, so full windows (up to 2 MiB
    each) cannot exhaust memory;
  - 128 unauthenticated handshakes, with a 30s timeout, because a
    handshake can run the keys command;
  - 4 KiB for exec commands and open payloads;
  - 10000 consoles per `tail -f`.
  Keepalives drop clients that stop answering.
- Control commands (`nodes`, `status`, `tail` and the admin commands) each
  have one channel type for the library (`nodes@conforward.github.io`,
  ...) with a JSON open payload, and an `exec` command for plain ssh. Both
  stream JSON lines, then `exit-status`. Global requests are not used,
  because a reply is a single message, capped near 256 KiB. There is no
  gRPC dependency.
- Nodes owned by another instance get a redirect (see Scale-out). There is
  no proxying between instances in v1.
- The session core (ring cursor, input, break, mode, events) sits behind a
  transport-neutral interface. A websocket frontend can be added without
  changes to it (see Client transport: SSH vs websocket).
- Collectors use one SSH connection per BMC console. The known
  multi-console BMC selects the console by SSH user, so connections
  cannot be shared there.

### Client transport: SSH vs websocket

Websocket would help with:
- **Browsers**: a later web console (xterm.js) needs websocket.
- **Web SSO**: OIDC bearer tokens or Kerberos/SPNEGO.
- **HTTP infrastructure**: reverse proxies, ingress, and HTTP-only
  firewalls.

SSH is the v1 choice:
- **No install**: `ssh -p 2222 svc node01` works on any host. `~B` break
  and `~.` already exist.
- **Existing identity**: HPC sites already have SSH keys, SSH CAs and
  `sss_ssh_authorizedkeys`. A websocket frontend needs its own
  authentication (TLS client certs or tokens).
- **Protocol features**: SSH has multiplexed channels with per-channel
  flow control, stderr for events, exit status, break, PTY and window
  size. Over websocket, conforward must define its own framing for all of
  these, or open one connection per console.
- **Performance is not a factor**: there are dozens of users, not 100k.
  The cost difference that matters on the BMC side does not apply
  here.

Decision: SSH only in v1. Keep the session core transport-neutral so a
websocket frontend can be added with the web UI.

## CLIs

- `conforward console [--ro|--rw] [--replay SIZE] [-e CHAR] NODE`
- `conforward tail [-n LINES|-c BYTES] [-f] NODESET`
- `conforward grep [--since T] [--until T] PATTERN NODESET`
- `conforward nodes [NODESET]` / `conforward status`
- Admin: `conforward reconnect|rekey NODESET`,
  `conforward kick [--user USER] NODESET`, `conforward who [NODESET]`
- `conforwardd collector|frontend [--config /etc/conforward/conforward.yaml]
  [--check] [--log-level LEVEL] [--log-format json|text|journal] [--version]`.
  The subcommand is required. `SIGHUP` reloads.
  `SIGINT` and `SIGTERM` stop the daemon after the sinks write the remaining
  output.
- `mockbmc`

`tail` and `grep` run in the frontend (see History). The CLI holds no
Kafka credentials. For multi-node queries, each output line has the host
as a prefix (`node01: ...`).

`conforward` is a thin client on `pkg/client`. It has no config file of
its own:

- The server is `-s HOST[:PORT]` or `$CONFORWARD_SERVER`. HOST can be an
  ssh_config `Host` alias.
- `pkg/sshconfig` runs `ssh -G` for the server, so `Host`, `Match`,
  `Include` and defaults apply as in ssh. `-F`, `-o`, `-l`, `-p` and `-i`
  pass to `ssh -G` with the same meaning as in ssh.
- The CLI uses `HostName`, `User`, `Port`, `IdentityFile`,
  `CertificateFile`, `IdentitiesOnly`, `IdentityAgent`,
  `StrictHostKeyChecking`, `UserKnownHostsFile`, `GlobalKnownHostsFile`,
  `HashKnownHosts`, `HostKeyAlias`, `BatchMode` and `ConnectTimeout`.
  `ProxyJump` and `ProxyCommand` other than `none` are errors.
- When ssh_config sets no port, the port is 2222.
- Authentication offers agent keys first, then `IdentityFile` keys. A
  certificate is offered before its key. An encrypted key asks for its
  passphrase on `/dev/tty` only when the server accepts its public key.
- The host key check follows `StrictHostKeyChecking`: `ask` (the ssh
  default) prompts on `/dev/tty` and appends accepted keys to the first
  `UserKnownHostsFile`; `yes` fails on unknown keys; `accept-new` adds
  them without a prompt; `no` accepts unknown keys. A changed key always
  fails. Redirect targets get the same check under their own names.
- Output is aligned tables. `--json` prints one JSON object per line.
  Server text is printed with control characters replaced by spaces.
- The exit status is the server's status (0 OK, 1 error, 2 usage,
  3 redirect, 4 denied, 5 kicked). Admin commands exit 1 when a node
  fails.

`console` puts the terminal in raw mode. Escapes, after a newline:
`~.` detach, `~B` break, `~m` toggle ro/rw, `~F` take over as the writer,
`~w` who (admin), `~?` help, `~~` a literal `~`. Escape commands do not
end the line, so `~?` then `~.` works.

## Credentials

A secret value in config is a reference to where the secret lives. The
daemon rejects plain strings unless `allow_plaintext_secrets: true`.

```yaml
password: { file: /etc/conforward/creds/ipmi }   # must be 0600/0400, owned by service user
password: { credential: ipmi }                    # systemd $CREDENTIALS_DIRECTORY/ipmi
password: { env: IPMI_PASSWORD }
password: { vault: secret/data/bmc/ipmi, key: password } # KV v2; key defaults to value
```

Options, recommended first:

1. **systemd credentials** (`LoadCredentialEncrypted=`, created with
   `systemd-creds encrypt`, sealed to the host key, TPM2 or both). systemd
   decrypts them only into the service's private tmpfs. Available on SLES
   15 SP7 (systemd 254), openSUSE 16 and RHEL 10. Needs no extra
   infrastructure. **This is the default recommendation.**
2. **Files with strict permissions**. The daemon checks permissions at
   load and refuses group- or world-readable files. Works with config
   management (Ansible Vault, SOPS) that puts files in place.
3. **HashiCorp Vault KV v2 with AppRole**. The top-level `vault` section sets
   an HTTPS address, optional namespace and CA bundle, and request limits.
   `vault_role_id` and `vault_secret_id` come from systemd credentials. The
   backend caches the token until 90% of its lease, deduplicates identical
   concurrent reads, and does not cache secret values. Suits sites with a
   unique password per BMC. Adds a Vault dependency.
4. **SOPS/age-encrypted YAML fragments**: the decryption key comes through
   (1). Use this to keep secrets in git.
5. **Per-BMC passwords** from a file per BMC, common for factory-unique
   BMC passwords, with a template:
   `bmcpassword: { file: "/etc/conforward/creds/bmc/{{ name }}" }`.

The daemon keeps secrets in memory only while it needs them and never
logs them. SSH private keys can be passphrase-less key files, systemd
credentials (1), or an ssh-agent socket.

## Observability

- Prometheus `/metrics` (`prometheus/client_golang`): consoles by state,
  bytes in/out, reconnects, auth failures, drops (ring/SOL/Kafka), sink
  latency, open files.
- Metrics listener: `127.0.0.1:9180` by default, with optional TLS and
  mTLS (`client_ca`). `/debug/pprof` is on the same listener, off unless
  `pprof: true`.

```yaml
metrics:
  listen: 127.0.0.1:9180
  pprof: false
  tls: { cert_file: ..., key_file: ..., client_ca: ... }   # optional
```

- The SSH frontend (console and admin commands) listens on all interfaces
  by default (`:2222`). SSH authentication and policy control access, not
  the bind address.
- Structured logs through `log/slog`. Audit records share this stream
  (see Audit). `--log-format` selects the output:
  - `journal`, the default in the systemd units, sends each record to
    journald over its native socket (`github.com/systemd/slog-journal`).
    The slog level sets `PRIORITY`, so `journalctl -p warning` works.
    Each attribute becomes a field. The key becomes upper case, other
    runes outside A-Z and 0-9 become `_`, and keys that journald
    reserves get the prefix `X_`. For example,
    `journalctl -u conforwardd-frontend LOG=audit USER=alice`.
    `MESSAGE` holds the record message and its attributes as
    `key=value`, so plain `journalctl` output is readable:
    `login log=audit user=alice remote=10.1.2.3:51938 method=key fingerprint=SHA256:…`.
    Values with spaces, quotes or control characters are quoted, so a
    value cannot forge a line. When the journald socket does not exist,
    the daemon logs a warning and uses `text` on stderr.
  - `json` (the command-line default) writes one JSON object per line to
    stderr, for log collectors that parse JSON.
  - `text` writes `key=value` lines to stderr.

## Profiling and benchmarks

- Benchmarks: ring write and read, file sink throughput, Kafka batching,
  authz evaluation over large nodesets, and terminal notice coordination.
  Kafka integration tests use the `apache/kafka` image in podman.
- Terminal coordination results on 2026-12-23, linux/amd64, go1.27.5, an
  Intel Core Ultra X7 358H. Each operation writes one approximately 64 KiB
  payload. Values are medians of three runs. The sink measures wrapper cost,
  not terminal-device throughput.

  | Payload | Native direct | Native coordinated | Stock non-PTY | Stock PTY |
  |---------|---------------|--------------------|---------------|-----------|
  | plain | 2.75 ns | 45.57 µs | 871.6 ns | 42.03 µs |
  | SGR | 2.70 ns | 50.31 µs | 866.6 ns | 51.27 µs |
  | terminal probe | 2.64 ns | 68.81 µs | 866.0 ns | 68.08 µs |

  Coordinated notices took 75.88–170 ns with 48–152 B and 1–4 allocations.
  Direct notices took 44.16–97.79 ns with 16–72 B and 1–3 allocations. The
  ranges cover raw mode and partial-line cases.
- Fleet scale tests: `CONFORWARD_SCALE_NODES=N` runs the mock fleet
  against the real daemon on loopback, one 127.x.y.z address per node. The
  mock generator writes sequence-numbered lines (`node seq=N`), so tests
  can check sinks for loss and reordering.
- Targets: 25k consoles per instance at 1 line/s each, with less than 1
  core and less than 3 GiB RSS. Burst test: all nodes boot at once and
  write 50 KiB each within 60s.
- IPMI scale needs one UDP socket per mock BMC. The test runs `mockbmc` in
  one or more separate processes to keep client and server costs
  apart.
- `internal/bench/proto.sh PROTOCOL steady|storm NODES [ROUNDS]` compares
  SSH and websocket clients. Mock BMCs run in a separate process. Steady
  runs measure client CPU, RSS, heap, goroutines, and delivered bytes.
  Storm runs reconnect the same dialers and measure handshake latency,
  time, and CPU. `PROFILE=PREFIX` writes pprof and trace files.
- Protocol results on loopback, 2026-12-18, go1.27.5. The measurements
  include the client only. Rates are console lines per second per console.
  CPU is over the measured window. Storms used 2000 nodes, 10 rounds, and
  256 concurrent dials.

  | Case | Protocol | CPU cores | Max RSS | Heap | Goroutines |
  |------|----------|-----------|---------|------|------------|
  | steady 10k, 1 line/s, 30s | SSH | 0.67 | 792 MiB | 689 MiB | 100003 |
  | steady 10k, 1 line/s, 30s | websocket | 0.86 | 541 MiB | 358 MiB | 20003 |
  | steady 10k, 15 lines/s, 20s | SSH | 4.19 | 1024 MiB | 743 MiB | 100003 |
  | steady 10k, 15 lines/s, 20s | websocket | 4.39 | 594 MiB | 318 MiB | 20003 |

  | Reconnects | Wall | Client CPU | Dial p50 |
  |------------|------|------------|----------|
  | SSH, 20000 | 2.53s | 15.43s | 27.3ms |
  | websocket, full TLS, 20000 | 1.83s | 14.55s | 15.7ms |
  | websocket, TLS resumption, 20000 | 1.66s | 13.59s | 13.6ms |

  Resumption reduced storm wall time by 9% and CPU by 7% against full
  websocket handshakes. It added 8 MiB RSS at 10k connections. At 15
  lines/s, websocket used 5% more CPU and 42% less RSS than SSH. A CPU
  profile at 1 line/s attributes most of the extra CPU to TLS reads and
  websocket frame parsing. BMC CPU and memory need real-hardware
  measurements.

  On 16 runtime threads, neither protocol meets the 25k, 1 line/s,
  under-one-core target in the isolated test. Most of the cost is scheduler
  work, not console bytes. `CPUQuota=300%` sets three runtime threads under
  systemd. SSH also uses an 8 KiB rather than 32 KiB copy buffer per console
  and one request-handler goroutine in place of SSH's three client helpers.
  Websocket closes sockets to interrupt reads rather than registering a
  context callback for every frame.

- `TestScaleDaemon` runs the full daemon with external mock BMCs and checks
  every console's progress. It takes `CONFORWARD_SCALE_NODES`,
  `CONFORWARD_SCALE_PROTOCOL`, `CONFORWARD_SCALE_SECONDS`,
  `CONFORWARD_SCALE_GMP`, `CONFORWARD_SCALE_FILE`,
  `CONFORWARD_SCALE_FLUSH`, optional CPU and heap profile paths, and runs
  with three runtime threads by default when nodes are set.
- Full-daemon results on 2026-12-18, 25k consoles at 1 line/s, three
  runtime threads, a zstd file per node, 30s flush delay, and nested
  host/date paths. The window was 35s and includes the first full flush.
  Every console made progress.

  | Protocol | CPU cores | Max RSS | Heap | File loss | Write errors |
  |----------|-----------|---------|------|-----------|--------------|
  | SSH | 0.686 | 2713 MiB | 1785 MiB | 0 | 0 |
  | websocket | 0.929 | 2540 MiB | 1736 MiB | 0 | 0 |

  Keep log files in per-host directories. A test with all 25k files in one
  directory used 2.17 cores and 3.61GiB RSS: each first write scans and
  sorts that shared directory to resume rollover files, so startup work
  grows quadratically with the number of files in the directory.

## Build and cgo

- RPMs build with `CGO_ENABLED=1 -tags netgo`. cgo is used only by
  `os/user`, so group lookups go through glibc NSS (sssd, LDAP, files).
  `netgo` keeps DNS resolution in pure Go.
- `CGO_ENABLED=0` (or `-tags osusergo`) gives a static, pure-Go binary.
  `os/user` then reads only `/etc/passwd` and `/etc/group`. Sites that use
  this build with sssd or LDAP must put groups in SSH certificates
  (`groups@conforward.github.io`) or in local files.
- `conforwardd collector --version` and `conforward status` report which lookup
  is compiled in (`nss` or `files`), and the daemon logs it at startup.
- README and the RPM docs describe both builds. CI tests both.

## Packaging

- goreleaser (nfpm built-in) produces RPMs for `x86_64` and `aarch64`:
  - `conforward` (daemon + CLI + systemd unit + sysusers.d + tmpfiles.d +
    default config marked `%config(noreplace)`)
  - `conforward-mockbmc` (optional)
- Zig is the C compiler on both architectures, targeting glibc 2.34.
  This preserves cgo `os/user` in cross-compiled aarch64 RPMs. The resulting
  binaries require no glibc symbol newer than 2.34.
- Unit paths are the same on all three distributions. RHEL 10 and
  openSUSE 16 use `sysusers.d`. SLES 15 SP7 supports sysusers too, and the
  package also adds `%pre` fallback scripts. One goreleaser `nfpms` entry
  per package builds the same Linux RPM for every supported distribution.
- The installed inventory contains one disabled example node. The default
  config has the console off and passes `--check` with zero consoles. Both
  the config and inventory are `%config(noreplace)`. Package scripts do not
  enable or start the units.
- Snapshot versions place the UTC build time before the short commit. nFPM
  maps them to RPM prereleases, so RPM orders newer builds above older ones
  and below the corresponding tagged release. Tags do not add a timestamp.
- `make snapshot` builds all artifacts. `make test-rpm` install-tests the
  native architecture in SLES 15 SP7 BCI, openSUSE Leap 16.0, and RHEL 10
  UBI containers. It checks users, config access as both service users,
  permissions, systemd unit syntax, binary execution, idempotent reinstall,
  config preservation, and removal. Test aarch64 runtime behavior on an
  aarch64 host.
- A hand-written `.spec` (vendored Go tarball) for OBS or Koji builds is
  not planned. Add it on request.
- `packaging/` holds the units and the sysusers.d and tmpfiles.d files:
  - `conforward-collector.service`: user `conforward`, `StateDirectory=conforward`
    (TOFU file), `LogsDirectory=conforward`, `LoadCredentialEncrypted=`
    for secrets, `PropagatesReloadTo=conforward-frontend.service`.
  - `conforward-frontend.service`: user `conforward-frontend`,
    `StateDirectory=conforward-frontend` (SSH host key).
    `AmbientCapabilities=CAP_NET_BIND_SERVICE` only if the console port is
    below 1024.
  - Both: `DynamicUser=no`, `ProtectSystem=strict`, `NoNewPrivileges=yes`,
    an empty capability set, `SystemCallFilter=@system-service`, and
    `LimitNOFILE=1048576`.
  - The collector has `CPUWeight=1000`; the frontend has `CPUWeight=100`.
    The package sets no CPU quota. Sites set one to match their workload.
    `CPUQuota=300%` was used for the 25k target measurements below. Go1.25
    and later sizes runtime threads from it. Raise the quota for faster
    sustained input or additional sinks.
  - sysusers.d adds both users to group `conforward-feed`. tmpfiles.d
    creates `/run/conforward` as `conforward:conforward-feed` mode 2750.
  - The config must be readable by both users, for example
    `root:conforward-feed` mode 0640.

## Mocks (implemented)

| Package | What it does |
|---------|--------------|
| `pkg/mock/console` | In-memory console with fan-out to attachments, echo, input capture, break counting, and a sequence-numbered line `Generator` |
| `pkg/mock/sshbmc` | OpenBMC-style (dropbear banner) SSH console: password/pubkey/none auth, PTY/shell/exec, RFC 4335 break, `MaxSessions`, `AuthDelay`, `DropConnections`, `Consoles` (login name selects the console, as on multi-node BMCs: `n0@`, `n1@`) |
| `pkg/mock/ipmibmc` | IPMI lanplus BMC with SOL (wraps go-ipmi's reference BMC). Configurable users and cipher suites, `DeactivateSOL` to simulate steal |
| `pkg/mock/wsbmc` | bmcweb-style `wss://` console at `/console0` and `/console/<id>`: Basic auth, mTLS (CommonName or UPN mapping, bmcweb's UPN domain matching), strict mode that fails the TLS handshake without a valid cert, 401/403 like bmcweb, session cap and unknown console reported as websocket close reasons, pings, `DropConnections` |
| `pkg/mock/pki` | Throwaway CA, server, and client certs (including UPN SANs) for the websocket mock and collector tests |
| `pkg/mock/fleet` | N nodes from a nodeset, one loopback IP each, any of SSH/IPMI/websocket, shared host key and TLS cert, optional mTLS, per-node generator |
| `cmd/mockbmc` | Run a fleet standalone |

Verified against real tools. Interop tests skip when a tool is absent.

- OpenSSH: password and key.
- ipmitool 1.8.19: `mc info`, `sol info`, `sol activate` / `~.`, busy,
  `sol deactivate`, bad password, unsupported suite.
- FreeIPMI ipmiconsole 1.6.19: SOL on suites 3 and 17, `&.`, bad
  password, `--dont-steal`, "SOL session stolen" notification. FreeIPMI
  rejects ports ≥ 32768, so its tests bind low ports.
- websocat 1.14.2: Basic auth, bad password, mTLS, foreign CA rejected,
  strict mode with and without a cert. Set `WEBSOCAT=` to point at a
  binary.

`ipmitool -t/-b` against the mock fails with "Invalid command", because
the mock has no Send Message support. See Bridged IPMI SOL.

Coverage: console 100%, ipmibmc 100%, wsbmc 100%, pki 100%, sshbmc 98.8%,
fleet 97.8%, mockbmc 93.8%. The remaining lines are error paths that
tests cannot trigger deterministically.

## Decisions

1. **Groups**: cgo `os/user` (glibc NSS) in RPM builds, pure Go with
   `CGO_ENABLED=0`. Documented in Build and cgo.
2. **Sharding**: weighted rendezvous hashing over a static member list in
   v1. Dynamic membership (v2) uses the same function.
3. **Cross-instance attach**: redirect, no proxying, in v1.
4. **File timestamps**: RFC 3339 prefix per line by default,
   `timestamps: none` to disable. Events are written as their own lines.
5. **RW writers**: several by default (conman), `rw_exclusive` optional.
6. **Kafka**: value is raw console bytes, metadata goes in headers, and
   events are separate empty-value records.
7. **Protocols**: the OpenBMC websocket is in v1 alongside SSH and IPMI.
   Raw TCP/telnet comes next.
8. **SSH names**: `@conforward.github.io`.
9. **Reload**: SIGHUP, with the scope described in Reload.
10. **BMC mapping**: per-node BMC settings come from a shared inventory
    (`node_inventory`, phoenix-compatible) with Jinja values. A minimal
    `nodes.yaml` is required. No external lookup in v1.
11. **Admin**: reconnect, who, kick and rekey, limited to `admin.groups`
    and `admin.users`. No disable or enable command. All state lives in
    config files.
12. **Escape**: `~`, changeable with `-e`.
13. **Listeners**: SSH frontend on all interfaces. Metrics/pprof on
    localhost by default, with optional TLS/mTLS.
14. **Client transport**: SSH only in v1, with a transport-neutral session
    core.
15. **OpenBMC default protocol**: websocket, based on the measurements in
    Profiling and benchmarks. Set `protocol: ssh` where serial break or an
    SSH-only BMC requires it.

## Open questions

1. **Several consoles behind one BMC**: SSH selects the console by user
   (`n0@`, `n1@`). That BMC has no websocket console (probed: no console
   paths, nothing in Redfish) and no IPMI, so it is SSH-only. Its SSH
   session limit cannot be tested on the running system. `bmc_limits`
   therefore defaults to unlimited there, and the collector treats a
   refused or dropped login as busy: it backs off and does not retry in a
   loop. The SSH mock has a per-user console mode to match.
2. **Bridged IPMI (Apollo 80)**: deferred past v1. Confirm the exact
   `-t/-b` (or `-T/-B`) addressing and the chassis BMC's session limit
   before implementing.
3. **Websocket mTLS on real hardware**: not verified.
