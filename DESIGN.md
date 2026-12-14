# conforward design

Status: **design agreed, implementation in progress**. Implemented: the mock
BMCs (`pkg/mock/...`, `cmd/mockbmc`), `pkg/config` (on
`github.com/bensallen/node_inventory`), `pkg/collector` with the `sshcon`, `ipmisol`, and `wscon`
collectors, `pkg/ring`, and `pkg/sink/file`. Decisions are listed
at the end, along with the remaining open questions.

## Goals

- Collect serial console output from BMCs over IPMI SOL (lanplus), SSH, and
  the OpenBMC websocket (OpenBMC first) for 100,000+ nodes.
- Write it to local files (templated paths, rotation, compression, retention)
  and/or Kafka.
- Provide an interactive console: multiple users per node, read-only observe
  mode, read-write controlled by per-user/group policy.
- Provide a Go client library and CLIs (Kafka search/tail, console attach)
  built on that library.
- Accept nodeset syntax (`github.com/bensallen/nodeset`) everywhere a node
  list is taken.
- Pure-Go dependencies, with no exec of `ipmitool`/`ssh`. The only cgo use
  is optional group lookup through glibc NSS (see Build and cgo).

Non-goals for v1: power control, SEL/sensor collection, a web UI.

## Components

```
                 +------------------- conforwardd -------------------+
 BMC (SSH)  <--> | collector (per console)  --> ring buffer --+--> file sink
 BMC (IPMI) <--> |   ssh | ipmisol | wscon | (later: tcp)    +--> kafka sink
 BMC (wss)  <--> |                                            |
                 |                                            +--> live fan-out
                 |  ssh frontend (x/crypto/ssh server) <-----------+
                 +----------------------------------------------------+
                        ^                         ^
             conforward console (RO/RW)      ssh -p 2222 svc node01
             conforward logs (Kafka search/tail, file read)
```

| Package (proposed)        | Purpose |
|---------------------------|---------|
| `pkg/config`              | YAML schema, defaults, validation; resolves nodes from the inventory |
| `pkg/collector`           | `Collector` interface plus supervisor (reconnect, backoff, state) |
| `pkg/collector/sshcon`    | SSH console client (OpenBMC, generic) |
| `pkg/collector/ipmisol`   | IPMI SOL client wrapper around go-ipmi |
| `pkg/collector/wscon`     | OpenBMC websocket console client (mTLS or Basic auth) |
| `pkg/ring`                | Per-console byte ring with timestamps, events, and absolute offsets |
| `pkg/sink/file`           | Templated paths, rotation, compression, retention |
| `pkg/sink/kafka`          | franz-go producer |
| `pkg/frontend`            | Embedded SSH server, authz, session multiplexing |
| `pkg/sshauth`             | SSH public key and certificate auth, authorized_keys options, host key |
| `pkg/wire`                | Frontend commands, channel names, payloads, and replies shared with `pkg/client` |
| `pkg/authz`               | Policy evaluation (user/group × nodeset → none/ro/rw) |
| `pkg/client`              | Go client library (SSH transport) |
| `pkg/shard`               | Node-to-instance assignment (weighted rendezvous hashing) |
| `cmd/conforwardd`         | Daemon |
| `cmd/conforward`          | User CLI: `console`, `logs`, `status`, `nodes`, and admin commands |
| `pkg/mock/...`, `cmd/mockbmc` | Mock BMCs (done) |

## Collector

Implemented in `pkg/collector`. Each protocol package provides a `Dialer`;
the supervisor owns the reconnect loop.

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

`Dial` and `Run` wrap `ErrAuth`, `ErrHostKey`, or `ErrBusy` to classify
failures. A supervisor per console handles reconnects with jittered
exponential backoff (1s up to 5m by default, waits drawn from [d/2, d]).
The backoff resets once a session has stayed up for 30s.

- States: `connecting`, `up`, `backoff`, `auth-failed`, `busy`,
  `host-key-changed`, `stopped`. `ErrAuth` and `ErrHostKey` wait the full
  maximum backoff so a bad password doesn't lock out the BMC account.
  `ErrHostKeyChanged` doesn't retry at all until `Reconnect()`.
- Connect and disconnect (with reason) go to the `Output` as events, not as
  console bytes. `Status()` reports state, last error, connect count, bytes
  in, and last data time.
- `Reconnect()` drops the session and skips the backoff (admin
  `reconnect`).
- A shared `Limiter` enforces `bmc_limits` per BMC endpoint: max concurrent
  sessions and a minimum interval between login starts. Limits are read on
  each acquire, so a reload applies to later logins.
- Credentials are read through funcs on each dial, so a rotated password
  file takes effect at the next connect.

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
  - `off`: any key (labs only).
  A key that differs from the one on record, in either file, is not
  connected to or retried. Status shows `host-key-changed` with
  `host key changed: SHA256:old → SHA256:new`, and it is logged and
  counted. `conforward rekey NODESET` removes the hosts from the TOFU file
  and reconnects; for a `known_hosts` entry, fix the file and run
  `reconnect`. A reload rereads both files.
- OpenBMC exposes the host console on port 2200 via `obmc-console-server`
  and dropbear. The first data after connect is the host console stream. No
  PTY is needed, but we request one so the BMC side doesn't line-buffer.
  Break is sent as an RFC 4335 `break` request. Generic SSH devices
  (terminal servers, iDRAC `console com2`, iLO `vsp`) get an optional
  `command:` and expect-style login steps.
- Keepalives use `keepalive@openssh.com` every 30s, and a connection is
  dropped after 3 misses.
- Errors: "unable to authenticate" is `ErrAuth`, a failed host key check is
  `ErrHostKey`, and a session channel refused for resource shortage or a
  connection closed during login is `ErrBusy`.
- obmc-console doesn't replay output to new clients (true for SSH, the
  websocket, and IPMI SOL alike). Output written while we're disconnected is
  lost, which is why reconnects must be fast and why gaps are recorded as
  disconnect/connect events.

### IPMI SOL

- `github.com/bougou/go-ipmi` v0.9.2. It is pure Go and does lanplus with
  cipher suite selection. Supported suites: 0–3 and 15–17 (auth
  None/SHA1/SHA256, integrity None/SHA1-96/SHA256-128, crypt None/AES-128).
  Default is 17, with 3 as the fallback. `cipher_suite: auto` negotiates.
- Use `ActivatePayload` + `SOLStream(ctx, in, out)`. Avoid `SOLActivate`,
  which takes over the terminal and signals.
- Busy handling: `steal: true|false` per node or group. When stealing, send
  `DeactivatePayload` and retry once, matching FreeIPMI's default. Use
  `steal: false` (ipmitool's behavior) where admins expect to grab the
  console by hand.
- Known per-client cost in go-ipmi: one UDP socket, one recv goroutine, and
  one keepalive goroutine (10s). At 100k nodes that is about 200k goroutines
  and 100k fds, which is acceptable. Overflow of the 256-deep SOL channel
  drops data, so we count drops and expose them as a metric.
- **No IPMI break yet**: go-ipmi's `SOLStream` has no way to set the SOL
  break control bit, so `Break()` returns `ErrUnsupported`. Adding it means
  an upstream change to go-ipmi (a break method on the stream).
- Errors: go-ipmi flattens per-suite connect errors with `%v`, so the
  collector matches its error text. RAKP mismatch, unauthorized name, and
  role errors are `ErrAuth`. "No resources to create session" and an
  activation refused because the payload is already active or at its limit
  are `ErrBusy`. Close deactivates the payload before closing the session.
- **Fallback if go-ipmi becomes a bottleneck** (not v1): our own SOL-only
  lanplus client that shares a small pool of UDP sockets and demuxes by
  session ID, with one timer wheel for keepalives and retransmits. Only worth
  doing if profiling at 25k+ per instance shows go-ipmi is the limit.

### OpenBMC websocket

- bmcweb serves the console at `wss://BMC/console0` (console ID `default`)
  or `/console/<id>`. It uses the same obmc-console backend as SSH port
  2200, so the output is identical. It runs over HTTPS (443), so firewalls
  need no extra port. Verified on OpenBMC hardware with websocat.
- Library: `github.com/coder/websocket` on top of `crypto/tls`.
- Auth, in order of preference:
  - **mTLS**: a client certificate signed by a CA in the BMC truststore
    (`/redfish/v1/Managers/bmc/Truststore/Certificates`). The bmcweb
    feature `mutual-tls-auth` is enabled by default. It must also be turned
    on at runtime (`AccountService` → `MultiFactorAuth.ClientCertificate.Enabled`).
    The username comes from the cert according to
    `CertificateMappingAttribute` (`CommonName`, `UserPrincipalName`, or
    `Whole`), and that user needs the `OpenBMCHostConsole` privilege. With
    `RespondToUnauthenticatedClients: false`, bmcweb rejects any connection
    that doesn't present a cert. mTLS is checked during the TLS handshake,
    before the websocket upgrade, so it covers `/console0` the same way it
    covers Redfish. Not yet verified on hardware.
  - **Basic auth** (verified). bmcweb's `basic-auth` feature is on by
    default.
  - `X-Auth-Token` from `POST /redfish/v1/SessionService/Sessions` is not
    planned. It adds a login round trip and session cleanup for no gain over
    Basic auth. Cookie auth is excluded because it requires the CSRF token
    in `Sec-WebSocket-Protocol`.
- The server cert is checked against a configured CA bundle.
  `tls.insecure_skip_verify` is allowed per group, because BMCs often ship
  self-signed certs, and it is logged at startup. Pinning by SPKI hash
  (`tls.pin_sha256`) is the middle ground for self-signed fleets.
- Output arrives as binary frames, and input is sent as binary. bmcweb
  pings, and we ping every 30s and drop the connection after 3 misses.
- bmcweb accepts the upgrade and then closes with "Max sessions are already
  connected" when full. `Dial` waits 250ms (`Settle`) after the upgrade so
  that case returns `ErrBusy` from `Dial`, not as a session that drops
  immediately. A 401/403 is `ErrAuth`. A failed chain, name, or pin check
  is `ErrHostKey`. Pings every 30s; an unanswered ping drops the session.
- No break: the bmcweb websocket has no break signal. `Break()` returns
  `ErrUnsupported` for this protocol. Groups that need break can use SSH.
- Limit: bmcweb allows 32 websocket console sessions per BMC, across all
  consoles. Interactive users attach through conforward, so we hold only
  one.
- Expected cost: lower than SSH on both ends. On the BMC, bmcweb is already
  running, while dropbear forks a process per SSH connection. On the
  collector, an idle connection is one TLS conn and one reader goroutine,
  with no SSH channel windows. To be confirmed by benchmark: TLS 1.3 with
  session resumption, compared with SSH handshakes for reconnect storms.

### Bridged IPMI SOL (deferred)

Some multi-node chassis expose every node's console through one BMC address,
selected with IPMB bridging (`ipmitool -t <addr> [-b <chan>] [-T <addr> -B
<chan>] sol activate`). Example: HPE Apollo 80 (A64FX). HPE Moonshot uses
the double-bridged form.

- Only the setup commands are bridged. `Activate Payload` and SOL config
  reads are wrapped in Send Message (single or double), with a two-part
  reply. SOL data packets then flow on the ordinary RMCP+ session.
- One RMCP+ session carries one active SOL payload, so N nodes means N
  sessions to the same BMC address, each with its own target.
- Gaps: the go-ipmi client doesn't wrap requests in Send Message or match the
  embedded reply (`WithResponderAddr` only changes rsAddr), and its
  reference BMC rejects Send Message and allows a single SOL instance. Fix:
  upstream bridging to go-ipmi (about 150–250 lines), with a local wrapper
  as a stopgap. The mock gains a "chassis" mode: one address, consoles keyed
  by target address, a per-BMC session limit, and verified with
  `ipmitool -t/-b`. FreeIPMI cannot bridge.
- Not in v1. The v1 design keeps it cheap to add later:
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
| Raw TCP / telnet | Terminal servers (Opengear, Lantronix, Avocent), ser2net | **Yes, next.** Simple. Telnet needs minimal option negotiation (own ~200 lines; no good maintained Go lib). |
| RFC 2217 | Telnet COM port control | Only if needed for baud/break control. |
| Local serial (`/dev/ttyS*`, USB) | `go.bug.st/serial` (pure Go on Linux) | Optional, for lab and edge use. |
| IPMI v1.5 `lan` SOL | Not standardized (vendor-specific) | **No.** |
| HPE iLO VSP / Dell iDRAC `console com2` | Over SSH with a command | Covered by the SSH collector's `command:`. |
| conserver / conman upstream | Read from an existing aggregator | Possible migration aid, low priority. |

## Data path and per-instance performance

- **Goroutine per console** (two with input). Go's netpoller makes this the
  simplest design that scales. An event loop would save memory but costs a
  lot of complexity, so stay with goroutines unless profiling shows memory is
  the limit.
- **Measured** (mock fleet, single process with both the mock servers and
  x/crypto/ssh clients): 20,000 SSH sessions attached in 2.3s, using 380k
  goroutines and a 1.9 GiB heap, or about 96 KiB per server+client pair. A
  client-only daemon should be roughly half that, so 100k consoles is about
  5 GiB. It fits on one host, but we will shard (see below) for blast radius
  and CPU headroom.
- **Ring buffer per console** (`pkg/ring`, sized by `console.scrollback`,
  default 64 KiB). The collector writes output and events into the ring.
  Sinks and live viewers each hold a cursor and read at their own pace by
  absolute byte offset. A cursor that falls behind skips to the oldest
  retained byte and is told how many bytes it lost. The writer never
  blocks. A new viewer's cursor can start N bytes back for scrollback.
- **Entries**: the ring keeps `{offset, time, length}` entries alongside
  the bytes. Writes less than 1ms apart merge into one entry, so the
  timestamp is the arrival time of the first byte. Events (connect,
  disconnect) are entries with no bytes, ordered with the data. Entries are
  capped at scrollback/16 (at least 64), and the oldest output is dropped
  early if a console writes many tiny chunks. Line splitting for file
  timestamps and batching for Kafka are done by the sinks, not the ring.
- **Memory**: the buffer is allocated on first output at 4 KiB and doubles
  up to the scrollback size. Measured: an idle ring with one cursor is
  about 225 B, and one that has seen a line of output is about 4.4 KiB. The
  worst case at 100k consoles, all with a full 64 KiB, is about 6.4 GiB.
  Shrinking idle rings is not implemented; add it if profiling shows the
  need.
- **Speed** (measured): a write is about 23 ns with no allocations at 16 B
  to 256 B, and write plus read is about 52 ns. One writer with 8 blocking
  readers sustains about 2.4 GB/s. Reads copy into a buffer owned by the
  cursor, so steady-state reads don't allocate either.
- Idle consoles (most of them) cost only a blocked read goroutine and a
  small ring.

## Scale-out

Assignment uses weighted rendezvous hashing (Schindelhauer and Schomaker's
logarithmic method) over a member list. Every member scores each node's BMC
endpoint, and the best score owns the node. The key is the BMC endpoint, so
consoles that share a BMC stay in one process with its session limits and
backoff.

- Adding, removing, or reweighting a member moves only nodes to or from that
  member. Member order doesn't matter. A failed member's nodes spread evenly
  over the rest.
- `weight` (default 1) sets a member's share; lowering it in steps drains a
  member gradually, and 0 drains it fully.
- `nodes` limits a member to a nodeset, e.g. the rows whose management
  network it can reach. Each node goes to the best-scoring member allowed
  to collect it, so moves stay minimal.
- The hash is fixed and pinned by golden tests: FNV-1a 64 of the key and of
  each member name, each finished with splitmix64, scored as
  `mix(key ^ member)`. With equal weights, scores compare as integers, so
  every architecture agrees exactly; otherwise the score is
  `-ln(u) / weight` with `u` in (0, 1).
- The layout fingerprint (a hash of members, weights, and nodes) appears in
  logs, metrics, and Kafka connect events, so instances with different
  layouts are easy to spot.
- Cost: about 33ns per lookup with 10 equal members (95ns weighted), with
  no allocations. Each instance resolves only the nodes it owns: loading
  114k nodes as 1 of 10 members takes 0.11s and keeps 27 MB, against 0.14s
  and 46 MB unsharded.

v1 is static: every instance gets the same `shard` section, and changing it
needs a restart. Dynamic membership later feeds the same function a live
member list (heartbeats on a compacted Kafka topic, as Tinybird does with
Redis), so a static change and a live failure behave the same. Membership
is then only eventually consistent, so two instances can briefly both claim
a node: handover needs a grace period plus "busy → don't steal", and
`steal: true` must not be the default there. The ranked score list gives
each node a defined next owner, for failover or a later warm standby.

Considered and rejected: `hash % count` (a count change moves nearly every
node), jump hash (removing a middle member moves ~60%), hash rings (need
~1000 points per member to balance), Maglev (moves some unrelated nodes),
and CARP weights (reweighting moves unrelated nodes).

Frontend routing (v1): redirect, no proxying. Every instance has the same
shard map in config (`shard.members`), so any instance can tell a client
which instance owns a node. Instances never authenticate to each other.

- Plain `ssh`: the session prints `node01 is served by cf2.example:2222` on
  stderr and exits with status 3.
- Library: the channel open is rejected with a structured reason
  (`redirect {"node":"node01","owner":"cf2.example:2222"}`). `pkg/client`
  dials the owner with the same credentials and retries once, so the user
  needs access to every instance (same SSH CA or keys, same policy).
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

Proxying (one hop through the instance the user connected to) is possible
later, but it needs instance-to-instance auth (a service SSH key or cert,
with the user identity forwarded and trusted). Not in v1.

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
  compression extension (`.zst`, `.gz`) is appended. The default puts each
  host in its own directory and the host name in the file name, so a
  copied file keeps its context. For large fleets, split the top level
  with `{{ name[:7] }}/{{ name }}/...` (slicing is safe on shorter names).
  The sink itself takes a per-console path function and doesn't depend on
  the inventory.
- **Timestamps**: with `rfc3339`, each line starts with the time its first
  byte arrived, e.g. `2026-12-10T12:00:00.123Z `. A line that spans several
  reads is prefixed once. `none` writes the console bytes unchanged.
- **Events** (connect, disconnect, lost bytes) are written as their own
  line, after a newline if the console was mid-line:
  `2026-12-10T12:00:00.123Z [conforward disconnected: EOF]`, or with
  `timestamps: none`, `[conforward 2026-12-10T12:00:00.123Z disconnected: EOF]`.
- **Write path**: no goroutine or buffer per console; the ring is the
  buffer. Every second a worker pool drains each console that is due,
  formats the output, and appends it as one compressed frame (zstd or gzip
  members). With compression, a console is due once it has 4 KiB pending
  or its oldest pending byte is `flush_max_delay` old, so quiet consoles
  write fuller frames. Busy consoles still write every second. Live
  viewers and Kafka read the ring and are not delayed; a crash can lose up
  to `flush_max_delay` of a quiet console's file output. Shutdown writes
  everything. A file is a series of frames that `zstdcat`,
  `zstdless`, and `zcat` read as one stream. A crash loses at most the
  unflushed output and never corrupts earlier frames. An LRU of open files
  (`open_files`, default 4096) bounds file descriptors.
- **Rotation**: a new file starts when the rendered path changes (a date
  field rolled over), at clock-aligned `interval` boundaries in
  `timestamp_tz`, or when the file passes `max_size` (checked after each
  flush). A rotation that keeps the same path adds an index:
  `node01-2026-12-11.1.log.zst`. On startup the sink appends to the newest
  existing file for the current period, so no state is kept outside the
  log directory.
- **Retention**: per console, over the files under its host directory (the
  part of the path above the first date field). It runs after each
  rotation and daily, in two background workers, newest kept first, and
  removes empty directories. The active file is never deleted. A path with
  no per-host directory (e.g. `{{ name }}.log`) skips retention with a
  warning, since listing one directory of 100k hosts per rotation is too
  costly.
- **Write errors** are counted, logged once per failing streak, and the
  output for that flush is dropped; writing resumes on the next success.
- **Measured** (10k consoles, one 56-byte line each per flush): about
  2.1 µs per line with zstd, or 21 ms per flush for 10k consoles.
  Compression ratio depends on lines per frame: 1 line is 0.87 (worse than
  raw, from frame overhead), 10 lines 5.3, 60 lines 17.6, 1000 lines 24.
  For 1k consoles writing a line a second, `flush_max_delay: 30s` raises
  the ratio from 0.86 to 11.8 and cuts flush CPU by about 60%.
- Rotation and retention are our own small code, not lumberjack.
  lumberjack doesn't do templated directories or zstd, and it assumes one
  logger per file.
- zstd: `github.com/klauspost/compress/zstd` (pure Go).

### Kafka

- `github.com/twmb/franz-go` (pure Go). Supports SASL PLAIN, SCRAM-256/512,
  OAUTHBEARER, and GSSAPI (via `jcmturner/gokrb5`), plus TLS and mTLS.
- One topic (default `conforward.console`). Record key = hostname, so a host
  stays on one partition in order. Value = the console bytes exactly as
  received, with nothing added (no timestamps or markers in the value).
  Headers: `ts`, `offset`, `instance`, `proto`. Connect/disconnect events
  are separate records with an empty value and an `event` header (plus
  `reason`), so consumers can ignore or use them.
- Retention and compaction are topic config, left to operators.
- Batching: every `linger` (50ms) the sink reads each console's ring cursor
  and produces one record per ring entry, with `zstd` compression and the
  idempotent producer. The ring is the buffer: while `max_buffered_bytes`
  are awaiting acknowledgement (a Kafka outage, say), the sink stops reading
  cursors, the rings drop their oldest output, and once the sink catches up
  it produces a `lost` event with the byte count. A Kafka outage never
  stalls collection or the file sink.
- `ts` is RFC 3339 with nanoseconds, UTC; the record timestamp is the same
  time, which Kafka truncates to milliseconds. `offset` is the ring offset
  of the first byte, so consumers can detect gaps.
- Measured: a collection pass costs about 0.64µs per record (10k consoles
  with one line each, discarding broker), so one core keeps up with 100k
  consoles at about 15 records/s each.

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
      password: { credential: kafka-password }   # see Credentials
    compression: zstd
    linger: 50ms
    max_buffered_bytes: 1GiB
```

Testing: unit tests run against franz-go's in-process `kfake` broker,
including SASL and TLS. Integration tests (build tag `kafka`) run against
the `apache/kafka` image (KRaft) in podman, and use its CLI tools to
cross-check what the sink wrote.

## Configuration (BMC side)

Per-node BMC settings live in a shared, phoenix-compatible inventory read
through `github.com/bensallen/node_inventory` (see its DESIGN.md).
`conforward.yaml` keeps the service settings: listeners, shard, sinks,
Kafka, policy, admin, `defaults`, and `bmc_limits`. A minimal `nodes.yaml`
is required; there is no stand-alone mode.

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
  `bmcpassword` may be a plain string (still readable by phoenix; needs
  `allow_plaintext_secrets: true`) or a secret ref.
- Its own `conforward:` section: `enabled`, `protocol`, `reconnect`,
  `ssh`, `ipmi`, `websocket`. Protocol `user`/`password` default to
  `bmcuser`/`bmcpassword`. (phoenix already uses top-level `console:` for
  the kernel console string, so that name is taken.)

### Node to BMC mapping

`bmc` and every other inventory value can be a Jinja template over the
node's values, including `name`, `nodeindex`, and `nodenums`.

| Case | Value |
|------|-------|
| Add a suffix | `bmc: '{{ name }}-bmc'` |
| Trim the node part (`x1000c0s0b0n0` → `x1000c0s0b0`) | `bmc: '{{ name[:-2] }}'` |
| Different domain (`node01` → `node01.mgmt.example`) | `bmc: '{{ name }}.mgmt.example'` |
| Fixed address | `node0042: { bmc: 10.1.2.42 }` |

When several nodes map to one BMC (the trim case), the BMC endpoint is
shared: `bmc_limits`, backoff, and sharding all group by it. Each node
still needs its own console on that BMC, selected by SSH user, port,
websocket path (`/console/<id>`), or IPMI target. The one known example
selects by SSH user name (`ssh n0@x1000c0s0b0` for `x1000c0s0b0n0`, `n1@`
for `n1`). Because the user differs per console, each console is its own
SSH connection and login, as for single-console BMCs. This BMC has no
websocket console, so it stays on SSH even if websocket becomes the
OpenBMC default.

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

The file sink `path` is Jinja too, rendered with the node's inventory
values plus `year`, `month`, `day`, `hour`, `date`. The default is
`{{ name }}/{{ year }}/{{ month }}/{{ name }}-{{ date }}.log`; use
`{{ name[:7] }}` for a prefix directory.

### Config rules (implemented in `pkg/config`)

- Layers, lowest first: built-in defaults, `defaults` in
  `conforward.yaml`, then the node's `conforward:` section (itself merged
  by the inventory's layering). Fields merge one at a time. A secret
  reference replaces the earlier one as a whole.
- `collect`, `bmc_limits` keys, and console policy `nodes` are nodesets
  and may use inventory `@groups`. A collected node missing from the
  inventory is an error. `enabled: false` skips a node.
- Built-in defaults: protocol `ssh`, reconnect 1s–5m, SSH port 2200, IPMI
  port 623 with cipher suite 17, websocket port 443 at `/console0`.
- Required: `bmc`. Per protocol: SSH needs a user, one of
  password/key_file/agent, and `known_hosts` (with `host_key_check:
  strict`, the default) or `tofu_file` (with `tofu`). IPMI needs a
  password. Websocket needs a cert and key or a user and password; Basic
  auth falls back to `bmcuser`/`bmcpassword` only when no client cert is
  set.
- Inline secret strings are rejected unless `allow_plaintext_secrets: true`.
- Unknown keys are errors, in `conforward.yaml` and under `conforward:`.
  Per-node errors are capped at 20 with a count of the rest.
- `${HOSTNAME}` expands in `instance` and `sinks.kafka.client_id`.
- Loading and resolving 114k nodes takes about 0.14s
  (`BenchmarkParse100k`); nodes resolve in parallel.

### Reload

`SIGHUP` (and `systemctl reload`) re-reads the config. The new config is
fully validated first, and if it's invalid the old one stays in effect and
the error is logged.

- Reload re-reads the inventory with `conforward.yaml`. Missing inventory
  files, template errors, or unknown keys fail the reload like any config
  error.
- Applied live: nodes and groups (added consoles start, removed ones stop,
  changed ones reconnect), BMC mapping, credentials (re-read on next
  connect), `bmc_limits`, console policy and admin groups (existing
  sessions are re-checked and dropped or downgraded to RO if they lost
  access), and file sink paths and retention.
- Needs a restart: listen addresses, host key, `shard`,
  Kafka connection settings. A reload that changes these logs a warning and
  ignores them.

## Interactive console and authorization

Transport is an embedded SSH server (`x/crypto/ssh`), so stock `ssh` works:

```
ssh -p 2222 conforward.example node01          # attach, policy decides ro/rw
ssh -p 2222 conforward.example ro node01       # force read-only
ssh -p 2222 conforward.example 'tail -n 200 node[01-04]'
ssh -p 2222 conforward.example help            # all commands
```

`tail -n N` prints the last N lines (default 10), and `-c N` the last N
bytes, of the scrollback the ring retains; `-f` then follows. With several
nodes each line is prefixed `node: `. Lines can come from a later
Kafka-backed scrollback once that exists.

`conforward console node01` wraps this with escape handling (`~.` detach,
`~B` break, `~?` help, `~w` who, `~F` takeover), a scrollback replay option,
and nicer errors. As with ssh, escapes are only recognized right after a
newline, and `-e CHAR` changes the escape character (`-e none` disables
it). When `conforward console` runs inside an ssh session, `~~` passes a
`~` through to the inner client, or use `-e &` (conman's character).

- **Identity**: SSH public keys (an `authorized_keys`-style file per user,
  or an `AuthorizedKeysCommand`-style hook such as `sss_ssh_authorizedkeys`),
  or **SSH CA certificates** where principals = usernames. Certificates are
  the recommended setup for sites with an SSH CA, because they need no
  per-user key distribution. The keys file (`%u` = user) is re-read on
  every login. A missing host key is generated (ed25519, 0600) on first
  start.
- **authorized_keys options**: a key is never accepted with fewer
  restrictions than its line states. `from=` (addresses, wildcards, and
  CIDR; no host names, since there are no DNS lookups), `expiry-time=`,
  `no-pty`/`restrict`/`pty`, and `no-touch-required` are enforced.
  Options for features conforward never offers (forwarding, X11, tunnels,
  user rc, `environment=`) are accepted and have no effect. Any other
  option (`command=`, `verify-required`, `cert-authority`, unknown) makes
  the line unusable, with a warning. Certificates may carry the
  `source-address` critical option; any other critical option, including
  `force-command`, is refused.
- **Groups**: the union of NSS groups (`os/user`; see Build and cgo) and,
  for certificate logins, the `groups@conforward.github.io` cert extension
  (comma-separated). Groups are looked up once per SSH connection and not
  cached; NSS (e.g. sssd) does its own caching.
- **Policy**:

```yaml
console:
  mode: rw            # off | ro | rw  (global ceiling)
  listen: ":2222"
  host_key: /var/lib/conforward/ssh_host_ed25519_key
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

The most permissive matching rule wins, capped by `mode`. Rule nodesets
(including inventory `@groups`) are expanded when the config loads or
reloads; a check is a scan of the rules with a binary search per rule
(about 0.8µs for 50 rules over 100k nodes, no allocations). Every attach,
detach, RW keystroke session, and break is audit-logged (user, node, access,
duration, bytes in), and an optional Kafka audit topic can receive it.

Multiple users: all viewers read from the same ring, and RW writers'
keystrokes go to the collector's input. By default several writers are
allowed, like conman. `rw_exclusive` gives "first writer wins, others
observe", and `~F` forces takeover if policy allows.

### Admin commands

Users in `admin.groups` or `admin.users` can run these. They are control
commands on the same SSH connection (exec for plain ssh, a channel per
command for the library), take nodesets, and are audit-logged.

| Command | Effect |
|---------|--------|
| `conforward reconnect NODESET` | Drop and reconnect the BMC sessions now, skipping backoff |
| `conforward who [NODESET]` | List attached users with mode, start time, and source address |
| `conforward kick NODESET [--user U]` | Detach users from the console |
| `conforward rekey NODESET` | Forget learned (TOFU) host keys and reconnect, accepting the BMC's current key |

Admin rights don't imply console RW. That still comes from `policy`.

There is no runtime state outside the config files: to stop collecting a
node, remove it from the config (or set `enabled: false` on a group or
override) and reload.

## Client library (`pkg/client`)

The CLI uses it exclusively, which is how the project dog-foods it.

```go
c, err := client.Dial(ctx, "conforward.example:2222", client.WithSSHAgent(), client.WithKnownHosts(path))
defer c.Close()

nodes, _ := c.Nodes(ctx, "node[001-100]")            // state, owner instance, last data time
s, _ := c.Attach(ctx, "node001", client.ReadOnly(), client.Replay(16<<10))
io.Copy(os.Stdout, s)                                  // s implements io.ReadWriteCloser
s.Break(ctx)

// Kafka-side reading, no daemon needed:
r, _ := logs.NewKafkaReader(kcfg)
for rec := range r.Search(ctx, logs.Query{Nodes: "node[001-004]", Since: t0, Until: t1, Grep: re}) { ... }
for rec := range r.Tail(ctx, logs.Query{Nodes: "node[001-004]"}) { ... }
```

### SSH transport details

- One SSH connection per `client.Dial`, and one channel per `Attach` or
  `Tail`. A multi-node attach or tail authenticates once, and authz is
  checked each time a channel opens.
- Two channel types, served by the same handler:
  - `session` (stock OpenSSH): `exec`/`shell` with a command string
    (`node01`, `ro node01`, `tail ...`). Words split on spaces with no
    quoting; nodesets don't need it.
  - `attach@conforward.github.io` (library): JSON open payload
    `{node, mode, replay}`. It supports channel requests
    `mode@conforward.github.io` (`{"mode":"ro"|"rw"}`) and
    `takeover@conforward.github.io`.
- RFC 4335 `break` is the serial break. OpenSSH's own `~B` sends it, so
  plain `ssh` users get break for free.
- Console bytes go on stdout, and service events (BMC lost, user joined,
  mode changed, replay boundary) go on extended data (stderr): text lines
  prefixed `[conforward]` for plain ssh, JSON lines for the library. That
  keeps `ssh svc node01 > file` clean. `exit-status` reports why a session
  ended: 0 ok, 1 error, 2 usage, 3 redirect, 4 denied, 5 kicked. EOF on
  input doesn't detach, so `ssh svc ro node01 </dev/null` keeps streaming.
- A policy reload closes sessions and `tail -f` that lost access (status
  4) and demotes writers that lost rw. A kick or revoke reaches a client
  that stopped reading by closing its channel after 5s.
- Per-channel windows mean a stalled viewer only stalls its own channel. Its
  ring cursor falls behind and drops old data, and the collector is never
  blocked.
- Limits: channels per connection and per user, so full windows (up to about
  2 MiB each) can't blow up memory; unauthenticated handshakes (128, 30s
  timeout), since they may run the keys command; 4 KiB exec commands and
  open payloads; 10000 consoles per `tail -f`. Keepalives drop clients
  that stop answering.
- Control commands (`nodes`, `status`, `tail`, and the admin commands) are
  one channel type each from the library (`nodes@conforward.github.io`,
  ...) with a JSON open payload, and `exec` commands for plain ssh. Both
  stream JSON lines, then `exit-status`. Global requests were rejected
  because their replies are a single message, capped near 256 KiB. No
  gRPC dependency.
- Nodes owned by another instance get a redirect (see Scale-out). There is
  no instance-to-instance proxying in v1.
- The session core (ring cursor, input, break, mode, events) sits behind a
  transport-neutral interface, so a websocket frontend can be added later
  without touching it (see Client transport: SSH vs websocket).
- Collectors use one SSH connection per BMC console. The known
  multi-console BMC selects the console by SSH user, so connections can't
  be shared there anyway.

### Client transport: SSH vs websocket

Websocket would help with:
- **Browsers**: a later web console (xterm.js) needs websocket.
- **Web SSO**: OIDC bearer tokens or Kerberos/SPNEGO.
- **HTTP infrastructure**: reverse proxies, ingress, and HTTP-only
  firewalls.

SSH is better for v1:
- **No install needed**: `ssh -p 2222 svc node01` works anywhere, and
  `~B` break and `~.` already exist.
- **Existing identity**: HPC sites already have SSH keys, SSH CAs, and
  `sss_ssh_authorizedkeys`. A websocket frontend would need its own auth
  (TLS client certs or tokens).
- **Protocol features for free**: multiplexed channels with per-channel
  flow control, stderr for events, exit status, break, and pty and window
  size. Over websocket we'd define our own framing for all of that, or
  open one connection per console.
- **Performance doesn't decide it**: there are dozens of users, not 100k,
  and the cost difference that matters on the BMC side doesn't apply here.

Decision: SSH only in v1. Keep the session core transport-neutral so a
websocket frontend can be added with the web UI.

## CLIs

- `conforward console [--ro] [--replay SIZE] [-e CHAR] NODE`
- `conforward logs search NODESET [--since 2h | --from T --to T] [--grep RE] [--source kafka|file]`
- `conforward logs tail NODESET [--since 5m]`
- `conforward nodes NODESET` / `conforward status`
- Admin: `conforward reconnect|kick NODESET`, `conforward who`
- `conforwardd --config /etc/conforward/conforward.yaml`
- `mockbmc` (done)

Kafka search: hash nodes to partitions (same murmur2 partitioner as the
producer), use `OffsetsForTimes` for `--since`, and read only those
partitions, filtering by key. That is cheap even for large topics as long
as the partition count is reasonable (e.g. 64–256). Output is prefixed with
the host for multi-node queries (`node01: ...`), and `--raw` is available
for one node.

## Credentials

Config values for secrets accept indirection. Plain strings are rejected
unless `allow_plaintext_secrets: true`.

```yaml
password: { file: /etc/conforward/creds/ipmi }   # must be 0600/0400, owned by service user
password: { credential: ipmi }                    # systemd $CREDENTIALS_DIRECTORY/ipmi
password: { env: IPMI_PASSWORD }
password: { vault: { path: secret/data/bmc/ipmi, key: password } }   # later
```

Options, recommended first:

1. **systemd credentials** (`LoadCredentialEncrypted=`, created with
   `systemd-creds encrypt`, sealed to the host key and/or TPM2). Decrypted
   only into the service's private tmpfs. Available on SLES 15 SP7 (systemd
   254), openSUSE 16, and RHEL 10. No extra infrastructure. **Default
   recommendation.**
2. **Files with strict permissions**, checked at load (refuse group/world
   readable). Simple, and works with config management (Ansible Vault,
   SOPS) that drops files in place.
3. **HashiCorp Vault / OpenBao**: short-lived tokens via AppRole or cert
   auth, and fits sites with per-BMC unique passwords. Adds a dependency, so
   v2.
4. **SOPS/age-encrypted YAML fragments**: decryption key delivered via (1).
   Useful for keeping secrets in git.
5. **Per-BMC passwords** derived or looked up from a CSV/YAML map file
   (common for factory-unique BMC passwords), with a template:
   `bmcpassword: { file: "/etc/conforward/creds/bmc/{{ name }}" }`.

Secrets are held in memory only as long as needed and never logged. SSH
private keys support passphrase-less keys in files or via (1), or an
ssh-agent socket.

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
  by default (`:2222`). Access is controlled by SSH auth and policy, not by
  bind address.
- Structured logs via `log/slog` (JSON to journald).

## Profiling and benchmarks

- Benchmarks: ring write/read, record chunking, file sink throughput, Kafka
  batching (against a local `podman` Kafka/Redpanda for integration), authz
  evaluation over large nodesets.
- Fleet scale tests: `CONFORWARD_SCALE_NODES=N` runs the mock fleet against
  the real daemon on loopback (127.x.y.z per node). The mock generator writes
  sequence-numbered lines (`node seq=N`) so sinks can check for loss and
  reordering.
- Targets to validate: 25k consoles/instance at 1 line/s each with <1 core
  and <3 GiB RSS, plus a burst test (all nodes booting at once, ~50 KiB
  each, in 60s).
- IPMI scale needs one UDP socket per mock BMC, so it uses `mockbmc` in a
  separate process (or several) to keep client and server costs apart.

## Build and cgo

- RPMs build with `CGO_ENABLED=1 -tags netgo`. cgo is used only by
  `os/user`, so group lookups go through glibc NSS (sssd, LDAP, files).
  `netgo` keeps DNS resolution in pure Go.
- `CGO_ENABLED=0` (or `-tags osusergo`) gives a fully static, pure-Go
  binary. `os/user` then reads only `/etc/passwd` and `/etc/group`. Sites
  using that build with sssd/LDAP should put groups in SSH certificates
  (`groups@conforward.github.io`) or in local files.
- `conforwardd --version` and `conforward status` report which lookup
  is compiled in (`nss` or `files`), and the daemon logs it at startup.
- README and the RPM docs describe both builds. CI tests both.

## Packaging

- goreleaser (nfpm built-in) produces RPMs for `x86_64` and `aarch64`:
  - `conforward` (daemon + CLI + systemd unit + sysusers.d + tmpfiles.d +
    default config marked `%config(noreplace)`)
  - `conforward-mockbmc` (optional)
- Per-distro differences are small. Unit paths are the same. RHEL 10 and
  openSUSE 16 use `sysusers.d`. SLES 15 SP7 supports sysusers too, but we
  add `%pre` fallback scripts. A separate goreleaser `nfpms` entry per
  distro sets `release` suffixes (`.el10`, `.sles15`, `.suse16`).
- Hand-written `.spec` (Go vendored tarball) for OBS/Koji builds can come
  later if wanted.
- systemd unit hardening: `DynamicUser=no` (stable owner for logs),
  `User=conforward`, `ProtectSystem=strict`, `ReadWritePaths=/var/log/conforward
  /var/lib/conforward`, `LoadCredentialEncrypted=`, `LimitNOFILE=1048576`,
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` only if the console port is <1024.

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

Verified against real tools (interop tests skip when the tools are absent):
OpenSSH (password and key), ipmitool 1.8.19 (`mc info`, `sol info`,
`sol activate` / `~.`, busy, `sol deactivate`, bad password, unsupported
suite), and FreeIPMI ipmiconsole 1.6.19 (SOL on suites 3/17, `&.`, bad
password, `--dont-steal`, "SOL session stolen" notification), and websocat
1.14.2 (Basic auth, bad password, mTLS, foreign CA rejected, strict mode
with and without a cert; set `WEBSOCAT=` to point at a binary). FreeIPMI
rejects ports ≥ 32768, so its tests bind low ports. `ipmitool -t/-b` against
the mock currently fails with "Invalid command" (no Send Message support).
See Bridged IPMI SOL.

Coverage: console 100%, ipmibmc 100%, wsbmc 100%, pki 100%, sshbmc 98.8%,
fleet 97.8%, mockbmc 93.8%. The remaining lines are error paths that can't be triggered
deterministically.

## Decisions

1. **Groups**: cgo `os/user` (glibc NSS) in RPM builds, pure Go with
   `CGO_ENABLED=0`. Documented in Build and cgo.
2. **Sharding**: weighted rendezvous hashing over a static member list in
   v1; dynamic membership later uses the same function.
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
    (`node_inventory`, phoenix-compatible) with Jinja values; a minimal
    `nodes.yaml` is required. No external lookup in v1.
11. **Admin**: reconnect, who, kick, and rekey, gated by `admin.groups`/
    `admin.users`. No disable/enable; all state lives in config files.
12. **Escape**: `~`, changeable with `-e`.
13. **Listeners**: SSH frontend on all interfaces. Metrics/pprof on
    localhost by default, with optional TLS/mTLS.
14. **Client transport**: SSH only in v1, with a transport-neutral session
    core.

## Open questions

1. **Several consoles behind one BMC**: SSH selects by user (`n0@`,
   `n1@`). That BMC has no websocket console (probed: no console paths,
   nothing in Redfish) and no IPMI, so it is SSH-only. Its SSH session
   limit can't be tested on the running system, so `bmc_limits` defaults to
   unlimited there and the collector treats a refused or dropped login as
   busy (backoff, no retry storm). The SSH mock has a per-user console mode
   to match.
2. **Websocket as the OpenBMC default**: decide after benchmarking it
   against SSH.
3. **Bridged IPMI (Apollo 80)**: deferred past v1. Confirm the exact
   `-t/-b` (or `-T/-B`) addressing and the chassis BMC's session limit
   before implementing.
4. **Websocket mTLS on real hardware**: not yet verified.
