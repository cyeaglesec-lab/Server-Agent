# Dark Eagle host protocol, v1

What `darkeagle agent` sends, and what the Backend has to add to accept, store and judge it.
The agent speaks the **same ingest API as the Node SDK** (`POST /v1/events`, bearer key, batching,
retry, idempotent event ids, `dropped` accounting; see `Node-SDK/docs/ingest-protocol.md`).
This page only covers what is **different**. The authoritative description of the body is
[`host-event-schema.json`](./host-event-schema.json) (JSON Schema draft-07, closed: unknown fields are errors).
`test/mockingest` is a small server that enforces it; the Backend can reuse the schema file as it is.

## Differences from the SDK envelope

| Field | Agent value | Backend must |
|---|---|---|
| `sdk.name` | `darkeagle-agent` | accept it (today an SDK-name whitelist may reject it) |
| `sdk.language` | `go` | add `go` to the language enum |
| `sdk.runtime` | `go1.xx linux/arm64` | accept the free text |
| `service` | `DARKEAGLE_SERVICE`, else the **host name** | treat as "one service = one machine"; no separate host id exists |
| `host` | new optional object `{ "name": "web-01", "os": "Debian GNU/Linux 12 (bookworm)" }` | accept and store the two strings (closed, max 253 / 128 chars) |
| `events[].type` | `host.*` (below) plus `sdk.test` | whitelist the new types |
| `User-Agent` | `darkeagle-agent/<version>` | nothing |

A `host.*` type the server does not know must be answered `202` with `ignored`, like any unknown type;
that is why the **install check sends `sdk.test`**, not a host event (a 202 for an unknown type would
look the same as success).

## Event types

All events also carry `id` (UUID v4, created once, resent unchanged on retry) and `ts` (UTC, ms).
Rates below are for a normal server; the agent caps what it sends (see "Limits").

| Type | Fields | Meaning |
|---|---|---|
| `host.ssh_auth` | `outcome` accepted\|failed, `method` password\|publickey\|keyboard-interactive\|hostbased\|gssapi\|none\|other, `user`, `userExists`, `ip` | One sshd login result. `user` is the real name **only if sshd says the account exists**; otherwise the literal `invalid` (attackers type passwords into the user field). `ip` is the source address when sshd logged one. `failed` with method `none` = the connection named an account (`Invalid user …`) or gave up before logging in (`Connection closed … [preauth]`, `maximum authentication attempts exceeded`): the only trace a key-only server leaves. Counted **once per connection**; each real `Failed password/publickey …` guess is still one failure. Probes that never named a user are not reported. |
| `host.sudo` | `outcome` success\|failure, `user`, `targetUser`, `command` | One sudo use. `command` is the **program name only** (basename), never arguments. |
| `host.account_change` | `file` passwd\|group\|shadow, `change` added\|removed\|modified | The account database changed. **No names**: the agent only watches file size and mtime, it never opens these files. `added` = file grew, `removed` = file shrank, `modified` = same size, new mtime (e.g. a password change in `shadow`). |
| `host.port_listen` | `port`, `proto` tcp\|tcp6, `addr`, `scope` all\|loopback\|private\|public, `process`, `initial` | A TCP listener. `process` is the program name when the agent may read `/proc/<pid>/comm`. `initial:true` = it was already listening when the agent started (a baseline, capped at 200); `false` = **new since start**. |
| `host.persistence_change` | `kind` cron\|systemd_service\|systemd_timer, `change` added\|modified\|removed, `name` | A cron file or systemd unit appeared, changed or disappeared. Only the file **name**; contents are never read. |
| `host.container_start` | `name`, `image`, `privileged`, `hostNetwork`, `hostPid`, `mountsDockerSock`, `publicPorts[]`, `initial` | A Docker container is running. Needs the agent to reach the Docker socket (off by default; see Privacy). Env vars and command lines are never read. |
| `host.doctor_result` | `score`, `ranAsRoot`, `skipped`, `counts{critical,high,medium,low}`, `findings[{id,severity}]` | Result of `darkeagle doctor` run by the agent (at start, then every 6 h). **Finding ids and severities only**, no evidence. |
| `host.heartbeat` | `fail2ban` active\|installed\|missing, `sshdJail` (optional, boolean) | Proof of life: sent right after start, then every 15 min, regardless of what else happens. `fail2ban` is on every heartbeat (service running / program present but not running / absent). `sshdJail` is present only when fail2ban is active **and** the agent could read `fail2ban-client status` without root (rare: the socket is normally root-only); absent means unknown, not false. |
| `host.metrics` | `cpuPercent`, `cores`, `load1`, `memUsedPercent`, `memTotalMb`, `swapUsedPercent`, `uptimeSeconds`, `netRxBytesPerSec`, `netTxBytesPerSec`, `disks[{mount, usedPercent, totalGb}]` | How loaded the machine is, **once a minute** (about 1 440 events a day per host; keep them out of event feeds and totals, and prune them after 30 days). Every field is optional. `cpuPercent` and `net*` are rates over the previous reading, so the **first event after a start leaves them out**. `memUsedPercent` counts `MemAvailable`, not `MemFree`. `disks` lists real filesystems only (ext4, xfs, btrfs, zfs...), once per device, at most 8, never tmpfs/overlay/container storage. Never process names, paths other than mount points, or users. It is the strongest sign of life: a host that sent one in the last 3 minutes is up. |
| `host.file_changed` | `path`, `change` created\|modified\|removed | A watched file (sshd_config(.d), sudoers(.d), authorized_keys, ld.so.preload, pam.d/*, /etc/crontab) was created, changed or removed. Path (≤ 256 chars) and kind only; no content, no hash. The first run after install records a baseline and sends nothing; the baseline persists, so a change made while the agent was down is reported at its next start. Files the agent user cannot read but can stat (e.g. /etc/sudoers) are compared by size+mtime; files it cannot see are never reported (so absence of events is not proof of no change). `/home/<user>/.ssh/authorized_keys` paths contain an existing local account name. |
| `sdk.test` | none | Install / `test-event` check. |

## What the Backend session has to add

1. **Whitelist** the `host.*` types (the seven original ones, `host.heartbeat` and `host.file_changed`), the `go` language, the `host` object. Reuse `host-event-schema.json` as the validator (it is the same envelope plus these types).
2. **Parse and store** each type in its own typed columns (or one JSONB table keyed by type). Suggested indexes: `(service, ts)`, `(type, ts)`, and `ip` for `host.ssh_auth`.
3. **Retention.** Suggest 30 days for `host.ssh_auth` (volume: an internet-facing sshd sees thousands of failures a day), 90 days for the rest, `host.doctor_result` forever (it is the trend line).
4. **Dedupe** on `(organization, id)` exactly as for the SDK. The agent re-sends the same ids and counts abandoned batches in `dropped`.
5. **Classify as personal data.** `ip` (source addresses) and `user` (real account names, only existing accounts) are personal data; apply the same retention and export rules as `userHash`/`ip` from the SDK.
6. **Silence detection.** The agent sends `host.heartbeat` right after start and every 15 min. A host that has sent one in the last 24 h and then goes 45 min without one is "silent" (`host_silent`); hosts whose agent never sent a heartbeat (older agents) are never flagged.
7. **Threat rules** (first set; thresholds are suggestions to tune on real data):

| Rule | Input | Suggested condition | Severity |
|---|---|---|---|
| SSH brute force | `host.ssh_auth` failed | ≥ 10 failures from one `ip` in 5 min, or ≥ 30 from any ips for one host in 5 min | medium; high if any attempt targets an existing user (`userExists:true`) |
| SSH success after failures | `host.ssh_auth` accepted | an accepted login from an `ip` that had ≥ 5 failures in the previous 30 min, or accepted `password` login for `root` | high / critical |
| New listening port | `host.port_listen` `initial:false` | any, especially `scope` all or public, and ports that are not 22/80/443; escalate if `process` is a shell or interpreter | medium; high for public + unusual process |
| New account | `host.account_change` `file:passwd`, `change:added` | any, followed by `shadow` modified within a minute = account with a password | high |
| Account removed or password changed | `file:shadow` `modified` or `passwd` `removed` | any outside a maintenance window | low / medium |
| Sudo failures | `host.sudo` failure | ≥ 3 in 10 min for one user | medium |
| New persistence | `host.persistence_change` added/modified | any | medium; high when the same host also had a new port or account in the last hour |
| Risky container | `host.container_start` | `privileged`, `hostPid`, `mountsDockerSock`, or `hostNetwork` with `initial:false` | high |
| Doctor regressions | `host.doctor_result` | a finding id with severity critical that was not in the previous result; score drop of ≥ 15 | follow the finding severity |

`initial:true` events must **never** raise "new" alerts: they describe what was already there. They exist so the portal can show the baseline ("these ports were open when the agent started") and so the first
`initial:false` event is meaningful.

## Limits the agent keeps (the Backend can rely on them)

- ≤ 100 events and ≤ 1 MiB per request; gzip when the JSON is ≥ 1 KiB.
- Bounded queue in memory (10 000 events); when full, new events are dropped and counted in the next batch's `dropped`.
- Startup baselines: ≤ 200 `host.port_listen` and the running containers with `initial:true`; one `host.doctor_result` right after start.
- 5 attempts per batch (0.5, 1, 2, 4 s, jittered), `429` honours `Retry-After` (cap 60 s) without using an attempt; `401` stops the sender for good (the agent stays running and `agent status` says the key was rejected); other `4xx` drop the batch.
- If the API is down, the agent pauses 5 s, doubling to 5 min between tries, so it never hammers the API.

## Install flow (what the portal page can say)

```
curl -fsSL https://get.dark.cyeagle.io/install.sh | sudo sh -s -- --key de_…     # or: sudo darkeagle agent install --key de_…
```
The installer sends one `sdk.test` event and prints either "Connected: Dark Eagle accepted a test event." or the plain reason
it could not. The portal's "waiting for first event" state can key off `sdk.test` plus the first `host.doctor_result`
(which arrives within a minute of the service starting).

## Privacy (what the agent never does)

- Never opens `/etc/passwd`, `/etc/group`, `/etc/shadow`, cron files or unit files: it reads their size and mtime only.
- File integrity (`host.file_changed`) reads the watched config files (sshd_config, pam.d, authorized_keys, ...) **to hash them locally**; only the path and the kind of change are sent, and the hashes stay in `/var/lib/darkeagle-agent/file-baseline.json` (mode 600). Fail2ban is only observed (`systemctl is-active`, `fail2ban-client status`); nothing is ever installed, started or changed.
- Updates are manual (`sudo darkeagle update`), verified by SHA-256 and a minisign signature against the release key built into the program. The agent never updates itself.
- Never sends a log line. It parses a line in memory and sends the fields in the table; the rest is discarded.
- Never sends an invalid (non-existent) username, a sudo command's arguments, a container's environment or command.
- Never listens on a port, never runs a command it received from the network, never writes on the host except its own status file in `/run/darkeagle-agent/` and its baseline in `/var/lib/darkeagle-agent/`.
- Runs as the unprivileged `darkeagle-agent` user in groups `adm` (read `/var/log/auth.log`) and `systemd-journal`, with no capabilities (`CapabilityBoundingSet=` empty), `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`, address families limited to IP and Unix, `MemoryMax=64M`.
- The Docker collector needs the Docker socket, which is root-equivalent. The installer **never** adds the agent to the `docker` group; the collector is off unless the operator grants access and sets `DARKEAGLE_COLLECTORS=all`.

Consequences to know: `PrivateTmp` means the agent does not see other processes' `/tmp`; as a non-root user the embedded doctor skips its root-only checks and says so in `skipped` / `ranAsRoot:false`.

## Open questions for the Backend session

1. ~~Heartbeat or "last seen"?~~ Decided: explicit `host.heartbeat` every 15 min (agent v0.1.1).
2. **`host` object and `language:"go"`.** Will the ingest accept them, or answer `422`? If the server would rather keep one envelope, `host` can move into `service` (host name) and `sdk.runtime` (os) with no loss.
3. **Names in `account_change`.** The agent sends no account names because it does not read the files. Is "an account was added" enough for the alert, or should the (opt-in) agent send the new user name? That needs the agent to read `/etc/passwd` content, a privacy change to decide deliberately.
4. **`service` = host name.** One service per machine, or should several hosts of one service share a `service` and be told apart by `host.name`? The installer supports `--service`.
5. **Retention and volume per plan.** `host.ssh_auth` is the high-volume type; does the server want a per-organization rate limit (the agent already batches, but a bot-net can produce 100 events/s on one host)?
6. **Time window for dedupe.** The agent only re-sends on failure within about a minute, but agent restarts after a crash re-baseline (`initial:true`). Is 24 h dedupe on `(organization, id)` enough, or should "initial" events dedupe on `(host, type, port)`?
7. **Releases.** A minisign release key exists (public half is in `scripts/install.sh`, private half is held by the repo owner). Where do releases and `install.sh` live (GitHub Releases or `get.dark.cyeagle.io`)?
