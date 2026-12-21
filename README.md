# darkeagle (Linux server tool)

Dark Eagle for Linux servers: one small static binary that looks at the machine **under** your app,
the way the [Node SDK](../Node-SDK/README.md) looks at the app itself. Status: **0.1.0, pre-1.0.**

- `darkeagle doctor` checks this server and tells you, in plain words, what to fix. Read-only, no account, no network.
- `darkeagle agent` (optional, needs a Dark Eagle account) sends host events such as SSH logins and new
  listening ports to Dark Eagle, where they are grouped into incidents. See [Agent](#agent).

No runtime needed on the server: Go, standard library only, `CGO_ENABLED=0`, Linux amd64 and arm64.

## What it never does

- It never changes anything on the machine. `doctor` only reads. The agent only reads, and only
  `agent install` / `agent uninstall` (which you run yourself, as root) write.
- It never opens a listening port. The agent connects out over HTTPS and nothing else.
- It never runs commands that arrive from the network. There is no remote shell and no remote config. The program updates only when you run `darkeagle update` yourself.
- It never sends file contents, passwords, keys, command lines, environment variables or log text
  beyond the few parsed fields listed in [`docs/host-protocol.md`](docs/host-protocol.md).
- `doctor` never prints secrets. Findings carry names and counts only ("1 .env file in /srv/app"),
  never the file's content or its full path.

## Doctor

```bash
darkeagle doctor                    # as a normal user: works, and lists what it had to skip
sudo darkeagle doctor               # full picture
darkeagle doctor --json             # stable, versioned output: docs/doctor-output.schema.json
darkeagle doctor --only ssh,network # run some checks (ids below)
darkeagle doctor --no-color
```

It prints a score out of 100, a one-line verdict, a short "fix these first" list, then every finding
grouped by severity. Each finding says what is wrong, why it matters, and gives the exact commands.

Exit code: `0` nothing above low, `1` something medium or worse, `2` the tool itself failed (bad flags, unknown check id).

**Without root** the tool still runs. Checks that need root say so under "Skipped, because they need root"
(sudoers, `/etc/shadow`, firewall rules, other users' processes and files) and are never reported as failures.

| Check id | Looks at |
|---|---|
| `ssh` | root login, password logins, empty passwords, protocol 1 and weak ciphers, X11, MaxAuthTries (`sshd -T` as root, else the config files) |
| `network` | databases and caches (Postgres, MySQL, Redis, MongoDB, Elasticsearch, memcached, etcd), the Docker API and the kubelet listening beyond localhost, with the program behind the port when readable |
| `firewall` | ufw, firewalld, nftables, iptables: active or not |
| `updates` | pending security updates (apt, dnf), automatic updates, reboot needed, kernel age |
| `accounts` | extra uid 0, empty passwords, `NOPASSWD` sudo, unused login accounts, authorized_keys count and permissions |
| `files` | world-writable files in `/etc` and web roots, unusual setuid programs, `.env` files and private keys readable by others (permissions only, never opened) |
| `persistence` | cron and systemd units changed recently or running from `/tmp`, processes running from `/tmp` or from a deleted file |
| `docker` | who can use the Docker socket; containers that are privileged, share the host network/PID, publish database ports, or use unpinned images |
| `logging` | persistent logs, auditd, time sync |
| `kernel` | ASLR, rp_filter, unexpected ip_forward, suid_dumpable |

### How the score works

`score = 100 - penalties`, never below 0. Penalties are capped per severity so one noisy class cannot hide the rest:

| Severity | Each | Cap |
|---|---|---|
| critical | 30 | 60 |
| high | 10 | 30 |
| medium | 3 | 15 |
| low | 1 | 5 |

Critical means someone could use it right now (empty SSH passwords, an open Docker socket, Redis open to the
internet with no password). High means a serious problem to fix this week. Medium and low are tidy-ups.

### Limits you should know about

- It is best effort and read-only. A clean report is not a guarantee, and it is not a penetration test.
- "Pending updates" use the package metadata already on the machine; it does not run `apt update` for you.
- `network` sees listening sockets, not whether a firewall in front of them blocks the port.
- Redis and MongoDB "no password" is judged from their config files by presence of a setting, never by connecting.
  If the config cannot be read, the finding says so and is `high`, not `critical`.
- The kernel check reads the running kernel, so inside a container it reports the host's.

## Agent

A small background service that sends what happens on this host to Dark Eagle, so brute-force logins,
a new open port or a new account show up as an incident instead of staying in a log nobody reads.

```bash
curl -fsSL https://raw.githubusercontent.com/cyeaglesec-lab/Server-Agent/main/scripts/install.sh | sudo sh -s -- --key de_...

# or, with the binary already on the server:
sudo darkeagle agent install --key de_...     # key from the API keys page; use --key - to read it from stdin
darkeagle agent status                         # connected? last event? which collectors run?
darkeagle agent test-event                     # send one test event right now
sudo darkeagle agent uninstall                 # removes everything the install created
```

### Updating

```bash
darkeagle update --check     # is there a newer release? changes nothing, no root needed
sudo darkeagle update        # download, verify, replace the binary, restart the service
```

`update` asks GitHub which release is latest, downloads the binary for this CPU together with `SHA256SUMS` and
`SHA256SUMS.minisig`, and installs it only if **both** checks pass: the binary's SHA-256 matches the list, and the
list carries a valid minisign signature from the Dark Eagle release key, whose public half is built into the program
(the same key as `scripts/install.sh`). It refuses an older or equal version, writes the new file next to the old one
and renames it over it (atomic), has the new program rewrite the service file if a release needs new permissions,
then restarts the service. Needs root; as a normal user it says so and changes nothing.

**There are no automatic updates, on purpose.** A program that replaces itself in the background is exactly what a
supply-chain attack wants; here a person decides, and every update is still checked against the signature.
(Running the install command again with your key also upgrades, and works on machines where `update` cannot reach GitHub.)

`install` does five things, and prints each one: copies the binary to `/usr/local/bin/darkeagle`, creates the
unprivileged user `darkeagle-agent` (groups `adm` and `systemd-journal`, no shell, no home), writes
`/etc/darkeagle/agent.env` (mode 600, root only), installs a hardened systemd unit and starts it. Then it sends
one test event and says plainly whether it is **connected**, or why not (key rejected, no route to the API).
`uninstall` removes only what the install recorded; a binary or user that existed before stays.

### What it watches

| Collector | Event | Source |
|---|---|---|
| `ssh` | `host.ssh_auth` | journald (`sshd`), or `/var/log/auth.log`, or `/var/log/secure`; failed attempts are counted once per connection, also on key-only servers (`Invalid user`, closed before login) |
| `sudo` | `host.sudo` | the same log source |
| `accounts` | `host.account_change` | size and mtime of `/etc/passwd`, `group`, `shadow` (never opened) |
| `ports` | `host.port_listen` | `/proc/net/tcp`, `tcp6`; program name from `/proc/<pid>/comm` |
| `persistence` | `host.persistence_change` | names and mtimes in cron dirs and `/etc/systemd/system` |
| `files` | `host.file_changed` | SHA-256 baseline of `sshd_config(.d)`, `sudoers(.d)`, `authorized_keys`, `ld.so.preload`, `pam.d`, `/etc/crontab`; see below |
| `docker` | `host.container_start` | the Docker socket; **off by default**, see below |
| `doctor` | `host.doctor_result` | `darkeagle doctor` every 6 h: finding ids and severities only |
| `metrics` | `host.metrics` | once a minute: CPU %, memory %, swap %, load, uptime, network bytes per second and how full each real disk is (`/proc/stat`, `meminfo`, `loadavg`, `/proc/net/dev`, `statfs`). Numbers and mount points only; turn it off with `DARKEAGLE_COLLECTORS=all,-metrics` |
| (always on) | `host.heartbeat` | at start, then every 15 min; lets the portal say "a server stopped reporting". Also carries `fail2ban`: `active` / `installed` / `missing`, and `sshdJail` when readable (see below) |

Each event has a fixed small set of fields ([`docs/host-event-schema.json`](docs/host-event-schema.json),
closed: nothing else can be sent). Examples of what is **not** in them: log lines, usernames that do not exist
on the machine (sent as `invalid`, because attackers type passwords into the user field), sudo arguments,
file names outside cron/systemd, container environments or command lines.

### File integrity (`files`)

Watched: `/etc/ssh/sshd_config` and `sshd_config.d/*`, `/etc/sudoers` and `sudoers.d/*`, `/root/.ssh/authorized_keys` and
`/home/*/.ssh/authorized_keys`, `/etc/ld.so.preload`, `/etc/pam.d/*`, `/etc/crontab`. (passwd, shadow, group and cron/systemd
jobs already have their own collectors.) The agent keeps a SHA-256 of each file in its state directory
`/var/lib/darkeagle-agent` (mode 700, owned by the agent user, removed by `uninstall`). The first run only records that
baseline and sends nothing; after that, a file that appears, changes or disappears becomes one `host.file_changed` event with
the **path and the kind of change (`created`, `modified`, `removed`)**. The content and the hash are never sent. The baseline
survives restarts, so a change made while the agent was stopped is reported when it starts again.

The agent runs without privileges, so it can only see what an ordinary user can see. `sshd_config`, `pam.d`, `ld.so.preload` and
`/etc/crontab` are normally world-readable and are hashed. Files it may look at but not read (usually `/etc/sudoers`) are
tracked by size and modification time instead. Files it cannot even see (`/etc/sudoers.d/`, `/root/.ssh/`, and `authorized_keys`
under home directories that are not world-searchable) are skipped quietly. Giving the agent more reach would mean giving it
`CAP_DAC_READ_SEARCH`, which lets it read every file; the installer does not do that.

### fail2ban (read-only)

Every heartbeat says whether fail2ban is `active` (service running), `installed` (program present, not running) or `missing`.
When active, the agent also runs `fail2ban-client status` as its own unprivileged user and, only if that works, adds
`sshdJail: true|false`. fail2ban's control socket is normally root-only, so most servers will not report `sshdJail`. The agent
never installs, configures or restarts fail2ban and has no sudo rights.

### Configuration

`/etc/darkeagle/agent.env`, read by systemd (the agent process itself reads only its environment):

| Variable | Default | |
|---|---|---|
| `DARKEAGLE_API_KEY` | required | `de_` + 43 characters |
| `DARKEAGLE_API_URL` | `https://api.dark.cyeagle.io` | plain `http://` only for loopback (tests) |
| `DARKEAGLE_SERVICE` | the host name | how this machine is named in the portal |
| `DARKEAGLE_ENVIRONMENT` | `production` | |
| `DARKEAGLE_COLLECTORS` | `all,-docker` | e.g. `ssh,sudo,ports`, or `all,-persistence`; `-metrics` stops the minute readings |
| `DARKEAGLE_DOCTOR_INTERVAL` | `6h` | at least `1m`, or `0` to turn the re-run off |
| `DARKEAGLE_AUTH_LOG` | auto | force a log file instead of journald |
| `DARKEAGLE_STATE_DIR` | `/var/lib/darkeagle-agent` (systemd's `StateDirectory`) | where the file-integrity baseline is kept; without one it lives in memory only |

After editing: `sudo systemctl restart darkeagle-agent`.

### How it behaves

- **Outbound HTTPS only.** No listening port, nothing is ever pulled from the network and executed.
- **Never blocks the host.** Events go into a bounded in-memory queue; if the API is slow or down the agent
  retries a batch five times with backoff, then gives it up; when the queue is full new events are dropped. Either way it tells the API how many were lost (`dropped`),
  the same protocol as the Node SDK. A rejected key (401) stops sending for good and `agent status` says so.
- **Small.** Measured on Debian 12 under systemd: about 11 MB resident (peak 11 MB, including a doctor run), 0.1% CPU idle;
  `MemoryMax=64M` in the unit is the hard ceiling.
- **Hardened unit.** `NoNewPrivileges`, empty `CapabilityBoundingSet`, `ProtectSystem=strict`,
  `ProtectHome=read-only`, `PrivateTmp`, `PrivateDevices`, kernel protections, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.

### Things to know

- Scanners that only probe (connect, offer a key, disconnect) leave `Invalid user ...` / `Connection closed` lines but
  no `Failed password`. Those are not reported as failures yet; only real failed and accepted logins are.
- The agent runs as a normal user, so its doctor re-run skips the checks that need root and reports
  `ranAsRoot: false`. Run `sudo darkeagle doctor` yourself for the full picture.
- `PrivateTmp` means it does not see other programs' `/tmp`; the persistence collector therefore covers
  cron and systemd, not `/tmp`.
- **Docker collector.** Reading the Docker socket is root-equivalent, so the installer does not give it access.
  To use it, add the `darkeagle-agent` user to the `docker` group yourself and set `DARKEAGLE_COLLECTORS=all`.
- Without a Dark Eagle account `doctor` is the whole product; the agent needs a key.
- `scripts/install.sh` downloads a release binary, verifies the minisign signature on `SHA256SUMS` (when `minisign`
  is installed) and the SHA-256 of the binary. By default it downloads from this repository's GitHub releases (the repository has to be public for that);
  `DARKEAGLE_RELEASE_URL` points it elsewhere. `scripts/release.sh VERSION` builds the files it expects; the `release` workflow does the same on a `v*` tag.

What the Dark Eagle API has to accept and what rules it should run on these events:
[`docs/host-protocol.md`](docs/host-protocol.md).

## Build and test

Go is not required on the host. `scripts/dgo.sh` runs the toolchain in a `golang` container:

```bash
scripts/dgo.sh go vet ./... && scripts/dgo.sh go test ./...
test/run-doctor-containers.sh      # Debian 12, Ubuntu 24.04, Rocky 9 with planted problems; output in dist/out/
test/systemd-container.sh          # real systemd: install the agent, produce events, check the mock ingest, uninstall
test/install-sh.sh                 # scripts/install.sh checksum handling
```

Unit tests build a throw-away fixture tree per case (files, modes, ages, symlinks) and canned command
output, so they need no real host. Every check reads the host only through `internal/doctor/env.go`.
