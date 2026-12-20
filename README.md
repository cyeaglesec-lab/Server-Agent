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
- It never runs commands that arrive from the network. There is no remote shell, no remote config, no updater.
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

The agent is described in [`docs/host-protocol.md`](docs/host-protocol.md) (what leaves the machine,
what the Dark Eagle API must accept). Install, uninstall and the privacy details are added there and in
this README as stage 2 lands.

## Build and test

Go is not required on the host. `scripts/dgo.sh` runs the toolchain in a `golang` container:

```bash
scripts/dgo.sh go vet ./... && scripts/dgo.sh go test ./...
test/run-doctor-containers.sh      # Debian 12, Ubuntu 24.04, Rocky 9 with planted problems; output in dist/out/
```

Unit tests build a throw-away fixture tree per case (files, modes, ages, symlinks) and canned command
output, so they need no real host. Every check reads the host only through `internal/doctor/env.go`.
