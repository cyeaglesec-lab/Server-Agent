#!/bin/sh
# Runs INSIDE a throw-away container as root: plants one problem per check family, then runs
# the doctor as a normal user and as root. Usage: doctor-container.sh <label>
set -eu
label="$1"; W=/work; OUT=$W/out; mkdir -p "$OUT"
echo "== $label: $(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r)"

# real package metadata so the updates check has something to look at
if command -v apt-get >/dev/null; then apt-get update -qq >/dev/null 2>&1 || true
elif command -v dnf >/dev/null; then dnf -q makecache >/dev/null 2>&1 || true; fi

# --- planted problems (one or more per check family) ---
mkdir -p /etc/ssh/sshd_config.d /etc/sudoers.d /etc/cron.d /srv/app /etc/redis
echo 'Include /etc/ssh/sshd_config.d/*.conf' > /etc/ssh/sshd_config
printf 'PermitRootLogin yes\nPermitEmptyPasswords yes\nX11Forwarding yes\nMaxAuthTries 10\n' > /etc/ssh/sshd_config.d/99-planted.conf   # ssh
useradd -m alice 2>/dev/null || true
useradd -o -u 0 -g 0 -M -s /bin/sh toor 2>/dev/null || true                                  # accounts: second uid 0
passwd -d alice >/dev/null 2>&1 || true                                                      # accounts: empty password
echo 'alice ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-planted; chmod 440 /etc/sudoers.d/90-planted
printf 'DB_PASSWORD=not-a-real-secret\n' > /srv/app/.env; chmod 644 /srv/app/.env                # files: .env readable
printf '* * * * * root /tmp/.x/run.sh\n' > /etc/cron.d/planted; chmod 666 /etc/cron.d/planted    # files + persistence
cp /bin/true /tmp/rootme; chmod u+s /tmp/rootme                                              # files: suid in /tmp
cp /bin/sleep /tmp/ghost; /tmp/ghost 3600 & sleep 0.5; rm /tmp/ghost                         # persistence: deleted binary
echo 'bind 0.0.0.0' > /etc/redis/redis.conf                                                  # network: redis, no password
$W/plant listen 6379 5432 &
$W/plant docker-socket /var/run/docker.sock &                                                # docker
sleep 1

run() { # run <name> <command...>: saves output and exit code
  name="$1"; shift
  rc=0; "$@" > "$OUT/$label-$name" 2>&1 || rc=$?
  echo "exit code: $rc" > "$OUT/$label-$name.rc"
}
run user.txt su -s /bin/sh alice -c "$W/darkeagle doctor --no-color"
run user.json su -s /bin/sh alice -c "$W/darkeagle doctor --json"
run root.txt "$W/darkeagle" doctor --no-color
run root.json "$W/darkeagle" doctor --json
echo "done $label"
