#!/bin/bash
# Runs inside the systemd container (see systemd-container.sh). Prints PASS/FAIL lines and measurements.
KEY=de_TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT   # fake: de_ + 43 characters
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

/src/dist/mockingest "$KEY" >/tmp/mock.log 2>&1 &
sleep 1
URL=$(awk '/^URL/{print $2}' /tmp/mock.log)
echo "mock ingest at $URL"

# fixtures before install: a real user, sshd, sudo rule
useradd -m -s /bin/bash alice
mkdir -p /home/alice/.ssh && ssh-keygen -q -t ed25519 -N '' -f /tmp/alice_key && cp /tmp/alice_key.pub /home/alice/.ssh/authorized_keys
chown -R alice: /home/alice/.ssh && chmod 700 /home/alice/.ssh
echo 'alice ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/alice
mkdir -p /run/sshd && systemctl start ssh 2>/dev/null || /usr/sbin/sshd
sleep 1

echo "== install =="
/src/dist/darkeagle-linux-arm64 agent install --key "$KEY" --url "$URL" | tee /tmp/install.txt
check "install says connected"            "grep -q '^Connected' /tmp/install.txt"
check "env file is 600 root"              "[ \"\$(stat -c '%a %U' /etc/darkeagle/agent.env)\" = '600 root' ]"
check "user created in adm + journal"     "id -nG darkeagle-agent | tr ' ' '\n' | grep -qx adm && id -nG darkeagle-agent | tr ' ' '\n' | grep -qx systemd-journal"
check "service is active"                 "systemctl is-active --quiet darkeagle-agent"
sleep 4
PID=$(systemctl show -p MainPID --value darkeagle-agent)
check "runs as darkeagle-agent"           "[ \"\$(ps -o user= -p $PID)\" = 'darkeagle-agent' ]"
check "no capabilities"                   "grep -q '^CapEff:.0000000000000000' /proc/$PID/status"
check "NoNewPrivileges set"               "grep -q '^NoNewPrivs:.1' /proc/$PID/status"
check "listens on nothing"                "! ss -ltnp 2>/dev/null | grep -q \"pid=$PID,\""
check "state dir is 700 and the agent's own" "[ \"\$(stat -c '%a %U' /var/lib/darkeagle-agent)\" = '700 darkeagle-agent' ]"
check "file baseline written (600)"       "[ \"\$(stat -c '%a' /var/lib/darkeagle-agent/file-baseline.json)\" = '600' ]"
check "cannot read the env file"          "! su -s /bin/sh darkeagle-agent -c 'cat /etc/darkeagle/agent.env' 2>/dev/null"

echo "== generate host events =="
# real sshd traffic: invalid user, failed password for a real user (no password available), accepted key
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 attacker@127.0.0.1 true 2>/dev/null
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o PreferredAuthentications=password alice@127.0.0.1 true 2>/dev/null
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -i /tmp/alice_key alice@127.0.0.1 true 2>/dev/null
# a syslog-shaped line from sshd for a failed password (the real daemon never gets a password in BatchMode)
logger -t sshd -p auth.info "Failed password for invalid user Sup3rSecret from 198.51.100.7 port 4000 ssh2"
logger -t sshd -p auth.info "Failed password for root from 198.51.100.7 port 4001 ssh2"
su alice -c 'sudo -n /usr/bin/id >/dev/null'
echo "# tampered" >>/etc/ssh/sshd_config        # file integrity: modified
printf 'auth sufficient pam_permit.so\n' >/etc/pam.d/evil   # file integrity: created
useradd bob; groupadd ops
(nc -l 4444 >/dev/null 2>&1 &) ; sleep 0.5
echo '* * * * * root /bin/true' >/etc/cron.d/sneaky
printf '[Service]\nExecStart=/bin/true\n' >/etc/systemd/system/sneaky.service
sleep 80   # slowest poll is persistence (60 s), plus the 5 s batch interval; the doctor run starts 30 s after boot

echo "== what the mock ingest received =="
sort /tmp/mock.log | grep -E '^(EVENT|SCHEMA)' | sed 's/EVENT //' | sort | uniq -c | sort -rn | head -40
check "no schema violations"              "! grep -q SCHEMA-ERROR /tmp/mock.log"
check "ssh failure for invalid user"      "grep -q 'EVENT host.ssh_auth .*outcome=failed.*user=invalid' /tmp/mock.log"
check "ssh accepted publickey"            "grep -q 'EVENT host.ssh_auth .*outcome=accepted.*method=publickey.*user=alice' /tmp/mock.log"
check "sudo event"                        "grep -q 'EVENT host.sudo .*user=alice' /tmp/mock.log"
check "account added (passwd)"            "grep -q 'EVENT host.account_change .*change=added.*file=passwd\|EVENT host.account_change .*file=passwd.*change=added' /tmp/mock.log"
check "new listening port 4444"           "grep -q 'EVENT host.port_listen .*port=4444' /tmp/mock.log"
check "persistence: cron"                 "grep -q 'EVENT host.persistence_change .*kind=cron' /tmp/mock.log"
check "persistence: systemd service"      "grep -q 'EVENT host.persistence_change .*kind=systemd_service' /tmp/mock.log"
check "file integrity: sshd_config modified" "grep -E 'EVENT host.file_changed ' /tmp/mock.log | grep 'path=/etc/ssh/sshd_config' | grep -q 'change=modified'"
check "file integrity: pam.d file created"   "grep -E 'EVENT host.file_changed ' /tmp/mock.log | grep 'path=/etc/pam.d/evil' | grep -q 'change=created'"
check "file integrity sent no content"       "! grep -q 'tampered\|pam_permit' /tmp/mock.log"
check "heartbeat carries fail2ban=missing"   "grep -E 'EVENT host.heartbeat ' /tmp/mock.log | grep -q 'fail2ban=missing'"
check "doctor result sent"                "grep -q 'EVENT host.doctor_result' /tmp/mock.log"
check "invalid username never sent"       "! grep -q 'Sup3rSecret\|attacker' /tmp/mock.log"

echo "== status / test-event =="
/src/dist/darkeagle-linux-arm64 agent status; check "status exits 0" "/src/dist/darkeagle-linux-arm64 agent status >/dev/null"
/src/dist/darkeagle-linux-arm64 agent test-event; check "test-event accepted" "/src/dist/darkeagle-linux-arm64 agent test-event >/dev/null"

echo "== hardening score =="
systemd-analyze security darkeagle-agent.service --no-pager 2>/dev/null | tail -1

echo "== resources (idle 60 s) =="
PID=$(systemctl show -p MainPID --value darkeagle-agent)
HZ=$(getconf CLK_TCK)
t1=$(awk '{print $14+$15}' /proc/$PID/stat); sleep 60; t2=$(awk '{print $14+$15}' /proc/$PID/stat)
echo "RSS now:  $(awk '/VmRSS/{print $2" "$3}' /proc/$PID/status)"
echo "RSS peak: $(awk '/VmHWM/{print $2" "$3}' /proc/$PID/status)   (includes the doctor re-run at start)"
echo "CPU idle: $(awk -v a=$t1 -v b=$t2 -v hz=$HZ 'BEGIN{printf "%.3f%% over 60 s (%d ticks)", (b-a)/hz/60*100, b-a}')"
echo "cgroup MemoryCurrent: $(systemctl show -p MemoryCurrent --value darkeagle-agent) bytes (limit MemoryMax=64M)"
echo "threads: $(awk '/Threads/{print $2}' /proc/$PID/status)"

echo "== unit refresh (what darkeagle update does after replacing the binary) =="
sed -i '/^StateDirectory/d' /etc/systemd/system/darkeagle-agent.service
/usr/local/bin/darkeagle agent refresh-unit
check "refresh-unit restores StateDirectory" "grep -q '^StateDirectory=darkeagle-agent' /etc/systemd/system/darkeagle-agent.service"
systemctl restart darkeagle-agent; sleep 3
check "service active after restart"      "systemctl is-active --quiet darkeagle-agent"
check "baseline survives the restart"     "[ -s /var/lib/darkeagle-agent/file-baseline.json ]"

echo "== uninstall =="
/src/dist/darkeagle-linux-arm64 agent uninstall
check "unit gone"                         "[ ! -e /etc/systemd/system/darkeagle-agent.service ]"
check "env dir gone"                      "[ ! -e /etc/darkeagle ]"
check "user gone"                         "! id darkeagle-agent >/dev/null 2>&1"
check "state dir gone"                    "[ ! -e /var/lib/darkeagle-agent ]"
check "binary gone"                       "[ ! -e /usr/local/bin/darkeagle ]"
check "service stopped"                   "! systemctl is-active --quiet darkeagle-agent"
check "status says not installed"         "/src/dist/darkeagle-linux-arm64 agent status | grep -q 'not installed'"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
