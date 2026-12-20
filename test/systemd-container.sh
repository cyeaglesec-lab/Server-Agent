#!/bin/sh
# Real-systemd end-to-end test of `darkeagle agent` in a throwaway Debian container.
# Needs Docker. The container is privileged ONLY so systemd can run as PID 1; it and its image are removed at the end.
# Usage (from the Server-Agent folder): test/systemd-container.sh
set -eu
cd "$(dirname "$0")/.."
NAME=darkeagle-doctor-systemd
IMG=darkeagle-doctor-systemd-img
mkdir -p dist/out
docker run --rm -v "$PWD":/src -w /src -v darkeagle-doctor-gocache:/go -e CGO_ENABLED=0 golang:1 sh -c '
  go build -o dist/darkeagle-linux-arm64 . && go build -o dist/mockingest ./test/mockingest/cmd'
docker build -q -t $IMG - >/dev/null <<'DOCKERFILE'
FROM debian:12
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    systemd systemd-sysv dbus openssh-server openssh-client sudo netcat-openbsd procps curl ca-certificates >/dev/null \
 && rm -rf /var/lib/apt/lists/*
CMD ["/sbin/init"]
DOCKERFILE
docker rm -f $NAME >/dev/null 2>&1 || true
# KEEP_IMAGE=1 keeps the (slow to build) image for a re-run; remove it with: docker rmi darkeagle-doctor-systemd-img
cleanup() { docker rm -f $NAME >/dev/null 2>&1 || true; [ "${KEEP_IMAGE:-0}" = 1 ] || docker rmi -f $IMG >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name $NAME --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v "$PWD":/src:ro $IMG >/dev/null
# wait for systemd to be up
i=0; until docker exec $NAME systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "systemd did not start"; docker logs $NAME | tail -20; exit 1; }; sleep 1; done
docker exec $NAME sh /src/test/systemd-inside.sh | tee dist/out/systemd-test.txt
