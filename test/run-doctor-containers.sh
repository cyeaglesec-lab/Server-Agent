#!/bin/sh
# Host side: builds the binaries, then runs the doctor in Debian 12, Ubuntu 24.04 and Rocky 9
# containers, one at a time (the Colima VM is small and shared). Output lands in dist/out/.
# Containers are named darkeagle-doctor-* and removed when they exit (--rm).
set -eu
cd "$(dirname "$0")/.."
scripts/dgo.sh sh -c 'for a in arm64 amd64; do GOOS=linux GOARCH=$a go build -trimpath -ldflags="-s -w" -o dist/darkeagle-linux-$a . || exit 1; done
  GOOS=linux GOARCH=arm64 go build -o dist/plant ./test/plant'
cp dist/darkeagle-linux-arm64 dist/darkeagle; chmod 755 dist dist/darkeagle dist/plant
rm -rf dist/out
for spec in debian12:debian:12 ubuntu2404:ubuntu:24.04 rocky9:rockylinux:9; do
  label="${spec%%:*}"; image="${spec#*:}"
  docker run --rm --name "darkeagle-doctor-$label" \
    --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.ip_forward=1 \
    -v "$PWD/dist":/work -v "$PWD/test/doctor-container.sh":/doctor-container.sh:ro \
    "$image" sh /doctor-container.sh "$label"
done
