#!/bin/sh
# Build the release files in dist/release/: both static binaries, SHA256SUMS and, if a key is given, its signature.
#   scripts/release.sh 0.1.0                      (needs Go; locally: scripts/dgo.sh scripts/release.sh 0.1.0)
#   MINISIGN_KEY_FILE=/path/key scripts/release.sh 0.1.0   also writes SHA256SUMS.minisig (needs the minisign tool)
# Nothing is uploaded; scripts/install.sh expects exactly these file names.
set -eu
cd "$(dirname "$0")/.."
V="${1:?usage: scripts/release.sh VERSION (for example 0.1.0)}"
case "$V" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "release.sh: VERSION must look like 1.2.3" >&2; exit 2 ;; esac
OUT=dist/release; rm -rf "$OUT"; mkdir -p "$OUT"
for a in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -X main.version=$V" -o "$OUT/darkeagle-linux-$a" .
done
cp scripts/install.sh "$OUT/install.sh"
(cd "$OUT" && { sha256sum darkeagle-linux-* 2>/dev/null || shasum -a 256 darkeagle-linux-*; } > SHA256SUMS)
if [ -n "${MINISIGN_KEY_FILE:-}" ]; then
  minisign -S -s "$MINISIGN_KEY_FILE" -m "$OUT/SHA256SUMS" -x "$OUT/SHA256SUMS.minisig" -t "darkeagle $V"
  echo "Signed SHA256SUMS."
else
  echo "NOT signed: no MINISIGN_KEY_FILE (install.sh will say only the checksum was checked)."
fi
ls -l "$OUT"
