#!/bin/sh
# Tests scripts/install.sh checksum handling against a fake file:// release, in a throwaway container.
# Usage (from the Server-Agent folder): test/install-sh.sh
set -eu
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD":/src:ro golang:1 sh -c '
set -u
fail=0; t() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
R=$(mktemp -d); W=$(mktemp -d); I=/src/scripts/install.sh
A=$(uname -m | sed s/x86_64/amd64/\;s/aarch64/arm64/)
printf "binary" > $R/darkeagle-linux-$A; (cd $R && sha256sum darkeagle-linux-$A > SHA256SUMS)
cd $W
t "good checksum passes"         "sh $I --download-only --release-url file://$R | grep -q \"Checksum verified. No signature\""
t "binary saved"                 "[ \"\$(cat darkeagle.verified)\" = binary ]"
rm -f darkeagle.verified
echo tampered >> $R/darkeagle-linux-$A
t "tampered file is refused"     "! sh $I --download-only --release-url file://$R 2>&1 | grep -q Saved && sh $I --download-only --release-url file://$R 2>&1 | grep -q mismatch"
t "nothing saved when refused"   "[ ! -e darkeagle.verified ]"
t "--require-signature refuses without key" "sh $I --download-only --require-signature --release-url file://$R 2>&1 | grep -q DARKEAGLE_MINISIGN_PUBKEY"
t "no release location is an error"         "sh $I --download-only 2>&1 | grep -q \"nothing is published yet\""
t "http:// release is refused"   "sh $I --download-only --release-url http://example.invalid 2>&1 | grep -q \"must be https\""
t "install needs a key"          "sh $I --release-url file://$R 2>&1 | grep -q \"missing --key\""
[ $fail = 0 ] && echo ALL PASS || { echo SOME FAILED; exit 1; }'
