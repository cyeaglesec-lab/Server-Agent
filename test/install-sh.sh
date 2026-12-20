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
t "good checksum passes"         "sh $I --download-only --release-url file://$R | grep -q \"Signature NOT checked\""
t "binary saved"                 "[ \"\$(cat darkeagle.verified)\" = binary ]"
rm -f darkeagle.verified
echo tampered >> $R/darkeagle-linux-$A
t "tampered file is refused"     "! sh $I --download-only --release-url file://$R 2>&1 | grep -q Saved && sh $I --download-only --release-url file://$R 2>&1 | grep -q mismatch"
t "nothing saved when refused"   "[ ! -e darkeagle.verified ]"
t "--require-signature refuses without minisign" "sh $I --download-only --require-signature --release-url file://$R 2>&1 | grep -q \"minisign tool is not installed\""
t "default release location is the GitHub releases" "grep -q \"cyeaglesec-lab/Server-Agent/releases/latest/download\" $I"
t "http:// release is refused"   "sh $I --download-only --release-url http://example.invalid 2>&1 | grep -q \"must be https\""
t "install needs a key"          "sh $I --release-url file://$R 2>&1 | grep -q \"missing --key\""
[ $fail = 0 ] && echo ALL PASS || { echo SOME FAILED; exit 1; }'

# Signature path: a throw-away key (never the release key) signs a fake release; install.sh must accept it,
# and refuse a tampered SHA256SUMS or a missing signature.
docker run --rm -v "$PWD":/src:ro debian:12 sh -c '
apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq minisign curl ca-certificates >/dev/null 2>&1
set -u; fail=0; t() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
I=/src/scripts/install.sh; R=$(mktemp -d); W=$(mktemp -d); K=$(mktemp -d)
A=$(uname -m | sed s/x86_64/amd64/\;s/aarch64/arm64/)
printf binary > $R/darkeagle-linux-$A; (cd $R && sha256sum darkeagle-linux-$A > SHA256SUMS)
minisign -G -W -p $K/p -s $K/s >/dev/null; export DARKEAGLE_MINISIGN_PUBKEY=$(tail -1 $K/p)
minisign -S -s $K/s -m $R/SHA256SUMS -x $R/SHA256SUMS.minisig >/dev/null
cd $W
t "signed release verifies"          "sh $I --download-only --require-signature --release-url file://$R | grep -q \"Checksum and signature verified\""
t "release key in the script is not the throw-away key" "! grep -q $DARKEAGLE_MINISIGN_PUBKEY $I"
cp $R/SHA256SUMS $K/good; echo "00  other" >> $R/SHA256SUMS
t "tampered SHA256SUMS fails signature" "sh $I --download-only --release-url file://$R 2>&1 | grep -q \"signature check FAILED\""
cp $K/good $R/SHA256SUMS; rm $R/SHA256SUMS.minisig
t "missing signature is refused"     "sh $I --download-only --release-url file://$R 2>&1 | grep -q \"minisig is missing\""
[ $fail = 0 ] && echo ALL PASS || { echo SOME FAILED; exit 1; }'
