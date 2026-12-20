#!/bin/sh
# Dark Eagle server installer. Downloads the darkeagle binary, checks its SHA-256 and installs the agent.
#
#   curl -fsSL https://raw.githubusercontent.com/cyeaglesec-lab/Server-Agent/main/scripts/install.sh | sudo sh -s -- --key de_...
#
# Release files come from the GitHub releases of cyeaglesec-lab/Server-Agent unless DARKEAGLE_RELEASE_URL
# (or --release-url) points elsewhere. The repository must be public for servers to download them.
#
# A release is a folder (or URL prefix) holding:
#   darkeagle-linux-amd64, darkeagle-linux-arm64   the static binaries
#   SHA256SUMS                                     `sha256sum darkeagle-linux-*` output
#   SHA256SUMS.minisig                             minisign signature of SHA256SUMS (checked whenever minisign is installed)
#
# Signature: the release key below (public half; the private half is kept offline by the owner) signs
# SHA256SUMS. When the `minisign` tool is installed, the signature is checked before the checksum is trusted,
# and a missing or wrong signature is a hard error. Without `minisign` the script says plainly that only the
# checksum was checked, which protects against corruption, not against a compromised download host.
# With --require-signature a missing minisign tool is also an error.
# DARKEAGLE_MINISIGN_PUBKEY overrides the key (for a fork or a rotated key).
set -eu

PUBKEY="${DARKEAGLE_MINISIGN_PUBKEY:-RWQ5D4u++HK1LolYIlKGc8NVTqeFrQH0EAp2zwAG/c5he1xvmdiKWknP}"  # key id 2EB572F8BE8B0F39
KEY="${DARKEAGLE_API_KEY:-}"; BASE="${DARKEAGLE_RELEASE_URL:-https://github.com/cyeaglesec-lab/Server-Agent/releases/latest/download}"; SERVICE=""; API_URL=""
REQUIRE_SIG=0; DOWNLOAD_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY="$2"; shift 2 ;;
    --release-url) BASE="$2"; shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --url) API_URL="$2"; shift 2 ;;
    --require-signature) REQUIRE_SIG=1; shift ;;
    --download-only) DOWNLOAD_ONLY=1; shift ;;   # fetch and verify, install nothing (used by tests)
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || die "Dark Eagle is for Linux servers only."
[ "$DOWNLOAD_ONLY" = 1 ] || [ -n "$KEY" ] || die "missing --key de_... (create one on the API keys page)"
[ "$DOWNLOAD_ONLY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root: curl ... | sudo sh -s -- --key de_..."

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported CPU: $(uname -m) (amd64 and arm64 are built)" ;;
esac

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
fetch() { curl -fsSL --proto '=https,file' --tlsv1.2 -o "$2" "$1" 2>/dev/null || curl -fsSL -o "$2" "$1"; }
case "$BASE" in https://*|file://*) ;; *) die "the release location must be https:// (or file:// for tests)" ;; esac

echo "Downloading darkeagle-linux-$ARCH ..."
fetch "$BASE/darkeagle-linux-$ARCH" "$TMP/darkeagle" || die "could not download the binary from $BASE"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || die "could not download SHA256SUMS"

# 1. signature slot
SIG=none
if command -v minisign >/dev/null 2>&1; then
  fetch "$BASE/SHA256SUMS.minisig" "$TMP/SHA256SUMS.minisig" || die "SHA256SUMS.minisig is missing"
  minisign -Vm "$TMP/SHA256SUMS" -P "$PUBKEY" -x "$TMP/SHA256SUMS.minisig" >/dev/null 2>&1 \
    || die "signature check FAILED. Do not install this file."
  SIG=verified
elif [ "$REQUIRE_SIG" = 1 ]; then
  die "--require-signature set, but the minisign tool is not installed."
fi

# 2. checksum
WANT="$(awk -v f="darkeagle-linux-$ARCH" '$2==f || $2=="*"f {print $1}' "$TMP/SHA256SUMS")"
[ -n "$WANT" ] || die "SHA256SUMS has no entry for darkeagle-linux-$ARCH"
if command -v sha256sum >/dev/null 2>&1; then GOT="$(sha256sum "$TMP/darkeagle" | awk '{print $1}')"
else GOT="$(shasum -a 256 "$TMP/darkeagle" | awk '{print $1}')"; fi
[ "$GOT" = "$WANT" ] || die "checksum mismatch (expected $WANT, got $GOT). Do not install this file."
if [ "$SIG" = verified ]; then echo "Checksum and signature verified."
else echo "Checksum verified. Signature NOT checked (minisign is not installed)."; fi

[ "$DOWNLOAD_ONLY" = 1 ] && { cp "$TMP/darkeagle" ./darkeagle.verified; echo "Saved ./darkeagle.verified"; exit 0; }

chmod 0755 "$TMP/darkeagle"
# the key goes through stdin so it never appears in the process list
set -- agent install --key -
[ -z "$SERVICE" ] || set -- "$@" --service "$SERVICE"
[ -z "$API_URL" ] || set -- "$@" --url "$API_URL"
printf '%s' "$KEY" | "$TMP/darkeagle" "$@"
