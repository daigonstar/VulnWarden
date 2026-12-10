#!/bin/sh
# VulnWarden agent installer, served by your VulnWarden server.
#
# Usage (the dashboard's "Add device" shows this with a real token):
#   curl -fsSL --insecure --pinnedpubkey 'sha256//<pin>' https://<server>:8443/agent/install.sh \
#     | sudo sh -s -- --token <token>
#
# --insecure only skips certificate-authority checks: --pinnedpubkey still
# makes curl refuse any server whose key does not match the pin, which is a
# stricter check. Everything below downloads with the same pin.
#
# What it does: downloads the agent for this CPU, checks its SHA-256,
# installs it to /usr/local/bin, enrols this machine with the token, and
# starts the service as the unprivileged "vulnwarden" user. The agent only
# reads package lists; it never changes anything on this machine.
set -eu

SERVER="__SERVER__"
PIN="__PIN__"
TOKEN=""

while [ $# -gt 0 ]; do
	case "$1" in
		--token) TOKEN="${2:-}"; shift 2 ;;
		--token=*) TOKEN="${1#*=}"; shift ;;
		*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
done

fail() { echo "vulnwarden install: $*" >&2; exit 1; }

[ -n "$TOKEN" ] || fail "usage: install.sh --token <enrolment token from the dashboard>"
[ "$(id -u)" = 0 ] || fail "please run as root (pipe into sudo sh)"
[ "$(uname -s)" = Linux ] || fail "this installer is for Linux"
command -v curl >/dev/null 2>&1 || fail "curl is required (on Alpine: apk add curl)"

case "$(uname -m)" in
	x86_64 | amd64) ARCH=x86_64 ;;
	aarch64 | arm64) ARCH=aarch64 ;;
	*) fail "unsupported CPU: $(uname -m) (x86_64 and aarch64 are supported)" ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

fetch() {
	curl -fsSL --insecure --pinnedpubkey "sha256//$PIN" -o "$2" "$SERVER$1" ||
		fail "download of $SERVER$1 failed"
}

echo "Downloading the VulnWarden agent ($ARCH) from $SERVER"
fetch "/agent/download/$ARCH" "$TMP/vulnwarden-agent"
fetch "/agent/download/$ARCH.sha256" "$TMP/sha256"
want=$(cut -d ' ' -f 1 "$TMP/sha256")
got=$(sha256sum "$TMP/vulnwarden-agent" | cut -d ' ' -f 1)
[ "$want" = "$got" ] || fail "checksum mismatch: expected $want, got $got"

mkdir -p /usr/local/bin
install -m 0755 "$TMP/vulnwarden-agent" /usr/local/bin/vulnwarden-agent

/usr/local/bin/vulnwarden-agent enrol --server "$SERVER" --pin "sha256//$PIN" --token "$TOKEN"
/usr/local/bin/vulnwarden-agent install-service

echo "Done. This device should appear in the VulnWarden dashboard within a minute."
echo "To remove the agent later: sudo vulnwarden-agent uninstall"
