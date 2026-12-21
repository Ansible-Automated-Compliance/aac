#!/usr/bin/env bash
# Install a pinned OPA binary for CI and verify it before use.
#
#   scripts/ci/install_opa.sh <version> <dest-dir>
#
# The binary is downloaded with retries and a bounded time, so one network
# hiccup does not fail a job and a stalled download does not hang it for five
# minutes. It is then checked against a SHA-256 pinned in this file, not one
# fetched beside it, so a replaced release asset is refused as well as a
# corrupt download. An HTTP error page is never saved as the binary (--fail).
#
# To move to a new OPA version: add its hash below, taken from the release's
# opa_linux_amd64_static.sha256 and checked against the downloaded binary,
# then change OPA_VERSION in the workflows.
set -euo pipefail

version="${1:?usage: install_opa.sh <version> <dest-dir>}"
dest="${2:?usage: install_opa.sh <version> <dest-dir>}"

case "$version" in
  1.10.0) sha256="bebbfc1652f544fae85d5dc3c5991a791d201cbe015be326f7076924832ffe83" ;;
  *)
    echo "install_opa.sh: no pinned SHA-256 for OPA $version; add it to this script" >&2
    exit 1
    ;;
esac

url="https://github.com/open-policy-agent/opa/releases/download/v${version}/opa_linux_amd64_static"
mkdir -p "$dest"
tmp="$(mktemp "$dest/opa.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

curl --fail --silent --show-error --location \
  --retry 5 --retry-delay 5 --retry-all-errors \
  --connect-timeout 20 --max-time 120 \
  --output "$tmp" "$url"

actual="$(sha256sum "$tmp" | cut -d' ' -f1)"
if [ "$actual" != "$sha256" ]; then
  echo "install_opa.sh: SHA-256 mismatch for OPA $version (expected $sha256, got $actual)" >&2
  exit 1
fi

chmod +x "$tmp"
mv "$tmp" "$dest/opa"
trap - EXIT

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$dest" >> "$GITHUB_PATH"
fi
"$dest/opa" version
