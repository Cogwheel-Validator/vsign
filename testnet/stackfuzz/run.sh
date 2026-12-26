#!/usr/bin/env bash
# Builds vsignd and an OpenBao image with the plugin, then fuzzes them together.
#
#   testnet/stackfuzz/run.sh [ed25519|mldsa65|pkcs11|all] [fuzzer flags, e.g. -duration 5m -seed 7]
#
# VSIGN_BROKEN=<name> applies plugin/scripts/broken-plugins/<name>.patch first:
# the fuzzer then has to report a double sign. With one OpenBao node it can only
# be relied on for skip-conflict-check; plugin/scripts/failover-test.py finds all.
set -euo pipefail
kinds="${1:-all}"
shift || true
[[ "$kinds" == all ]] && kinds="ed25519 mldsa65 pkcs11"
cd "$(dirname "$0")/../.."

image=vsign-openbao-softhsm:test
plugin=plugin
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [[ -n "${VSIGN_BROKEN:-}" ]]; then
  image="vsign-openbao-softhsm:broken-$VSIGN_BROKEN"
  plugin="$work/plugin"
  mkdir "$plugin"
  (cd plugin && cp -r .dockerignore cmd docker go.mod go.sum internal scripts signer "$plugin/")
  git -C "$plugin" apply "$PWD/plugin/scripts/broken-plugins/$VSIGN_BROKEN.patch"
fi
"${DOCKER:-docker}" build -q -f "$plugin/docker/Dockerfile" -t "$image" "$plugin" > /dev/null
cargo build --quiet --locked --bin vsignd
(cd testnet/stackfuzz && CGO_ENABLED=0 go build -o "$work/stackfuzz" .)

status=0
for kind in $kinds; do
  "$work/stackfuzz" -vsignd target/debug/vsignd -image "$image" -key "$kind" "$@" || status=1
done
exit $status
