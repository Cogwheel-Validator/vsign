#!/usr/bin/env bash
# Checks that failover-test.py notices a plugin that can double sign: runs it on
# plugins that were broken on purpose with the patches in broken-plugins/.
#
#   scripts/broken-plugins-test.sh
#
# When a patch no longer applies, make the same mistake in the new code and
# replace it.
set -euo pipefail
docker="${DOCKER:-docker}"
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for patch in scripts/broken-plugins/*.patch; do
  name="$(basename "$patch" .patch)"
  source="$work/$name"
  mkdir "$source"
  cp -r .dockerignore cmd docker go.mod go.sum internal scripts signer "$source/"
  git -C "$source" apply "$PWD/$patch"
  image="vsign-broken-plugin:$name"
  "$docker" build -q -f "$source/docker/Dockerfile" --target build -t "$image" "$source" > /dev/null
  "$docker" run --rm "$image" cat /out/vsign-signer-openbao > "$work/$name.bin"

  # A failed write matters only while a leader is cut off
  if scripts/failover-test.py --plugin "$work/$name.bin" --kinds partition --faults 5 > "$work/log" 2>&1 \
    || ! grep -q "DOUBLE SIGN" "$work/log"; then
    cat "$work/log" >&2
    echo "FAIL: the test did not notice $name" >&2
    exit 1
  fi
  echo "$name: noticed ($(grep 'steps signed' "$work/log"))"
done
echo "PASS"
