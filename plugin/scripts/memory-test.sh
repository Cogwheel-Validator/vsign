#!/usr/bin/env bash
# Looks for readable copies of private keys in the memory of OpenBao and of the
# signer plugin while they sign.
#
# A while after the keys were loaded there must be none in the plugin outside
# OpenSSL's secure heap. OpenBao can keep a copy or two from handing over the key
# for hundreds of heights; the plugin has no way to clear those.
#
#   scripts/memory-test.sh        # -v also shows where each copy is
#
# Uses two throwaway keys in a container of its own. Needs docker (DOCKER=podman
# works), go and jq.
set -euo pipefail
docker="${DOCKER:-docker}"
verbose="${1:-}"
cd "$(dirname "$0")/.."

image=vsign-openbao-softhsm:test
"$docker" build -q -f docker/Dockerfile --build-arg "OPENBAO_IMAGE=${OPENBAO_IMAGE:-openbao/openbao:2.7.4}" \
  -t "$image" . > /dev/null

container="vsign-memory-test-$RANDOM"
work="$(mktemp -d)"
trap '"$docker" rm -f "$container" > /dev/null 2>&1; rm -rf "$work"' EXIT
fail() {
  echo "FAIL: $*" >&2
  "$docker" logs --tail 30 "$container" >&2 2>&1 || true
  exit 1
}

CGO_ENABLED=0 go build -o "$work/memscan" ./scripts/memscan
cat > "$work/config.hcl" <<'CFG'
storage "raft" {
  path    = "/vsign/raft"
  node_id = "node1"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
api_addr         = "http://127.0.0.1:8200"
cluster_addr     = "http://127.0.0.1:8201"
plugin_directory = "/vsign/plugins"
CFG
chmod 755 "$work" "$work/memscan"
chmod 644 "$work/config.hcl"
"$docker" run -d --name "$container" --cap-add IPC_LOCK -v "$work:/test:ro,z" --entrypoint sh "$image" \
  -c 'mkdir -p /vsign/raft && exec bao server -config=/test/config.hcl' > /dev/null

bao() { "$docker" exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e "BAO_TOKEN=${token:-}" "$container" bao "$@"; }
until_ok() { for _ in $(seq 100); do "$@" > /dev/null 2>&1 && return; sleep 0.2; done; fail "timeout: $*"; }
reachable() { bao status > /dev/null 2>&1 || [[ $? == 2 ]]; }

until_ok reachable
init="$(bao operator init -key-shares=1 -key-threshold=1 -format=json)"
token="$(jq -r .root_token <<<"$init")"
unseal_key="$(jq -r '.unseal_keys_b64[0]' <<<"$init")"
bao operator unseal "$unseal_key" > /dev/null
until_ok bao token lookup

sha="$("$docker" exec "$container" sha256sum /vsign/plugins/vsign-signer-openbao | cut -d' ' -f1)"
until_ok bao plugin register -sha256="$sha" -version=v0.0.0-dev secret vsign-signer-openbao
bao secrets enable -path=signer vsign-signer-openbao > /dev/null
bao write signer/config allow_import=true > /dev/null
: > "$work/keys"
for type in ed25519 mldsa65; do
  seed="$(head -c 32 /dev/urandom | base64 -w0)"
  echo "$type $seed" >> "$work/keys"
  printf '%s' "$seed" | bao write "signer/keys/$type" chain_id=cosmoshub-4 "type=$type" private_key=- > /dev/null
done
bao write signer/init/cosmoshub-4 min_height=1 > /dev/null

# A nil prevote for height $1
prevote() {
  printf '2e080111%02x%02x0000000000001902000000000000002a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34' \
    $(($1 % 256)) $(($1 / 256)) | xxd -r -p | base64 -w0
}
height=0
sign() { # signs $1 heights with both keys
  for _ in $(seq "$1"); do
    height=$((height + 1))
    for type in ed25519 mldsa65; do
      bao write "signer/sign/$type" "sign_bytes=$(prevote "$height")" > /dev/null || fail "signing with $type"
    done
  done
}
scan() { # shellcheck disable=SC2086
  "$docker" exec -i -u root --privileged "$container" /test/memscan $verbose bao vsign-signer-openbao < "$work/keys"
}
# check <when>: no copy in the plugin outside the secure heap, and at most two in
# OpenBao. Loading the key for every signature would leave dozens in both.
check() {
  local result
  result="$(scan)" || fail "memory scan"
  while read -r name secure elsewhere; do
    echo "   $1: $name: $secure in the secure heap, $elsewhere elsewhere"
  done <<<"$result"
  awk '$1 == "bao" && $3 > 2 || $1 != "bao" && ($3 != 0 || $2 == 0) { bad = 1 } END { exit bad }' <<<"$result"
}

echo "== after importing the keys (not checked: restart OpenBao after an import)"
sign 3
check "import" || true

echo "== after a restart"
"$docker" restart "$container" > /dev/null
until_ok reachable
bao operator unseal "$unseal_key" > /dev/null
until_ok bao read signer/state/cosmoshub-4
sign 1
# The one time that the key is read from storage leaves copies in the network
# buffers of both programs. Traffic overwrites them.
clean=0
check "height 1" && clean=1
while ((height < 200 && clean < 3)); do
  sign 20
  if check "height $height"; then clean=$((clean + 1)); else clean=0; fi
done
((clean == 3)) || fail "readable copies of a private key"
echo "PASS"
