#!/usr/bin/env bash
# The signer plugin's pkcs11 backend against SoftHSM, in OpenBao 2.7: a key made
# on the token, signatures from it, refusals, and the same after a restart.
#
#   scripts/pkcs11-test.sh
#
# Builds docker/Dockerfile (OPENBAO_IMAGE overrides the base). Needs docker
# (DOCKER=podman works), jq, xxd and openssl.
set -euo pipefail
docker="${DOCKER:-docker}"
cd "$(dirname "$0")/.."

image=vsign-openbao-softhsm:test
"$docker" build -q -f docker/Dockerfile --build-arg "OPENBAO_IMAGE=${OPENBAO_IMAGE:-openbao/openbao:2.7.4}" \
  -t "$image" . > /dev/null

container="vsign-pkcs11-test-$RANDOM"
work="$(mktemp -d)"
cleanup() { [[ -n "${KEEP:-}" ]] && { echo "kept $container"; return; }; "$docker" rm -f "$container" > /dev/null 2>&1; rm -rf "$work"; }
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  "$docker" logs --tail 30 "$container" >&2 2>&1 || true
  exit 1
}

lib=/usr/lib/softhsm/libsofthsm2.so
cat > "$work/config.hcl" <<CFG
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
chmod 644 "$work/config.hcl"

"$docker" run -d --name "$container" -v "$work/config.hcl:/vsign/config.hcl:ro,z" \
  --entrypoint sh "$image" -c 'mkdir -p /vsign/raft && sleep infinity' > /dev/null

inside() { "$docker" exec -i "$container" "$@"; }
bao() { "$docker" exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e "BAO_TOKEN=${token:-}" "$container" bao "$@"; }

echo "== token and an Ed25519 key on it"
inside softhsm2-util --init-token --free --label vsign --pin 1234 --so-pin 5678 > /dev/null
inside pkcs11-tool --module "$lib" --token-label vsign --login --pin 1234 \
  --keypairgen --key-type EC:edwards25519 --label consensus --id 01 > /dev/null

start() {
  "$docker" exec -d "$container" sh -c 'exec bao server -config=/vsign/config.hcl > /vsign/server.log 2>&1'
  for _ in $(seq 100); do bao status > /dev/null 2>&1 && return 0; [[ $? == 2 ]] && return 0; sleep 0.2; done
  fail "server did not start"
}
stop() { inside pkill bao || true; sleep 1; }
unseal() {
  bao operator unseal "$unseal_key" > /dev/null
  for _ in $(seq 100); do bao status > /dev/null 2>&1 && return 0; sleep 0.2; done
  fail "server did not unseal"
}

start
init="$(bao operator init -key-shares=1 -key-threshold=1 -format=json)"
token="$(jq -r .root_token <<<"$init")"
unseal_key="$(jq -r '.unseal_keys_b64[0]' <<<"$init")"
unseal

echo "== register with the library alias, mount, configure the token"
sha="$(inside sha256sum /vsign/plugins/vsign-signer-openbao | cut -d' ' -f1)"
# The CLI has no flag for a plugin's environment, the API does. A plugin starts
# with an empty environment plus this.
jq -n --arg sha "$sha" --arg env "BAO_PKCS11_ALIASES=softhsm=$lib" \
  '{sha256: $sha, version: "v0.0.0-dev", command: "vsign-signer-openbao", env: [$env]}' \
  | bao write sys/plugins/catalog/secret/vsign-signer-openbao - > /dev/null
bao secrets enable -path=signer vsign-signer-openbao > /dev/null
bao write signer/config pkcs11_lib=softhsm pkcs11_token_label=vsign pkcs11_pin=1234 > /dev/null
bao read -format=json signer/config | jq -e '.data.pkcs11_pin_set == true and (.data | has("pkcs11_pin") | not)' > /dev/null \
  || fail "config shows the PIN or did not store it"

# A library that was not registered as an alias is never loaded
if bao write signer/config pkcs11_lib=/usr/lib/softhsm/libsofthsm2.so > /dev/null 2>&1 \
  && bao write signer/keys/x chain_id=cosmoshub-4 backend=pkcs11 pkcs11_label=consensus > /dev/null 2>&1; then
  fail "a library path that is not an alias was loaded"
fi
bao write signer/config pkcs11_lib=softhsm > /dev/null

echo "== key on the token"
key="$(bao write -format=json signer/keys/hsm chain_id=cosmoshub-4 backend=pkcs11 pkcs11_label=consensus)"
pub="$(jq -r .data.public_key <<<"$key")"
[[ "$(jq -r .data.backend <<<"$key")" == pkcs11 && -n "$pub" ]] || fail "key: $key"
token_pub="$(inside pkcs11-tool --module "$lib" --token-label vsign --read-object --type pubkey --label consensus 2>/dev/null \
  | openssl pkey -pubin -outform DER 2>/dev/null | tail -c 32 | base64)"
[[ "$token_pub" == "$pub" ]] || fail "public key $pub is not the token's $token_pub"
bao write signer/init/cosmoshub-4 min_height=100 > /dev/null

# A prevote at height 100, round 2 (the vector from integration.sh), and the
# same prevote for another block
prevote_a=78080111640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34
prevote_b="${prevote_a//abababababababababababababababababababababababababababababababab/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee}"

verify() { # hex message, base64 signature
  xxd -r -p <<<"$1" > "$work/msg" # the length-prefixed sign bytes, as signed
  base64 -d <<<"$2" > "$work/sig"
  { printf '302a300506032b6570032100' | xxd -r -p; base64 -d <<<"$pub"; } > "$work/pub.der"
  openssl pkey -pubin -inform DER -in "$work/pub.der" -out "$work/pub.pem" 2>/dev/null
  openssl pkeyutl -verify -pubin -inkey "$work/pub.pem" -rawin -in "$work/msg" -sigfile "$work/sig" > /dev/null 2>&1
}

echo "== sign on the token, refuse a conflict"
resp="$(bao write -format=json signer/sign/hsm sign_bytes="$(xxd -r -p <<<"$prevote_a" | base64 -w0)")"
sig="$(jq -r .data.signature <<<"$resp")"
verify "$prevote_a" "$sig" || fail "the signature does not verify: $resp"
if bao write signer/sign/hsm sign_bytes="$(xxd -r -p <<<"$prevote_b" | base64 -w0)" > "$work/out" 2>&1; then
  fail "a conflicting prevote was signed"
fi
grep -q "double sign refused" "$work/out" || fail "unexpected refusal: $(cat "$work/out")"

echo "== the same after a restart"
stop
start
unseal
for _ in $(seq 100); do bao read signer/state/cosmoshub-4 > /dev/null 2>&1 && break; sleep 0.2; done
resp="$(bao write -format=json signer/sign/hsm sign_bytes="$(xxd -r -p <<<"$prevote_a" | base64 -w0)")"
[[ "$(jq -r .data.reused <<<"$resp")" == true ]] || fail "repeat after restart: $resp"
verify "$prevote_a" "$(jq -r .data.signature <<<"$resp")" || fail "signature after restart does not verify"

echo "PASS"
