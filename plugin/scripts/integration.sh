#!/usr/bin/env bash
# Loads the signer plugin into a real OpenBao or Vault server and checks the
# double-sign rules end to end.
#
#   scripts/integration.sh openbao            # server from a container image
#   scripts/integration.sh vault
#   scripts/integration.sh openbao /path/to/bao   # or a local server binary
#
# VSIGN_RUST_CLIENT=1 also runs vsign's own client (the Rust side of this repo)
# against the plugin; that needs cargo.
#
# Images: OPENBAO_IMAGE and VAULT_IMAGE. Container runtime: DOCKER (default
# docker; podman works too).
#
# OpenBao runs on Raft storage, so the transactional path is exercised. Vault
# runs in dev mode.
set -euo pipefail

usage="usage: integration.sh <openbao|vault> [server binary]"
flavor="${1:?$usage}"
case "$flavor" in
  openbao) image="${OPENBAO_IMAGE:-openbao/openbao:2.7.2}"; binary=bao ;;
  vault) image="${VAULT_IMAGE:-hashicorp/vault:2.2.1}"; binary=vault ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
local_server=""
[[ -n "${2:-}" ]] && local_server="$(realpath "$2")"
docker="${DOCKER:-docker}"
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
port=$((20000 + RANDOM % 20000))
plugin="vsign-signer-$flavor"
container="vsign-signer-test-$port"
server_pid=""
token=""
cleanup() {
  if [[ -n "$local_server" ]]; then
    [[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null && wait "$server_pid" 2>/dev/null
  else
    "$docker" rm -f "$container" > /dev/null 2>&1
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# $work/mnt is what the server sees: the plugin directory and its config.
mkdir -p "$work/mnt/plugins"
chmod 755 "$work" "$work/mnt" "$work/mnt/plugins"
CGO_ENABLED=0 go build -o "$work/mnt/plugins/$plugin" "./cmd/$plugin"
sha="$(sha256sum "$work/mnt/plugins/$plugin" | cut -d' ' -f1)"

if [[ -n "$local_server" ]]; then
  root="$work/mnt" # paths as the server sees them
  data="$work/data"
  listen="127.0.0.1:$port"
  cluster="127.0.0.1:$((port + 1))"
  mkdir "$data"
else
  root=/vsign
  data=/tmp/raft # inside the container, so it survives a restart
  listen="0.0.0.0:8200"
  cluster="127.0.0.1:8201"
fi
addr="http://127.0.0.1:$port"

cat > "$work/mnt/config.hcl" <<CFG
storage "raft" {
  path    = "$data"
  node_id = "n1"
}
listener "tcp" {
  address         = "$listen"
  cluster_address = "$cluster"
  tls_disable     = true
}
api_addr         = "http://127.0.0.1:${listen##*:}"
cluster_addr     = "http://$cluster"
plugin_directory = "$root/plugins"
CFG

if [[ "$flavor" == openbao ]]; then
  server_args=(server "-config=$root/config.hcl")
else
  server_args=(server -dev -dev-root-token-id=root "-dev-listen-address=$listen" "-dev-plugin-dir=$root/plugins")
  token=root
fi

server_log() {
  if [[ -n "$local_server" ]]; then tail -20 "$work/server.log"; else "$docker" logs --tail 20 "$container" 2>&1; fi
}

fail() {
  echo "FAIL: $*" >&2
  echo "--- server log ---" >&2
  server_log >&2
  exit 1
}

start_server() {
  if [[ -n "$local_server" ]]; then
    "$local_server" "${server_args[@]}" >> "$work/server.log" 2>&1 &
    server_pid=$!
  elif "$docker" container inspect "$container" > /dev/null 2>&1; then
    "$docker" start "$container" > /dev/null
  else
    "$docker" run -d --name "$container" --cap-add IPC_LOCK -p "127.0.0.1:$port:8200" \
      -v "$work/mnt:/vsign:ro,z" --entrypoint sh "$image" \
      -c 'mkdir -p /tmp/raft && exec "$@"' sh "$binary" "${server_args[@]}" > /dev/null
  fi
  for _ in $(seq 150); do
    curl -s -o /dev/null "$addr/v1/sys/seal-status" && return
    sleep 0.2
  done
  fail "server did not come up"
}

stop_server() {
  if [[ -n "$local_server" ]]; then
    kill "$server_pid"
    wait "$server_pid" 2>/dev/null || true
  else
    "$docker" stop "$container" > /dev/null
  fi
}

# cli runs the server's own CLI against it, locally or inside the container.
cli() {
  if [[ -n "$local_server" ]]; then
    VAULT_ADDR="$addr" BAO_ADDR="$addr" VAULT_TOKEN="$token" BAO_TOKEN="$token" "$local_server" "$@"
  else
    "$docker" exec -i -e VAULT_ADDR=http://127.0.0.1:8200 -e BAO_ADDR=http://127.0.0.1:8200 \
      -e "VAULT_TOKEN=$token" -e "BAO_TOKEN=$token" "$container" "$binary" "$@"
  fi
}

# in_server runs a shell snippet where the server and the plugin process live.
in_server() {
  if [[ -n "$local_server" ]]; then sh -c "$1"; else "$docker" exec "$container" sh -c "$1"; fi
}

unseal() {
  cli operator unseal "$(jq -r '.unseal_keys_b64[0]' <<<"$init")" > /dev/null
  for _ in $(seq 100); do
    cli status -format=json 2>/dev/null | jq -e '.leader_address != ""' > /dev/null && return
    sleep 0.2
  done
  fail "no active node after unseal"
}

b64() { printf '%s' "$1" | xxd -r -p | base64 -w0; }

# sign <vector hex> [extra field=value ...] -> JSON data
sign() {
  local hex="$1"
  shift
  cli write -format=json signer/sign/val "sign_bytes=$(b64 "$hex")" "$@" | jq -c .data
}

# refused <expected text> <vector hex> [extra ...]
refused() {
  local want="$1" out
  shift
  if out="$(sign "$@" 2>&1)"; then fail "expected refusal '$want', got: $out"; fi
  grep -q "$want" <<<"$out" || fail "expected refusal '$want', got: $out"
}

# CometBFT v0.38.17 sign bytes, the same vectors as signer_test.go.
prevote=78080111640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34
prevote_later=78080111640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c1a28ed60610959aef3a320b636f736d6f736875622d34
prevote_nil=2e08011164000000000000001902000000000000002a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34
precommit=78080211640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34
precommit_101=6f080211650000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34
precommit_102=6f080211660000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b088092b8c398feffffff01320b636f736d6f736875622d34
extension=240a03657874116400000000000000190200000000000000220b636f736d6f736875622d34

start_server
if [[ "$flavor" == openbao ]]; then
  init="$(cli operator init -key-shares=1 -key-threshold=1 -format=json)"
  token="$(jq -r .root_token <<<"$init")"
  unseal
fi

echo "== register and mount ($(cli version))"
cli plugin register -sha256="$sha" -version=v0.0.0-dev secret "$plugin" > /dev/null
cli secrets enable -path=signer "$plugin" > /dev/null

echo "== plugin process is not dumpable"
# The kernel hands /proc/<pid>/mem of a non-dumpable process to root, so its
# owner is no longer the user the plugin runs as.
# shellcheck disable=SC2016
in_server 'pid=$(pgrep -f "plugins/[v]sign-signer" | head -n1); [ -n "$pid" ] && [ "$(stat -c %u "/proc/$pid/mem")" != "$(id -u)" ]' \
  || fail "plugin process memory is readable by its own user"

echo "== dangerous operations are off, and switching them on needs sudo"
seed="$(head -c 32 /dev/urandom | base64 -w0)"
out="$(cli write signer/keys/imported chain_id=osmosis-1 "private_key=$seed" 2>&1)" && fail "import worked by default"
grep -q allow_import <<<"$out" || fail "import refusal: $out"
cli policy write signer-admin - > /dev/null <<'POLICY'
path "signer/*" { capabilities = ["create", "read", "update", "delete", "list"] }
POLICY
root_token="$token"
token="$(cli token create -policy=signer-admin -format=json | jq -r .auth.client_token)"
cli write signer/keys/by-admin chain_id=osmosis-1 > /dev/null || fail "admin without sudo cannot create a key"
cli write signer/config allow_import=true > /dev/null 2>&1 && fail "config was changed without sudo"
out="$(cli delete signer/keys/by-admin 2>&1)" && fail "delete worked by default"
grep -q allow_key_deletion <<<"$out" || fail "delete refusal: $out"
out="$(cli write signer/init/osmosis-1 min_height=1 force=true 2>&1)" && fail "forced init worked by default"
grep -q allow_force_init <<<"$out" || fail "forced init refusal: $out"
token="$root_token"
cli write signer/config allow_import=true > /dev/null
cli write signer/keys/imported chain_id=osmosis-1 "private_key=$seed" > /dev/null || fail "import after allow_import"
cli write signer/config allow_import=false allow_key_deletion=true > /dev/null
cli delete signer/keys/imported > /dev/null || fail "delete after allow_key_deletion"
cli delete signer/keys/by-admin > /dev/null
cli write signer/config allow_key_deletion=false > /dev/null

echo "== key"
pub="$(cli write -format=json signer/keys/val chain_id=cosmoshub-4 | jq -r .data.public_key)"
[[ "$(base64 -d <<<"$pub" | wc -c)" == 32 ]] || fail "public key is not 32 bytes"
cli write signer/keys/val chain_id=cosmoshub-4 > /dev/null 2>&1 && fail "key was replaced"
cli read -format=json signer/keys/val | jq -e '.data | has("seed") or has("private_key") | not' > /dev/null \
  || fail "key read exposes private material"
[[ "$(cli list -format=json signer/keys | jq -r '.[0]')" == val ]] || fail "key list"

echo "== no state, no signature"
refused "no signing state" "$prevote"
cli write -format=json signer/init/cosmoshub-4 min_height=100 > /dev/null
gen="$(cli read -format=json signer/state/cosmoshub-4 | jq -r .data.generation)"

echo "== sign, retry, conflict"
first="$(sign "$prevote")"
[[ "$(jq -r '.seq, .height, .round, .step, .reused' <<<"$first" | xargs)" == "1 100 2 prevote false" ]] \
  || fail "unexpected first signature: $first"
# Verify the signature with an independent implementation.
python3 - "$pub" "$(jq -r .sign_bytes <<<"$first")" "$(jq -r .signature <<<"$first")" <<'PY' || fail "signature does not verify"
import base64, sys
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    print("   (python 'cryptography' not installed: signature not verified independently)")
    sys.exit(0)
pub, msg, sig = (base64.b64decode(a) for a in sys.argv[1:])
Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
PY
again="$(sign "$prevote")"
[[ "$(jq -r .signature <<<"$again")" == "$(jq -r .signature <<<"$first")" && "$(jq -r '.reused, .seq' <<<"$again" | xargs)" == "true 1" ]] \
  || fail "retry: $again"
later="$(sign "$prevote_later")"
[[ "$(jq -r .signature <<<"$later")" == "$(jq -r .signature <<<"$first")" ]] || fail "timestamp-only retry: $later"
refused "double sign refused" "$prevote_nil"
refused "not a canonical vote or proposal" "$extension"
refused "generation" "$precommit" generation=not-this-one

echo "== race: 40 conflicting precommits for one step"
# The second candidate is the same precommit for a different block.
other="${precommit/abababab/abababac}"
pids=()
for i in $(seq 40); do
  if ((i % 2)); then v="$precommit"; else v="$other"; fi
  (sign "$v" 2> /dev/null | jq -r .sign_bytes > "$work/race.$i" || true) &
  pids+=("$!")
done
wait "${pids[@]}"
distinct="$(cat "$work"/race.* | sort -u | grep -c .)"
[[ "$distinct" == 1 ]] || fail "$distinct different precommits were signed for one height/round/step"
[[ "$(cli read -format=json signer/state/cosmoshub-4 | jq -r .data.seq)" == 2 ]] || fail "seq after race"

echo "== pause and height jump limit"
cli write signer/settings/cosmoshub-4 paused=true > /dev/null
refused "paused" "$precommit_101"
refused "paused" "$precommit" # not even the repeat of what was signed
cli write signer/settings/cosmoshub-4 paused=false max_height_jump=1 > /dev/null
refused "height jump refused" "$precommit_102"
[[ "$(cli read -format=json signer/state/cosmoshub-4 | jq -r '.data | "\(.seq) \(.height) \(.max_height_jump)"')" == "2 100 1" ]] \
  || fail "state after refused jump"

echo "== vote extension, regression"
sign "$precommit_101" "extension_sign_bytes=$(b64 "$extension")" > /dev/null 2>&1 \
  && fail "extension for another height was signed"
sign "$precommit_101" > /dev/null
cli write signer/settings/cosmoshub-4 max_height_jump=0 > /dev/null

echo "== history and metrics"
entry="$(cli read -format=json signer/history/cosmoshub-4 | jq -c '.data.entries[0]')"
jq -e '.height == 101 and .step == "precommit" and .seq == 3 and .key == "val" and (.block_hash | length) == 64
  and (.display_name | length) > 0 and (.token_accessor | length) > 0 and (.remote_addr | length) > 0 and .time > 0' \
  <<<"$entry" > /dev/null || fail "history entry: $entry"
cli policy write signer-metrics - > /dev/null <<'POLICY'
path "signer/metrics" { capabilities = ["read"] }
POLICY
scrape_token="$(cli token create -policy=signer-metrics -format=json | jq -r .auth.client_token)"
# Scrape the way Prometheus would: plain HTTP GET with a bearer token.
curl -sS -D "$work/metrics.headers" -o "$work/metrics" -H "Authorization: Bearer $scrape_token" "$addr/v1/signer/metrics"
grep -qi '^content-type: text/plain' "$work/metrics.headers" || fail "metrics content type: $(cat "$work/metrics.headers")"
for line in \
  'vsign_signer_height{chain_id="cosmoshub-4"} 101' \
  'vsign_signer_seq{chain_id="cosmoshub-4"} 3' \
  'vsign_signer_paused{chain_id="cosmoshub-4"} 0' \
  'vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="signed"} 3' \
  'vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="paused"} 2' \
  'vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="height_jump"} 1'; do
  grep -qxF "$line" "$work/metrics" || fail "metrics lack: $line
$(cat "$work/metrics")"
done
grep -q 'result="double_sign"} [1-9]' "$work/metrics" || fail "metrics lack double_sign refusals"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $scrape_token" "$addr/v1/signer/state/cosmoshub-4")"
[[ "$code" == 403 ]] || fail "the metrics token could read the state (HTTP $code)"
code="$(curl -s -o /dev/null -w '%{http_code}' "$addr/v1/signer/metrics")"
[[ "$code" != 200 ]] || fail "metrics are readable without a token"

echo "== floor"
refused "regression" "$prevote"
cli write signer/set-floor/cosmoshub-4 height=101 > /dev/null 2>&1 && fail "floor was set at the signed height"
cli write signer/set-floor/cosmoshub-4 height=500 > /dev/null
[[ "$(cli read -format=json signer/state/cosmoshub-4 | jq -r .data.generation)" != "$gen" ]] || fail "generation unchanged after set-floor"
refused "below the floor" "$precommit_101"

if [[ -n "${VSIGN_RUST_CLIENT:-}" ]]; then
  echo "== vsign (Rust) client against the plugin"
  cli write signer/keys/rust chain_id=rust-test-1 > /dev/null
  cli write signer/init/rust-test-1 min_height=1 > /dev/null
  (umask 077 && printf '%s' "$token" > "$work/token")
  (cd .. && VSIGN_SIGNER_ADDR="$addr" VSIGN_SIGNER_TOKEN_FILE="$work/token" VSIGN_SIGNER_KEY=rust \
    VSIGN_SIGNER_CHAIN=rust-test-1 \
    cargo test --quiet --features vault --lib -- --ignored live_signer_plugin > "$work/rust.log" 2>&1) \
    || fail "Rust client test failed:
$(tail -30 "$work/rust.log")"
  [[ "$(cli read -format=json signer/state/rust-test-1 | jq -r '.data | "\(.seq) \(.height) \(.step)"')" == "4 11 prevote" ]] \
    || fail "plugin state after the Rust client test"

  echo "== vsignd binary, 'signer adopt' and a validator connection against the plugin"
  cli write signer/keys/rust2 chain_id=rust-test-2 > /dev/null
  cli write signer/init/rust-test-2 min_height=1 > /dev/null
  (cd .. && cargo build --quiet --features vault,softsign > "$work/rust.log" 2>&1 \
    && VSIGN_SIGNER_ADDR="$addr" VSIGN_SIGNER_TOKEN_FILE="$work/token" VSIGN_SIGNER_KEY=rust2 \
      VSIGN_SIGNER_CHAIN=rust-test-2 \
      cargo test --quiet --features vault,softsign --test integration -- --ignored live_signer_plugin >> "$work/rust.log" 2>&1) \
    || fail "vsignd end-to-end test failed:
$(tail -40 "$work/rust.log")"
  entry="$(cli read -format=json signer/history/rust-test-2 | jq -c '.data.entries')"
  jq -e 'length == 1 and .[0].height == 5 and .[0].step == "prevote" and .[0].key == "rust2"' <<<"$entry" > /dev/null \
    || fail "plugin history after the vsignd test: $entry"
fi

if [[ "$flavor" == openbao ]]; then
  echo "== state survives a restart"
  stop_server
  start_server
  unseal
  for _ in $(seq 100); do
    cli read -format=json signer/state/cosmoshub-4 > "$work/state.json" 2> /dev/null && break
    sleep 0.2
  done
  [[ "$(jq -r '.data | "\(.seq) \(.height) \(.floor_height)"' "$work/state.json")" == "3 101 500" ]] \
    || fail "state after restart: $(cat "$work/state.json")"
  refused "below the floor" "$precommit_101"
fi

echo "PASS ($flavor)"
