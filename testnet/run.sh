#!/usr/bin/env bash
# A local testnet for one network, all in docker, to see whether vsign ever
# double signs and how many blocks it misses.
#
#   testnet/run.sh <celestia|atomone|simd|gnoland> [--minutes N] [--no-chaos] [--keep] [--no-build]
#
# Three validators:
#   node0  plain CometBFT priv_validator_key.json, 70% of the power, so the chain
#          keeps going whatever the other two do
#   node1  vsignd + OpenBao + signer plugin, key in the plugin's storage (option A);
#          ML-DSA-65 on networks that set NODE1_KEY_TYPE=mldsa65 (simd)
#   node2  vsignd + OpenBao + signer plugin, key on a SoftHSM token (option B)
# Each 15%. vsignd talks to its node over a unix socket and to its OpenBao over
# loopback (it shares the OpenBao container's network), with timeout_ms=400.
#
# gnoland (gno.land on tm2) isn't a Cosmos SDK chain: its validator set goes
# straight into genesis.json, its nodes take vsignd's connection through their
# tmkms_listener (the Tendermint v0.34 privval protocol), and it has no slashing
# and no on-chain evidence, so double signs are caught in the node logs.
#
# With chaos (the default) the run also kills and restarts vsignd, restarts and
# unseals OpenBao, kills a validator node, and for a while runs a second node
# plus vsignd for each of node1 and node2 with the same plugin key: the classic
# way to double sign. The slashing window is 100000 blocks, so nobody gets
# jailed for downtime during a run.
#
# The report (testnet/.work/<network>/report.json) has missed blocks, proposals,
# signing latency and refusals per validator. The run fails if any double-sign
# evidence lands on chain, a validator loses its power, or the chain stops.
set -euo pipefail

usage="usage: testnet/run.sh <celestia|atomone|simd|gnoland> [--minutes N] [--no-chaos] [--keep] [--no-build]"
network="${1:?$usage}"
shift
minutes=30 chaos=1 keep=0 build=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --minutes) minutes="$2"; shift ;;
    --no-chaos) chaos=0 ;;
    --keep) keep=1 ;;
    --no-build) build=0 ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  shift
done

[[ "$minutes" =~ ^[0-9]+$ && "$minutes" -gt 0 ]] || { echo "--minutes takes a whole number" >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
[[ -f "$here/networks/$network.env" ]] || { echo "unknown network: $network" >&2; exit 2; }
# shellcheck source=/dev/null
source "$here/networks/$network.env"
# Key type of node1's plugin key: ed25519 unless the network sets mldsa65
NODE1_KEY_TYPE="${NODE1_KEY_TYPE:-ed25519}"
# cosmos (Cosmos SDK + CometBFT) or gno (gno.land on tm2)
KIND="${KIND:-cosmos}"
[[ "$KIND" == cosmos || "$NODE1_KEY_TYPE" == ed25519 ]] || { echo "$network takes Ed25519 keys only" >&2; exit 2; }

docker="${DOCKER:-docker}"
work="$here/.work/$network"
p="vt-$network"
net="$p-net"
user="$(id -u):$(id -g)"
bao_image=vsign-testnet/openbao-softhsm:dev
vsignd_image=vsign-testnet/vsignd:dev
lib=/usr/lib/softhsm/libsofthsm2.so

log() { printf '%s [%s] %s\n' "$(date -u +%H:%M:%S)" "$network" "$*" | tee -a "$work/events.log" >&2; }
die() { log "FAIL: $*"; exit 1; }

containers() { "$docker" ps -aq --filter "name=^$p-" 2>/dev/null; }
teardown() {
  local ids
  ids="$(containers)"
  [[ -n "$ids" ]] && "$docker" rm -f $ids > /dev/null 2>&1
  "$docker" network rm "$net" > /dev/null 2>&1 || true
}
collect_logs() {
  mkdir -p "$work/logs"
  for c in $("$docker" ps -a --filter "name=^$p-" --format '{{.Names}}'); do
    "$docker" logs "$c" > "$work/logs/${c#"$p-"}.log" 2>&1 || true
  done
  for b in bao1 bao2; do cp "$work/$b/server.log" "$work/logs/$b-server.log" 2>/dev/null || true; done
}
on_exit() {
  local status=$?
  collect_logs
  if [[ $keep == 1 ]]; then log "kept the containers (--keep); remove them with: docker rm -f \$(docker ps -aq --filter name=^$p-)"
  else teardown; fi
  exit $status
}

# ---------------------------------------------------------------- images

build_images() {
  log "building images"
  "$docker" build -q -f "$root/plugin/docker/Dockerfile" -t "$bao_image" "$root/plugin" > /dev/null
  "$docker" build -q -f "$here/docker/vsignd.Dockerfile" -t "$vsignd_image" "$root" > /dev/null
  if [[ -n "$BUILD" ]]; then
    "$docker" build -q -f "$here/$BUILD" -t "$IMAGE" "$here/docker" > /dev/null
  else
    "$docker" pull -q "$IMAGE" > /dev/null
  fi
}

# ---------------------------------------------------------------- chain

# Run the chain binary once, with the work directory at /w
chain() { "$docker" run --rm --user "$user" -e HOME=/w -v "$work:/w:z" --entrypoint "$BIN" "$IMAGE" "$@"; }

set_toml() { # file key value (first match, any section)
  sed -i "0,/^$2 = .*/s##$2 = $3#" "$1"
}

# ---------------------------------------------------------------- OpenBao

bao() { # bao container, then bao CLI arguments
  local c="$1"; shift
  "$docker" exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e "BAO_TOKEN=$(cat "$work/$c/root-token" 2>/dev/null)" \
    "$p-$c" bao "$@"
}

bao_start() {
  "$docker" exec -d "$p-$1" sh -c 'exec bao server -config=/data/config.hcl >> /data/server.log 2>&1'
  local rc
  for _ in $(seq 150); do
    rc=0
    "$docker" exec "$p-$1" bao status -address=http://127.0.0.1:8200 > /dev/null 2>&1 || rc=$?
    # 0: unsealed, 2: sealed; either way the server answers
    [[ $rc == 0 || $rc == 2 ]] && return 0
    sleep 0.2
  done
  die "OpenBao $1 did not start"
}

bao_unseal() {
  bao "$1" operator unseal "$(cat "$work/$1/unseal-key")" > /dev/null
  for _ in $(seq 150); do
    bao "$1" status > /dev/null 2>&1 && return 0
    sleep 0.2
  done
  die "OpenBao $1 did not unseal"
}

# Set up OpenBao container $1 with a key for the chain: in the plugin's
# storage (backend stored) or on a SoftHSM token (backend pkcs11). Prints the
# key's public key.
setup_bao() {
  local c="$1" backend="$2" dir="$work/$1"
  mkdir -p "$dir/raft" "$dir/tokens"
  cat > "$dir/config.hcl" <<CFG
storage "raft" {
  path    = "/data/raft"
  node_id = "$c"
}
listener "tcp" {
  address     = "127.0.0.1:8200"
  tls_disable = true
}
api_addr         = "http://127.0.0.1:8200"
cluster_addr     = "http://127.0.0.1:8201"
plugin_directory = "/vsign/plugins"
disable_mlock    = true
CFG
  printf 'directories.tokendir = /data/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' > "$dir/softhsm2.conf"

  "$docker" run -d --name "$p-$c" --network "$net" --user "$user" -e SOFTHSM2_CONF=/data/softhsm2.conf \
    -v "$dir:/data:z" --entrypoint sh "$bao_image" -c 'sleep infinity' > /dev/null
  bao_start "$c"

  local init
  init="$(bao "$c" operator init -key-shares=1 -key-threshold=1 -format=json)"
  jq -r .root_token <<<"$init" > "$dir/root-token"
  jq -r '.unseal_keys_b64[0]' <<<"$init" > "$dir/unseal-key"
  bao_unseal "$c"

  # A plugin starts with an empty environment: it gets the PKCS#11 alias and
  # the SoftHSM configuration from its catalog entry
  local sha
  sha="$("$docker" exec "$p-$c" sha256sum /vsign/plugins/vsign-signer-openbao | cut -d' ' -f1)"
  jq -n --arg sha "$sha" '{sha256: $sha, version: "v0.0.0-dev", command: "vsign-signer-openbao",
      env: ["BAO_PKCS11_ALIASES=softhsm='"$lib"'", "SOFTHSM2_CONF=/data/softhsm2.conf"]}' \
    | bao "$c" write sys/plugins/catalog/secret/vsign-signer-openbao - > /dev/null
  bao "$c" secrets enable -path=signer vsign-signer-openbao > /dev/null
  [[ -n "$RAW_BYTES_UNIQUE_IDS" ]] && bao "$c" write signer/config raw_bytes_unique_ids="$RAW_BYTES_UNIQUE_IDS" > /dev/null

  local key
  if [[ "$backend" == pkcs11 ]]; then
    "$docker" exec "$p-$c" softhsm2-util --init-token --free --label vsign --pin 1234 --so-pin 5678 > /dev/null
    "$docker" exec "$p-$c" pkcs11-tool --module "$lib" --token-label vsign --login --pin 1234 \
      --keypairgen --key-type EC:edwards25519 --label consensus --id 01 > /dev/null 2>&1
    bao "$c" write signer/config pkcs11_lib=softhsm pkcs11_token_label=vsign pkcs11_pin=1234 > /dev/null
    key="$(bao "$c" write -format=json signer/keys/val chain_id="$CHAIN_ID" backend=pkcs11 pkcs11_label=consensus)"
  else
    key="$(bao "$c" write -format=json signer/keys/val chain_id="$CHAIN_ID" type="${3:-ed25519}")"
  fi
  bao "$c" write "signer/init/$CHAIN_ID" min_height=1 > /dev/null

  # vsignd gets a token that can sign with this key and nothing else
  bao "$c" policy write vsignd - > /dev/null <<POLICY
path "signer/keys/val"           { capabilities = ["read"] }
path "signer/state/$CHAIN_ID"    { capabilities = ["read"] }
path "signer/sign/val"           { capabilities = ["update"] }
path "signer/sign-raw/val"       { capabilities = ["update"] }
POLICY
  bao "$c" token create -policy=vsignd -period=24h -field=token > "$dir/vsignd-token"
  chmod 600 "$dir/vsignd-token"

  jq -r .data.public_key <<<"$key"
}

# The plugin's own view: request counters by result (since its last restart),
# its last accepted signatures and the state
save_plugin_state() {
  local c
  for c in bao1 bao2; do
    "$docker" exec -e "T=$(cat "$work/$c/root-token")" "$p-$c" \
      sh -c 'wget -qO- --header "X-Vault-Token: $T" http://127.0.0.1:8200/v1/signer/metrics' \
      > "$work/logs/$c-metrics.txt" 2>/dev/null || true
    bao "$c" read -format=json "signer/history/$CHAIN_ID" > "$work/logs/$c-history.json" 2>/dev/null || true
    bao "$c" read -format=json "signer/state/$CHAIN_ID" > "$work/logs/$c-state.json" 2>/dev/null || true
  done
}

# ---------------------------------------------------------------- vsignd

# vsignd for node $1 with OpenBao $2. It shares the OpenBao container's network,
# so OpenBao is on loopback, and reaches its node through the node's socket dir.
setup_vsignd() {
  local name="$1" baoc="$2" node="$3" pub="$4" dir="$work/$1"
  # Create the socket directory here: if docker creates it for the mount, root owns it
  mkdir -p "$dir" "$work/$node/sock"
  cp "$work/$baoc/vsignd-token" "$dir/token"
  chmod 600 "$dir/token"
  cat > "$dir/vsign.toml" <<CFG
[[chain]]
id = "$CHAIN_ID"
key_format = { type = "hex" }
state_file = "/data/state.json"
max_height_jump = 100000
sign_raw_bytes = $([[ -n "$RAW_BYTES_UNIQUE_IDS" ]] && echo true || echo false)

[[validator]]
chain_id = "$CHAIN_ID"
addr = "unix:///sock/privval.sock"

[[providers.openbao]]
addr = "http://127.0.0.1:8200"
timeout_ms = 400
auth = { method = "token", token_file = "/data/token" }
signing_keys = [{ chain_id = "$CHAIN_ID", key_name = "val", expected_public_key = "$pub" }]
CFG
  vsignd_run "$name" "$baoc" "$node" --rm state init -c /data/vsign.toml --chain-id "$CHAIN_ID" --height 1 > /dev/null
  vsignd_run "$name" "$baoc" "$node" --rm signer adopt -c /data/vsign.toml > /dev/null 2>&1
}

vsignd_run() { # name, bao container, node, docker flags (--rm or -d --name ...), then vsignd arguments
  local name="$1" baoc="$2" node="$3" mode="$4"; shift 4
  local flags=(--rm)
  [[ "$mode" == -d ]] && flags=(-d --name "$p-$name")
  "$docker" run "${flags[@]}" --network "container:$p-$baoc" --user "$user" --ulimit memlock=-1:-1 \
    -v "$work/$name:/data:z" -v "$work/$node/sock:/sock:z" "$vsignd_image" "$@"
}

vsignd_start() { vsignd_run "$1" "$2" "$3" -d start -c /data/vsign.toml > /dev/null; }

# ---------------------------------------------------------------- nodes

node_start() { # name, extra docker args...
  local name="$1"; shift
  local home=(--home /data)
  [[ "$KIND" == gno ]] && home=(--data-dir /data --genesis /data/genesis.json)
  "$docker" run -d --name "$p-$name" --network "$net" --network-alias "$name" --user "$user" -e HOME=/data \
    -v "$work/$name:/data:z" "$@" --entrypoint "$BIN" "$IMAGE" start "${home[@]}" $START_ARGS > /dev/null
}

start_validator_node() { # name: node1/node2 and their duplicates use a signer socket
  local name="$1"
  if [[ "$name" == node0 ]]; then
    node_start node0 -p "127.0.0.1:$RPC_PORT:26657"
  else
    mkdir -p "$work/$name/sock"
    node_start "$name" -v "$work/$name/sock:/sock:z"
  fi
}

make_genesis() {
  [[ "$KIND" == gno ]] && { make_genesis_gno "$@"; return; }
  local pub1="$1" pub2="$2" n
  log "creating genesis"
  for n in node0 node1 node2 node1dup node2dup; do
    chain init "$n" --chain-id "$CHAIN_ID" --home "/w/$n" > /dev/null 2>&1
  done

  local g="$work/node0/config/genesis.json" bond
  bond="$(jq -r .app_state.staking.params.bond_denom "$g")"
  local funds="" d
  for d in $FUND_DENOMS $bond; do [[ "$funds" == *"$d"* ]] || funds="${funds:+$funds,}1000000000000$d"; done

  local i stake pubarg
  mkdir -p "$work/gentx"
  for i in 0 1 2; do
    chain keys add "val$i" --keyring-backend test --home /w/node0 > /dev/null 2>&1
    chain genesis add-genesis-account "val$i" "$funds" --keyring-backend test --home /w/node0 > /dev/null
  done
  for i in 0 1 2; do
    stake=15000000
    [[ $i == 0 ]] && stake=70000000
    pubarg=()
    [[ $i == 1 ]] && pubarg=(--pubkey "{\"@type\":\"$(type_url "$NODE1_KEY_TYPE")\",\"key\":\"$pub1\"}")
    [[ $i == 2 ]] && pubarg=(--pubkey "{\"@type\":\"/cosmos.crypto.ed25519.PubKey\",\"key\":\"$pub2\"}")
    # One file each: gentx names its file after the home's node ID
    chain genesis gentx "val$i" "$stake$bond" --chain-id "$CHAIN_ID" --moniker "node$i" \
      --keyring-backend test --home /w/node0 --output-document "/w/gentx/gentx-$i.json" "${pubarg[@]}" $GENTX_ARGS \
      > "$work/gentx-$i.log" 2>&1 || { cat "$work/gentx-$i.log" >&2; die "gentx for node$i"; }
  done
  chain genesis collect-gentxs --home /w/node0 --gentx-dir /w/gentx > /dev/null 2>&1

  # Nobody is jailed for downtime within a run
  jq '.app_state.slashing.params.signed_blocks_window = "100000"' "$g" > "$g.tmp" && mv "$g.tmp" "$g"
  # ML-DSA-65 validators have to be allowed by the consensus params
  if [[ "$NODE1_KEY_TYPE" == mldsa65 ]]; then
    jq '.consensus.params.validator.pub_key_types = ["ed25519", "ml_dsa_65"]' "$g" > "$g.tmp" && mv "$g.tmp" "$g"
  fi
  chain genesis validate --home /w/node0 > /dev/null 2>&1 || chain genesis validate-genesis --home /w/node0 > /dev/null

  local peers="" id
  for n in node0 node1 node2 node1dup node2dup; do
    [[ $n == node0 ]] || cp "$g" "$work/$n/config/genesis.json"
    id="$(chain comet show-node-id --home "/w/$n" 2>/dev/null || chain tendermint show-node-id --home "/w/$n")"
    echo "$id" > "$work/$n/node-id"
  done
  for n in node0 node1 node2; do peers="${peers:+$peers,}$(cat "$work/$n/node-id")@$n:26656"; done

  for n in node0 node1 node2 node1dup node2dup; do
    local cfg="$work/$n/config/config.toml"
    set_toml "$cfg" persistent_peers "\"$peers\""
    set_toml "$cfg" addr_book_strict false
    set_toml "$cfg" allow_duplicate_ip true
    # Votes and block parts are gossiped on a 100 ms poll by default; with one
    # validator above 2/3, slow parts make the others precommit nil
    set_toml "$cfg" peer_gossip_sleep_duration '"10ms"'
    set_toml "$cfg" laddr '"tcp://0.0.0.0:26657"'
    [[ -n "$TIMEOUT_COMMIT" ]] && set_toml "$cfg" timeout_commit "\"$TIMEOUT_COMMIT\""
    [[ $n == node0 ]] || set_toml "$cfg" priv_validator_laddr '"unix:///sock/privval.sock"'
    [[ -z "$MIN_GAS_PRICES" ]] || set_toml "$work/$n/config/app.toml" minimum-gas-prices "\"$MIN_GAS_PRICES\""
  done
  # The duplicates are the same validators as node1/node2, on other machines
}

# gno.land: no gentx or staking. Each node gets a config and secrets, and the
# validators (with their power) are written into genesis.json directly.
make_genesis_gno() {
  local pubs=("" "$1" "$2") n
  log "creating genesis"
  for n in node0 node1 node2 node1dup node2dup; do
    chain config init --config-path "/w/$n/config/config.toml" > /dev/null
    chain secrets init --data-dir "/w/$n/secrets" > /dev/null
  done
  pubs[0]="$(jq -r .pub_key.value "$work/node0/secrets/priv_validator_key.json")"

  local g="$work/genesis.json" i power vals="[]"
  "$docker" run --rm --user "$user" -v "$work:/w:z" --entrypoint gnogenesis "$IMAGE" \
    generate --chain-id "$CHAIN_ID" --output-path /w/genesis.json > /dev/null
  for i in 0 1 2; do
    power=15
    [[ $i == 0 ]] && power=70
    vals="$(jq -c --arg a "$(python3 "$here/monitor.py" --gno-address "${pubs[$i]}")" --arg k "${pubs[$i]}" \
      --arg p "$power" --arg n "node$i" \
      '. + [{address: $a, pub_key: {"@type": "/tm.PubKeyEd25519", value: $k}, power: $p, name: $n}]' <<<"$vals")"
  done
  jq --argjson v "$vals" '.validators = $v' "$g" > "$g.tmp" && mv "$g.tmp" "$g"
  "$docker" run --rm --user "$user" -v "$work:/w:z" --entrypoint gnogenesis "$IMAGE" \
    verify --genesis-path /w/genesis.json > /dev/null

  local peers="" id
  for n in node0 node1 node2 node1dup node2dup; do
    cp "$g" "$work/$n/genesis.json"
    id="$(chain secrets get --data-dir "/w/$n/secrets" node_id | jq -r .id)"
    echo "$id" > "$work/$n/node-id"
  done
  for n in node0 node1 node2; do peers="${peers:+$peers,}$(cat "$work/$n/node-id")@$n:26656"; done

  # gnoland config set, once per key: tm2's config has the same key names in
  # several sections, so set_toml's first match won't do
  local settings
  for n in node0 node1 node2 node1dup node2dup; do
    settings=(p2p.persistent_peers "$peers" p2p.allow_duplicate_ip true
      consensus.peer_gossip_sleep_duration 10ms consensus.timeout_commit "$TIMEOUT_COMMIT"
      rpc.laddr tcp://0.0.0.0:26657)
    # node1/node2 and their duplicates wait for vsignd to dial in on a unix
    # socket (no SecretConnection, so no allowlist: file permissions guard it)
    [[ $n == node0 ]] || settings+=(consensus.priv_validator.tmkms_listener.chain_id "$CHAIN_ID"
      consensus.priv_validator.tmkms_listener.listen_addr unix:///sock/privval.sock)
    "$docker" run --rm --user "$user" -v "$work:/w:z" --entrypoint sh "$IMAGE" -c \
      'c="$1"; shift; while [ $# -gt 0 ]; do gnoland config set --config-path "$c" "$1" "$2" > /dev/null || exit 1; shift 2; done' \
      sh "/w/$n/config/config.toml" "${settings[@]}" || die "configuring $n"
  done
}

type_url() { # protobuf type URL of a validator key type
  case "$1" in
    mldsa65) echo /cosmos.crypto.mldsa65.PubKey ;;
    *) echo /cosmos.crypto.ed25519.PubKey ;;
  esac
}

# ---------------------------------------------------------------- run

height() { curl -fsS "http://127.0.0.1:$RPC_PORT/status" 2>/dev/null | jq -r .result.sync_info.latest_block_height; }

wait_blocks() { # n blocks from now, or fail after a while
  local start h
  start="$(height || echo 0)"
  for _ in $(seq $(( $1 * 10 + 120 ))); do
    h="$(height || echo 0)"
    [[ "$h" =~ ^[0-9]+$ ]] && (( h >= start + $1 )) && return 0
    sleep 1
  done
  die "the chain did not produce $1 blocks"
}

event() { log "chaos at height $(height || echo ?): $*"; echo "{\"height\":$(height || echo 0),\"event\":\"$*\"}" >> "$work/chaos.jsonl"; }

chaos_run() {
  local total=$(( minutes * 60 )) step
  step=$(( total / 8 ))
  sleep "$step"; event "kill -9 vsignd1 and vsignd2, start them again"
  "$docker" kill "$p-vsignd1" "$p-vsignd2" > /dev/null; "$docker" rm "$p-vsignd1" "$p-vsignd2" > /dev/null
  vsignd_start vsignd1 bao1 node1; vsignd_start vsignd2 bao2 node2

  sleep "$step"; event "start node1dup and node2dup: second nodes with the same keys"
  for i in 1 2; do
    setup_vsignd "vsignd${i}dup" "bao$i" "node${i}dup" "$(cat "$work/pub$i")"
    start_validator_node "node${i}dup"
    vsignd_start "vsignd${i}dup" "bao$i" "node${i}dup"
  done

  sleep "$step"; event "restart OpenBao bao1 (sealed until unsealed)"
  "$docker" exec "$p-bao1" pkill bao || true
  sleep 3; bao_start bao1; sleep 2; bao_unseal bao1

  sleep "$step"; event "kill -9 node1, start it again"
  "$docker" kill "$p-node1" > /dev/null; "$docker" rm "$p-node1" > /dev/null
  # CometBFT leaves its privval socket behind when it is killed, and then can't
  # bind it again: like a systemd ExecStartPre, remove it before starting
  rm -f "$work/node1/sock/privval.sock"
  start_validator_node node1

  sleep "$step"; event "restart OpenBao bao2 (PKCS#11 token reopened)"
  "$docker" exec "$p-bao2" pkill bao || true
  sleep 3; bao_start bao2; sleep 2; bao_unseal bao2

  sleep "$step"; event "stop node1dup and node2dup"
  collect_logs
  "$docker" rm -f "$p-node1dup" "$p-node2dup" "$p-vsignd1dup" "$p-vsignd2dup" > /dev/null
}

main() {
  command -v jq > /dev/null && command -v curl > /dev/null && command -v python3 > /dev/null \
    || { echo "needs jq, curl and python3" >&2; exit 2; }
  teardown
  rm -rf "$work"
  mkdir -p "$work"
  trap on_exit EXIT
  log "network $network ($CHAIN_ID), node1 key $NODE1_KEY_TYPE, $minutes minutes, chaos $([[ $chaos == 1 ]] && echo on || echo off)"

  [[ $build == 1 ]] && build_images
  "$docker" network create "$net" > /dev/null

  log "setting up OpenBao: bao1 (key in storage), bao2 (key on SoftHSM)"
  setup_bao bao1 stored "$NODE1_KEY_TYPE" > "$work/pub1"
  setup_bao bao2 pkcs11 > "$work/pub2"
  make_genesis "$(cat "$work/pub1")" "$(cat "$work/pub2")"

  log "starting nodes and vsignd"
  for n in node0 node1 node2; do start_validator_node "$n"; done
  setup_vsignd vsignd1 bao1 node1 "$(cat "$work/pub1")"
  setup_vsignd vsignd2 bao2 node2 "$(cat "$work/pub2")"
  vsignd_start vsignd1 bao1 node1
  vsignd_start vsignd2 bao2 node2

  wait_blocks 3
  local start_height
  start_height="$(height)"
  log "chain is up at height $start_height; running for $minutes minutes"

  local monitor_pid chaos_pid=""
  python3 "$here/monitor.py" --rpc "http://127.0.0.1:$RPC_PORT" --work "$work" \
    --pub "node1=$(cat "$work/pub1")" --pub "node2=$(cat "$work/pub2")" \
    --minutes "$minutes" --start "$start_height" &
  monitor_pid=$!
  if [[ $chaos == 1 ]]; then chaos_run & chaos_pid=$!; fi

  local status=0
  wait "$monitor_pid" || status=$?
  [[ -n "$chaos_pid" ]] && { wait "$chaos_pid" || log "chaos script exited with $?"; }
  collect_logs
  save_plugin_state
  python3 "$here/monitor.py" --report-only --work "$work" || status=1
  return $status
}

main
