#!/usr/bin/env bash
# A local testnet for one network, all in docker, to see whether vsign ever
# double signs and how many blocks it misses.
#
#   testnet/run.sh <celestia|atomone|simd|gnoland> [--minutes N] [--seed N] [--no-chaos] [--keep] [--no-build]
#
# Four validators with 25% each:
#   node0  plain CometBFT priv_validator_key.json
#   node1  vsignd + a load balancer + a cluster of three OpenBao nodes, key in the
#          plugin's storage; ML-DSA-65 where NODE1_KEY_TYPE=mldsa65 (simd)
#   node2  vsignd + one OpenBao, key in the plugin's storage
#   node3  vsignd + one OpenBao, key on a SoftHSM token
# vsignd talks to its node over a unix socket and to its OpenBao over loopback (it
# shares the network of the OpenBao or load balancer container), with
# timeout_ms=2000. That is more than the docs advise for such short blocks, but a
# vote the plugin signed and vsignd gave up on is lost: restarted, the node may
# ask for another vote, which the plugin refuses. With two validators like that
# the chain is stuck for good, and all four here share one machine that stalls.
#
# gnoland (gno.land on tm2) isn't a Cosmos SDK chain: its validator set goes
# straight into genesis.json, its nodes take vsignd's connection through their
# tmkms_listener (the Tendermint v0.34 privval protocol), and it has no slashing
# and no on-chain evidence, so double signs are caught in the node logs.
#
# With chaos (the default) random faults hit all four at the same time (chaos.sh):
# nodes, vsignd, plugins and OpenBao nodes are killed, frozen and cut off, and
# second nodes run with the same keys. While two validators are down the chain
# stops, which is fine; it has to go on by itself afterwards. The slashing window
# is 100000 blocks, so nobody gets jailed for downtime during a run.
#
# The report (testnet/.work/<network>/report.json) has missed blocks, proposals,
# rounds, signing latency and refusals per validator. The run fails if any
# double-sign evidence lands on chain, a validator loses its power or does not
# sign again after the faults, or the chain stops for good. It also counts how often
# the nodes had to be restarted because the chain was stuck, with or without
# chaos (see operator in chaos.sh).
set -euo pipefail

usage="usage: testnet/run.sh <celestia|atomone|simd|gnoland> [--minutes N] [--seed N] [--no-chaos] [--keep] [--no-build]"
network="${1:?$usage}"
shift
minutes=30 chaos=1 keep=0 build=1 seed=$((RANDOM % 10000))
while [[ $# -gt 0 ]]; do
  case "$1" in
    --minutes) minutes="$2"; shift ;;
    --seed) seed="$2"; shift ;;
    --no-chaos) chaos=0 ;;
    --keep) keep=1 ;;
    --no-build) build=0 ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  shift
done

[[ "$minutes" =~ ^[0-9]+$ && "$minutes" -gt 0 ]] || { echo "--minutes takes a whole number" >&2; exit 2; }
[[ "$seed" =~ ^[0-9]+$ ]] || { echo "--seed takes a whole number" >&2; exit 2; }
((chaos == 0 || minutes >= 4)) || { echo "chaos needs at least 4 minutes: 2 of them are for recovering" >&2; exit 2; }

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
lb_image=haproxy:3.2-alpine
cluster=(bao1a bao1b bao1c) # node1's OpenBao nodes
bao_of=("" bao1a bao2 bao3) # an OpenBao node per validator
front_of=("" lb bao2 bao3)  # what its vsignd talks to
# Fixed addresses: a machine that was cut off comes back with the one its peers know
declare -A ip_of=([node0]=10 [node1]=11 [node2]=12 [node3]=13 [node1dup]=21 [node2dup]=22 [node3dup]=23
  [bao1a]=31 [bao1b]=32 [bao1c]=33 [bao2]=34 [bao3]=35)
subnet="10.213.$((RPC_PORT % 251))"
all_nodes=(node0 node1 node2 node3 node1dup node2dup node3dup)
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
  for b in "${cluster[@]}" bao2 bao3; do cp "$work/$b/server.log" "$work/logs/$b-server.log" 2>/dev/null || true; done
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
  "$docker" pull -q "$lb_image" > /dev/null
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

# Submit the unseal key until it is accepted, and then never again: repeating it
# while a node joins its cluster can leave two active nodes (OpenBao 2.7.4)
bao_unseal() {
  local accepted=0
  for _ in $(seq 150); do
    if [[ $accepted == 0 ]]; then
      bao "$1" operator unseal "$(cat "$work/$1/unseal-key")" > /dev/null 2>&1 && accepted=1
    else
      bao "$1" status > /dev/null 2>&1 && return 0
    fi
    sleep 0.2
  done
  die "OpenBao $1 did not unseal"
}

# Start OpenBao container $1. It listens on the testnet's network too, for the
# rest of its cluster and the load balancer. $2: a node to join.
bao_create() {
  local c="$1" join="${2:-}" dir="$work/$1"
  mkdir -p "$dir/raft" "$dir/tokens"
  [[ -z "$join" ]] || join="retry_join {
    leader_api_addr = \"http://$join:8200\"
  }"
  cat > "$dir/config.hcl" <<CFG
storage "raft" {
  path    = "/data/raft"
  node_id = "$c"
  performance_multiplier = 1
  $join
}
listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_disable     = true
}
api_addr         = "http://$c:8200"
cluster_addr     = "http://$c:8201"
plugin_directory = "/vsign/plugins"
disable_mlock    = true
CFG
  printf 'directories.tokendir = /data/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' > "$dir/softhsm2.conf"

  "$docker" run -d --name "$p-$c" --network "$net" --ip "$subnet.${ip_of[$c]}" --network-alias "$c" --user "$user" \
    -e SOFTHSM2_CONF=/data/softhsm2.conf -v "$dir:/data:z" --entrypoint sh "$bao_image" -c 'sleep infinity' > /dev/null
  bao_start "$c"
}

# Set up OpenBao container $1 with a key for the chain: in the plugin's
# storage (backend stored) or on a SoftHSM token (backend pkcs11). More
# containers after the key type join it as a cluster. Prints the public key.
setup_bao() {
  local c="$1" backend="$2" type="$3" dir="$work/$1" init peer
  shift 3
  bao_create "$c"
  init="$(bao "$c" operator init -key-shares=1 -key-threshold=1 -format=json)"
  jq -r .root_token <<<"$init" > "$dir/root-token"
  jq -r '.unseal_keys_b64[0]' <<<"$init" > "$dir/unseal-key"
  bao_unseal "$c"
  for peer in "$@"; do
    bao_create "$peer" "$c"
    cp "$dir/root-token" "$dir/unseal-key" "$work/$peer/"
    bao_unseal "$peer"
  done
  local voters=0
  for _ in $(seq 120); do
    voters="$(bao "$c" operator raft list-peers -format=json 2>/dev/null \
      | jq '[.data.config.servers[] | select(.voter)] | length')" || voters=0
    [[ "$voters" == $(($# + 1)) ]] && break
    sleep 0.5
  done
  [[ "$voters" == $(($# + 1)) ]] || die "the OpenBao cluster of $c has $voters voters"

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
    key="$(bao "$c" write -format=json signer/keys/val chain_id="$CHAIN_ID" type="$type")"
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

# HAProxy in front of the cluster: sends everything to the node whose health
# check says it is active, and drops connections to one that no longer is
setup_lb() {
  local c
  mkdir -p "$work/lb"
  {
    cat <<'CFG'
defaults
  mode http
  timeout connect 500ms
  timeout client 60s
  timeout server 30s
resolvers docker
  nameserver dns 127.0.0.11:53
  hold valid 1s
frontend signer
  bind 127.0.0.1:8200
  default_backend openbao
backend openbao
  option httpchk GET /v1/sys/health
  http-check expect status 200
  timeout check 500ms
  default-server check inter 500ms fall 2 rise 1 on-marked-down shutdown-sessions resolvers docker init-addr last,libc,none
CFG
    for c in "${cluster[@]}"; do echo "  server $c $c:8200"; done
  } > "$work/lb/haproxy.cfg"
  "$docker" run -d --name "$p-lb" --network "$net" -v "$work/lb:/usr/local/etc/haproxy:ro,z" "$lb_image" > /dev/null
}

# The plugin's own view: request counters by result (since its last restart),
# its last accepted signatures and the state
save_plugin_state() {
  local c
  for c in "${cluster[@]}" bao2 bao3; do
    "$docker" exec -e "T=$(cat "$work/$c/root-token")" "$p-$c" \
      sh -c 'wget -qO- --header "X-Vault-Token: $T" http://127.0.0.1:8200/v1/signer/metrics' \
      > "$work/logs/$c-metrics.txt" 2>/dev/null || true
    bao "$c" read -format=json "signer/history/$CHAIN_ID" > "$work/logs/$c-history.json" 2>/dev/null || true
    bao "$c" read -format=json "signer/state/$CHAIN_ID" > "$work/logs/$c-state.json" 2>/dev/null || true
  done
}

# ---------------------------------------------------------------- vsignd

# vsignd $1 with OpenBao (or its load balancer) $2. It shares that container's network,
# so OpenBao is on loopback, and reaches its node through the node's socket dir.
setup_vsignd() {
  local name="$1" baoc="$2" node="$3" pub="$4" dir="$work/$1" tokens="$2"
  [[ "$baoc" == lb ]] && tokens="${cluster[0]}"
  # Create the socket directory here: if docker creates it for the mount, root owns it
  mkdir -p "$dir" "$work/$node/sock"
  cp "$work/$tokens/vsignd-token" "$dir/token"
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
timeout_ms = 2000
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
  "$docker" run -d --name "$p-$name" --network "$net" --ip "$subnet.${ip_of[$name]}" --network-alias "$name" \
    --user "$user" -e HOME=/data \
    -v "$work/$name:/data:z" "$@" --entrypoint "$BIN" "$IMAGE" start "${home[@]}" $START_ARGS > /dev/null
}

start_validator_node() { # name: all but node0 use a signer socket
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
  local pubs=("" "$@") n
  log "creating genesis"
  for n in "${all_nodes[@]}"; do
    chain init "$n" --chain-id "$CHAIN_ID" --home "/w/$n" > /dev/null 2>&1
  done

  local g="$work/node0/config/genesis.json" bond
  bond="$(jq -r .app_state.staking.params.bond_denom "$g")"
  local funds="" d
  for d in $FUND_DENOMS $bond; do [[ "$funds" == *"$d"* ]] || funds="${funds:+$funds,}1000000000000$d"; done

  local i type pubarg
  mkdir -p "$work/gentx"
  for i in 0 1 2 3; do
    chain keys add "val$i" --keyring-backend test --home /w/node0 > /dev/null 2>&1
    chain genesis add-genesis-account "val$i" "$funds" --keyring-backend test --home /w/node0 > /dev/null
  done
  for i in 0 1 2 3; do
    pubarg=() type=ed25519
    [[ $i == 1 ]] && type="$NODE1_KEY_TYPE"
    [[ $i == 0 ]] || pubarg=(--pubkey "{\"@type\":\"$(type_url "$type")\",\"key\":\"${pubs[i]}\"}")
    # One file each: gentx names its file after the home's node ID
    chain genesis gentx "val$i" "25000000$bond" --chain-id "$CHAIN_ID" --moniker "node$i" \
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
  for n in "${all_nodes[@]}"; do
    [[ $n == node0 ]] || cp "$g" "$work/$n/config/genesis.json"
    id="$(chain comet show-node-id --home "/w/$n" 2>/dev/null || chain tendermint show-node-id --home "/w/$n")"
    echo "$id" > "$work/$n/node-id"
  done
  for n in node0 node1 node2 node3; do peers="${peers:+$peers,}$(cat "$work/$n/node-id")@$n:26656"; done

  for n in "${all_nodes[@]}"; do
    local cfg="$work/$n/config/config.toml"
    set_toml "$cfg" persistent_peers "\"$peers\""
    set_toml "$cfg" addr_book_strict false
    set_toml "$cfg" allow_duplicate_ip true
    # Votes and block parts are gossiped on a 100 ms poll by default
    set_toml "$cfg" peer_gossip_sleep_duration '"10ms"'
    set_toml "$cfg" laddr '"tcp://0.0.0.0:26657"'
    [[ -n "$TIMEOUT_COMMIT" ]] && set_toml "$cfg" timeout_commit "\"$TIMEOUT_COMMIT\""
    [[ $n == node0 ]] || set_toml "$cfg" priv_validator_laddr '"unix:///sock/privval.sock"'
    [[ -z "$MIN_GAS_PRICES" ]] || set_toml "$work/$n/config/app.toml" minimum-gas-prices "\"$MIN_GAS_PRICES\""
  done
  # The duplicates are the same validators as node1 to node3, on other machines
}

# gno.land: no gentx or staking. Each node gets a config and secrets, and the
# validators (with their power) are written into genesis.json directly.
make_genesis_gno() {
  local pubs=("" "$@") n
  log "creating genesis"
  for n in "${all_nodes[@]}"; do
    chain config init --config-path "/w/$n/config/config.toml" > /dev/null
    chain secrets init --data-dir "/w/$n/secrets" > /dev/null
  done
  pubs[0]="$(jq -r .pub_key.value "$work/node0/secrets/priv_validator_key.json")"

  local g="$work/genesis.json" i vals="[]"
  "$docker" run --rm --user "$user" -v "$work:/w:z" --entrypoint gnogenesis "$IMAGE" \
    generate --chain-id "$CHAIN_ID" --output-path /w/genesis.json > /dev/null
  for i in 0 1 2 3; do
    vals="$(jq -c --arg a "$(python3 "$here/monitor.py" --gno-address "${pubs[$i]}")" --arg k "${pubs[$i]}" \
      --arg p 25 --arg n "node$i" \
      '. + [{address: $a, pub_key: {"@type": "/tm.PubKeyEd25519", value: $k}, power: $p, name: $n}]' <<<"$vals")"
  done
  jq --argjson v "$vals" '.validators = $v' "$g" > "$g.tmp" && mv "$g.tmp" "$g"
  "$docker" run --rm --user "$user" -v "$work:/w:z" --entrypoint gnogenesis "$IMAGE" \
    verify --genesis-path /w/genesis.json > /dev/null

  local peers="" id
  for n in "${all_nodes[@]}"; do
    cp "$g" "$work/$n/genesis.json"
    id="$(chain secrets get --data-dir "/w/$n/secrets" node_id | jq -r .id)"
    echo "$id" > "$work/$n/node-id"
  done
  for n in node0 node1 node2 node3; do peers="${peers:+$peers,}$(cat "$work/$n/node-id")@$n:26656"; done

  # gnoland config set, once per key: tm2's config has the same key names in
  # several sections, so set_toml's first match won't do
  local settings
  for n in "${all_nodes[@]}"; do
    settings=(p2p.persistent_peers "$peers" p2p.allow_duplicate_ip true
      consensus.peer_gossip_sleep_duration 10ms consensus.timeout_commit "$TIMEOUT_COMMIT"
      rpc.laddr tcp://0.0.0.0:26657)
    # All but node0 wait for vsignd to dial in on a unix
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

# shellcheck source=chaos.sh
source "$here/chaos.sh"

main() {
  command -v jq > /dev/null && command -v curl > /dev/null && command -v python3 > /dev/null \
    || { echo "needs jq, curl and python3" >&2; exit 2; }
  teardown
  rm -rf "$work"
  mkdir -p "$work"
  trap on_exit EXIT
  log "network $network ($CHAIN_ID), node1 key $NODE1_KEY_TYPE, $minutes minutes, chaos $([[ $chaos == 1 ]] && echo "on, seed $seed" || echo off)"

  [[ $build == 1 ]] && build_images
  "$docker" network create --subnet "$subnet.0/24" --ip-range "$subnet.128/25" "$net" > /dev/null

  log "setting up OpenBao: a cluster of three, one alone, one with SoftHSM"
  setup_bao "${cluster[0]}" stored "$NODE1_KEY_TYPE" "${cluster[@]:1}" > "$work/pub1"
  setup_lb
  setup_bao bao2 stored ed25519 > "$work/pub2"
  setup_bao bao3 pkcs11 ed25519 > "$work/pub3"
  make_genesis "$(cat "$work/pub1")" "$(cat "$work/pub2")" "$(cat "$work/pub3")"

  log "starting nodes and vsignd"
  local n
  for n in 1 2 3; do setup_vsignd "vsignd$n" "${front_of[n]}" "node$n" "$(cat "$work/pub$n")"; done
  # Each pair together: a node waits only a few seconds for its signer
  start_validator_node node0
  for n in 1 2 3; do
    start_validator_node "node$n"
    vsignd_start "vsignd$n" "${front_of[n]}" "node$n"
  done

  wait_blocks 3
  local start_height
  start_height="$(height)"
  log "chain is up at height $start_height; running for $minutes minutes"

  local monitor_pid chaos_pid=""
  python3 "$here/monitor.py" --rpc "http://127.0.0.1:$RPC_PORT" --work "$work" \
    --pub "node1=$(cat "$work/pub1")" --pub "node2=$(cat "$work/pub2")" --pub "node3=$(cat "$work/pub3")" \
    --minutes "$minutes" --start "$start_height" &
  monitor_pid=$!
  # Without faults the chain can still get stuck, when a slow machine makes two
  # signers miss the same vote: the operator watches those runs too
  if [[ $chaos == 1 ]]; then chaos_run & chaos_pid=$!
  else operator "$(($(date +%s) + minutes * 60))" & chaos_pid=$!; fi

  local status=0
  wait "$monitor_pid" || status=$?
  [[ -n "$chaos_pid" ]] && { wait "$chaos_pid" || log "chaos script exited with $?"; }
  collect_logs
  save_plugin_state
  python3 "$here/monitor.py" --report-only --work "$work" || status=1
  return $status
}

main
