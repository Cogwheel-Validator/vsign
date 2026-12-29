# shellcheck shell=bash disable=SC2154
# Random, overlapping faults for run.sh, which sources this file.
#
# Each validator has its own worker that breaks one thing at a time and repairs
# it. The workers don't wait for each other, so faults on different validators
# overlap. Two at once stop the chain (each has 25%) and force higher rounds; it
# has to recover by itself. Every random choice comes from the printed seed,
# though timing still differs between runs.

event() { log "chaos at height $(height || echo ?): $*"; echo "{\"height\":$(height || echo 0),\"event\":\"$*\"}" >> "$work/chaos.jsonl"; }

running() { [[ "$("$docker" inspect -f '{{.State.Running}}' "$p-$1" 2>/dev/null)" == true ]]; }

# Start a stopped container again; its logs are kept
revive() {
  # CometBFT leaves its privval socket behind when it is killed, and then can't
  # bind it again: like a systemd ExecStartPre, remove it before starting
  [[ "$1" == node* ]] && rm -f "${work:?}/${1:?}/sock/privval.sock"
  "$docker" start "$p-$1" > /dev/null
}

freeze() { # container, seconds
  "$docker" pause "$p-$1" > /dev/null
  sleep "$2"
  "$docker" unpause "$p-$1" > /dev/null
}

cut_off() { # container, seconds
  "$docker" network disconnect "$net" "$p-$1"
  sleep "$2"
  "$docker" network connect --ip "$subnet.${ip_of[$1]}" --alias "$1" "$net" "$p-$1"
}

crash() { # container, seconds
  "$docker" kill "$p-$1" > /dev/null
  sleep "$2"
  revive "$1"
}

crash_bao() { # container, seconds
  "$docker" exec "$p-$1" pkill -9 -x bao || true
  sleep "$2"
  bao_start "$1"
  bao_unseal "$1"
}

active_bao() { # which node of the cluster is active, or the first
  local c
  for c in "${cluster[@]}"; do
    [[ "$("$docker" exec "$p-$c" bao status -address=http://127.0.0.1:8200 -format=json 2>/dev/null | jq -r .ha_mode)" == active ]] \
      && { echo "$c"; return; }
  done
  echo "${cluster[0]}"
}

# One fault on validator $1. RANDOM is only used outside $(...): a subshell would
# not advance the sequence.
fault() {
  local i="$1" s target what kinds=(node-crash node-freeze node-cut) c
  s=$((2 + RANDOM % 19))
  ((i == 0)) || kinds+=(vsignd-crash vsignd-freeze bao-crash bao-freeze plugin-crash)
  ((i == 1)) && kinds+=(bao-cut bao-step-down lb-freeze)
  what="${kinds[RANDOM % ${#kinds[@]}]}"
  target="${bao_of[i]:-}"
  # On the cluster, faults mostly hit the active node
  if ((i == 1)); then
    target="${cluster[RANDOM % ${#cluster[@]}]}"
    ((RANDOM % 4)) && target="$(active_bao)"
  fi
  case "$what" in
    node-crash) event "node$i: kill -9 for $s s"; crash "node$i" "$s" ;;
    node-freeze) event "node$i: freeze for $s s"; freeze "node$i" "$s" ;;
    node-cut) event "node$i: cut from the network for $s s"; cut_off "node$i" "$s" ;;
    vsignd-crash) event "vsignd$i: kill -9 for $s s"; crash "vsignd$i" "$s" ;;
    vsignd-freeze) event "vsignd$i: freeze for $s s"; freeze "vsignd$i" "$s" ;;
    bao-crash) event "$target: kill -9 for $s s, unseal"; crash_bao "$target" "$s" ;;
    bao-freeze) event "$target: freeze for $s s"; freeze "$target" "$s" ;;
    plugin-crash)
      event "$target: kill -9 the plugin"
      "$docker" exec "$p-$target" pkill -9 -f '^/vsign/plugins/' || true
      ;;
    bao-cut) event "$target: cut from the cluster for $s s"; cut_off "$target" "$s" ;;
    bao-step-down) event "$target: step down"; bao "$target" operator step-down > /dev/null 2>&1 || true ;;
    lb-freeze) event "lb: freeze for $s s"; freeze lb "$s" ;;
  esac
  # A node gives up when its signer is missing at startup; systemd would restart it
  sleep 3
  for c in "node$i" "vsignd$i"; do
    "$docker" inspect "$p-$c" > /dev/null 2>&1 || continue
    running "$c" || { event "$c had stopped, starting it"; revive "$c"; }
  done
}

worker() { # validator, end time
  RANDOM=$(((seed * 7 + $1) % 32768))
  sleep $((1 + RANDOM % 30))
  while (($(date +%s) < $2)); do
    fault "$1" || log "a fault on validator $1 failed"
    sleep $((20 + RANDOM % 70))
  done
}

# For a while a second machine runs the same validator with the same plugin key:
# the classic way to double sign
duplicates() { # end time
  RANDOM=$(((seed * 7 + 4) % 32768))
  local i s c
  while (($(date +%s) + 90 < $1)); do
    sleep $((10 + RANDOM % 30))
    i=$((1 + RANDOM % 3)) s=$((45 + RANDOM % 75))
    event "node${i}dup: second node with node$i's key for $s s"
    if "$docker" inspect "$p-node${i}dup" > /dev/null 2>&1; then
      revive "node${i}dup"
      revive "vsignd${i}dup"
    else
      # Fails if this OpenBao is down right now; the next round tries again
      setup_vsignd "vsignd${i}dup" "${front_of[i]}" "node${i}dup" "$(cat "$work/pub$i")" \
        || { log "vsignd${i}dup could not adopt the state"; continue; }
      start_validator_node "node${i}dup"
      vsignd_start "vsignd${i}dup" "${front_of[i]}" "node${i}dup"
    fi
    sleep "$s"
    for c in "node${i}dup" "vsignd${i}dup"; do "$docker" kill "$p-$c" > /dev/null 2>&1 || true; done
  done
}

# CometBFT never asks again for a vote that its signer answered with an error. If
# two validators lose their vote for the same step that way, nobody can go on
# until a node restarts and signs again from its log. Faults do that, and so does
# a machine that stalls for longer than vsignd's timeout_ms. An operator would
# restart the nodes; the report counts how often it was needed.
operator() { # end time
  local h last="" since
  since="$(date +%s)"
  while (($(date +%s) < $1)); do
    sleep 5
    h="$(height || true)"
    [[ -z "$h" || "$h" == "$last" ]] || { last="$h" since="$(date +%s)"; }
    (($(date +%s) - since < 75)) && continue
    event "operator: no block for 75 s, restarting the nodes"
    for h in 0 1 2 3; do
      "$docker" kill "$p-node$h" > /dev/null 2>&1 || true
      revive "node$h" || true
      sleep 2
    done
    since="$(date +%s)"
  done
}

chaos_run() {
  # The last two minutes are for recovering; the operator watches the first half
  local end i
  end=$(($(date +%s) + minutes * 60 - 120))
  for i in 0 1 2 3; do worker "$i" "$end" & done
  duplicates "$end" &
  operator "$((end + 60))" &
  wait
}
