#!/usr/bin/env python3
"""Watch a testnet through node0's RPC and report on the vsign validators.

Run mode records every block from --start for --minutes into blocks.jsonl:
who signed the previous block, who proposed, and any evidence. Report mode
(--report-only) adds the vsignd logs (signing latency, refusals, errors) and
the nodes' conflicting-vote warnings, and writes report.json. Either mode exits
non-zero if the run failed: double-sign evidence on chain or conflicting votes
seen by a node, a validator lost power, or the chain stopped.

Both CometBFT and gno.land's tm2 are read. tm2 puts no evidence in blocks, so
on gnoland a double sign shows only as a conflicting-vote warning in the node
logs. --gno-address prints the gno.land (bech32) address of a public key.

Standard library only.
"""

import argparse
import base64
import collections
import hashlib
import json
import pathlib
import re
import statistics
import sys
import time
import urllib.request

STALL_SECONDS = 180  # the chain also stops while two validators are down
RECOVERED_BLOCKS = 20
FLAG_NAMES = {1: "absent", 2: "commit", 3: "nil"}


def rpc(base, path):
    with urllib.request.urlopen(f"{base}{path}", timeout=10) as resp:
        return json.load(resp)["result"]


def address(pub_b64):
    return hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()[:40].upper()


BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32(hrp, data):
    """BIP-173 bech32 of bytes (as gno.land and Cosmos encode addresses)."""
    acc, bits, words = 0, 0, []
    for b in data:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            words.append((acc >> bits) & 31)
    if bits:
        words.append((acc << (5 - bits)) & 31)
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + words + [0] * 6:
        top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if (top >> i) & 1 else 0
    chk ^= 1
    return hrp + "1" + "".join(BECH32[w] for w in words + [(chk >> 5 * (5 - i)) & 31 for i in range(6)])


def gno_address(pub_b64):
    """gno.land address of an Ed25519 key: the same 20 bytes as CometBFT's, in bech32 with prefix g."""
    return bech32("g", hashlib.sha256(base64.b64decode(pub_b64)).digest()[:20])


def commit_votes(last_commit):
    """Validator address -> flag for the commit of the previous block. CometBFT
    lists signatures with a block ID flag; tm2 lists precommits, null if absent."""
    last_commit = last_commit or {}
    if "signatures" in last_commit:
        return {s["validator_address"]: FLAG_NAMES.get(s["block_id_flag"], str(s["block_id_flag"]))
                for s in last_commit["signatures"] if s.get("validator_address")}
    return {v["validator_address"]: "commit" if (v.get("block_id") or {}).get("hash") else "nil"
            for v in last_commit.get("precommits") or [] if v and v.get("validator_address")}


def commit_round(last_commit):
    """Round of the commit; tm2 has it only in the precommits."""
    last_commit = last_commit or {}
    votes = [last_commit] + [v for v in last_commit.get("precommits") or [] if v]
    return max(int(v.get("round") or 0) for v in votes)


def validator_set(base, height=None):
    query = f"?height={height}&per_page=100" if height else "?per_page=100"
    return {v["address"]: int(v["voting_power"]) for v in rpc(base, f"/validators{query}")["validators"]}


def run(args):
    work = pathlib.Path(args.work)
    names = {}
    for name, pub in (p.split("=", 1) for p in args.pub):
        names[address(pub)] = names[gno_address(pub)] = name
    start_set = validator_set(args.rpc, args.start)
    for addr in start_set:
        names.setdefault(addr, "node0")
    (work / "validators.json").write_text(json.dumps({"names": names, "start": start_set}))

    failures = []
    deadline = time.time() + args.minutes * 60
    next_height, last_progress = args.start + 1, time.time()
    with open(work / "blocks.jsonl", "a") as out:
        while time.time() < deadline:
            try:
                latest = int(rpc(args.rpc, "/status")["sync_info"]["latest_block_height"])
            except Exception:  # node0 briefly unreachable: keep trying until the stall limit
                latest = next_height - 1
            while next_height <= latest:
                try:
                    block = rpc(args.rpc, f"/block?height={next_height}")["block"]
                except Exception:  # node0 went away: ask for the same height again later
                    break
                evidence = (block.get("evidence") or {}).get("evidence") or []
                record = {
                    "height": next_height,
                    "time": block["header"]["time"],
                    "proposer": names.get(block["header"]["proposer_address"], block["header"]["proposer_address"]),
                    # who signed the commit of the previous block
                    "signed": {names.get(a, a): flag for a, flag in commit_votes(block["last_commit"]).items()},
                    # 0 if the previous block was decided in the first round
                    "round": commit_round(block["last_commit"]),
                    "evidence": evidence,
                }
                for name in set(names.values()) - set(record["signed"]):
                    record["signed"][name] = "absent"
                out.write(json.dumps(record) + "\n")
                out.flush()
                if evidence:
                    failures.append(f"evidence at height {next_height}: {json.dumps(evidence)[:500]}")
                    print(f"EVIDENCE at height {next_height}", file=sys.stderr)
                next_height += 1
                last_progress = time.time()
            if time.time() - last_progress > STALL_SECONDS:
                failures.append(f"no new block for {STALL_SECONDS} s after height {next_height - 1}")
                break
            time.sleep(1)

    try:
        end_set = validator_set(args.rpc)
        for addr, power in start_set.items():
            if end_set.get(addr) != power:
                failures.append(f"{names[addr]} went from power {power} to {end_set.get(addr, 0)}")
    except Exception as e:
        failures.append(f"could not read the validator set at the end: {e}")

    # The faults end two minutes before this: by now everybody signs again
    signed = collections.deque((json.loads(line)["signed"] for line in open(work / "blocks.jsonl")), RECOVERED_BLOCKS)
    for name in sorted(set(names.values())):
        if not any(votes.get(name) == "commit" for votes in signed):
            failures.append(f"{name} signed none of the last {len(signed)} blocks")

    (work / "monitor-failures.json").write_text(json.dumps(failures))
    return 1 if failures else 0


LATENCY = re.compile(r"\] signed \w+:\S* at h/r/s (\S+) \((\d+) ms\)")
RAW = re.compile(r"\] signed raw bytes: \S+ \((\d+) ms\)")
REFUSED = re.compile(r"can't sign .*(double sign refused|attempted double sign|regression)")


def vsignd_logs(work):
    stats = {}
    for log in sorted((work / "logs").glob("vsignd*.log")):
        text = log.read_text(errors="replace")
        latencies = [int(m.group(2)) for m in LATENCY.finditer(text)]
        raw = [int(m.group(1)) for m in RAW.finditer(text)]
        errors = [line for line in text.splitlines() if " ERROR " in line]
        stats[log.stem] = {
            "signatures": len(latencies),
            "raw_bytes_signatures": len(raw),
            "latency_ms": summary(latencies),
            "raw_bytes_latency_ms": summary(raw),
            "refusals": sum(1 for line in errors if REFUSED.search(line)),
            "errors": len(errors),
            "first_errors": errors[:5],
        }
    return stats


METRIC = re.compile(r'^vsign_signer_sign_requests_total\{chain_id="[^"]*",result="([^"]+)"\} (\d+)', re.M)


# CometBFT and tm2 log this when a node sees two votes from one validator for the
# same height, round and type; tm2 also logs it when the conflict is its own vote
CONFLICT = re.compile(r"[Cc]onflicting vote")


def conflicting_votes(work):
    """Conflicting-vote lines per node log. On tm2 there is no on-chain evidence,
    so this is how a double sign shows."""
    out = {}
    for log in sorted((work / "logs").glob("node*.log")):
        with open(log, errors="replace") as f:
            lines = [line.strip()[:500] for line in f if CONFLICT.search(line)]
        if lines:
            out[log.stem] = {"count": len(lines), "first": lines[:3]}
    return out


def plugin_counters(work):
    """Sign requests by result, as each plugin counted them since its last restart."""
    out = {}
    for f in sorted((work / "logs").glob("bao*-metrics.txt")):
        out[f.stem.removesuffix("-metrics")] = {m.group(1): int(m.group(2)) for m in METRIC.finditer(f.read_text())}
    return out


def summary(values):
    if not values:
        return None
    values = sorted(values)
    pick = lambda q: values[min(len(values) - 1, int(q * len(values)))]
    return {"p50": pick(0.5), "p95": pick(0.95), "p99": pick(0.99), "max": values[-1],
            "mean": round(statistics.fmean(values), 1), "over_400": sum(v > 400 for v in values)}


def report(args):
    work = pathlib.Path(args.work)
    blocks = [json.loads(line) for line in open(work / "blocks.jsonl")] if (work / "blocks.jsonl").exists() else []
    failures = json.loads((work / "monitor-failures.json").read_text()) if (work / "monitor-failures.json").exists() \
        else ["the monitor did not finish"]
    chaos = [json.loads(line) for line in open(work / "chaos.jsonl")] if (work / "chaos.jsonl").exists() else []
    conflicts = conflicting_votes(work) if (work / "logs").exists() else {}
    failures = failures + [f"{node} saw {c['count']} conflicting votes: {c['first'][0]}"
                           for node, c in conflicts.items()]

    validators = {}
    for b in blocks:
        for name, flag in b["signed"].items():
            v = validators.setdefault(name, {"commit": 0, "nil": 0, "absent": 0, "proposed": 0, "missed_heights": []})
            v[flag if flag in v else "absent"] += 1
            if flag == "absent":
                v["missed_heights"].append(b["height"] - 1)
        p = validators.setdefault(b["proposer"], {"commit": 0, "nil": 0, "absent": 0, "proposed": 0,
                                                  "missed_heights": []})
        p["proposed"] += 1
    for v in validators.values():
        # Missed as x/slashing counts it: no signature in the commit at all. A nil
        # precommit is a signature: the validator voted, just not for that block.
        total = v["commit"] + v["nil"] + v["absent"]
        v["missed"] = v["absent"]
        v["missed_pct"] = round(100 * v["missed"] / total, 2) if total else None
        v["nil_pct"] = round(100 * v["nil"] / total, 2) if total else None
        v["missed_heights"] = ranges(v["missed_heights"])

    result = {
        "blocks": len(blocks),
        "from_height": blocks[0]["height"] if blocks else None,
        "to_height": blocks[-1]["height"] if blocks else None,
        "evidence": sum(len(b["evidence"]) for b in blocks),
        "rounds": collections.Counter(b.get("round", 0) for b in blocks),
        "conflicting_votes": conflicts,
        "validators": validators,
        "vsignd": vsignd_logs(work) if (work / "logs").exists() else {},
        "plugin": plugin_counters(work),
        "chaos": chaos,
        "failures": failures,
        "passed": not failures,
    }
    (work / "report.json").write_text(json.dumps(result, indent=2))

    print(f"\n{work.name}: {result['blocks']} blocks ({result['from_height']}..{result['to_height']}), "
          f"evidence: {result['evidence']}, blocks by round: "
          + ", ".join(f"{r}: {n}" for r, n in sorted(result["rounds"].items())))
    for name in sorted(validators):
        v = validators[name]
        print(f"  {name:9} missed {v['missed']:5} ({v['missed_pct']}%)  nil {v['nil']:5} ({v['nil_pct']}%)  "
              f"proposed {v['proposed']:4}  "
              f"missed heights {v['missed_heights'][:8]}{' ...' if len(v['missed_heights']) > 8 else ''}")
    for name, s in result["vsignd"].items():
        print(f"  {name:12} signatures {s['signatures']:5}  latency {s['latency_ms']}  raw {s['raw_bytes_signatures']}"
              f"  refusals {s['refusals']}  errors {s['errors']}")
    for name, counts in result["plugin"].items():
        print(f"  {name} plugin requests since its last restart: {counts}")
    print(f"  restarts by the operator because the chain was stuck: {sum('operator:' in e['event'] for e in chaos)}")
    for e in chaos:
        print(f"  chaos at {e['height']}: {e['event']}")
    print("PASSED" if not failures else "FAILED:\n  " + "\n  ".join(failures))
    return 0 if not failures else 1


def ranges(heights):
    out, start, prev = [], None, None
    for h in sorted(set(heights)):
        if start is None:
            start = prev = h
        elif h == prev + 1:
            prev = h
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = h
    if start is not None:
        out.append(f"{start}-{prev}" if start != prev else str(start))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work")
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--rpc")
    parser.add_argument("--pub", action="append", default=[], help="name=base64 public key")
    parser.add_argument("--minutes", type=float, default=30)
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--gno-address", metavar="PUB", help="print the gno.land address of a base64 Ed25519 key")
    args = parser.parse_args()
    if args.gno_address:
        print(gno_address(args.gno_address))
        return
    if not args.work or not (args.report_only or args.rpc):
        parser.error("--work is required, and --rpc unless --report-only")
    sys.exit(report(args) if args.report_only else run(args))


if __name__ == "__main__":
    main()
