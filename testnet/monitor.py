#!/usr/bin/env python3
"""Watch a testnet through node0's RPC and report on the vsign validators.

Run mode records every block from --start for --minutes into blocks.jsonl:
who signed the previous block, who proposed, and any evidence. Report mode
(--report-only) adds the vsignd logs (signing latency, refusals, errors) and
writes report.json. Either mode exits non-zero if the run failed: double-sign
evidence on chain, a validator lost power, or the chain stopped.

Standard library only.
"""

import argparse
import base64
import hashlib
import json
import pathlib
import re
import statistics
import sys
import time
import urllib.request

STALL_SECONDS = 120
FLAG_NAMES = {1: "absent", 2: "commit", 3: "nil"}


def rpc(base, path):
    with urllib.request.urlopen(f"{base}{path}", timeout=10) as resp:
        return json.load(resp)["result"]


def address(pub_b64):
    return hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()[:40].upper()


def validator_set(base, height=None):
    query = f"?height={height}&per_page=100" if height else "?per_page=100"
    return {v["address"]: int(v["voting_power"]) for v in rpc(base, f"/validators{query}")["validators"]}


def run(args):
    work = pathlib.Path(args.work)
    names = {address(pub): name for name, pub in (p.split("=", 1) for p in args.pub)}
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
                block = rpc(args.rpc, f"/block?height={next_height}")["block"]
                sigs = block["last_commit"]["signatures"]
                evidence = block.get("evidence", {}).get("evidence") or []
                record = {
                    "height": next_height,
                    "time": block["header"]["time"],
                    "proposer": names.get(block["header"]["proposer_address"], block["header"]["proposer_address"]),
                    # who signed the commit of the previous block
                    "signed": {
                        names.get(s["validator_address"], s["validator_address"] or "?"): FLAG_NAMES.get(
                            s["block_id_flag"], str(s["block_id_flag"]))
                        for s in sigs if s.get("validator_address")
                    },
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
        "validators": validators,
        "vsignd": vsignd_logs(work) if (work / "logs").exists() else {},
        "plugin": plugin_counters(work),
        "chaos": chaos,
        "failures": failures,
        "passed": not failures,
    }
    (work / "report.json").write_text(json.dumps(result, indent=2))

    print(f"\n{work.name}: {result['blocks']} blocks ({result['from_height']}..{result['to_height']}), "
          f"evidence: {result['evidence']}")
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
    parser.add_argument("--work", required=True)
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--rpc")
    parser.add_argument("--pub", action="append", default=[], help="name=base64 public key")
    parser.add_argument("--minutes", type=float, default=30)
    parser.add_argument("--start", type=int, default=1)
    args = parser.parse_args()
    sys.exit(report(args) if args.report_only else run(args))


if __name__ == "__main__":
    main()
