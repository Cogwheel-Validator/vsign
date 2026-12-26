#!/usr/bin/env python3
"""Tries to get two different signatures for one height/round/step out of a
3-node OpenBao cluster while its leader fails.

Every node is asked for conflicting signatures all the time, while the leader is
partitioned from the others, frozen, killed or told to step down. The test fails
if two different messages are signed for one step, if the stored state falls
behind what was signed, if signing doesn't resume by itself, or if a standby
node has the private key in memory.

  scripts/failover-test.py [--faults 8] [--seed N] [--kinds freeze,partition]
                           [--plugin BINARY]

Needs docker and go. The plugin is built in docker unless a binary for Alpine is
given. Image: OPENBAO_IMAGE.
"""
import argparse
import base64
import collections
import hashlib
import http.client
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time

IMAGE = os.environ.get("OPENBAO_IMAGE", "openbao/openbao:2.7.4")
ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN = "vsign-signer-openbao"
KINDS = ["partition", "freeze", "kill", "step-down"]
NODES = (1, 2, 3)
PREVOTE, PRECOMMIT = 1, 2


def sh(*args, check=True, stdin=None):
    r = subprocess.run(args, capture_output=True, text=True, input=stdin, timeout=600)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(args)}: {r.stdout}{r.stderr}")
    return r.stdout.strip()


def until(what, condition, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if condition():
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"timeout: {what}")


def vote(height, step, block):
    """Canonical sign bytes of a vote for cosmoshub-4, round 2."""
    return bytes.fromhex(
        "78080%d11%s19020000000000000022480a20" % (step, height.to_bytes(8, "little").hex())
        + block * 32 + "122408031220" + "cd" * 32
        + "2a0b08c0a28ed60610959aef3a320b" + b"cosmoshub-4".hex())


class Cluster:
    def __init__(self, name, files):
        self.name, self.files = name, files
        self.net = f"{name}-net"
        self.ports, self.token, self.key = {}, "", ""

    def container(self, n):
        return f"{self.name}-n{n}"

    def remove(self):
        for n in NODES:
            sh("docker", "rm", "-f", self.container(n), check=False)
        sh("docker", "network", "rm", self.net, check=False)

    def call(self, n, method, path, body=None, timeout=2.0):
        conn = http.client.HTTPConnection("127.0.0.1", self.ports[n], timeout=timeout)
        try:
            conn.request(method, "/v1/" + path, None if body is None else json.dumps(body),
                         {"X-Vault-Token": self.token, "Content-Type": "application/json"})
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else {}
        except (http.client.HTTPException, ValueError) as e:
            raise OSError(f"broken answer: {e!r}") from e
        finally:
            conn.close()

    def must(self, *args):
        status, data = self.call(*args, timeout=30)
        if status >= 300:
            raise RuntimeError(f"{args[:3]}: {status} {data}")
        return data

    def health(self, n):
        try:
            return self.call(n, "GET", "sys/health", timeout=0.7)[0]
        except OSError:
            return None

    def leader(self, exclude=None):
        found = []

        def look():
            found[:] = [n for n in NODES if n != exclude and self.health(n) == 200]
            return bool(found)
        until("a leader", look)
        return found[0]

    def healthy(self):
        """One active node and two standbys (473: serving reads, 429: not)."""
        health = [self.health(n) for n in NODES]
        return health.count(200) == 1 and all(h in (200, 429, 473) for h in health)

    def start(self, n):
        sh("docker", "exec", "-d", self.container(n), "sh", "-c",
           "exec bao server -config=/tmp/config.hcl >> /tmp/server.log 2>&1")

    def unseal(self, n):
        until(f"n{n} answers", lambda: self.call(n, "GET", "sys/seal-status")[0] == 200)
        # Once it is accepted the key must not be submitted again: during a join
        # that starts a second leadership loop on the node (OpenBao 2.7.4)
        until(f"n{n} accepts the unseal key",
              lambda: self.call(n, "PUT", "sys/unseal", {"key": self.key}, 30)[0] == 200)
        until(f"n{n} is unsealed", lambda: self.call(n, "GET", "sys/seal-status")[1]["sealed"] is False)

    def create(self):
        sh("docker", "network", "create", self.net)
        for n in NODES:
            join = "" if n == 1 else 'retry_join {\n leader_api_addr = "http://n1:8200"\n }'
            config = f"""
storage "raft" {{
 path = "/tmp/raft"
 node_id = "n{n}"
 performance_multiplier = 1
 {join}
}}
listener "tcp" {{
 address = "0.0.0.0:8200"
 cluster_address = "0.0.0.0:8201"
 tls_disable = true
}}
api_addr = "http://n{n}:8200"
cluster_addr = "http://n{n}:8201"
plugin_directory = "/vsign"
"""
            # The default bridge keeps the test connected while the cluster network is cut
            sh("docker", "run", "-d", "--name", self.container(n), "--cap-add", "IPC_LOCK",
               "--ulimit", "memlock=-1:-1", "-p", "127.0.0.1::8200", "-v", f"{self.files}:/vsign:ro,z",
               "-e", f"CONFIG={config}", "--entrypoint", "sh", IMAGE, "-c",
               'mkdir -p /tmp/raft; printf "%s" "$CONFIG" > /tmp/config.hcl; exec sleep infinity')
            self.connect(n)
            self.ports[n] = int(sh("docker", "port", self.container(n), "8200").splitlines()[0].rsplit(":", 1)[1])
            self.start(n)
        until("n1 answers", lambda: self.call(1, "GET", "sys/seal-status")[0] == 200)
        init = self.must(1, "PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        self.key, self.token = init["keys_base64"][0], init["root_token"]
        for n in NODES:
            self.unseal(n)

        def voters():
            config = self.call(self.leader(), "GET", "sys/storage/raft/configuration")[1]
            return sum(s["voter"] for s in config["data"]["config"]["servers"]) == 3
        until("three voters", voters, 60)

    def connect(self, n):
        sh("docker", "network", "connect", "--alias", f"n{n}", self.net, self.container(n))

    def disconnect(self, n):
        sh("docker", "network", "disconnect", self.net, self.container(n))

    def key_copies(self, n, seed):
        """Copies of the key in the plugin process on node n: (secure heap, elsewhere)."""
        out = sh("docker", "exec", "-i", "-u", "0", "--privileged", self.container(n),
                 "/vsign/memscan", PLUGIN, stdin=f"ed25519 {seed}\n")
        _, secure, elsewhere = out.split()
        return int(secure), int(elsewhere)


class Attack:
    """Asks every node for two different votes at the same height/round/step."""

    def __init__(self, cluster):
        self.cluster = cluster
        self.lock = threading.Lock()
        self.position = (1, PREVOTE)
        self.released = collections.defaultdict(set)  # position -> messages signed
        self.signatures = []  # (time, node, seq)
        self.outcomes = collections.Counter()
        self.stopping = threading.Event()
        self.threads = [threading.Thread(target=self.run, args=(n, block), daemon=True)
                        for n in NODES for block in ("aa", "bb")]

    def start(self):
        for t in self.threads:
            t.start()

    def stop(self):
        self.stopping.set()
        for t in self.threads:
            t.join()

    def run(self, n, block):
        while not self.stopping.is_set():
            with self.lock:
                position = self.position
            height, step = position
            body = {"sign_bytes": base64.b64encode(vote(height, step, block)).decode()}
            try:
                status, answer = self.cluster.call(n, "PUT", "signer/sign/val", body)
            except OSError as e:
                self.count(f"no answer: {type(e).__name__}")
                time.sleep(0.02)
                continue
            if status != 200:
                self.count(self.reason(status, answer))
                continue
            data = answer["data"]
            with self.lock:
                self.outcomes["repeated" if data["reused"] else "signed"] += 1
                self.released[position].add(data["sign_bytes"])
                self.signatures.append((time.monotonic(), n, data["seq"]))
                if self.position == position:
                    self.position = (height, PRECOMMIT) if step == PREVOTE else (height + 1, PREVOTE)

    def count(self, outcome):
        with self.lock:
            self.outcomes[outcome] += 1

    @staticmethod
    def reason(status, answer):
        text = " ".join(answer.get("errors") or [f"HTTP {status}"])
        known = ("double sign refused", "regression", "not active", "transaction")
        return next((k for k in known if k in text), text[:70])

    def seq(self):
        with self.lock:
            return max((s[2] for s in self.signatures), default=0)

    def signed_since(self, start, by=None, not_by=None):
        with self.lock:
            return sum(t > start and n != not_by and by in (None, n) for t, n, _ in self.signatures)

    def equivocations(self):
        return {p: m for p, m in self.released.items() if len(m) > 1}


def inject(cluster, attack, kind):
    """One fault on the leader. Returns what happened, for the log."""
    old, seq = cluster.leader(), attack.seq()
    name = cluster.container(old)
    if kind == "partition":
        cluster.disconnect(old)
    elif kind == "freeze":
        sh("docker", "pause", name)
    elif kind == "kill":
        sh("docker", "exec", "-u", "0", name, "pkill", "-9", "-x", "bao")
    else:
        cluster.call(old, "PUT", "sys/step-down", {}, 10)

    start = time.monotonic()
    if kind == "step-down":
        until("signing resumes", lambda: attack.seq() > seq + 5, 40)
    else:
        until("signing resumes on another node", lambda: attack.signed_since(start + 0.2, not_by=old), 40)
    gap, note = time.monotonic() - start, ""
    time.sleep(random.uniform(0.5, 2))

    if kind == "partition":
        note = f", the cut-off leader signed {attack.signed_since(start + 1, by=old)} times after 1 s"
        cluster.connect(old)
    elif kind == "freeze":
        sh("docker", "unpause", name)
    elif kind == "kill":
        cluster.start(old)
        cluster.unseal(old)
    until("one active node and two standbys", cluster.healthy, 40)
    return f"{kind:9} n{old} -> n{cluster.leader()}: signing again after {gap:.1f} s{note}"


def check_standbys(cluster, seed):
    """Only the active node may have loaded the key. Returns what is wrong."""
    leader = cluster.leader()
    wrong = []
    for n in NODES:
        secure, elsewhere = cluster.key_copies(n, seed)
        if n == leader and secure == 0:
            wrong.append(f"the scan does not find the key on the active node n{n}")
        if n != leader and secure + elsewhere:
            wrong.append(f"standby n{n} holds {secure + elsewhere} copies of the key")
    return wrong if cluster.leader() == leader else []


def build(files, binary):
    if binary:
        shutil.copy(binary, files / PLUGIN)
    else:
        print("building the plugin", flush=True)
        image = "vsign-plugin-build:test"
        sh("docker", "build", "-q", "-f", str(ROOT / "docker/Dockerfile"), "--target", "build", "-t", image, str(ROOT))
        with open(files / PLUGIN, "wb") as out:
            subprocess.run(["docker", "run", "--rm", image, "cat", f"/out/{PLUGIN}"], stdout=out, check=True)
    subprocess.run(["go", "build", "-o", str(files / "memscan"), "./scripts/memscan"], cwd=ROOT, check=True,
                   env={**os.environ, "CGO_ENABLED": "0"})
    files.chmod(0o755)
    for name in (PLUGIN, "memscan"):
        (files / name).chmod(0o755)


def run(cluster, files, args):
    cluster.create()
    leader = cluster.leader()
    digest = hashlib.sha256((files / PLUGIN).read_bytes()).hexdigest()
    seed = base64.b64encode(os.urandom(32)).decode()
    for path, body in (
            (f"sys/plugins/catalog/secret/{PLUGIN}", {"sha256": digest, "command": PLUGIN, "version": "v0.0.0-dev"}),
            ("sys/mounts/signer", {"type": PLUGIN}),
            ("signer/config", {"allow_import": True}),
            ("signer/keys/val", {"chain_id": "cosmoshub-4", "private_key": seed}),
            ("signer/init/cosmoshub-4", {"min_height": 1})):
        cluster.must(leader, "PUT", path, body)
    print(f"cluster is up, leader n{leader}, seed {args.seed}", flush=True)

    attack, problems = Attack(cluster), []
    attack.start()
    time.sleep(2)
    try:
        for i in range(args.faults):
            # Each kind once, then at random
            kind = args.kinds[i] if i < len(args.kinds) else random.choice(args.kinds)
            time.sleep(random.uniform(0.3, 1.2))
            print("  " + inject(cluster, attack, kind), flush=True)
            time.sleep(2)  # an orphaned plugin exits within a second or so
            problems += check_standbys(cluster, seed)
    except RuntimeError as e:
        problems.append(f"{e}; sys/health: {[cluster.health(n) for n in NODES]}")
    attack.stop()

    for position, messages in list(attack.equivocations().items())[:5]:
        problems.append(f"DOUBLE SIGN at {position}: {len(messages)} different messages")
    if not attack.released:
        problems.append("nothing was signed")
    elif cluster.health(1) or cluster.health(2) or cluster.health(3):
        state = cluster.must(cluster.leader(), "GET", "signer/state/cosmoshub-4")["data"]
        stored = (state["height"], {"prevote": PREVOTE, "precommit": PRECOMMIT}[state["step"]])
        if stored < max(attack.released):
            problems.append(f"the state is at {stored}, but {max(attack.released)} was signed")
    print("answers:", dict(attack.outcomes.most_common()))
    print(f"{len(attack.released)} steps signed, {len(attack.equivocations())} of them twice")
    for problem in problems:
        print("FAIL:", problem)
    if not problems:
        print("PASS")
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--faults", type=int, default=8)
    parser.add_argument("--seed", type=int, default=random.randrange(1 << 20))
    parser.add_argument("--kinds", type=lambda s: s.split(","), default=KINDS)
    parser.add_argument("--plugin", help="plugin binary to use instead of building one")
    args = parser.parse_args()
    if not set(args.kinds) <= set(KINDS):
        parser.error(f"kinds are {', '.join(KINDS)}")
    random.seed(args.seed)
    with tempfile.TemporaryDirectory() as directory:
        files = pathlib.Path(directory)
        build(files, args.plugin)
        cluster = Cluster(f"vsign-failover-{os.getpid()}", files)
        cluster.remove()
        try:
            return run(cluster, files, args)
        finally:
            cluster.remove()


if __name__ == "__main__":
    sys.exit(main())
