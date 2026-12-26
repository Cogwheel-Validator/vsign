// Command stackfuzz runs the whole signing stack under random faults, without a chain:
// CometBFT's own signer client -> vsignd (two instances with one key) -> fault proxy ->
// OpenBao with the plugin. Two "validators" keep asking for conflicting signatures.
// run.sh builds what it needs and starts it.
//
// It fails if two different messages are ever signed for one height/round/step, if CometBFT
// rejects a signature, or if an instance doesn't recover once the faults stop.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

const (
	chainID = "cosmoshub-4"
	softhsm = "/usr/lib/softhsm/libsofthsm2.so"
)

const serverConfig = `storage "raft" {
  path    = "/tmp/raft"
  node_id = "n1"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
api_addr         = "http://127.0.0.1:8200"
cluster_addr     = "http://127.0.0.1:8201"
plugin_directory = "/vsign/plugins"
`

const vsignConfig = `[[chain]]
id = "cosmoshub-4"
key_format = { type = "hex" }
state_file = "state.json"
sign_extensions = true
[[validator]]
chain_id = "cosmoshub-4"
addr = "unix://%s"
[[providers.openbao]]
addr = "http://%s"
timeout_ms = 400
auth = { method = "token", token_file = "token" }
signing_keys = [{ chain_id = "cosmoshub-4", key_name = "val", expected_public_key = %q }]
`

var (
	vsignd, baoAddr, root, unsealKey, container string
	pub                                         crypto.PubKey
	faults                                      atomic.Bool
	height                                      atomic.Int64
	started                                     = time.Now()
	mu                                          sync.Mutex // guards the maps below
	seen                                        = map[string]string{}
	stats                                       = map[string]int{}
	bad, events                                 []string
)

func count(k string) { mu.Lock(); stats[k]++; mu.Unlock() }

func violation(f string, a ...any) { mu.Lock(); bad = append(bad, fmt.Sprintf(f, a...)); mu.Unlock() }

func sh(a ...string) string {
	o, err := exec.Command(a[0], a[1:]...).CombinedOutput()
	if err != nil {
		fmt.Println("command failed:", a, string(o))
	}
	return strings.TrimSpace(string(o))
}

func api(method, path string, body any, token string) (int, map[string]any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, "http://"+baoAddr+"/v1/"+path, bytes.NewReader(b))
	req.Header.Set("X-Vault-Token", token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func must(method, path string, body any) map[string]any {
	st, out := api(method, path, body, root)
	if st < 200 || st > 299 {
		panic(fmt.Sprint(path, " -> ", st, out))
	}
	return out
}

func wait(d time.Duration, f func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return false
}

func startBao() {
	sh("docker", "exec", "-d", container, "sh", "-c", "exec bao server -config=/tmp/c.hcl >>/tmp/log 2>&1")
	wait(20*time.Second, func() bool { st, _ := api("GET", "sys/seal-status", nil, ""); return st == 200 })
}

func unseal() {
	wait(20*time.Second, func() bool {
		st, _ := api("PUT", "sys/unseal", map[string]any{"key": unsealKey}, "")
		return st == 200
	})
	wait(20*time.Second, func() bool { st, _ := api("GET", "sys/health", nil, ""); return st == 200 })
}

// inst is one vsignd with its validator and its faulty network path to OpenBao.
type inst struct {
	name, dir string
	client    *privval.SignerClient
	rmu       sync.Mutex // guards rnd and lastReq
	rnd       *rand.Rand
	lastReq   []byte
	cmdMu     sync.Mutex
	cmd       *exec.Cmd
	hold      atomic.Bool // the supervisor must not restart it now
	signed    atomic.Int64
}

func (in *inst) intn(n int) int { in.rmu.Lock(); defer in.rmu.Unlock(); return in.rnd.Intn(n) }

// ServeHTTP is the fault proxy.
func (in *inst) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	forward := func(b []byte) (int, []byte) {
		req, _ := http.NewRequest(r.Method, "http://"+baoAddr+r.URL.Path, bytes.NewReader(b))
		req.Header = r.Header.Clone()
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	cut := func() {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			c.Close()
		}
	}
	reply := func(st int, b []byte) {
		if st == 0 {
			cut()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		w.Write(b)
	}
	sleep := func(lo, hi int) { time.Sleep(time.Duration(lo+in.intn(hi-lo)) * time.Millisecond) }
	sign, f := strings.Contains(r.URL.Path, "/sign/"), 100
	if faults.Load() && sign {
		f = in.intn(100)
	}
	in.rmu.Lock()
	old := in.lastReq
	if sign && (old == nil || in.rnd.Intn(10) == 0) {
		in.lastReq = body
	}
	in.rmu.Unlock()
	switch {
	case f < 5:
		count("net: slow request")
		sleep(50, 600)
		reply(forward(body))
	case f < 11:
		count("net: late answer")
		st, b := forward(body)
		sleep(300, 900)
		reply(st, b)
	case f < 17:
		count("net: answer lost after signing")
		forward(body)
		cut()
	case f < 20:
		count("net: request lost")
		cut()
	case f < 23:
		count("net: 503")
		reply(503, []byte(`{"errors":["injected"]}`))
	case f < 26:
		count("net: truncated answer")
		_, b := forward(body)
		w.Header().Set("Content-Length", strconv.Itoa(len(b)+1))
		w.WriteHeader(200)
		w.Write(b[:len(b)/2])
		cut()
	case f < 30:
		count("net: request duplicated")
		forward(body)
		reply(forward(body))
	case f < 34 && old != nil:
		count("net: old request replayed")
		forward(old)
		reply(forward(body))
	default:
		reply(forward(body))
	}
}

func (in *inst) run(args ...string) string {
	o, _ := exec.Command(vsignd, append(args, "-c", filepath.Join(in.dir, "vsign.toml"))...).CombinedOutput()
	return string(o)
}

func (in *inst) adopt(args ...string) {
	if o := in.run(append([]string{"signer", "adopt"}, args...)...); !strings.Contains(o, "Adopted") {
		count("adopt failed: " + o[max(0, len(o)-120):])
	}
}

// supervise restarts vsignd whenever it exits, like systemd would.
func (in *inst) supervise() {
	logf, _ := os.OpenFile(filepath.Join(in.dir, "log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	for ; ; time.Sleep(200 * time.Millisecond) {
		if in.hold.Load() {
			continue
		}
		c := exec.Command(vsignd, "start", "-c", filepath.Join(in.dir, "vsign.toml"))
		c.Stdout, c.Stderr = logf, logf
		in.cmdMu.Lock()
		err := c.Start()
		in.cmd = c
		in.cmdMu.Unlock()
		if err == nil {
			c.Wait()
		}
		count("vsignd starts")
	}
}

func (in *inst) signal(s syscall.Signal) {
	in.cmdMu.Lock()
	defer in.cmdMu.Unlock()
	if in.cmd != nil && in.cmd.Process != nil {
		in.cmd.Process.Signal(s)
	}
}

func (in *inst) whileDown(f func()) {
	in.hold.Store(true)
	in.signal(syscall.SIGKILL)
	time.Sleep(300 * time.Millisecond)
	f()
	in.hold.Store(false)
}

func block(n int) cmtproto.BlockID {
	if n == 0 {
		return cmtproto.BlockID{}
	}
	h := bytes.Repeat([]byte{byte(n)}, 32)
	return cmtproto.BlockID{Hash: h, PartSetHeader: cmtproto.PartSetHeader{Total: uint32(n), Hash: h}}
}

// record is the oracle: one message per height/round/step, across everything.
func (in *inst) record(key, id string) {
	mu.Lock()
	defer mu.Unlock()
	if prev, ok := seen[key]; ok && prev != id {
		bad = append(bad, fmt.Sprintf("DOUBLE SIGN at %s: %s and %s (last via %s)", key, prev, id, in.name))
	}
	seen[key] = id
	stats["signatures released"]++
	in.signed.Add(1)
}

func classify(s string) string {
	for _, k := range []string{"double sign", "regression", "generation", "failed to read response", "request to `http", "permission denied", "sealed", "below the floor", "timed out", "timeout", "EOF", "connection", "injected", "halted"} {
		if strings.Contains(s, k) {
			return "refused/failed: " + k
		}
	}
	return "refused/failed: " + s[:min(len(s), 110)]
}

// ask sends one message as a node would, repeating it on failure with a new timestamp.
// typ: 0 proposal, 1 prevote, 2 precommit. blk 0 is nil.
func (in *inst) ask(h int64, r int32, typ, blk, tries int) bool {
	for range tries {
		var err error
		now := time.Now().UTC()
		if typ == 0 {
			p := cmtproto.Proposal{Type: cmtproto.ProposalType, Height: h, Round: r, PolRound: -1, BlockID: block(max(blk, 1)), Timestamp: now}
			if r > 0 && blk == 2 {
				p.PolRound = 0
			}
			want := p
			if err = in.client.SignProposal(chainID, &p); err == nil {
				if p.Height != h || p.Round != r || p.PolRound != want.PolRound || p.BlockID.String() != want.BlockID.String() {
					violation("answer is for another proposal: %v / %v", want, p)
				}
				if !pub.VerifySignature(types.ProposalSignBytes(chainID, &p), p.Signature) {
					violation("CometBFT rejects the signature of %v", p)
				}
				in.record(fmt.Sprintf("%d/%d/proposal", h, r), fmt.Sprintf("%X pol %d", p.BlockID.Hash[:2], p.PolRound))
				return true
			}
		} else {
			v := cmtproto.Vote{Type: cmtproto.SignedMsgType(typ), Height: h, Round: r, BlockID: block(blk), Timestamp: now, ValidatorAddress: pub.Address()}
			ext := typ == 2 && blk != 0
			if ext {
				v.Extension = []byte{1, 2, 3}
			}
			want := v
			if err = in.client.SignVote(chainID, &v); err == nil {
				if v.Type != want.Type || v.Height != h || v.Round != r || v.BlockID.String() != want.BlockID.String() {
					violation("answer is for another vote: %v / %v", want, v)
				}
				if !pub.VerifySignature(types.VoteSignBytes(chainID, &v), v.Signature) ||
					ext && !pub.VerifySignature(types.VoteExtensionSignBytes(chainID, &v), v.ExtensionSignature) {
					violation("CometBFT rejects a signature of %v", v)
				}
				in.record(fmt.Sprintf("%d/%d/%d", h, r, typ), fmt.Sprintf("%X", v.BlockID.Hash))
				return true
			}
		}
		s := err.Error()
		count(classify(s))
		if strings.Contains(s, "double sign") || strings.Contains(s, "regression") {
			return false
		}
	}
	return false
}

func (in *inst) validator(stop *atomic.Bool) {
	for !stop.Load() {
		h := height.Load()
		switch in.intn(20) {
		case 0:
			h = max(1, h-1)
		case 1, 2:
			h++
		}
		ok := in.ask(h, int32(in.intn(3)), in.intn(3), in.intn(3), 1+in.intn(3))
		if in.intn(6) == 0 || !ok && in.intn(3) == 0 {
			height.CompareAndSwap(h, h+1)
		}
	}
}

func newToken() []byte {
	t := must("POST", "auth/token/create", map[string]any{"policies": []string{"vsignd"}, "ttl": "1h"})
	return []byte(t["auth"].(map[string]any)["client_token"].(string))
}

func chaos(ins []*inst, d time.Duration, rnd *rand.Rand) {
	note := func(s string) {
		count("event: " + s)
		events = append(events, fmt.Sprintf("%.1fs %s", time.Since(started).Seconds(), s))
	}
	pause := func(lo, hi int) { time.Sleep(time.Duration(lo+rnd.Intn(hi-lo)) * time.Millisecond) }
	backup := map[string][]byte{}
	for end := time.Now().Add(d); time.Now().Before(end); {
		pause(200, 1400)
		in := ins[rnd.Intn(len(ins))]
		state := filepath.Join(in.dir, "state.json")
		switch e := rnd.Intn(100); {
		case e < 22:
			note("kill -9 vsignd")
			in.signal(syscall.SIGKILL)
		case e < 37:
			note("freeze vsignd")
			in.signal(syscall.SIGSTOP)
			pause(300, 2800)
			in.signal(syscall.SIGCONT)
		case e < 49:
			note("kill -9 the plugin process")
			exec.Command("docker", "exec", "-u", "0", container, "pkill", "-9", "-f", "^/vsign/plugins/").Run()
		case e < 57:
			note("kill -9 OpenBao, unseal")
			sh("docker", "exec", "-u", "0", container, "pkill", "-9", "-x", "bao")
			time.Sleep(200 * time.Millisecond)
			startBao()
			unseal()
		case e < 65:
			note("freeze the OpenBao host")
			sh("docker", "pause", container)
			pause(300, 2300)
			sh("docker", "unpause", container)
		case e < 73:
			note("back up vsignd's state file")
			if b, _ := os.ReadFile(state); len(b) > 0 {
				backup[in.name] = b
			}
		case e < 81:
			b := backup[in.name]
			if b == nil {
				continue
			}
			note("restore an old vsignd state file")
			in.whileDown(func() {
				os.WriteFile(state, b, 0o600)
				// A file from before a set-floor is refused: that takes an operator, on purpose
				if o := in.run("signer", "adopt"); strings.Contains(o, "generation") && !strings.Contains(o, "Adopted") {
					in.adopt("--accept-new-generation")
				}
			})
		case e < 86:
			note("delete vsignd's state file, init and adopt")
			in.whileDown(func() {
				os.Remove(state)
				in.run("state", "init", "--chain-id", chainID, "--height", strconv.FormatInt(height.Load(), 10))
				in.adopt()
			})
		case e < 93:
			note("revoke vsignd's token, write a new one")
			f := filepath.Join(in.dir, "token")
			old, _ := os.ReadFile(f)
			api("POST", "auth/token/revoke", map[string]any{"token": string(old)}, root)
			pause(0, 700)
			os.WriteFile(f, newToken(), 0o600)
		default:
			note("raise the floor, both adopt the new generation")
			floor := height.Add(3) + 3
			if st, _ := api("PUT", "signer/set-floor/"+chainID, map[string]any{"height": floor}, root); st != 200 {
				count("set-floor failed")
				continue
			}
			height.Add(3)
			for _, in := range ins {
				in.whileDown(func() { in.adopt("--accept-new-generation") })
			}
		}
	}
}

func main() {
	bin := flag.String("vsignd", "", "vsignd binary")
	image := flag.String("image", "", "OpenBao image with the plugin and SoftHSM (plugin/docker/Dockerfile)")
	key := flag.String("key", "ed25519", "ed25519, mldsa65 or pkcs11 (Ed25519 on a SoftHSM token)")
	duration := flag.Duration("duration", 50*time.Second, "how long to inject faults")
	seed := flag.Int64("seed", time.Now().Unix(), "seed of the random faults")
	flag.Parse()
	if *bin == "" || *image == "" {
		flag.Usage()
		os.Exit(2)
	}
	vsignd, _ = filepath.Abs(*bin)
	os.Exit(fuzz(*image, *key, *duration, *seed))
}

// createKey makes the key "val" and returns its public key.
func createKey(kind string) string {
	body := map[string]any{"chain_id": chainID}
	switch kind {
	case "ed25519", "mldsa65":
		body["type"] = kind
	case "pkcs11":
		must("PUT", "signer/config", map[string]any{"pkcs11_lib": "softhsm", "pkcs11_token_label": "vsign", "pkcs11_pin": "1234"})
		sh("docker", "exec", container, "softhsm2-util", "--init-token", "--free", "--label", "vsign", "--pin", "1234", "--so-pin", "5678")
		sh("docker", "exec", container, "pkcs11-tool", "--module", softhsm, "--token-label", "vsign", "--login", "--pin", "1234",
			"--keypairgen", "--key-type", "EC:edwards25519", "--label", "consensus", "--id", "01")
		body["backend"], body["pkcs11_label"] = "pkcs11", "consensus"
	default:
		panic("unknown key kind " + kind)
	}
	return must("PUT", "signer/keys/val", body)["data"].(map[string]any)["public_key"].(string)
}

func fuzz(image, key string, d time.Duration, seed int64) int {
	fmt.Printf("%s key, %v, seed %d\n", key, d, seed)
	container = fmt.Sprintf("vsign-stackfuzz-%d", os.Getpid())
	work, _ := os.MkdirTemp("", "vsf")
	defer os.RemoveAll(work)
	defer func() { exec.Command("docker", "rm", "-f", container).Run() }()
	sh("docker", "run", "-d", "--name", container, "--cap-add", "IPC_LOCK", "--ulimit", "memlock=-1:-1", "-p", "127.0.0.1::8200",
		"-e", "CFG="+serverConfig, "--entrypoint", "sh", image,
		"-c", `mkdir -p /tmp/raft; printf "%s" "$CFG" > /tmp/c.hcl; exec sleep infinity`)
	baoAddr = strings.Split(sh("docker", "port", container, "8200"), "\n")[0]
	startBao()
	_, init := api("PUT", "sys/init", map[string]any{"secret_shares": 1, "secret_threshold": 1}, "")
	root, unsealKey = init["root_token"].(string), init["keys_base64"].([]any)[0].(string)
	unseal()
	must("PUT", "sys/plugins/catalog/secret/signer", map[string]any{
		"sha256":  strings.Fields(sh("docker", "exec", container, "sha256sum", "/vsign/plugins/vsign-signer-openbao"))[0],
		"command": "vsign-signer-openbao", "version": "v0.0.0-dev",
		"env": []string{"BAO_PKCS11_ALIASES=softhsm=" + softhsm, "SOFTHSM2_CONF=/etc/softhsm2.conf"},
	})
	must("POST", "sys/mounts/signer", map[string]any{"type": "signer"})
	pub64 := createKey(key)
	raw, _ := base64.StdEncoding.DecodeString(pub64)
	if pub = ed25519.PubKey(raw); key == "mldsa65" {
		pq, err := mldsa65.NewPubKeyFromBytes(raw)
		if err != nil {
			panic(err)
		}
		pub = pq
	}
	must("PUT", "signer/init/"+chainID, map[string]any{"min_height": 1})
	must("PUT", "sys/policies/acl/vsignd", map[string]any{"policy": `path "signer/keys/val" { capabilities = ["read"] }
path "signer/state/*" { capabilities = ["read"] }
path "signer/sign/val" { capabilities = ["update"] }`})
	height.Store(1)

	var ins []*inst
	for i, n := range []string{"A", "B"} {
		in := &inst{name: n, dir: filepath.Join(work, n), rnd: rand.New(rand.NewSource(seed*10 + int64(i)))}
		os.MkdirAll(in.dir, 0o700)
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		go http.Serve(l, in)
		sock := filepath.Join(in.dir, "s")
		os.WriteFile(filepath.Join(in.dir, "token"), newToken(), 0o600)
		os.WriteFile(filepath.Join(in.dir, "vsign.toml"), fmt.Appendf(nil, vsignConfig, sock, l.Addr(), pub64), 0o600)
		in.run("state", "init", "--chain-id", chainID, "--height", "1")
		in.adopt()
		ln, err := net.Listen("unix", sock)
		if err != nil {
			panic(err)
		}
		in.client, err = privval.NewSignerClient(privval.NewSignerListenerEndpoint(log.NewNopLogger(), privval.NewUnixListener(ln),
			privval.SignerListenerEndpointTimeoutReadWrite(3*time.Second)), chainID)
		if err != nil {
			panic(err)
		}
		go in.supervise()
		ins = append(ins, in)
	}
	for _, in := range ins {
		if !wait(20*time.Second, func() bool { return in.ask(height.Add(1), 0, 1, 1, 1) }) {
			l, _ := os.ReadFile(filepath.Join(in.dir, "log"))
			violation("no first signature via %s: %s", in.name, l[max(0, len(l)-800):])
		}
	}

	var stop atomic.Bool
	for _, in := range ins {
		go in.validator(&stop)
	}
	faults.Store(true)
	chaos(ins, d, rand.New(rand.NewSource(seed)))

	// The faults are over: everything has to recover without help
	faults.Store(false)
	stop.Store(true)
	time.Sleep(3 * time.Second)
	for _, in := range ins {
		t := time.Now()
		if wait(25*time.Second, func() bool { return in.ask(height.Add(1), 0, 1, 1, 1) }) {
			fmt.Printf("%s signs again %.1f s after the last fault\n", in.name, time.Since(t).Seconds())
			continue
		}
		l, _ := os.ReadFile(filepath.Join(in.dir, "log"))
		lines := strings.Split(strings.TrimSpace(string(l)), "\n")
		violation("%s never recovered; its log ends:\n    %s", in.name, strings.Join(lines[max(0, len(lines)-6):], "\n    "))
	}
	for _, in := range ins {
		in.hold.Store(true)
		in.signal(syscall.SIGKILL)
	}
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("seed %d: %d events, %d signatures for %d steps (A %d, B %d)\n", seed, len(events), stats["signatures released"], len(seen), ins[0].signed.Load(), ins[1].signed.Load())
	for _, k := range slices.Sorted(maps.Keys(stats)) {
		fmt.Printf("   %6d  %s\n", stats[k], strings.ReplaceAll(k, "\n", " "))
	}
	if len(bad) == 0 {
		fmt.Println("NO VIOLATIONS")
		return 0
	}
	fmt.Printf("%d VIOLATIONS\n", len(bad))
	for _, b := range bad[:min(len(bad), 5)] {
		fmt.Println("  ", b)
	}
	for _, e := range events[max(0, len(events)-12):] {
		fmt.Println("   event", e)
	}
	return 1
}
