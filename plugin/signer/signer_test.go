package signer

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"strings"
	"sync"
	"testing"
	"time"
)

// Sign bytes produced by CometBFT v0.38.17 (types.VoteSignBytes,
// types.ProposalSignBytes, types.VoteExtensionSignBytes) for chain
// "cosmoshub-4", block hash ab.., part set {3, cd..}.
var vectors = map[string]string{
	"prevote":           "78080111640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34",
	"prevote_later_ts":  "78080111640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c1a28ed60610959aef3a320b636f736d6f736875622d34",
	"prevote_nil":       "2e08011164000000000000001902000000000000002a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34",
	"precommit":         "78080211640000000000000019020000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34",
	"precommit_round0":  "6f080211650000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b08c0a28ed60610959aef3a320b636f736d6f736875622d34",
	"precommit_zero_ts": "6f080211660000000000000022480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd2a0b088092b8c398feffffff01320b636f736d6f736875622d34",
	"extension":         "240a03657874116400000000000000190200000000000000220b636f736d6f736875622d34",
	"extension_empty":   "1f116400000000000000190200000000000000220b636f736d6f736875622d34",
	"proposal":          "8301082011640000000000000019020000000000000020ffffffffffffffffff012a480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd320b08c0a28ed60610959aef3a3a0b636f736d6f736875622d34",
	"proposal_pol":      "7a082011640000000000000019020000000000000020012a480a20abababababababababababababababababababababababababababababababab122408031220cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd320b08c0a28ed60610959aef3a3a0b636f736d6f736875622d34",
}

func vec(t testing.TB, name string) []byte {
	t.Helper()
	b, err := hex.DecodeString(vectors[name])
	if err != nil || len(b) == 0 {
		t.Fatalf("bad vector %q", name)
	}
	return b
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// memStorage is an in-memory Storage. failPut makes every write fail.
type memStorage struct {
	mu      sync.Mutex
	data    map[string][]byte
	failPut bool
	puts    int
}

func newMem() *memStorage { return &memStorage{data: map[string][]byte{}} }

func (m *memStorage) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.data[key]; ok {
		return append([]byte{}, v...), nil
	}
	return nil, nil
}

func (m *memStorage) Put(_ context.Context, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut {
		return errors.New("storage unavailable")
	}
	m.puts++
	m.data[key] = append([]byte(nil), value...)
	return nil
}

func (m *memStorage) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func (m *memStorage) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, strings.TrimPrefix(k, prefix))
		}
	}
	return out, nil
}

func (m *memStorage) Update(_ context.Context, fn func(Store) error) error { return fn(m) }

type args map[string]any

func (a args) String(n string) string { v, _ := a[n].(string); return v }
func (a args) Int64(n string) int64   { v, _ := a[n].(int64); return v }
func (a args) Bool(n string) bool     { v, _ := a[n].(bool); return v }
func (a args) Has(n string) bool      { _, ok := a[n]; return ok }
func (a args) Caller() Caller {
	return Caller{EntityID: "entity-1", DisplayName: "approle-vsignd", TokenAccessor: "acc-1", RemoteAddr: "10.0.0.5"}
}

const chain = "cosmoshub-4"

// setup creates a key "val" for the test chain and a state with floor 100.
func setup(t testing.TB) (*Backend, *memStorage, ed25519.PublicKey) {
	t.Helper()
	b, s, ctx := New(), newMem(), context.Background()
	key, err := b.writeKey(ctx, s, args{"name": "val", "chain_id": chain})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(100)}); err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(key["public_key"].(string))
	return b, s, pub
}

func sign(b *Backend, s Storage, signBytes []byte, extra args) (map[string]any, error) {
	a := args{"name": "val", "sign_bytes": b64(signBytes)}
	for k, v := range extra {
		a[k] = v
	}
	return b.sign(context.Background(), s, a)
}

func mustSign(t *testing.T, b *Backend, s Storage, pub ed25519.PublicKey, name string) map[string]any {
	t.Helper()
	out, err := sign(b, s, vec(t, name), nil)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	signed, _ := base64.StdEncoding.DecodeString(out["sign_bytes"].(string))
	sig, _ := base64.StdEncoding.DecodeString(out["signature"].(string))
	if !ed25519.Verify(pub, signed, sig) {
		t.Fatalf("%s: signature does not verify over the returned sign bytes", name)
	}
	return out
}

func mustRefuse(t *testing.T, err error, want string) {
	t.Helper()
	var refusal *RequestError
	if !errors.As(err, &refusal) {
		t.Fatalf("want a refusal containing %q, got %v", want, err)
	}
	if !strings.Contains(refusal.Msg, want) {
		t.Fatalf("want a refusal containing %q, got %q", want, refusal.Msg)
	}
}

func TestParseVectors(t *testing.T) {
	for name, wantStep := range map[string]int8{
		"prevote": stepPrevote, "prevote_nil": stepPrevote, "precommit": stepPrecommit,
		"precommit_zero_ts": stepPrecommit, "proposal": stepProposal, "proposal_pol": stepProposal,
	} {
		m, err := parseSignBytes(vec(t, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.step() != wantStep || m.ChainID != chain || m.Height < 100 {
			t.Errorf("%s: parsed as %+v", name, m)
		}
		if (m.BlockID == nil) != (name == "prevote_nil") {
			t.Errorf("%s: block ID presence is wrong", name)
		}
	}
	m, _ := parseSignBytes(vec(t, "proposal"))
	if m.POLRound != -1 || m.Round != 2 {
		t.Errorf("proposal parsed as %+v", m)
	}
}

func TestParseRejects(t *testing.T) {
	good := vec(t, "prevote")
	cases := map[string][]byte{
		"empty":              {},
		"extension as vote":  vec(t, "extension"),
		"empty extension":    vec(t, "extension_empty"),
		"truncated":          good[:len(good)-1],
		"trailing byte":      append(append([]byte{}, good...), 0),
		"unknown type":       {0x02, 0x08, 0x03},
		"no height":          {0x02, 0x08, 0x01},
		"repeated field":     {0x04, 0x08, 0x01, 0x08, 0x02},
		"short block hash":   {0x10, 0x08, 0x01, 0x11, 1, 0, 0, 0, 0, 0, 0, 0, 0x22, 0x03, 0x0a, 0x01, 0xab},
		"unknown field 9":    {0x0d, 0x08, 0x01, 0x11, 1, 0, 0, 0, 0, 0, 0, 0, 0x48, 0x01},
		"negative height":    {0x0b, 0x08, 0x01, 0x11, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"missing chain ID":   {0x0b, 0x08, 0x01, 0x11, 1, 0, 0, 0, 0, 0, 0, 0},
		"length prefix only": {0x05},
	}
	for name, in := range cases {
		if _, err := parseSignBytes(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignSequence(t *testing.T) {
	b, s, pub := setup(t)

	// proposal, prevote, precommit at 100/2, then the next height.
	for i, name := range []string{"proposal", "prevote", "precommit", "precommit_round0", "precommit_zero_ts"} {
		out := mustSign(t, b, s, pub, name)
		if out["seq"].(uint64) != uint64(i+1) || out["reused"].(bool) {
			t.Fatalf("%s: seq=%v reused=%v", name, out["seq"], out["reused"])
		}
	}

	// Everything at or before the last signed step is now a regression.
	for _, name := range []string{"proposal", "prevote", "precommit", "precommit_round0"} {
		_, err := sign(b, s, vec(t, name), nil)
		mustRefuse(t, err, "regression")
	}
}

func TestSameStepIsNeverSignedTwice(t *testing.T) {
	b, s, pub := setup(t)
	first := mustSign(t, b, s, pub, "prevote")
	puts := s.puts

	// The same bytes again: the same signature, no new state.
	again := mustSign(t, b, s, pub, "prevote")
	if again["signature"] != first["signature"] || !again["reused"].(bool) || again["seq"] != first["seq"] {
		t.Fatalf("retry returned %v", again)
	}

	// Only the timestamp differs: the stored bytes and their signature come
	// back, not a signature over the new timestamp.
	later := mustSign(t, b, s, pub, "prevote_later_ts")
	if later["signature"] != first["signature"] || later["sign_bytes"] != b64(vec(t, "prevote")) {
		t.Fatalf("timestamp-only retry returned %v", later)
	}

	// A different vote for the same height/round/step is the double sign.
	_, err := sign(b, s, vec(t, "prevote_nil"), nil)
	mustRefuse(t, err, "double sign refused")

	if s.puts != puts {
		t.Fatalf("retries wrote to storage %d times", s.puts-puts)
	}
}

func TestProposalConflict(t *testing.T) {
	b, s, pub := setup(t)
	mustSign(t, b, s, pub, "proposal")
	_, err := sign(b, s, vec(t, "proposal_pol"), nil)
	mustRefuse(t, err, "double sign refused")
}

// A signature must not exist unless the new state reached storage.
func TestNoSignatureWithoutStoredState(t *testing.T) {
	b, s, pub := setup(t)
	s.failPut = true
	out, err := sign(b, s, vec(t, "prevote"), nil)
	if err == nil || out != nil {
		t.Fatalf("signed although the state write failed: %v", out)
	}
	var refusal *RequestError
	if errors.As(err, &refusal) {
		t.Fatalf("a storage failure was reported as a refusal: %v", err)
	}
	s.failPut = false
	if out := mustSign(t, b, s, pub, "prevote"); out["seq"].(uint64) != 1 {
		t.Fatalf("seq advanced by the failed attempt: %v", out["seq"])
	}
}

// Conflicting votes for one step, raced: exactly one message may ever be
// signed, however many requests ask.
func TestConcurrentConflictingVotes(t *testing.T) {
	b, s, _ := setup(t)
	candidates := [][]byte{vec(t, "prevote"), vec(t, "prevote_nil")}
	var mu sync.Mutex
	signed := map[string]bool{}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if out, err := sign(b, s, candidates[i%2], nil); err == nil {
				mu.Lock()
				signed[out["sign_bytes"].(string)] = true
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if len(signed) != 1 {
		t.Fatalf("%d different messages were signed for one height/round/step", len(signed))
	}
}

func TestFloorAndGeneration(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	first := mustSign(t, b, s, pub, "prevote") // height 100
	gen := first["generation"].(string)

	if _, err := sign(b, s, vec(t, "precommit"), args{"generation": "someone-else"}); err == nil {
		t.Fatal("signed with the wrong generation")
	}

	_, err := b.setFloor(ctx, s, args{"chain_id": chain, "height": int64(100)})
	mustRefuse(t, err, "only be raised")
	st, err := b.setFloor(ctx, s, args{"chain_id": chain, "height": int64(102)})
	if err != nil || st["generation"] == gen || st["seq"] != first["seq"] {
		t.Fatalf("set-floor: %v %v", st, err)
	}

	// 100 (even the retry) and 101 are below the floor now, 102 is not.
	_, err = sign(b, s, vec(t, "prevote"), nil)
	mustRefuse(t, err, "below the floor")
	_, err = sign(b, s, vec(t, "precommit_round0"), nil)
	mustRefuse(t, err, "below the floor")
	_, err = sign(b, s, vec(t, "precommit_zero_ts"), args{"generation": gen})
	mustRefuse(t, err, "generation")
	mustSign(t, b, s, pub, "precommit_zero_ts")

	_, err = b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(1)})
	mustRefuse(t, err, "already has a signing state")
}

func TestKeyBindingAndUninitialisedChain(t *testing.T) {
	b, s, _ := setup(t)
	ctx := context.Background()

	if _, err := b.writeKey(ctx, s, args{"name": "other", "chain_id": "osmosis-1"}); err != nil {
		t.Fatal(err)
	}
	_, err := b.sign(ctx, s, args{"name": "other", "sign_bytes": b64(vec(t, "prevote"))})
	mustRefuse(t, err, "signs for chain")

	// A second key on the same chain shares the chain's state.
	if _, err := b.writeKey(ctx, s, args{"name": "val2", "chain_id": chain}); err != nil {
		t.Fatal(err)
	}
	if _, err := sign(b, s, vec(t, "prevote"), nil); err != nil {
		t.Fatal(err)
	}
	_, err = b.sign(ctx, s, args{"name": "val2", "sign_bytes": b64(vec(t, "prevote_nil"))})
	mustRefuse(t, err, "double sign refused")

	// No state, no signature.
	b2, s2 := New(), newMem()
	if _, err := b2.writeKey(ctx, s2, args{"name": "val", "chain_id": chain}); err != nil {
		t.Fatal(err)
	}
	_, err = sign(b2, s2, vec(t, "prevote"), nil)
	mustRefuse(t, err, "no signing state")
}

func TestKeys(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()

	_, err := b.writeKey(ctx, s, args{"name": "val", "chain_id": chain})
	mustRefuse(t, err, "already exists")

	read, err := b.readKey(ctx, s, args{"name": "val"})
	if err != nil || read["public_key"] != b64(pub) {
		t.Fatalf("read: %v %v", read, err)
	}
	for k, v := range read {
		if str, ok := v.(string); ok && k != "public_key" && len(str) >= 43 {
			t.Fatalf("field %q looks like key material", k)
		}
	}

	// Import is off until the mount config allows it.
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	full := ed25519.NewKeyFromSeed(seed)
	_, err = b.writeKey(ctx, s, args{"name": "imp-seed", "chain_id": chain, "private_key": b64(seed)})
	mustRefuse(t, err, "allow_import")
	if _, err := b.writeConfig(ctx, s, args{"allow_import": true}); err != nil {
		t.Fatal(err)
	}

	// Import in both layouts gives the same public key.
	a, err := b.writeKey(ctx, s, args{"name": "imp-seed", "chain_id": chain, "private_key": b64(seed)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := b.writeKey(ctx, s, args{"name": "imp-full", "chain_id": chain, "private_key": b64(full)})
	if err != nil {
		t.Fatal(err)
	}
	want := b64(full.Public().(ed25519.PublicKey))
	if a["public_key"] != want || c["public_key"] != want || a["imported"] != true {
		t.Fatalf("imported keys: %v %v", a, c)
	}
	full[40] ^= 1
	_, err = b.writeKey(ctx, s, args{"name": "imp-bad", "chain_id": chain, "private_key": b64(full)})
	mustRefuse(t, err, "second half")
}

func TestVoteExtensions(t *testing.T) {
	b, s, pub := setup(t)
	ext := vec(t, "extension")

	// Not with a prevote, and not as the message itself.
	_, err := sign(b, s, vec(t, "prevote"), args{"extension_sign_bytes": b64(ext)})
	mustRefuse(t, err, "only signed with a precommit")
	_, err = sign(b, s, ext, nil)
	mustRefuse(t, err, "not a canonical vote or proposal")
	// Not for another height.
	_, err = sign(b, s, vec(t, "precommit_round0"), args{"extension_sign_bytes": b64(ext)})
	mustRefuse(t, err, "does not belong")

	out, err := sign(b, s, vec(t, "precommit"), args{"extension_sign_bytes": b64(ext)})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(out["extension_signature"].(string))
	if !ed25519.Verify(pub, ext, sig) {
		t.Fatal("extension signature does not verify")
	}
}

func FuzzParseSignBytes(f *testing.F) {
	for name := range vectors {
		f.Add(vec(f, name))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := parseSignBytes(in)
		if err == nil && (m.Height <= 0 || m.Round < 0 || m.ChainID == "") {
			t.Fatalf("accepted %+v", m)
		}
	})
}

func TestDangerousOperationsAreOffByDefault(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	mustSign(t, b, s, pub, "prevote")

	_, err := b.deleteKey(ctx, s, args{"name": "val"})
	mustRefuse(t, err, "allow_key_deletion")
	_, err = b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(1), "force": true})
	mustRefuse(t, err, "allow_force_init")
	// Still there, still protected.
	_, err = sign(b, s, vec(t, "prevote_nil"), nil)
	mustRefuse(t, err, "double sign refused")

	// Setting one switch leaves the others alone.
	cfg, err := b.writeConfig(ctx, s, args{"allow_force_init": true})
	if err != nil || cfg["allow_force_init"] != true || cfg["allow_key_deletion"] != false || cfg["allow_import"] != false {
		t.Fatalf("config: %v %v", cfg, err)
	}
	if _, err := b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(1), "force": true}); err != nil {
		t.Fatal(err)
	}
	_, err = b.deleteKey(ctx, s, args{"name": "val"})
	mustRefuse(t, err, "allow_key_deletion")

	if _, err := b.writeConfig(ctx, s, args{"allow_key_deletion": true, "allow_force_init": false}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.deleteKey(ctx, s, args{"name": "val"}); err != nil {
		t.Fatal(err)
	}
	_, err = sign(b, s, vec(t, "precommit"), nil)
	mustRefuse(t, err, "no key named")
}

// A closed signer must not leave the key behind in the buffers it was given.
func TestKeyIsWipedAfterUse(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	entry := &keyEntry{Version: storageVersion, Backend: backendStored, Seed: seed}
	signer, err := New().openSigner(context.Background(), nil, "k", entry)
	if err != nil {
		t.Fatal(err)
	}
	stored := signer.(*storedKey)
	pub := signer.PublicKey()
	signer.Close()
	for _, b := range append(append([]byte{}, seed...), stored.priv...) {
		if b != 0 {
			t.Fatal("key material survived Close")
		}
	}
	if len(pub) != ed25519.PublicKeySize || pub[0] == 0 && pub[1] == 0 {
		t.Fatal("public key was wiped too")
	}
}

func TestPause(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	mustSign(t, b, s, pub, "prevote")

	st, err := b.writeSettings(ctx, s, args{"chain_id": chain, "paused": true})
	if err != nil || st["paused"] != true {
		t.Fatalf("pause: %v %v", st, err)
	}
	// Paused means nothing leaves, not even a repeat of the last signature.
	for _, name := range []string{"prevote", "precommit"} {
		_, err := sign(b, s, vec(t, name), nil)
		mustRefuse(t, err, "paused")
	}
	// Changing another setting does not unpause.
	if _, err := b.writeSettings(ctx, s, args{"chain_id": chain, "max_height_jump": int64(5)}); err != nil {
		t.Fatal(err)
	}
	_, err = sign(b, s, vec(t, "precommit"), nil)
	mustRefuse(t, err, "paused")

	if _, err := b.writeSettings(ctx, s, args{"chain_id": chain, "paused": false}); err != nil {
		t.Fatal(err)
	}
	if out := mustSign(t, b, s, pub, "precommit"); out["seq"].(uint64) != 2 || out["max_height_jump"].(int64) != 5 {
		t.Fatalf("after unpause: %v", out)
	}
}

func TestHeightJumpLimit(t *testing.T) {
	ctx := context.Background()
	b, s := New(), newMem()
	key, err := b.writeKey(ctx, s, args{"name": "val", "chain_id": chain})
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(key["public_key"].(string))

	// Floor 90, limit 5: heights 100..102 in the vectors are all too far.
	if _, err := b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(90), "max_height_jump": int64(5)}); err != nil {
		t.Fatal(err)
	}
	_, err = sign(b, s, vec(t, "prevote"), nil)
	mustRefuse(t, err, "height jump refused")
	if st, _ := b.readState(ctx, s, args{"chain_id": chain}); st["seq"].(uint64) != 0 || st["height"].(int64) != 0 {
		t.Fatalf("a refused jump changed the state: %v", st)
	}

	// Raising the floor is the way forward; from 99 a step to 100 is fine.
	if _, err := b.setFloor(ctx, s, args{"chain_id": chain, "height": int64(99)}); err != nil {
		t.Fatal(err)
	}
	mustSign(t, b, s, pub, "prevote")           // 100
	mustSign(t, b, s, pub, "precommit_zero_ts") // 102

	_, err = b.writeSettings(ctx, s, args{"chain_id": chain, "max_height_jump": int64(-1)})
	mustRefuse(t, err, "cannot be negative")
}

func TestHistory(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	b.now = func() time.Time { return time.Unix(1_800_000_000, 0) }

	mustSign(t, b, s, pub, "prevote_nil")
	mustSign(t, b, s, pub, "prevote_nil") // a repeat is not a new entry
	mustSign(t, b, s, pub, "precommit")
	sign(b, s, vec(t, "prevote"), nil) // a refusal is not an entry

	out, err := b.readHistory(ctx, s, args{"chain_id": chain})
	if err != nil {
		t.Fatal(err)
	}
	entries := out["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("want 2 entries, got %v", entries)
	}
	newest, oldest := entries[0].(map[string]any), entries[1].(map[string]any)
	if newest["step"] != "precommit" || newest["seq"].(uint64) != 2 || newest["height"].(int64) != 100 ||
		newest["block_hash"] != strings.Repeat("AB", 32) || newest["time"].(int64) != 1_800_000_000 ||
		newest["entity_id"] != "entity-1" || newest["display_name"] != "approle-vsignd" ||
		newest["token_accessor"] != "acc-1" || newest["remote_addr"] != "10.0.0.5" || newest["key"] != "val" {
		t.Fatalf("newest entry: %v", newest)
	}
	if oldest["step"] != "prevote" || oldest["block_hash"] != "" {
		t.Fatalf("oldest entry: %v", oldest)
	}

	// The history is bounded.
	var st chainState
	for i := 0; i < historySize+10; i++ {
		st.Seq++
		st.record(&message{Type: typePrevote, Height: int64(i + 1)}, "val", Caller{}, 0)
	}
	if len(st.History) != historySize || st.History[0].Height != 11 || st.History[historySize-1].Seq != historySize+10 {
		t.Fatalf("history holds %d entries starting at height %d", len(st.History), st.History[0].Height)
	}
}

func TestMetrics(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	b.now = func() time.Time { return time.Unix(1_800_000_000, 0) }

	mustSign(t, b, s, pub, "prevote")
	mustSign(t, b, s, pub, "prevote")
	sign(b, s, vec(t, "prevote_nil"), nil)
	sign(b, s, vec(t, "extension"), nil)
	s.failPut = true
	sign(b, s, vec(t, "precommit"), nil)
	s.failPut = false

	out, err := b.metrics(ctx, s, args{})
	if err != nil {
		t.Fatal(err)
	}
	body := string(out[rawBody].([]byte))
	for _, want := range []string{
		`vsign_signer_height{chain_id="cosmoshub-4"} 100`,
		`vsign_signer_step{chain_id="cosmoshub-4"} 2`,
		`vsign_signer_seq{chain_id="cosmoshub-4"} 1`,
		`vsign_signer_paused{chain_id="cosmoshub-4"} 0`,
		`vsign_signer_last_signed_timestamp_seconds{chain_id="cosmoshub-4"} 1800000000`,
		`vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="signed"} 1`,
		`vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="reused"} 1`,
		`vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="double_sign"} 1`,
		`vsign_signer_sign_requests_total{chain_id="cosmoshub-4",result="error"} 1`,
		`vsign_signer_sign_requests_total{chain_id="",result="invalid_request"} 1`,
		"# TYPE vsign_signer_sign_requests_total counter",
	} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("metrics lack %q", want)
		}
	}
	if t.Failed() {
		t.Log(body)
	}
}

// PKCS#11 settings: a token must be selected, the PIN is never returned, and a
// pkcs11 key is never created without a working token.
func TestPKCS11ConfigAndKeyCreation(t *testing.T) {
	b, s, ctx := New(), newMem(), context.Background()

	_, err := b.writeConfig(ctx, s, args{"pkcs11_lib": "softhsm"})
	mustRefuse(t, err, "pkcs11_token_label or pkcs11_slot")

	out, err := b.writeConfig(ctx, s, args{"pkcs11_lib": "softhsm", "pkcs11_token_label": "vsign", "pkcs11_pin": "1234"})
	if err != nil {
		t.Fatal(err)
	}
	if out["pkcs11_pin_set"] != true || out["pkcs11_lib"] != "softhsm" {
		t.Fatalf("config: %v", out)
	}
	for _, v := range out {
		if v == "1234" {
			t.Fatal("the PIN was returned")
		}
	}

	_, err = b.writeKey(ctx, s, args{"name": "hsm", "chain_id": chain, "backend": "pkcs11"})
	mustRefuse(t, err, "pkcs11_label or pkcs11_id")
	_, err = b.writeKey(ctx, s, args{"name": "hsm", "chain_id": chain, "backend": "pkcs11", "pkcs11_label": "k", "private_key": "AAAA"})
	mustRefuse(t, err, "can't be imported")
	_, err = b.writeKey(ctx, s, args{"name": "hsm", "chain_id": chain, "backend": "nope"})
	mustRefuse(t, err, "backend must be")

	// No alias is registered in this process, so the module can't be opened
	if _, err = b.writeKey(ctx, s, args{"name": "hsm", "chain_id": chain, "backend": "pkcs11", "pkcs11_label": "k"}); err == nil {
		t.Fatal("a pkcs11 key was created without a token")
	}
	if raw, _ := s.Get(ctx, keyPrefix+"hsm"); raw != nil {
		t.Fatal("a key entry was stored anyway")
	}

	// An empty library removes the settings
	out, err = b.writeConfig(ctx, s, args{"pkcs11_lib": ""})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out["pkcs11_lib"]; ok {
		t.Fatalf("config: %v", out)
	}
}

// sign-raw signs only allowed kinds, for the key's chain, in the
// celestia-core envelope, and never for a paused chain.
func TestSignRaw(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	req := func(extra args) (map[string]any, error) {
		a := args{"name": "val", "chain_id": chain, "unique_id": "compactBlock", "raw_bytes": b64([]byte("commitment"))}
		for k, v := range extra {
			a[k] = v
		}
		return b.signRaw(ctx, s, a)
	}

	_, err := req(nil)
	mustRefuse(t, err, "raw_bytes_unique_ids")

	if _, err := b.writeConfig(ctx, s, args{"raw_bytes_unique_ids": " compactBlock, ,compactBlock"}); err != nil {
		t.Fatal(err)
	}
	out, err := req(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(out["signature"].(string))
	// The bytes celestia-core's RawBytesMessageSignBytes produces for this request
	want := append([]byte("COMET::RAW_BYTES::SIGN\x27"), "\x0a\x0bcosmoshub-4\x12\x0acommitment\x1a\x0ccompactBlock"...)
	if !ed25519.Verify(pub, want, sig) {
		t.Fatal("signature is not over the celestia-core raw-bytes envelope")
	}

	_, err = req(args{"unique_id": "other"})
	mustRefuse(t, err, "not allowed")
	_, err = req(args{"chain_id": "other-1"})
	mustRefuse(t, err, "signs for chain")
	_, err = req(args{"raw_bytes": ""})
	mustRefuse(t, err, "raw_bytes is required")

	if _, err := b.writeSettings(ctx, s, args{"chain_id": chain, "paused": true}); err != nil {
		t.Fatal(err)
	}
	_, err = req(nil)
	mustRefuse(t, err, "paused")

	// The envelope can never parse as a vote or proposal
	if _, err := parseSignBytes(want); err == nil {
		t.Fatal("a raw-bytes envelope parsed as a consensus message")
	}
}

// ML-DSA-65 keys sign through the same double-sign rules, deterministically
// (as CometBFT does), and can be imported from a seed or the packed key of a
// priv_validator_key.json.
func TestMLDSA65Keys(t *testing.T) {
	b, s, ctx := New(), newMem(), context.Background()
	key, err := b.writeKey(ctx, s, args{"name": "val", "chain_id": chain, "type": "mldsa65"})
	if err != nil {
		t.Fatal(err)
	}
	if key["type"] != "mldsa65" {
		t.Fatalf("key: %v", key)
	}
	pubBytes, _ := base64.StdEncoding.DecodeString(key["public_key"].(string))
	if len(pubBytes) != mldsa65.PublicKeySize {
		t.Fatalf("public key has %d bytes", len(pubBytes))
	}
	var pub mldsa65.PublicKey
	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(100)}); err != nil {
		t.Fatal(err)
	}

	msg := vec(t, "precommit")
	out, err := sign(b, s, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(out["signature"].(string))
	if !mldsa65.Verify(&pub, msg, nil, sig) {
		t.Fatal("signature does not verify with an empty context")
	}
	again, err := sign(b, s, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again["signature"] != out["signature"] || again["reused"] != true {
		t.Fatal("a repeat did not return the same deterministic signature")
	}

	// The double-sign rules don't care about the key type
	other, _ := hex.DecodeString(strings.ReplaceAll(vectors["precommit"], strings.Repeat("ab", 32), strings.Repeat("ee", 32)))
	_, err = sign(b, s, other, nil)
	mustRefuse(t, err, "double sign refused")

	// Import: a seed, and the 4032-byte packed form CometBFT stores
	if _, err := b.writeConfig(ctx, s, args{"allow_import": true}); err != nil {
		t.Fatal(err)
	}
	var seed [mldsa65.SeedSize]byte
	seed[0] = 9
	wantPub, sk := mldsa65.NewKeyFromSeed(&seed)
	packed, _ := sk.MarshalBinary()
	wantBytes, _ := wantPub.MarshalBinary()
	for name, raw := range map[string][]byte{"from-seed": seed[:], "from-packed": packed} {
		imported, err := b.writeKey(ctx, s, args{"name": name, "chain_id": chain, "type": "mldsa65",
			"private_key": b64(raw)})
		if err != nil {
			t.Fatal(name, err)
		}
		if imported["public_key"] != b64(wantBytes) {
			t.Fatalf("%s: wrong public key", name)
		}
	}
	_, err = b.writeKey(ctx, s, args{"name": "short", "chain_id": chain, "type": "mldsa65",
		"private_key": b64(make([]byte, 64))})
	mustRefuse(t, err, "4032-byte")

	_, err = b.writeKey(ctx, s, args{"name": "hsm", "chain_id": chain, "type": "mldsa65",
		"backend": "pkcs11", "pkcs11_label": "k"})
	if err == nil {
		t.Fatal("an mldsa65 key was accepted on the pkcs11 backend")
	}
	_, err = b.writeKey(ctx, s, args{"name": "bad", "chain_id": chain, "type": "rsa"})
	mustRefuse(t, err, "type must be")
}
