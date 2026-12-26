package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
)

// watched records which entries are read and written, in order. As a standby
// it refuses writes, as OpenBao does on every node but the active one.
type watched struct {
	*memStorage
	logMu   sync.Mutex
	log     []string
	standby bool
}

var errReadOnly = errors.New("cannot write to readonly storage")

func (w *watched) note(op, key string) {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	w.log = append(w.log, op+" "+key)
}
func (w *watched) Get(ctx context.Context, key string) ([]byte, error) {
	w.note("get", key)
	return w.memStorage.Get(ctx, key)
}
func (w *watched) Put(ctx context.Context, key string, v []byte) error {
	if w.standby {
		return errReadOnly
	}
	w.note("put", key)
	return w.memStorage.Put(ctx, key, v)
}
func (w *watched) Update(_ context.Context, fn func(Store) error) error { return fn(w) }

func (w *watched) took(entry string) bool { return slices.Contains(w.log, entry) }

func TestKeyIsReadOnceAndAfterTheState(t *testing.T) {
	b, mem, pub := setup(t)
	s := &watched{memStorage: mem}

	// A refused request does not touch the key
	if _, err := sign(b, s, vec(t, "extension"), nil); err == nil {
		t.Fatal("signed an extension")
	}
	if s.took("get key/val") {
		t.Fatalf("the key was read for a refused request: %v", s.log)
	}

	mustSign(t, b, s, pub, "prevote")
	state, key := slices.Index(s.log, "put state/"+chain), slices.Index(s.log, "get key/val")
	if state < 0 || key < state {
		t.Fatalf("the key was read before the state was written: %v", s.log)
	}

	s.log = nil
	mustSign(t, b, s, pub, "prevote")
	mustSign(t, b, s, pub, "precommit")
	if s.took("get key/val") {
		t.Fatalf("the key was read again: %v", s.log)
	}
}

// A standby must fail with the error that makes the host forward the request,
// without reading the key, also for requests that don't change the state.
func TestStandbyNeverReadsTheKey(t *testing.T) {
	b, mem, pub := setup(t)
	mustSign(t, b, mem, pub, "prevote")
	ctx := context.Background()
	if _, err := b.writeConfig(ctx, mem, args{"raw_bytes_unique_ids": "compactBlock"}); err != nil {
		t.Fatal(err)
	}

	other, s := New(), &watched{memStorage: mem, standby: true}
	raw := args{"name": "val", "chain_id": chain, "unique_id": "compactBlock", "raw_bytes": b64([]byte("x"))}
	for name, call := range map[string]func() error{
		"new":    func() error { return second(sign(other, s, vec(t, "precommit"), nil)) },
		"repeat": func() error { return second(sign(other, s, vec(t, "prevote"), nil)) },
		"raw":    func() error { return second(other.signRaw(ctx, s, raw)) },
	} {
		if err := call(); !errors.Is(err, errReadOnly) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := second(other.readKey(ctx, s, args{"name": "val"})); err != nil {
		t.Error(err)
	}
	if s.took("get key/val") {
		t.Fatalf("the standby read the key: %v", s.log)
	}
}

// Keys created before the public part was stored separately.
func TestOlderEntries(t *testing.T) {
	b, mem, pub := setup(t)
	var entry map[string]any
	if err := json.Unmarshal(mem.data[keyPrefix+"val"], &entry); err != nil {
		t.Fatal(err)
	}
	delete(entry, "public_key")
	mem.data[keyPrefix+"val"], _ = json.Marshal(entry)
	delete(mem.data, infoPrefix+"val")

	s := &watched{memStorage: mem}
	read, err := b.readKey(context.Background(), s, args{"name": "val"})
	if err != nil || read["public_key"] != b64(pub) {
		t.Fatalf("%v %v", read, err)
	}
	mustSign(t, b, s, pub, "prevote")
	if !s.took("put info/val") {
		t.Fatalf("the public part was not stored: %v", s.log)
	}
	if bytes.Contains(mem.data[infoPrefix+"val"], []byte("seed")) {
		t.Fatal("the public part holds the private key")
	}
	mustSign(t, New(), mem, pub, "precommit")
}

func TestKeyIsUnloaded(t *testing.T) {
	b, s, pub := setup(t)
	ctx := context.Background()
	loaded := func() bool { return b.keys.get("val", pub) != nil }
	step := []string{"prevote", "precommit"}
	for i, unload := range []func(){
		func() { b.Invalidate(ctx, keyPrefix+"val") },
		func() { b.Close(ctx) },
	} {
		mustSign(t, b, s, pub, step[i])
		if !loaded() {
			t.Fatal("the key is not loaded")
		}
		unload()
		if loaded() {
			t.Fatal("the key is still loaded")
		}
	}
	if _, err := sign(b, s, vec(t, "precommit"), nil); err == nil {
		t.Fatal("signed after Close")
	}

	b = New()
	mustSign(t, b, s, pub, "precommit")
	if err := second(b.writeConfig(ctx, s, args{"allow_key_deletion": true})); err != nil {
		t.Fatal(err)
	}
	if err := second(b.deleteKey(ctx, s, args{"name": "val"})); err != nil {
		t.Fatal(err)
	}
	if loaded() || len(s.data[infoPrefix+"val"]) != 0 {
		t.Fatal("the deleted key left something behind")
	}
	_, err := sign(b, s, vec(t, "precommit"), nil)
	mustRefuse(t, err, "no key named")
}

// Another node deleted the key and made a new one with the same name, or an
// older plugin did, which leaves the public part as it was.
func TestReplacedKey(t *testing.T) {
	b, s, pub := setup(t)
	mustSign(t, b, s, pub, "prevote")
	oldInfo := s.data[infoPrefix+"val"]

	delete(s.data, keyPrefix+"val")
	delete(s.data, infoPrefix+"val")
	created, err := New().writeKey(context.Background(), s, args{"name": "val", "chain_id": chain})
	if err != nil {
		t.Fatal(err)
	}
	out, err := sign(b, s, vec(t, "precommit"), nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub := unb64(t, created["public_key"])
	if !ed25519.Verify(newPub, vec(t, "precommit"), unb64(t, out["signature"])) {
		t.Fatal("not signed with the new key")
	}

	s.data[infoPrefix+"val"] = oldInfo
	if _, err := sign(New(), s, vec(t, "precommit"), nil); err == nil {
		t.Fatal("signed with a key that doesn't match its public part")
	}
}

// A signature that doesn't verify is never returned, and the key is reloaded.
func TestFaultySignature(t *testing.T) {
	b, s, pub := setup(t)
	mustSign(t, b, s, pub, "prevote")
	wrong := append([]byte{}, pub...)
	wrong[0] ^= 1
	k := &storedKey{key: b.keys.get("val", pub), pub: wrong, drop: func() { b.keys.drop("val") }}
	if _, err := k.Sign(context.Background(), []byte("m")); err == nil {
		t.Fatal("returned a signature that does not verify")
	}
	if b.keys.get("val", pub) != nil {
		t.Fatal("the key is still loaded")
	}
	mustSign(t, b, s, pub, "precommit")
}

func unb64(t *testing.T, v any) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
