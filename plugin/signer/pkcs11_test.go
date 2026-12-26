package signer

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	p11 "github.com/miekg/pkcs11"
	"github.com/openbao/go-kms-wrapping/v2/kms"
)

// fakeToken stands in for an HSM. Each opened module has its own login, which
// the token can lose.
type fakeToken struct {
	priv          ed25519.PrivateKey
	opens, closes int
	openErr       error
	pin           string // of the last login
}

type fakeModule struct {
	kms.KMS
	token   *fakeToken
	signErr error
	findErr error
}

func (m *fakeModule) Open(_ context.Context, o *kms.OpenOptions) error {
	m.token.opens++
	m.token.pin, _ = o.ConfigMap["pin"].(string)
	return m.token.openErr
}
func (m *fakeModule) Close(context.Context) error { m.token.closes++; return nil }
func (m *fakeModule) GetKey(context.Context, *kms.KeyOptions) (kms.Key, error) {
	if m.findErr != nil {
		return nil, m.findErr
	}
	return &fakeKey{m: m}, nil
}

type fakeKey struct {
	kms.Key
	m *fakeModule
}

func (k *fakeKey) ExportPublic(context.Context) (crypto.PublicKey, error) {
	return k.m.token.priv.Public(), nil
}
func (k *fakeKey) Sign(_ context.Context, o *kms.SignOptions) ([]byte, error) {
	if k.m.signErr != nil {
		return nil, k.m.signErr
	}
	return ed25519.Sign(k.m.token.priv, o.Data), nil
}

// setupHSM creates the pkcs11 key "val" on a fake token.
func setupHSM(t *testing.T) (*Backend, *memStorage, *fakeToken) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	token := &fakeToken{priv: priv}
	original := newKMS
	newKMS = func() kms.KMS { return &fakeModule{token: token} }
	t.Cleanup(func() { newKMS = original })

	b, s, ctx := New(), newMem(), context.Background()
	for _, err := range []error{
		second(b.writeConfig(ctx, s, args{"pkcs11_lib": "hsm", "pkcs11_token_label": "t", "pkcs11_pin": "1"})),
		second(b.writeKey(ctx, s, args{"name": "val", "chain_id": chain, "backend": "pkcs11", "pkcs11_label": "k"})),
		second(b.initState(ctx, s, args{"chain_id": chain, "min_height": int64(100)})),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return b, s, token
}

func second(_ map[string]any, err error) error { return err }

func pkcs11Err(code uint) error { return fmt.Errorf("failed to pkcs#11 X: %w", p11.Error(code)) }

// A lost login fails one request; the retry opens the module again and gets
// the signature of the message that was already accepted.
func TestHSMReopensAfterLostLogin(t *testing.T) {
	b, s, token := setupHSM(t)
	pub := token.priv.Public().(ed25519.PublicKey)
	mustSign(t, b, s, pub, "proposal")

	b.hsm.kms.(*fakeModule).signErr = pkcs11Err(p11.CKR_OBJECT_HANDLE_INVALID) // what SoftHSM returns
	if _, err := sign(b, s, vec(t, "prevote"), nil); err == nil {
		t.Fatal("signed without a login")
	}
	if out := mustSign(t, b, s, pub, "prevote"); out["reused"] != true {
		t.Fatal("the retry was not recognised as a repeat")
	}
	if token.opens != 2 || token.closes != 1 {
		t.Fatalf("%d opens, %d closes", token.opens, token.closes)
	}

	// Any other failure keeps the module
	b.hsm.kms.(*fakeModule).signErr = pkcs11Err(p11.CKR_FUNCTION_FAILED)
	if _, err := sign(b, s, vec(t, "precommit"), nil); err == nil {
		t.Fatal("no error")
	}
	if token.opens != 2 || token.closes != 1 {
		t.Fatalf("%d opens, %d closes", token.opens, token.closes)
	}
}

// Without a login the token doesn't show the key at all. Reopening for that is
// rate limited, because the key may really be missing.
func TestHSMReopensWhenTheKeyIsNotFound(t *testing.T) {
	b, s, token := setupHSM(t)
	pub := token.priv.Public().(ed25519.PublicKey)
	b.hsm.kms.(*fakeModule).findErr = fmt.Errorf("no object found")

	for range 3 {
		if _, err := sign(b, s, vec(t, "prevote"), nil); err == nil {
			t.Fatal("signed without a key")
		}
	}
	if token.opens != 1 {
		t.Fatalf("reopened %d times right after opening", token.opens-1)
	}

	b.hsm.opened = time.Now().Add(-findRetryInterval)
	if _, err := sign(b, s, vec(t, "prevote"), nil); err == nil {
		t.Fatal("signed without a key")
	}
	mustSign(t, b, s, pub, "prevote")
	if token.opens != 2 {
		t.Fatalf("%d opens", token.opens)
	}
}

// A refused PIN is tried once: tokens lock after a few wrong ones.
func TestHSMTriesARefusedPINOnce(t *testing.T) {
	b, s, token := setupHSM(t)
	token.openErr = pkcs11Err(p11.CKR_PIN_INCORRECT)
	b.hsm.drop(context.Background(), b.hsm.kms)

	var err error
	for range 5 {
		_, err = sign(b, s, vec(t, "prevote"), nil)
	}
	if err == nil || !strings.Contains(err.Error(), "refused the configured PIN") {
		t.Fatalf("got %v", err)
	}
	if token.opens != 2 {
		t.Fatalf("the refused PIN was tried %d times", token.opens-1)
	}

	// A corrected PIN is used at once
	token.openErr = nil
	if err := second(b.writeConfig(context.Background(), s, args{"pkcs11_pin": "2"})); err != nil {
		t.Fatal(err)
	}
	mustSign(t, b, s, token.priv.Public().(ed25519.PublicKey), "prevote")
}

// The PIN is stored on its own and read only to log in.
func TestPINIsReadOnlyToLogIn(t *testing.T) {
	b, mem, token := setupHSM(t)
	pub := token.priv.Public().(ed25519.PublicKey)
	s := &watched{memStorage: mem}
	if strings.Contains(string(mem.data[configKey]), `"pin":`) {
		t.Fatalf("the config holds the PIN: %s", mem.data[configKey])
	}
	mustSign(t, b, s, pub, "prevote")
	if s.took("get " + pinKey) {
		t.Fatal("the PIN was read without a login")
	}
	b.hsm.drop(context.Background(), b.hsm.kms)
	mustSign(t, b, s, pub, "precommit")
	if !s.took("get "+pinKey) || token.pin != "1" {
		t.Fatalf("logged in with PIN %q", token.pin)
	}

	// Other changes keep the PIN; removing it or the module deletes it
	ctx := context.Background()
	for _, step := range []struct {
		change args
		stored bool
	}{
		{args{"allow_import": true}, true},
		{args{"pkcs11_pin": ""}, false},
		{args{"pkcs11_pin": "2"}, true},
		{args{"pkcs11_lib": ""}, false},
	} {
		cfg, err := b.writeConfig(ctx, mem, step.change)
		if err != nil {
			t.Fatal(err)
		}
		if set, _ := cfg["pkcs11_pin_set"].(bool); set != step.stored || (mem.data[pinKey] != nil) != step.stored {
			t.Fatalf("after %v: %v, stored %v", step.change, cfg, mem.data[pinKey] != nil)
		}
	}
}

// A configuration from before the PIN had its own entry works, and the next
// config write moves the PIN.
func TestOlderConfigWithPIN(t *testing.T) {
	b, s, token := setupHSM(t)
	pub := token.priv.Public().(ed25519.PublicKey)
	s.data[configKey] = []byte(`{"pkcs11":{"lib":"hsm","token_label":"t","pin":"7"}}`)
	delete(s.data, pinKey)
	mustSign(t, b, s, pub, "prevote")
	if token.pin != "7" {
		t.Fatalf("logged in with PIN %q", token.pin)
	}
	if err := second(b.writeConfig(context.Background(), s, args{"allow_import": true})); err != nil {
		t.Fatal(err)
	}
	if s.data[pinKey] == nil || strings.Contains(string(s.data[configKey]), `"pin":`) {
		t.Fatal("the PIN was not moved")
	}
	token.pin = ""
	mustSign(t, b, s, pub, "precommit")
	if token.pin != "7" {
		t.Fatalf("logged in with PIN %q", token.pin)
	}
}
