package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	p11 "github.com/miekg/pkcs11"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2"
	"github.com/openbao/go-kms-wrapping/v2/kms"
)

// hsm keeps one PKCS#11 module open for the mount's current configuration. It
// is reopened when the configuration changes, and when the token lost the login:
// the library logs in once, when it opens the module.
//
// The module is loaded from a library *alias* only: the aliases come from the
// BAO_PKCS11_ALIASES environment variable that the operator sets when
// registering the plugin (`bao plugin register -env ...`). Someone who can
// write the mount's config can pick an alias, but can't make the plugin load
// an arbitrary library.
type hsm struct {
	mu   sync.Mutex
	conf []byte // hash of the configuration the module was opened with
	kms  kms.KMS

	opened time.Time
	// refusedPIN is the configuration whose PIN the token refused. Trying it
	// again for every vote would lock the token.
	refusedPIN []byte
}

// lostLogin are the errors after which only opening the module again helps.
// Private objects disappear with the login, so SoftHSM reports a lost login as
// an invalid object handle.
var lostLogin = []p11.Error{
	p11.CKR_OBJECT_HANDLE_INVALID, p11.CKR_KEY_HANDLE_INVALID,
	p11.CKR_USER_NOT_LOGGED_IN, p11.CKR_SESSION_HANDLE_INVALID, p11.CKR_SESSION_CLOSED,
	p11.CKR_SLOT_ID_INVALID, p11.CKR_TOKEN_NOT_PRESENT, p11.CKR_TOKEN_NOT_RECOGNIZED,
	p11.CKR_DEVICE_ERROR, p11.CKR_DEVICE_REMOVED, p11.CKR_CRYPTOKI_NOT_INITIALIZED,
}

var pinRefused = []p11.Error{
	p11.CKR_PIN_INCORRECT, p11.CKR_PIN_INVALID, p11.CKR_PIN_LEN_RANGE,
	p11.CKR_PIN_EXPIRED, p11.CKR_PIN_LOCKED,
}

func isOneOf(err error, codes []p11.Error) bool {
	var code p11.Error
	return errors.As(err, &code) && slices.Contains(codes, code)
}

// findRetryInterval limits reopening because a key was not found. A token that
// lost the login hides its private keys instead of returning an error, but the
// key may also just not be there.
const findRetryInterval = 10 * time.Second

// drop closes m so that the next request opens the module again. It does
// nothing if another request has already replaced m. Requests still using m
// finish first; Close waits for their sessions.
func (h *hsm) drop(ctx context.Context, m kms.KMS) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.kms == m {
		_ = m.Close(ctx)
		h.kms, h.conf = nil, nil
	}
}

func (h *hsm) openedBefore(age time.Duration) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return time.Since(h.opened) >= age
}

func (h *hsm) close(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.kms != nil {
		_ = h.kms.Close(ctx)
		h.kms, h.conf = nil, nil
	}
}

// newKMS is replaced in tests.
var newKMS = func() kms.KMS { return pkcs11.New(pkcs11.WithAliasesFromEnv()) }

func (h *hsm) module(ctx context.Context, s Store, c *pkcs11Config) (kms.KMS, error) {
	if c == nil || c.Lib == "" {
		return nil, refuse("no PKCS#11 module is configured on this mount (config pkcs11_lib)")
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(encoded)
	want := hash[:]
	wipe(encoded)

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.kms != nil && bytes.Equal(h.conf, want) {
		return h.kms, nil
	}
	if h.kms != nil {
		_ = h.kms.Close(ctx)
		h.kms, h.conf = nil, nil
	}

	if h.refusedPIN != nil && bytes.Equal(h.refusedPIN, want) {
		return nil, fmt.Errorf("the token refused the configured PIN; not trying it again. " +
			"Set config pkcs11_pin again once the PIN or the token is fixed")
	}

	pin, err := c.loadPIN(ctx, s)
	if err != nil {
		return nil, err
	}
	m := newKMS()
	conf := kms.ConfigMap{"lib": c.Lib, "pin": pin}
	if c.TokenLabel != "" {
		conf["token_label"] = c.TokenLabel
	}
	if c.Slot != nil {
		conf["slot"] = *c.Slot
	}
	if err := m.Open(ctx, &kms.OpenOptions{ConfigMap: conf}); err != nil {
		if isOneOf(err, pinRefused) {
			h.refusedPIN = want
		}
		return nil, fmt.Errorf("opening PKCS#11 module %q: %w", c.Lib, err)
	}
	h.kms, h.conf, h.opened, h.refusedPIN = m, want, time.Now(), nil
	return m, nil
}

// open finds the key's object on the token and checks that it is the key the
// entry was created with.
func (h *hsm) open(ctx context.Context, s Store, c *pkcs11Config, name string, k *keyEntry) (keySigner, error) {
	m, err := h.module(ctx, s, c)
	if err != nil {
		return nil, err
	}
	key, err := m.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{
		"label":     k.PKCS11Label,
		"id":        k.PKCS11ID,
		"mechanism": "eddsa",
	}})
	if err != nil {
		if isOneOf(err, lostLogin) || h.openedBefore(findRetryInterval) {
			h.drop(ctx, m)
		}
		return nil, fmt.Errorf("key %q: finding it on the token: %w", name, err)
	}
	exported, err := key.ExportPublic(ctx)
	if err != nil {
		if isOneOf(err, lostLogin) {
			h.drop(ctx, m)
		}
		return nil, fmt.Errorf("key %q: reading its public key: %w", name, err)
	}
	pub, ok := exported.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key %q: the token object is not an Ed25519 key", name)
	}
	if k.PublicKey != nil && !bytes.Equal(pub, k.PublicKey) {
		return nil, fmt.Errorf("key %q: the token object is not the key this entry was created with", name)
	}
	return &hsmKey{hsm: h, kms: m, key: key, pub: pub}, nil
}

// hsmKey signs on the token. The private key never enters this process.
type hsmKey struct {
	hsm *hsm
	kms kms.KMS // the module key belongs to
	key kms.Key
	pub ed25519.PublicKey
}

func (k *hsmKey) PublicKey() []byte { return append([]byte(nil), k.pub...) }

func (k *hsmKey) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	// Pure Ed25519: no prehash, no context
	sig, err := k.key.Sign(ctx, &kms.SignOptions{Data: msg, SignerOpts: crypto.Hash(0)})
	if err != nil {
		// The message is already recorded as accepted, so when vsignd retries the
		// failed request it gets this signature from the reopened module.
		if isOneOf(err, lostLogin) {
			k.hsm.drop(ctx, k.kms)
		}
		return nil, fmt.Errorf("signing on the token: %w", err)
	}
	// Never hand out a signature that doesn't verify with the registered key
	if !ed25519.Verify(k.pub, msg, sig) {
		return nil, fmt.Errorf("the token returned a signature that does not verify")
	}
	return sig, nil
}
