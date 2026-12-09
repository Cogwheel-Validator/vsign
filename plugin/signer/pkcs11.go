//go:build cgo

package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2"
	"github.com/openbao/go-kms-wrapping/v2/kms"
)

// hsm keeps one PKCS#11 module open for the mount's current configuration. It
// is reopened when the configuration changes.
//
// The module is loaded from a library *alias* only: the aliases come from the
// BAO_PKCS11_ALIASES environment variable that the operator sets when
// registering the plugin (`bao plugin register -env ...`). Someone who can
// write the mount's config can pick an alias, but can't make the plugin load
// an arbitrary library.
type hsm struct {
	mu   sync.Mutex
	conf []byte // the configuration the module was opened with
	kms  kms.KMS
}

func (h *hsm) module(ctx context.Context, c *pkcs11Config) (kms.KMS, error) {
	if c == nil || c.Lib == "" {
		return nil, refuse("no PKCS#11 module is configured on this mount (config pkcs11_lib)")
	}
	want, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.kms != nil && bytes.Equal(h.conf, want) {
		return h.kms, nil
	}
	if h.kms != nil {
		_ = h.kms.Close(ctx)
		h.kms, h.conf = nil, nil
	}

	m := pkcs11.New(pkcs11.WithAliasesFromEnv())
	conf := kms.ConfigMap{"lib": c.Lib, "pin": c.PIN}
	if c.TokenLabel != "" {
		conf["token_label"] = c.TokenLabel
	}
	if c.Slot != nil {
		conf["slot"] = *c.Slot
	}
	if err := m.Open(ctx, &kms.OpenOptions{ConfigMap: conf}); err != nil {
		return nil, fmt.Errorf("opening PKCS#11 module %q: %w", c.Lib, err)
	}
	h.kms, h.conf = m, want
	return m, nil
}

// open finds the key's object on the token and checks that it is the key the
// entry was created with.
func (h *hsm) open(ctx context.Context, c *pkcs11Config, name string, k *keyEntry) (keySigner, error) {
	m, err := h.module(ctx, c)
	if err != nil {
		return nil, err
	}
	key, err := m.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{
		"label":     k.PKCS11Label,
		"id":        k.PKCS11ID,
		"mechanism": "eddsa",
	}})
	if err != nil {
		return nil, fmt.Errorf("key %q: finding it on the token: %w", name, err)
	}
	exported, err := key.ExportPublic(ctx)
	if err != nil {
		return nil, fmt.Errorf("key %q: reading its public key: %w", name, err)
	}
	pub, ok := exported.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key %q: the token object is not an Ed25519 key", name)
	}
	if k.PublicKey != nil && !bytes.Equal(pub, k.PublicKey) {
		return nil, fmt.Errorf("key %q: the token object is not the key this entry was created with", name)
	}
	return &hsmKey{key: key, pub: pub}, nil
}

// hsmKey signs on the token. The private key never enters this process.
type hsmKey struct {
	key kms.Key
	pub ed25519.PublicKey
}

func (k *hsmKey) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), k.pub...) }

func (k *hsmKey) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	// Pure Ed25519: no prehash, no context
	sig, err := k.key.Sign(ctx, &kms.SignOptions{Data: msg, SignerOpts: crypto.Hash(0)})
	if err != nil {
		return nil, fmt.Errorf("signing on the token: %w", err)
	}
	// Never hand out a signature that doesn't verify with the registered key
	if !ed25519.Verify(k.pub, msg, sig) {
		return nil, fmt.Errorf("the token returned a signature that does not verify")
	}
	return sig, nil
}

func (k *hsmKey) Close() {}
