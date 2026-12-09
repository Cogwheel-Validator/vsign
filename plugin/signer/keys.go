package signer

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"runtime"
)

// keySigner signs with one key. It is the only thing the rest of the plugin
// knows about where a key lives: sign() decides whether a message may be
// signed, a keySigner only produces the signature.
type keySigner interface {
	PublicKey() ed25519.PublicKey
	Sign(ctx context.Context, msg []byte) ([]byte, error)
	// Close releases the key. For a key held in memory it overwrites it.
	Close()
}

// Key backends. backendStored keeps the seed in the plugin's own storage,
// encrypted by the host's seal. backendPKCS11 signs on a PKCS#11 token (an HSM,
// or SoftHSM for testing): the private key never leaves the token.
const (
	backendStored = "stored"
	backendPKCS11 = "pkcs11"
)

// openSigner takes ownership of the entry: Close also wipes entry.Seed.
func (b *Backend) openSigner(ctx context.Context, s Store, name string, k *keyEntry) (keySigner, error) {
	switch k.Backend {
	case backendPKCS11:
		cfg, err := loadConfig(ctx, s)
		if err != nil {
			return nil, err
		}
		return b.hsm.open(ctx, cfg.PKCS11, name, k)
	case backendStored:
		if len(k.Seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("key %q is corrupt", name)
		}
		return &storedKey{seed: k.Seed, priv: ed25519.NewKeyFromSeed(k.Seed)}, nil
	default:
		return nil, fmt.Errorf("key %q uses backend %q, which this build does not support", name, k.Backend)
	}
}

type storedKey struct {
	seed []byte
	priv ed25519.PrivateKey
}

func (k *storedKey) PublicKey() ed25519.PublicKey {
	// A copy, so it stays valid after Close.
	return append(ed25519.PublicKey(nil), k.priv[ed25519.SeedSize:]...)
}

func (k *storedKey) Sign(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, msg), nil
}

func (k *storedKey) Close() {
	wipe(k.seed)
	wipe(k.priv)
}

// wipe overwrites key material once it is no longer needed. This shortens the
// time a key sits in memory; it cannot reach copies made by the runtime or by
// the host on the way here.
func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
