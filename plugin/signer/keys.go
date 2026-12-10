package signer

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"runtime"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// keySigner signs with one key. It is the only thing the rest of the plugin
// knows about where a key lives: sign() decides whether a message may be
// signed, a keySigner only produces the signature.
type keySigner interface {
	// PublicKey is the raw public key: 32 bytes for Ed25519, 1952 for ML-DSA-65.
	PublicKey() []byte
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

// Key types. Ed25519 is the default (and what entries without a type are);
// ML-DSA-65 is CometBFT 0.39+'s post-quantum validator key.
const (
	keyTypeEd25519 = "ed25519"
	keyTypeMLDSA65 = "mldsa65"
)

func (k *keyEntry) keyType() string {
	if k.KeyType == "" {
		return keyTypeEd25519
	}
	return k.KeyType
}

// openSigner takes ownership of the entry: Close also wipes entry.Seed.
func (b *Backend) openSigner(ctx context.Context, s Store, name string, k *keyEntry) (keySigner, error) {
	switch k.Backend {
	case backendPKCS11:
		if k.keyType() != keyTypeEd25519 {
			return nil, fmt.Errorf("key %q: the pkcs11 backend supports ed25519 keys only", name)
		}
		cfg, err := loadConfig(ctx, s)
		if err != nil {
			return nil, err
		}
		return b.hsm.open(ctx, cfg.PKCS11, name, k)
	case backendStored:
		switch k.keyType() {
		case keyTypeEd25519:
			if len(k.Seed) != ed25519.SeedSize {
				return nil, fmt.Errorf("key %q is corrupt", name)
			}
			return &storedKey{seed: k.Seed, priv: ed25519.NewKeyFromSeed(k.Seed)}, nil
		case keyTypeMLDSA65:
			return openMLDSA65(name, k.Seed)
		default:
			return nil, fmt.Errorf("key %q has type %q, which this build does not support", name, k.KeyType)
		}
	default:
		return nil, fmt.Errorf("key %q uses backend %q, which this build does not support", name, k.Backend)
	}
}

type storedKey struct {
	seed []byte
	priv ed25519.PrivateKey
}

func (k *storedKey) PublicKey() []byte {
	// A copy, so it stays valid after Close.
	return append([]byte(nil), k.priv[ed25519.SeedSize:]...)
}

func (k *storedKey) Sign(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, msg), nil
}

func (k *storedKey) Close() {
	wipe(k.seed)
	wipe(k.priv)
}

// mldsaKey is a stored ML-DSA-65 key. Its stored form is the 32-byte seed for a
// key generated here, or the 4032-byte packed private key of an imported
// priv_validator_key.json.
type mldsaKey struct {
	stored []byte
	sk     *mldsa65.PrivateKey
	pub    []byte
}

func openMLDSA65(name string, stored []byte) (keySigner, error) {
	var sk *mldsa65.PrivateKey
	switch len(stored) {
	case mldsa65.SeedSize:
		var seed [mldsa65.SeedSize]byte
		copy(seed[:], stored)
		_, sk = mldsa65.NewKeyFromSeed(&seed)
		wipe(seed[:])
	case mldsa65.PrivateKeySize:
		sk = new(mldsa65.PrivateKey)
		if err := sk.UnmarshalBinary(stored); err != nil {
			return nil, fmt.Errorf("key %q is corrupt", name)
		}
	default:
		return nil, fmt.Errorf("key %q is corrupt", name)
	}
	pub, err := sk.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &mldsaKey{stored: stored, sk: sk, pub: pub}, nil
}

func (k *mldsaKey) PublicKey() []byte { return append([]byte(nil), k.pub...) }

// Sign is deterministic with an empty context, exactly as CometBFT's own
// crypto/mldsa65 signs, so a repeated message gets the same signature.
func (k *mldsaKey) Sign(_ context.Context, msg []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.sk, msg, nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// Close wipes the stored form. circl keeps the expanded key in fields this
// package can't reach; dropping the reference is all it can do with those.
func (k *mldsaKey) Close() {
	wipe(k.stored)
	k.sk = nil
}

// wipe overwrites key material once it is no longer needed. This shortens the
// time a key sits in memory; it cannot reach copies made by the runtime or by
// the host on the way here.
func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
