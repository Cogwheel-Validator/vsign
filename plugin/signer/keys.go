package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/Cogwheel-Validator/vsign/plugin/internal/ossl"
)

// keySigner signs with one key. It is the only thing the rest of the plugin
// knows about where a key lives: sign() decides whether a message may be
// signed, a keySigner only produces the signature.
type keySigner interface {
	// PublicKey is the raw public key: 32 bytes for Ed25519, 1952 for ML-DSA-65.
	PublicKey() []byte
	// Sign returns only signatures that verify with PublicKey.
	Sign(ctx context.Context, msg []byte) ([]byte, error)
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

// loadedKeys are the stored keys this mount has loaded into OpenSSL.
type loadedKeys struct {
	mu     sync.Mutex
	keys   map[string]*ossl.Key
	closed bool
}

// get returns the loaded key if it is the one with this public key.
func (l *loadedKeys) get(name string, pub []byte) *ossl.Key {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k := l.keys[name]; k != nil && bytes.Equal(k.Public(), pub) {
		return k
	}
	return nil
}

func (l *loadedKeys) put(name string, k *ossl.Key) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("the plugin is shutting down")
	}
	if old := l.keys[name]; old != nil {
		old.Free()
	}
	if l.keys == nil {
		l.keys = map[string]*ossl.Key{}
	}
	l.keys[name] = k
	return nil
}

func (l *loadedKeys) drop(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k := l.keys[name]; k != nil {
		k.Free()
		delete(l.keys, name)
	}
}

func (l *loadedKeys) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, k := range l.keys {
		k.Free()
	}
	l.keys = nil
}

// Close wipes the loaded keys and logs out of the PKCS#11 token. The host calls
// it when it unmounts the plugin, seals, or stops being the active node.
func (b *Backend) Close(ctx context.Context) {
	b.keys.close()
	b.hsm.close(ctx)
}

// Invalidate is called when another node of the cluster changed a storage entry.
func (b *Backend) Invalidate(_ context.Context, storageKey string) {
	for _, prefix := range []string{keyPrefix, infoPrefix} {
		if name, ok := strings.CutPrefix(storageKey, prefix); ok {
			b.keys.drop(name)
		}
	}
}

// loadEntry reads a key's full entry, with the private key.
func loadEntry(ctx context.Context, s Store, name string) (*keyEntry, error) {
	raw, err := s.Get(ctx, keyPrefix+name)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, refuseAs(codeNoKey, "no key named %q", name)
	}
	var k keyEntry
	err = json.Unmarshal(raw, &k)
	wipe(raw)
	if err != nil || k.Version != storageVersion {
		wipe(k.Seed)
		return nil, fmt.Errorf("key %q has an unsupported storage format", name)
	}
	return &k, nil
}

// loadInfo reads what is public about a key: its entry without the private key.
//
// Keys made before this was stored separately have no such entry yet. For those
// it is worked out from the full entry; the first signature then stores it.
func loadInfo(ctx context.Context, s Store, name string) (*keyEntry, error) {
	var info keyEntry
	found, err := getJSON(ctx, s, infoPrefix+name, &info)
	if err != nil {
		return nil, err
	}
	if found {
		if info.Version != storageVersion || len(info.PublicKey) == 0 {
			return nil, fmt.Errorf("the public part of key %q has an unsupported storage format", name)
		}
		return &info, nil
	}

	entry, err := loadEntry(ctx, s, name)
	if err != nil {
		return nil, err
	}
	if entry.Backend != backendPKCS11 {
		key, err := toOpenSSL(name, entry)
		if err != nil {
			return nil, err
		}
		entry.PublicKey = key.Public()
		key.Free()
	}
	return entry, nil
}

// toOpenSSL loads a stored key into OpenSSL and wipes it from the entry.
func toOpenSSL(name string, k *keyEntry) (*ossl.Key, error) {
	defer func() {
		wipe(k.Seed)
		k.Seed = nil
		scrubNowAndLater()
	}()
	if k.Backend != backendStored {
		return nil, fmt.Errorf("key %q uses backend %q, which this build does not support", name, k.Backend)
	}
	var keyType ossl.Type
	switch k.keyType() {
	case keyTypeEd25519:
		keyType = ossl.Ed25519
	case keyTypeMLDSA65:
		keyType = ossl.MLDSA65
	default:
		return nil, fmt.Errorf("key %q has type %q, which this build does not support", name, k.KeyType)
	}
	key, err := ossl.Load(keyType, k.Seed)
	if err != nil {
		return nil, fmt.Errorf("key %q: %w", name, err)
	}
	return key, nil
}

// openSigner gets a key ready to sign. info must come from loadInfo.
func (b *Backend) openSigner(ctx context.Context, s Storage, name string, info *keyEntry) (keySigner, error) {
	if info.Backend == backendPKCS11 {
		if info.keyType() != keyTypeEd25519 {
			return nil, fmt.Errorf("key %q: the pkcs11 backend supports ed25519 keys only", name)
		}
		cfg, err := loadConfig(ctx, s)
		if err != nil {
			return nil, err
		}
		return b.hsm.open(ctx, s, cfg.PKCS11, name, info)
	}

	key := b.keys.get(name, info.PublicKey)
	if key == nil {
		var err error
		if key, err = b.loadStored(ctx, s, name, info); err != nil {
			return nil, err
		}
	}
	return &storedKey{
		key: key, keyType: info.keyType(), pub: info.PublicKey,
		drop: func() { b.keys.drop(name) },
	}, nil
}

// loadStored reads a private key from storage. It stays loaded until Close, or
// until the key is deleted.
func (b *Backend) loadStored(ctx context.Context, s Storage, name string, info *keyEntry) (*ossl.Key, error) {
	defer b.lock(keyPrefix + name)()
	if key := b.keys.get(name, info.PublicKey); key != nil {
		return key, nil
	}

	// Only the active node of a cluster can write. Elsewhere this fails and the
	// host passes the request to the active node, so standby nodes never read a
	// private key.
	err := s.Update(ctx, func(tx Store) error {
		current, err := loadInfo(ctx, tx, name)
		if err != nil {
			return err
		}
		if !bytes.Equal(current.PublicKey, info.PublicKey) {
			return fmt.Errorf("key %q was replaced during the request", name)
		}
		return putJSON(ctx, tx, infoPrefix+name, current)
	})
	if err != nil {
		return nil, err
	}

	entry, err := loadEntry(ctx, s, name)
	if err != nil {
		return nil, err
	}
	key, err := toOpenSSL(name, entry)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key.Public(), info.PublicKey) {
		key.Free()
		return nil, fmt.Errorf("key %q does not match its stored public key", name)
	}
	if err := b.keys.put(name, key); err != nil {
		key.Free()
		return nil, err
	}
	return key, nil
}

// storedKey signs with a key that OpenSSL holds.
type storedKey struct {
	key     *ossl.Key
	keyType string
	pub     []byte
	drop    func()
}

func (k *storedKey) PublicKey() []byte { return k.pub }

func (k *storedKey) Sign(_ context.Context, msg []byte) ([]byte, error) {
	sig, err := k.key.Sign(msg)
	if err != nil {
		return nil, err
	}
	// Checked by another implementation, against the stored public key: a
	// faulty signature can reveal the private key.
	if !verify(k.keyType, k.pub, msg, sig) {
		k.drop()
		return nil, errors.New("OpenSSL returned a signature that does not verify; the key will be loaded again")
	}
	return sig, nil
}

func verify(keyType string, pub, msg, sig []byte) bool {
	if keyType == keyTypeMLDSA65 {
		var pk mldsa65.PublicKey
		return pk.UnmarshalBinary(pub) == nil && mldsa65.Verify(&pk, msg, nil, sig)
	}
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig)
}

// wipe overwrites key material once it is no longer needed.
func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
