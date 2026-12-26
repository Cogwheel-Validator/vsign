// Package signer implements a CometBFT consensus signer that keeps the key and
// the last-signed state together, so that it can never release two conflicting
// signatures for the same height, round and step.
//
// The package has no Vault or OpenBao imports. The binaries under cmd/ adapt
// it to each SDK.
package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Store is the key/value storage the host gives the plugin. Get returns nil
// when the key does not exist.
//
// Buffers are not shared: the caller owns what Get returns and may overwrite
// it, and Put must not keep a reference to value. Both hold for a plugin that
// runs as its own process, where storage is reached over gRPC. The signer
// relies on this to wipe key material after use.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
}

// Storage is a Store that can run a read-check-write sequence as one unit.
// Where the host has storage transactions (OpenBao), Update must run fn in one
// and return an error if the commit fails. Elsewhere it just calls fn.
type Storage interface {
	Store
	Update(ctx context.Context, fn func(Store) error) error
}

// RequestError is a refusal caused by the request, as opposed to a failure of
// the plugin or its storage. Adapters report it to the caller as is.
type RequestError struct {
	// Code names the reason in the metrics. It is not part of the message.
	Code string
	Msg  string
}

func (e *RequestError) Error() string { return e.Msg }

func refuse(format string, args ...any) error {
	return &RequestError{Msg: fmt.Sprintf(format, args...)}
}

func refuseAs(code, format string, args ...any) error {
	return &RequestError{Code: code, Msg: fmt.Sprintf(format, args...)}
}

const (
	keyPrefix   = "key/"  // full key entries
	infoPrefix  = "info/" // the same without the private key
	statePrefix = "state/"
	configKey   = "config"
	pinKey      = "pkcs11-pin"

	storageVersion = 1
)

var (
	nameRe    = regexp.MustCompile(`^` + NamePattern + `$`)
	chainIDRe = regexp.MustCompile(`^` + ChainIDPattern + `$`)
)

type keyEntry struct {
	Version int    `json:"version"`
	ChainID string `json:"chain_id"`
	Backend string `json:"backend"`
	// Seed is the stored private key: a 32-byte seed, or for an imported ML-DSA-65
	// key the 4032-byte packed private key of a priv_validator_key.json.
	Seed     []byte `json:"seed,omitempty"`
	Imported bool   `json:"imported"`
	// KeyType is ed25519 (the default, also when empty) or mldsa65.
	KeyType string `json:"key_type,omitempty"`

	// For backendPKCS11: the token object.
	PKCS11Label string `json:"pkcs11_label,omitempty"`
	PKCS11ID    string `json:"pkcs11_id,omitempty"`

	// PublicKey is what the key had when the entry was created, so that a
	// swapped key is noticed. Older entries of stored keys don't have it.
	PublicKey []byte `json:"public_key,omitempty"`
}

// config holds the mount's switches for operations that can lose a key, put
// one at risk or discard the double-sign history. All are off until someone
// with sudo on the config path turns them on.
type config struct {
	AllowImport      bool `json:"allow_import"`
	AllowKeyDeletion bool `json:"allow_key_deletion"`
	AllowForceInit   bool `json:"allow_force_init"`

	// PKCS11 is the token that keys of backend pkcs11 live on.
	PKCS11 *pkcs11Config `json:"pkcs11,omitempty"`

	// RawBytesUniqueIDs lists the raw-bytes request kinds sign-raw may sign,
	// e.g. celestia-core's "compactBlock". Empty: sign-raw refuses everything.
	RawBytesUniqueIDs []string `json:"raw_bytes_unique_ids,omitempty"`
}

// pkcs11Config selects a PKCS#11 module and token. Lib is an alias registered
// with BAO_PKCS11_ALIASES, not a path.
type pkcs11Config struct {
	Lib        string `json:"lib"`
	TokenLabel string `json:"token_label,omitempty"`
	Slot       *uint  `json:"slot,omitempty"`

	// The PIN is stored under pinKey, so that it is read only to log in. PINID
	// names it and changes with it. PIN is only set in configurations written
	// before that; the next config write moves it.
	PINID string `json:"pin_id,omitempty"`
	PIN   string `json:"pin,omitempty"`
}

type pinEntry struct {
	ID  string `json:"id"`
	PIN string `json:"pin"`
}

func (c *pkcs11Config) loadPIN(ctx context.Context, s Store) (string, error) {
	if c.PINID == "" {
		return c.PIN, nil
	}
	var e pinEntry
	if _, err := getJSON(ctx, s, pinKey, &e); err != nil {
		return "", err
	}
	if e.ID != c.PINID {
		return "", fmt.Errorf("the PKCS#11 PIN in storage is not the configured one: set config pkcs11_pin again")
	}
	return e.PIN, nil
}

func (c *config) describe() map[string]any {
	out := map[string]any{
		"allow_import":         c.AllowImport,
		"allow_key_deletion":   c.AllowKeyDeletion,
		"allow_force_init":     c.AllowForceInit,
		"raw_bytes_unique_ids": strings.Join(c.RawBytesUniqueIDs, ","),
	}
	if p := c.PKCS11; p != nil {
		out["pkcs11_lib"] = p.Lib
		out["pkcs11_token_label"] = p.TokenLabel
		if p.Slot != nil {
			out["pkcs11_slot"] = *p.Slot
		}
		// The PIN is never returned
		out["pkcs11_pin_set"] = p.PIN != "" || p.PINID != ""
	}
	return out
}

func loadConfig(ctx context.Context, s Store) (*config, error) {
	var c config
	_, err := getJSON(ctx, s, configKey, &c)
	return &c, err
}

func (b *Backend) readConfig(ctx context.Context, s Storage, _ Params) (map[string]any, error) {
	c, err := loadConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	return c.describe(), nil
}

// writeConfig changes the switches that are present in the request and leaves
// the others as they are.
func (b *Backend) writeConfig(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	var c *config
	defer b.lock(configKey)()
	err := s.Update(ctx, func(tx Store) error {
		var err error
		if c, err = loadConfig(ctx, tx); err != nil {
			return err
		}
		for name, field := range map[string]*bool{
			"allow_import":       &c.AllowImport,
			"allow_key_deletion": &c.AllowKeyDeletion,
			"allow_force_init":   &c.AllowForceInit,
		} {
			if p.Has(name) {
				*field = p.Bool(name)
			}
		}
		if p.Has("raw_bytes_unique_ids") {
			c.RawBytesUniqueIDs = parseUniqueIDs(p.String("raw_bytes_unique_ids"))
		}
		if err := c.updatePKCS11(p); err != nil {
			return err
		}
		if err := c.storePIN(ctx, tx); err != nil {
			return err
		}
		return putJSON(ctx, tx, configKey, c)
	})
	if err != nil {
		return nil, err
	}
	return c.describe(), nil
}

// storePIN moves a new PIN out of the configuration into its own entry, and
// deletes that entry when there is no PIN any more.
func (c *config) storePIN(ctx context.Context, tx Store) error {
	if c.PKCS11 == nil || c.PKCS11.PIN == "" && c.PKCS11.PINID == "" {
		return tx.Delete(ctx, pinKey)
	}
	if c.PKCS11.PIN == "" {
		return nil
	}
	id, err := randomID()
	if err != nil {
		return err
	}
	pin := c.PKCS11.PIN
	c.PKCS11.PINID, c.PKCS11.PIN = id, ""
	return putJSON(ctx, tx, pinKey, pinEntry{ID: id, PIN: pin})
}

// updatePKCS11 applies the pkcs11_* fields present in the request. An empty
// pkcs11_lib removes the PKCS#11 configuration.
func (c *config) updatePKCS11(p Params) error {
	if !p.Has("pkcs11_lib") && !p.Has("pkcs11_token_label") && !p.Has("pkcs11_slot") && !p.Has("pkcs11_pin") {
		return nil
	}
	if c.PKCS11 == nil {
		c.PKCS11 = &pkcs11Config{}
	}
	if p.Has("pkcs11_lib") {
		c.PKCS11.Lib = p.String("pkcs11_lib")
	}
	if p.Has("pkcs11_token_label") {
		c.PKCS11.TokenLabel = p.String("pkcs11_token_label")
	}
	if p.Has("pkcs11_pin") {
		c.PKCS11.PIN, c.PKCS11.PINID = p.String("pkcs11_pin"), ""
	}
	if p.Has("pkcs11_slot") {
		switch slot := p.Int64("pkcs11_slot"); {
		case slot < 0:
			c.PKCS11.Slot = nil
		default:
			s := uint(slot)
			c.PKCS11.Slot = &s
		}
	}
	if c.PKCS11.Lib == "" {
		c.PKCS11 = nil
		return nil
	}
	if c.PKCS11.TokenLabel == "" && c.PKCS11.Slot == nil {
		return refuse("pkcs11_lib needs pkcs11_token_label or pkcs11_slot to select a token")
	}
	return nil
}

// chainState is the double-sign record of one chain. Every key bound to the
// chain shares it, so the height/round/step history survives a consensus key
// change.
type chainState struct {
	Version int `json:"version"`
	// Generation changes whenever an admin re-creates the state or moves the
	// floor, so that clients notice and stop until an operator has looked.
	Generation string `json:"generation"`
	// Seq counts accepted signatures. A client that sees it jump by more than
	// one knows someone else is signing.
	Seq uint64 `json:"seq"`
	// FloorHeight is the lowest height that may be signed.
	FloorHeight int64 `json:"floor_height"`
	Height      int64 `json:"height"`
	Round       int64 `json:"round"`
	Step        int8  `json:"step"`
	// SignBytes is the last message that was accepted for signing.
	SignBytes []byte `json:"sign_bytes"`
	// UpdatedAt is the plugin host's clock when SignBytes was accepted.
	UpdatedAt int64 `json:"updated_at,omitempty"`

	// Paused stops all signing for the chain until an admin clears it.
	Paused bool `json:"paused,omitempty"`
	// MaxHeightJump bounds how far above the last signed height (or the floor)
	// a message may be. 0 means no limit.
	MaxHeightJump int64 `json:"max_height_jump,omitempty"`

	History []historyEntry `json:"history,omitempty"`
}

// Backend holds the per-mount locks and loaded keys. It keeps no copy of the
// signing state: every decision is made from storage, inside the lock.
type Backend struct {
	locks [64]sync.Mutex
	now   func() time.Time
	hsm   hsm
	keys  loadedKeys

	countsMu sync.Mutex
	counts   map[[2]string]uint64 // (chain ID, result) -> sign requests
}

func New() *Backend { return &Backend{now: time.Now} }

func (b *Backend) lock(key string) func() {
	h := fnv.New32a()
	h.Write([]byte(key))
	l := &b.locks[h.Sum32()%uint32(len(b.locks))]
	l.Lock()
	return l.Unlock
}

func getJSON(ctx context.Context, s Store, key string, out any) (bool, error) {
	raw, err := s.Get(ctx, key)
	if err != nil {
		return false, err
	}
	if raw == nil {
		return false, nil
	}
	defer wipe(raw) // may hold a PIN
	if err := json.Unmarshal(raw, out); err != nil {
		return false, fmt.Errorf("corrupt entry %q: %w", key, err)
	}
	return true, nil
}

func putJSON(ctx context.Context, s Store, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	defer wipe(raw)
	return s.Put(ctx, key, raw)
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func stepName(step int8) string {
	switch step {
	case stepProposal:
		return "proposal"
	case stepPrevote:
		return "prevote"
	case stepPrecommit:
		return "precommit"
	default:
		return "none"
	}
}

func (st *chainState) describe(chainID string) map[string]any {
	return map[string]any{
		"chain_id":         chainID,
		"generation":       st.Generation,
		"seq":              st.Seq,
		"floor_height":     st.FloorHeight,
		"height":           st.Height,
		"round":            st.Round,
		"step":             stepName(st.Step),
		"last_signed_time": st.UpdatedAt,
		"paused":           st.Paused,
		"max_height_jump":  st.MaxHeightJump,
	}
}

func loadState(ctx context.Context, s Store, chainID string) (*chainState, error) {
	var st chainState
	found, err := getJSON(ctx, s, statePrefix+chainID, &st)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, refuseAs(codeNoState, "no signing state for chain %q: an admin has to create it with init/%s", chainID, chainID)
	}
	if st.Version != storageVersion {
		return nil, fmt.Errorf("signing state of chain %q has an unsupported storage format", chainID)
	}
	return &st, nil
}

// writeKey creates a key, generated here or imported. A key is never
// overwritten, rotated or returned.
func (b *Backend) writeKey(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	name, chainID := p.String("name"), p.String("chain_id")
	if !nameRe.MatchString(name) {
		return nil, refuse("invalid key name")
	}
	if !chainIDRe.MatchString(chainID) {
		return nil, refuse("chain_id is required and must be a valid chain ID")
	}

	entry := keyEntry{Version: storageVersion, ChainID: chainID, Backend: backendStored}
	switch keyType := p.String("type"); keyType {
	case "", keyTypeEd25519:
	case keyTypeMLDSA65:
		entry.KeyType = keyTypeMLDSA65
	default:
		return nil, refuse("type must be %q or %q", keyTypeEd25519, keyTypeMLDSA65)
	}
	switch backend := p.String("backend"); backend {
	case "", backendStored:
	case backendPKCS11:
		if p.String("private_key") != "" {
			return nil, refuse("a pkcs11 key is created on the token, it can't be imported here")
		}
		entry.Backend = backendPKCS11
		entry.PKCS11Label, entry.PKCS11ID = p.String("pkcs11_label"), p.String("pkcs11_id")
		if entry.PKCS11Label == "" && entry.PKCS11ID == "" {
			return nil, refuse("a pkcs11 key needs pkcs11_label or pkcs11_id")
		}
	default:
		return nil, refuse("backend must be %q or %q", backendStored, backendPKCS11)
	}
	if entry.Backend == backendPKCS11 {
		// Nothing to generate: the key already exists on the token
	} else if encoded := p.String("private_key"); encoded != "" {
		cfg, err := loadConfig(ctx, s)
		if err != nil {
			return nil, err
		}
		if !cfg.AllowImport {
			return nil, refuse("key import is disabled on this mount (config allow_import)")
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, refuse("private_key is not valid base64")
		}
		defer wipe(raw)
		if entry.KeyType == keyTypeMLDSA65 {
			// A seed, or the packed private key a priv_validator_key.json holds
			if len(raw) != mldsa65.SeedSize && len(raw) != mldsa65.PrivateKeySize {
				return nil, refuse("an mldsa65 private_key must be a 32-byte seed or the %d-byte "+
					"priv_validator_key.json value", mldsa65.PrivateKeySize)
			}
			entry.Seed = append([]byte(nil), raw...)
		} else {
			switch len(raw) {
			case ed25519.SeedSize:
			case ed25519.PrivateKeySize:
				// The priv_validator_key.json layout: seed followed by public key.
				derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
				match := bytes.Equal(derived, raw)
				wipe(derived)
				if !match {
					return nil, refuse("private_key is 64 bytes but its second half is not the public key of the first")
				}
			default:
				return nil, refuse("private_key must be a 32-byte seed or the 64-byte priv_validator_key.json value")
			}
			entry.Seed = append([]byte(nil), raw[:ed25519.SeedSize]...)
		}
		entry.Imported = true
	} else if entry.KeyType == keyTypeMLDSA65 {
		entry.Seed = make([]byte, mldsa65.SeedSize)
		if _, err := rand.Read(entry.Seed); err != nil {
			return nil, err
		}
	} else {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		entry.Seed = priv.Seed()
		wipe(priv)
	}
	encoded, info, err := b.encodeEntry(ctx, s, name, &entry)
	if err != nil {
		return nil, err
	}
	defer wipe(encoded)

	defer b.lock(keyPrefix + name)()
	err = s.Update(ctx, func(tx Store) error {
		existing, err := tx.Get(ctx, keyPrefix+name)
		if err != nil {
			return err
		}
		if existing != nil {
			wipe(existing)
			return refuse("key %q already exists; keys are never replaced", name)
		}
		if err := tx.Put(ctx, keyPrefix+name, encoded); err != nil {
			return err
		}
		return putJSON(ctx, tx, infoPrefix+name, info)
	})
	if err != nil {
		return nil, err
	}
	return describeKey(name, info), nil
}

// encodeEntry checks that a new key works, and returns its entry as it will be
// stored and its public part. It wipes the entry's private key.
func (b *Backend) encodeEntry(ctx context.Context, s Storage, name string, k *keyEntry) ([]byte, *keyEntry, error) {
	info := *k
	info.Seed = nil
	if k.Backend == backendPKCS11 {
		signer, err := b.openSigner(ctx, s, name, k)
		if err != nil {
			return nil, nil, err
		}
		info.PublicKey = signer.PublicKey()
		encoded, err := json.Marshal(&info)
		return encoded, &info, err
	}

	seed := append([]byte(nil), k.Seed...)
	defer wipe(seed)
	key, err := toOpenSSL(name, k)
	if err != nil {
		return nil, nil, err
	}
	info.PublicKey = key.Public()
	key.Free()
	full := info
	full.Seed = seed
	encoded, err := json.Marshal(&full)
	return encoded, &info, err
}

func describeKey(name string, k *keyEntry) map[string]any {
	return map[string]any{
		"name":       name,
		"chain_id":   k.ChainID,
		"type":       k.keyType(),
		"backend":    k.Backend,
		"public_key": base64.StdEncoding.EncodeToString(k.PublicKey),
		"imported":   k.Imported,
	}
}

func (b *Backend) readKey(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	info, err := loadInfo(ctx, s, p.String("name"))
	if err != nil {
		return nil, err
	}
	return describeKey(p.String("name"), info), nil
}

func (b *Backend) deleteKey(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	cfg, err := loadConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if !cfg.AllowKeyDeletion {
		return nil, refuse("key deletion is disabled on this mount (config allow_key_deletion)")
	}
	name := p.String("name")
	defer b.lock(keyPrefix + name)()
	err = s.Update(ctx, func(tx Store) error {
		if err := tx.Delete(ctx, keyPrefix+name); err != nil {
			return err
		}
		return tx.Delete(ctx, infoPrefix+name)
	})
	// Also after an error: the key may be gone from storage all the same
	b.keys.drop(name)
	return nil, err
}

func (b *Backend) listKeys(ctx context.Context, s Storage, _ Params) (map[string]any, error) {
	names, err := s.List(ctx, keyPrefix)
	if err != nil {
		return nil, err
	}
	return map[string]any{"keys": names}, nil
}

func (b *Backend) readState(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	chainID := p.String("chain_id")
	st, err := loadState(ctx, s, chainID)
	if err != nil {
		return nil, err
	}
	out := st.describe(chainID)
	out["sign_bytes"] = base64.StdEncoding.EncodeToString(st.SignBytes)
	return out, nil
}

// initState creates the signing state of a chain. Nothing can be signed for a
// chain before this has been done.
func (b *Backend) initState(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	chainID, minHeight := p.String("chain_id"), p.Int64("min_height")
	if minHeight < 1 {
		return nil, refuse("min_height is required: use the chain's latest height + 1")
	}
	if p.Int64("max_height_jump") < 0 {
		return nil, refuse("max_height_jump cannot be negative; 0 means no limit")
	}
	generation, err := randomID()
	if err != nil {
		return nil, err
	}
	if p.Bool("force") {
		cfg, err := loadConfig(ctx, s)
		if err != nil {
			return nil, err
		}
		if !cfg.AllowForceInit {
			return nil, refuse("replacing a signing state is disabled on this mount (config allow_force_init)")
		}
	}
	st := chainState{
		Version: storageVersion, Generation: generation, FloorHeight: minHeight,
		MaxHeightJump: p.Int64("max_height_jump"),
	}

	defer b.lock(statePrefix + chainID)()
	err = s.Update(ctx, func(tx Store) error {
		existing, err := tx.Get(ctx, statePrefix+chainID)
		if err != nil {
			return err
		}
		if existing != nil && !p.Bool("force") {
			return refuse("chain %q already has a signing state; use set-floor/%s to raise it "+
				"(force=true discards the double-sign history)", chainID, chainID)
		}
		return putJSON(ctx, tx, statePrefix+chainID, &st)
	})
	if err != nil {
		return nil, err
	}
	return st.describe(chainID), nil
}

// setFloor raises the lowest height that may be signed, after a restore or a
// failover where the stored state can no longer be trusted to be the latest.
func (b *Backend) setFloor(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	chainID, height := p.String("chain_id"), p.Int64("height")
	generation, err := randomID()
	if err != nil {
		return nil, err
	}

	var st *chainState
	defer b.lock(statePrefix + chainID)()
	err = s.Update(ctx, func(tx Store) error {
		var err error
		if st, err = loadState(ctx, tx, chainID); err != nil {
			return err
		}
		if height <= st.Height || height < st.FloorHeight {
			return refuse("the floor can only be raised: it must be above the last signed height %d "+
				"and not below the current floor %d", st.Height, st.FloorHeight)
		}
		st.FloorHeight = height
		st.Generation = generation
		return putJSON(ctx, tx, statePrefix+chainID, st)
	})
	if err != nil {
		return nil, err
	}
	return st.describe(chainID), nil
}

// sign is the only way to get a signature. It takes the exact bytes the
// validator would sign, works out height, round and step from them, and signs
// only if that moves the chain's state forward or repeats the last message.
func (b *Backend) sign(ctx context.Context, s Storage, p Params) (out map[string]any, err error) {
	// Which chain a request is for is only known once its key has been found.
	var chainID string
	defer func() { b.count(chainID, out, err) }()

	name := p.String("name")
	signBytes, err := base64.StdEncoding.DecodeString(p.String("sign_bytes"))
	if err != nil || len(signBytes) == 0 {
		return nil, refuse("sign_bytes is required and must be base64")
	}
	msg, err := parseSignBytes(signBytes)
	if err != nil {
		return nil, refuse("sign_bytes is not a canonical vote or proposal: %v", err)
	}
	var extBytes []byte
	if encoded := p.String("extension_sign_bytes"); encoded != "" {
		if extBytes, err = base64.StdEncoding.DecodeString(encoded); err != nil {
			return nil, refuse("extension_sign_bytes is not valid base64")
		}
		if err := checkExtension(extBytes, msg); err != nil {
			return nil, refuse("extension_sign_bytes: %v", err)
		}
	}

	key, err := loadInfo(ctx, s, name)
	if err != nil {
		return nil, err
	}
	if msg.ChainID != key.ChainID {
		return nil, refuseAs(codeWrongChain, "key %q signs for chain %q, not %q", name, key.ChainID, msg.ChainID)
	}
	chainID = key.ChainID

	// From here to the end of Update nothing else may read or write this
	// chain's state. The process lock covers this plugin instance; where the
	// host has transactions, the commit also fails if the state changed
	// underneath us.
	var st *chainState
	var reused bool
	unlock := b.lock(statePrefix + chainID)
	err = s.Update(ctx, func(tx Store) error {
		var err error
		if st, err = loadState(ctx, tx, chainID); err != nil {
			return err
		}
		if want := p.String("generation"); want != "" && want != st.Generation {
			return refuseAs(codeGeneration, "signing state generation is %q, not %q: the state was re-created or its floor moved",
				st.Generation, want)
		}
		if st.Paused {
			return refuseAs(codePaused, "signing is paused for chain %q", chainID)
		}
		if msg.Height < st.FloorHeight {
			return refuseAs(codeBelowFloor, "height %d is below the floor %d", msg.Height, st.FloorHeight)
		}

		switch compareHRS(msg.Height, msg.Round, msg.step(), st.Height, st.Round, st.Step) {
		case -1:
			return refuseAs(codeRegression, "regression: %d/%d/%s is behind the last signed %d/%d/%s",
				msg.Height, msg.Round, stepName(msg.step()), st.Height, st.Round, stepName(st.Step))
		case 0:
			// Same height/round/step. The only thing that may leave here is
			// the signature of what was already accepted: asked again with the
			// same message, or one that differs in nothing but its timestamp.
			if !bytes.Equal(signBytes, st.SignBytes) {
				prev, err := parseSignBytes(st.SignBytes)
				if err != nil {
					return fmt.Errorf("stored sign bytes of chain %q do not parse: %w", chainID, err)
				}
				if !msg.sameExceptTimestamp(prev) {
					return refuseAs(codeDoubleSign, "double sign refused: a different message was already signed at %d/%d/%s",
						st.Height, st.Round, stepName(st.Step))
				}
			}
			reused = true
			return nil
		}

		// The new state has to be stored before the signature exists. If the
		// write fails or its outcome is unknown, there is no signature; a retry
		// with the same bytes then takes the branch above.
		if base := max(st.Height, st.FloorHeight); st.MaxHeightJump > 0 && msg.Height-base > st.MaxHeightJump {
			return refuseAs(codeHeightJump, "height jump refused: %d is more than %d above %d; if the chain really is there, "+
				"an admin can raise the floor or the limit", msg.Height, st.MaxHeightJump, base)
		}
		now := b.now().Unix()
		st.Seq++
		st.Height, st.Round, st.Step = msg.Height, msg.Round, msg.step()
		st.SignBytes = signBytes
		st.UpdatedAt = now
		st.record(msg, name, p.Caller(), now)
		return putJSON(ctx, tx, statePrefix+chainID, st)
	})
	unlock()
	if err != nil {
		return nil, err
	}

	// The private key is only touched from here on
	signer, err := b.openSigner(ctx, s, name, key)
	if err != nil {
		return nil, err
	}
	out = st.describe(chainID)
	out["reused"] = reused
	// st.SignBytes is what storage holds for this height/round/step, which on
	// a repeat may carry an earlier timestamp than the request.
	out["sign_bytes"] = base64.StdEncoding.EncodeToString(st.SignBytes)
	sig, err := signer.Sign(ctx, st.SignBytes)
	if err != nil {
		return nil, fmt.Errorf("signing with key %q: %w", name, err)
	}
	out["signature"] = base64.StdEncoding.EncodeToString(sig)
	if extBytes != nil {
		if sig, err = signer.Sign(ctx, extBytes); err != nil {
			return nil, fmt.Errorf("signing the vote extension with key %q: %w", name, err)
		}
		out["extension_signature"] = base64.StdEncoding.EncodeToString(sig)
	}
	return out, nil
}

// compareHRS orders two (height, round, step) triples.
func compareHRS(h1, r1 int64, s1 int8, h2, r2 int64, s2 int8) int {
	switch {
	case h1 != h2:
		return cmp(h1, h2)
	case r1 != r2:
		return cmp(r1, r2)
	default:
		return cmp(int64(s1), int64(s2))
	}
}

func cmp(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
