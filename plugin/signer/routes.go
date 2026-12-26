package signer

import "context"

// Path segment patterns, shared with the SDK adapters.
const (
	NamePattern    = `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`
	ChainIDPattern = `[A-Za-z0-9][A-Za-z0-9._-]{0,49}`
)

// Op is the kind of request a route handles.
type Op int

const (
	OpRead Op = iota
	OpWrite
	OpDelete
	OpList
)

// FieldType is the type of a request field.
type FieldType int

const (
	String FieldType = iota
	Int64
	Bool
)

// Field describes one request field.
type Field struct {
	Type        FieldType
	Description string
}

// Params gives a handler its request fields. Unset fields read as zero values.
type Params interface {
	String(name string) string
	Int64(name string) int64
	Bool(name string) bool
	// Has reports whether the request set the field at all.
	Has(name string) bool
	// Caller is who the host says is making the request.
	Caller() Caller
}

// Handler serves one operation. An OpList handler returns its names under
// "keys". The result is passed to the host as the response data unchanged.
type Handler func(ctx context.Context, s Storage, p Params) (map[string]any, error)

// Route is one API path, described independently of any SDK.
type Route struct {
	// Pattern is a regular expression; named groups become fields.
	Pattern  string
	Summary  string
	Fields   map[string]Field
	Handlers map[Op]Handler
}

// SealWrapPrefixes lists the storage prefixes that hold key material or a PIN.
var SealWrapPrefixes = []string{keyPrefix, configKey, pinKey}

// RootPaths lists the API paths that need the sudo capability in addition to
// the usual ones.
var RootPaths = []string{configKey}

// Help is the backend description shown by the host.
const Help = `
The vsign signer holds CometBFT consensus keys and signs votes and proposals
with them. It parses every message, tracks the last signed height, round and
step per chain in the host's storage, and refuses anything that would be a
double sign. Keys cannot be exported, rotated or used to sign arbitrary data.
`

// Routes returns the API of the plugin.
func (b *Backend) Routes() []Route {
	name := Field{Type: String, Description: "Name of the key."}
	chain := Field{Type: String, Description: "Chain ID."}
	const (
		nameGroup  = `(?P<name>` + NamePattern + `)`
		chainGroup = `(?P<chain_id>` + ChainIDPattern + `)`
	)
	return []Route{
		{
			Pattern: `config`,
			Summary: "Switches for dangerous operations. All off by default; this path needs sudo.",
			Fields: map[string]Field{
				"allow_import":       {Type: Bool, Description: "Allow importing a private key with keys/<name>."},
				"allow_key_deletion": {Type: Bool, Description: "Allow deleting keys."},
				"allow_force_init": {Type: Bool, Description: "Allow init/<chain_id> force=true, which " +
					"discards a chain's double-sign history."},
				"pkcs11_lib": {Type: String, Description: "PKCS#11 module for keys of backend pkcs11: an alias " +
					"from the plugin's BAO_PKCS11_ALIASES environment, not a path. Empty removes the PKCS#11 settings."},
				"pkcs11_token_label": {Type: String, Description: "Label of the token to use."},
				"pkcs11_slot":        {Type: Int64, Description: "Slot of the token to use; negative unsets it."},
				"pkcs11_pin":         {Type: String, Description: "User PIN of the token. Never returned."},
				"raw_bytes_unique_ids": {Type: String, Description: "Comma-separated raw-bytes request kinds " +
					"that sign-raw may sign, e.g. compactBlock for Celestia proposers. Empty (the default) refuses all."},
			},
			Handlers: map[Op]Handler{OpRead: b.readConfig, OpWrite: b.writeConfig},
		},
		{
			Pattern:  `keys/?`,
			Summary:  "List the keys.",
			Handlers: map[Op]Handler{OpList: b.listKeys},
		},
		{
			Pattern: `keys/` + nameGroup,
			Summary: "Create, import, read or delete a consensus key. Only the public key can be read.",
			Fields: map[string]Field{
				"name":     name,
				"chain_id": {Type: String, Description: "The one chain this key signs for."},
				"private_key": {Type: String, Description: "Import this key instead of generating one (needs " +
					"config allow_import): base64 of the " +
					"32-byte seed, or the 64-byte priv_key.value of a priv_validator_key.json."},
				"type": {Type: String, Description: "ed25519 (default) or mldsa65 (ML-DSA-65, CometBFT 0.39 " +
					"and later). An imported mldsa65 key is the 32-byte seed or the 4032-byte packed key."},
				"backend": {Type: String, Description: "stored (default): the key is kept in the plugin's " +
					"storage. pkcs11: use an existing Ed25519 key on the configured PKCS#11 token."},
				"pkcs11_label": {Type: String, Description: "For backend pkcs11: CKA_LABEL of the key on the token."},
				"pkcs11_id":    {Type: String, Description: "For backend pkcs11: CKA_ID of the key, in hex."},
			},
			Handlers: map[Op]Handler{OpRead: b.readKey, OpWrite: b.writeKey, OpDelete: b.deleteKey},
		},
		{
			Pattern: `sign/` + nameGroup,
			Summary: "Sign a vote or proposal, if it does not conflict with anything signed before.",
			Fields: map[string]Field{
				"name":       name,
				"sign_bytes": {Type: String, Description: "Base64 of the canonical, length-prefixed sign bytes."},
				"extension_sign_bytes": {Type: String, Description: "Base64 of the vote extension sign bytes, " +
					"for a precommit on a chain with vote extensions."},
				"generation": {Type: String, Description: "If set, refuse unless the signing state has this generation."},
			},
			Handlers: map[Op]Handler{OpWrite: b.sign},
		},
		{
			Pattern: `sign-raw/` + nameGroup,
			Summary: "Sign a CometBFT raw-bytes request of an allowed kind (config raw_bytes_unique_ids).",
			Fields: map[string]Field{
				"name":      name,
				"chain_id":  {Type: String, Description: "Chain ID of the request; must be the key's chain."},
				"unique_id": {Type: String, Description: "Kind of request, e.g. compactBlock."},
				"raw_bytes": {Type: String, Description: "Base64 of the raw bytes. The plugin adds the " +
					"COMET::RAW_BYTES::SIGN envelope itself."},
			},
			Handlers: map[Op]Handler{OpWrite: b.signRaw},
		},
		{
			Pattern:  `state/` + chainGroup,
			Summary:  "Read the signing state of a chain.",
			Fields:   map[string]Field{"chain_id": chain},
			Handlers: map[Op]Handler{OpRead: b.readState},
		},
		{
			Pattern: `init/` + chainGroup,
			Summary: "Create the signing state of a chain. Admin only.",
			Fields: map[string]Field{
				"chain_id":   chain,
				"min_height": {Type: Int64, Description: "Lowest height that may be signed: the chain's latest height + 1."},
				"max_height_jump": {Type: Int64, Description: "Refuse heights more than this far above the last " +
					"signed one. 0 (the default) means no limit."},
				"force": {Type: Bool, Description: "Replace an existing state. This discards the double-sign " +
					"history; every signer for the chain must be stopped first."},
			},
			Handlers: map[Op]Handler{OpWrite: b.initState},
		},
		{
			Pattern: `set-floor/` + chainGroup,
			Summary: "Raise the lowest height that may be signed. Admin only.",
			Fields: map[string]Field{
				"chain_id": chain,
				"height":   {Type: Int64, Description: "New floor. Must be above the last signed height."},
			},
			Handlers: map[Op]Handler{OpWrite: b.setFloor},
		},
		{
			Pattern: `settings/` + chainGroup,
			Summary: "Pause signing for a chain, or change its height jump limit. Admin only.",
			Fields: map[string]Field{
				"chain_id": chain,
				"paused":   {Type: Bool, Description: "Refuse every sign request for the chain while true."},
				"max_height_jump": {Type: Int64, Description: "Refuse heights more than this far above the last " +
					"signed one. 0 means no limit."},
			},
			Handlers: map[Op]Handler{OpWrite: b.writeSettings},
		},
		{
			Pattern:  `history/` + chainGroup,
			Summary:  "The most recent accepted signatures of a chain and who asked for them.",
			Fields:   map[string]Field{"chain_id": chain},
			Handlers: map[Op]Handler{OpRead: b.readHistory},
		},
		{
			Pattern:  `metrics`,
			Summary:  "State and request counters in the Prometheus text format.",
			Handlers: map[Op]Handler{OpRead: b.metrics},
		},
	}
}
