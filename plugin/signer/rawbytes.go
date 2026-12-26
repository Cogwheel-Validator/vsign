package signer

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strings"
)

// RawBytesPrefix is the domain separator of CometBFT/celestia-core raw-bytes
// signatures (types.RawBytesSignBytesPrefix). After it, a length prefix can't
// make the bytes parse as a canonical vote or proposal, so a raw-bytes
// signature can never be mistaken for a consensus one.
const RawBytesPrefix = "COMET::RAW_BYTES::SIGN"

// rawBytesSignBytes builds what celestia-core's RawBytesMessageSignBytes
// signs: the prefix, then the length-delimited protobuf of
// SignRawBytesRequest{chain_id = 1, raw_bytes = 2, unique_id = 3}.
func rawBytesSignBytes(chainID, uniqueID string, raw []byte) []byte {
	var msg []byte
	field := func(tag byte, b []byte) {
		msg = append(msg, tag)
		msg = binary.AppendUvarint(msg, uint64(len(b)))
		msg = append(msg, b...)
	}
	field(0x0a, []byte(chainID))
	field(0x12, raw)
	field(0x1a, []byte(uniqueID))

	out := append([]byte(RawBytesPrefix), binary.AppendUvarint(nil, uint64(len(msg)))...)
	return append(out, msg...)
}

// signRaw signs a raw-bytes request, such as celestia-core's compact block
// commitment ("compactBlock"), which a Celestia proposer has to sign.
//
// These signatures have no double-sign rules, so this is narrow: the plugin
// builds the domain-separated envelope itself and never signs bytes it was
// handed as-is; the unique_id must be one an admin allowed with config
// raw_bytes_unique_ids (none by default); the chain must be the key's own; and
// a paused chain signs nothing.
func (b *Backend) signRaw(ctx context.Context, s Storage, p Params) (out map[string]any, err error) {
	var chainID string
	defer func() { b.count(chainID, out, err) }()

	name, uniqueID, reqChain := p.String("name"), p.String("unique_id"), p.String("chain_id")
	raw, err := base64.StdEncoding.DecodeString(p.String("raw_bytes"))
	if err != nil || len(raw) == 0 {
		return nil, refuse("raw_bytes is required and must be base64")
	}
	if uniqueID == "" {
		return nil, refuse("unique_id is required")
	}

	cfg, err := loadConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(cfg.RawBytesUniqueIDs, uniqueID) {
		return nil, refuseAs(codeRawNotAllowed, "raw-bytes signing for unique_id %q is not allowed on this mount (config raw_bytes_unique_ids)", uniqueID)
	}

	key, err := loadInfo(ctx, s, name)
	if err != nil {
		return nil, err
	}
	if reqChain != key.ChainID {
		return nil, refuseAs(codeWrongChain, "key %q signs for chain %q, not %q", name, key.ChainID, reqChain)
	}
	chainID = key.ChainID

	st, err := loadState(ctx, s, chainID)
	if err != nil {
		return nil, err
	}
	if st.Paused {
		return nil, refuseAs(codePaused, "signing is paused for chain %q", chainID)
	}

	signer, err := b.openSigner(ctx, s, name, key)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(ctx, rawBytesSignBytes(chainID, uniqueID, raw))
	if err != nil {
		return nil, err
	}
	return map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)}, nil
}

// parseUniqueIDs reads a comma-separated list, dropping blanks and duplicates.
func parseUniqueIDs(list string) []string {
	var ids []string
	for id := range strings.SplitSeq(list, ",") {
		if id = strings.TrimSpace(id); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}
