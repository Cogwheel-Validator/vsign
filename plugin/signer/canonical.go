package signer

import (
	"bytes"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
)

// CometBFT SignedMsgType values.
const (
	typePrevote   = 1
	typePrecommit = 2
	typeProposal  = 32
)

// Steps within a round, ordered as CometBFT's privval orders them.
const (
	stepProposal  int8 = 1
	stepPrevote   int8 = 2
	stepPrecommit int8 = 3
)

const (
	hashSize       = 32
	maxChainIDLen  = 50
	maxSignBytes   = 1024    // a canonical vote or proposal is well under 200 bytes
	maxExtSignSize = 1 << 20 // vote extensions are application data
)

// blockID is a CanonicalBlockID.
type blockID struct {
	Hash       []byte
	PartsTotal uint64
	PartsHash  []byte
}

// message is a parsed CanonicalVote or CanonicalProposal.
type message struct {
	Type     uint64
	Height   int64
	Round    int64
	POLRound int64    // proposals only
	BlockID  *blockID // nil for a nil vote
	ChainID  string
}

func (m *message) step() int8 {
	switch m.Type {
	case typeProposal:
		return stepProposal
	case typePrevote:
		return stepPrevote
	default:
		return stepPrecommit
	}
}

// sameExceptTimestamp reports whether two messages agree on every field that
// matters for equivocation. The timestamp is deliberately not part of message.
func (m *message) sameExceptTimestamp(o *message) bool {
	if m.Type != o.Type || m.Height != o.Height || m.Round != o.Round ||
		m.POLRound != o.POLRound || m.ChainID != o.ChainID {
		return false
	}
	if (m.BlockID == nil) != (o.BlockID == nil) {
		return false
	}
	if m.BlockID == nil {
		return true
	}
	return bytes.Equal(m.BlockID.Hash, o.BlockID.Hash) &&
		m.BlockID.PartsTotal == o.BlockID.PartsTotal &&
		bytes.Equal(m.BlockID.PartsHash, o.BlockID.PartsHash)
}

// fieldReader walks a protobuf message and enforces that fields appear at most
// once and in ascending order, which is how CometBFT encodes canonical
// messages. Anything else is not something a validator would produce, so it is
// refused rather than interpreted.
type fieldReader struct {
	buf  []byte
	last protowire.Number
}

func (r *fieldReader) done() bool { return len(r.buf) == 0 }

func (r *fieldReader) next() (protowire.Number, protowire.Type, error) {
	num, typ, n := protowire.ConsumeTag(r.buf)
	if n < 0 {
		return 0, 0, errors.New("malformed field tag")
	}
	if num <= r.last {
		return 0, 0, fmt.Errorf("field %d is repeated or out of order", num)
	}
	r.last = num
	r.buf = r.buf[n:]
	return num, typ, nil
}

func (r *fieldReader) varint(typ protowire.Type) (uint64, error) {
	if typ != protowire.VarintType {
		return 0, errors.New("wrong wire type, expected varint")
	}
	v, n := protowire.ConsumeVarint(r.buf)
	if n < 0 {
		return 0, errors.New("malformed varint")
	}
	r.buf = r.buf[n:]
	return v, nil
}

func (r *fieldReader) sfixed64(typ protowire.Type) (int64, error) {
	if typ != protowire.Fixed64Type {
		return 0, errors.New("wrong wire type, expected fixed64")
	}
	v, n := protowire.ConsumeFixed64(r.buf)
	if n < 0 {
		return 0, errors.New("malformed fixed64")
	}
	r.buf = r.buf[n:]
	return int64(v), nil
}

func (r *fieldReader) bytes(typ protowire.Type) ([]byte, error) {
	if typ != protowire.BytesType {
		return nil, errors.New("wrong wire type, expected length-delimited")
	}
	v, n := protowire.ConsumeBytes(r.buf)
	if n < 0 {
		return nil, errors.New("malformed length-delimited field")
	}
	r.buf = r.buf[n:]
	return v, nil
}

// unwrap strips the varint length prefix CometBFT puts in front of sign bytes
// and requires it to cover the input exactly.
func unwrap(signBytes []byte, limit int) ([]byte, error) {
	if len(signBytes) == 0 {
		return nil, errors.New("empty sign bytes")
	}
	if len(signBytes) > limit {
		return nil, fmt.Errorf("sign bytes too long (%d > %d)", len(signBytes), limit)
	}
	body, n := protowire.ConsumeBytes(signBytes)
	if n < 0 || n != len(signBytes) {
		return nil, errors.New("sign bytes are not a single length-delimited message")
	}
	return body, nil
}

// parseSignBytes decodes the sign bytes of a vote or a proposal. It accepts
// nothing else: there is no way to get an arbitrary byte string signed.
func parseSignBytes(signBytes []byte) (*message, error) {
	body, err := unwrap(signBytes, maxSignBytes)
	if err != nil {
		return nil, err
	}
	r := &fieldReader{buf: body}
	m := &message{}

	// The message type is field 1 in both CanonicalVote and CanonicalProposal
	// and decides how the remaining fields are laid out.
	num, typ, err := r.next()
	if err != nil {
		return nil, err
	}
	if num != 1 {
		return nil, errors.New("message type is missing")
	}
	if m.Type, err = r.varint(typ); err != nil {
		return nil, fmt.Errorf("message type: %w", err)
	}
	if m.Type != typePrevote && m.Type != typePrecommit && m.Type != typeProposal {
		return nil, fmt.Errorf("unsupported message type %d", m.Type)
	}
	proposal := m.Type == typeProposal

	// Field numbers after round differ by one between the two messages,
	// because a proposal carries pol_round as field 4.
	shift := protowire.Number(0)
	if proposal {
		shift = 1
	}
	var haveChainID bool
	for !r.done() {
		num, typ, err := r.next()
		if err != nil {
			return nil, err
		}
		switch {
		case num == 2:
			m.Height, err = r.sfixed64(typ)
		case num == 3:
			m.Round, err = r.sfixed64(typ)
		case proposal && num == 4:
			var v uint64
			v, err = r.varint(typ)
			m.POLRound = int64(v)
		case num == 4+shift:
			var raw []byte
			if raw, err = r.bytes(typ); err == nil {
				m.BlockID, err = parseBlockID(raw)
			}
		case num == 5+shift:
			var raw []byte
			if raw, err = r.bytes(typ); err == nil {
				err = checkTimestamp(raw)
			}
		case num == 6+shift:
			var raw []byte
			raw, err = r.bytes(typ)
			m.ChainID = string(raw)
			haveChainID = true
		default:
			return nil, fmt.Errorf("unknown field %d", num)
		}
		if err != nil {
			return nil, fmt.Errorf("field %d: %w", num, err)
		}
	}

	if m.Height <= 0 {
		return nil, fmt.Errorf("invalid height %d", m.Height)
	}
	if m.Round < 0 {
		return nil, fmt.Errorf("invalid round %d", m.Round)
	}
	if !haveChainID || m.ChainID == "" {
		return nil, errors.New("chain ID is missing")
	}
	if proposal {
		if m.BlockID == nil {
			return nil, errors.New("proposal without a block ID")
		}
		if m.POLRound < -1 || m.POLRound >= m.Round {
			return nil, fmt.Errorf("invalid proof-of-lock round %d", m.POLRound)
		}
	}
	return m, nil
}

func parseBlockID(raw []byte) (*blockID, error) {
	r := &fieldReader{buf: raw}
	id := &blockID{}
	for !r.done() {
		num, typ, err := r.next()
		if err != nil {
			return nil, err
		}
		switch num {
		case 1:
			id.Hash, err = r.bytes(typ)
		case 2:
			var psh []byte
			if psh, err = r.bytes(typ); err == nil {
				err = parsePartSetHeader(psh, id)
			}
		default:
			err = fmt.Errorf("unknown block ID field %d", num)
		}
		if err != nil {
			return nil, err
		}
	}
	// A nil vote has no block ID at all. One that is present must be complete.
	if len(id.Hash) != hashSize || len(id.PartsHash) != hashSize || id.PartsTotal == 0 {
		return nil, errors.New("incomplete block ID")
	}
	return id, nil
}

func parsePartSetHeader(raw []byte, id *blockID) error {
	r := &fieldReader{buf: raw}
	for !r.done() {
		num, typ, err := r.next()
		if err != nil {
			return err
		}
		switch num {
		case 1:
			id.PartsTotal, err = r.varint(typ)
		case 2:
			id.PartsHash, err = r.bytes(typ)
		default:
			err = fmt.Errorf("unknown part set header field %d", num)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// checkTimestamp validates the shape of a google.protobuf.Timestamp. Its value
// is not used: two votes that differ only here are the same vote.
func checkTimestamp(raw []byte) error {
	r := &fieldReader{buf: raw}
	for !r.done() {
		num, typ, err := r.next()
		if err != nil {
			return err
		}
		if num != 1 && num != 2 {
			return fmt.Errorf("unknown timestamp field %d", num)
		}
		if _, err := r.varint(typ); err != nil {
			return err
		}
	}
	return nil
}

// checkExtension validates the sign bytes of a CanonicalVoteExtension and
// requires them to belong to the given precommit.
func checkExtension(signBytes []byte, vote *message) error {
	if vote.Type != typePrecommit || vote.BlockID == nil {
		return errors.New("vote extensions are only signed with a precommit for a block")
	}
	body, err := unwrap(signBytes, maxExtSignSize)
	if err != nil {
		return err
	}
	r := &fieldReader{buf: body}
	var height, round int64
	var chainID string
	for !r.done() {
		num, typ, err := r.next()
		if err != nil {
			return err
		}
		switch num {
		case 1:
			_, err = r.bytes(typ)
		case 2:
			height, err = r.sfixed64(typ)
		case 3:
			round, err = r.sfixed64(typ)
		case 4:
			var raw []byte
			raw, err = r.bytes(typ)
			chainID = string(raw)
		default:
			err = fmt.Errorf("unknown field %d", num)
		}
		if err != nil {
			return err
		}
	}
	if height != vote.Height || round != vote.Round || chainID != vote.ChainID {
		return errors.New("vote extension does not belong to this vote")
	}
	return nil
}
