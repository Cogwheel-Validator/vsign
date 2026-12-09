package signer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// historySize is how many accepted signatures are kept per chain. The history
// is part of the state entry, so it is written in the same storage write as
// the state and can never disagree with it.
const historySize = 32

// Caller is what the host says about who made a request.
type Caller struct {
	EntityID      string
	DisplayName   string
	TokenAccessor string
	RemoteAddr    string
}

// historyEntry records one accepted signature. Field names are short because
// the whole history is rewritten with every signature.
type historyEntry struct {
	Seq       uint64 `json:"q"`
	Height    int64  `json:"h"`
	Round     int64  `json:"r"`
	Step      int8   `json:"s"`
	BlockHash []byte `json:"b,omitempty"` // empty for a nil vote
	Time      int64  `json:"t"`
	Entity    string `json:"e,omitempty"`
	Display   string `json:"d,omitempty"`
	Accessor  string `json:"a,omitempty"`
	Addr      string `json:"i,omitempty"`
	Key       string `json:"k"`
}

func (st *chainState) record(msg *message, keyName string, c Caller, now int64) {
	e := historyEntry{
		Seq: st.Seq, Height: msg.Height, Round: msg.Round, Step: msg.step(), Time: now,
		Entity: c.EntityID, Display: c.DisplayName, Accessor: c.TokenAccessor, Addr: c.RemoteAddr, Key: keyName,
	}
	if msg.BlockID != nil {
		e.BlockHash = msg.BlockID.Hash
	}
	st.History = append(st.History, e)
	if extra := len(st.History) - historySize; extra > 0 {
		st.History = st.History[extra:]
	}
}

// readHistory returns the most recent accepted signatures, newest first.
func (b *Backend) readHistory(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	chainID := p.String("chain_id")
	st, err := loadState(ctx, s, chainID)
	if err != nil {
		return nil, err
	}
	entries := make([]any, 0, len(st.History))
	for i := len(st.History) - 1; i >= 0; i-- {
		e := st.History[i]
		entries = append(entries, map[string]any{
			"seq":            e.Seq,
			"height":         e.Height,
			"round":          e.Round,
			"step":           stepName(e.Step),
			"block_hash":     strings.ToUpper(hex.EncodeToString(e.BlockHash)),
			"time":           e.Time,
			"key":            e.Key,
			"entity_id":      e.Entity,
			"display_name":   e.Display,
			"token_accessor": e.Accessor,
			"remote_addr":    e.Addr,
		})
	}
	return map[string]any{"chain_id": chainID, "entries": entries}, nil
}

// Results a sign request can have, as they appear in the metrics. Refusals use
// the code of their RequestError.
const (
	resultSigned = "signed"
	resultReused = "reused"
	resultError  = "error"

	codeInvalid    = "invalid_request"
	codeNoKey      = "no_key"
	codeWrongChain = "wrong_chain"
	codeNoState    = "no_state"
	codeGeneration = "generation"
	codePaused     = "paused"
	codeBelowFloor = "below_floor"
	codeHeightJump = "height_jump"
	codeRegression = "regression"
	codeDoubleSign = "double_sign"

	codeRawNotAllowed = "raw_not_allowed"
)

// count records the outcome of a sign request. The counters live in memory
// only: they restart from zero with the plugin, which Prometheus expects of a
// counter, and they must never cost a storage write.
func (b *Backend) count(chainID string, out map[string]any, err error) {
	result := resultSigned
	var refusal *RequestError
	switch {
	case errors.As(err, &refusal):
		result = refusal.Code
		if result == "" {
			result = codeInvalid
		}
	case err != nil:
		result = resultError
	case out["reused"] == true:
		result = resultReused
	}
	b.countsMu.Lock()
	defer b.countsMu.Unlock()
	if b.counts == nil {
		b.counts = map[[2]string]uint64{}
	}
	b.counts[[2]string{chainID, result}]++
}

// Raw response keys. Both SDKs use these names to let a plugin answer with a
// body of its own instead of the usual JSON envelope.
const (
	rawContentType = "http_content_type"
	rawBody        = "http_raw_body"
	rawStatusCode  = "http_status_code"
)

// metrics serves the Prometheus text format. State gauges come from storage,
// so they are right on whichever node answers; request counters are this
// process's own.
func (b *Backend) metrics(ctx context.Context, s Storage, _ Params) (map[string]any, error) {
	chains, err := s.List(ctx, statePrefix)
	if err != nil {
		return nil, err
	}
	sort.Strings(chains)

	var w strings.Builder
	gauges := []struct {
		name, help string
		value      func(*chainState) int64
	}{
		{"height", "Height of the last accepted message.", func(st *chainState) int64 { return st.Height }},
		{"round", "Round of the last accepted message.", func(st *chainState) int64 { return st.Round }},
		{"step", "Step of the last accepted message: 1 proposal, 2 prevote, 3 precommit.",
			func(st *chainState) int64 { return int64(st.Step) }},
		{"seq", "Number of messages accepted for signing since the state was created.",
			func(st *chainState) int64 { return int64(st.Seq) }},
		{"floor_height", "Lowest height that may be signed.", func(st *chainState) int64 { return st.FloorHeight }},
		{"max_height_jump", "Largest allowed step forward in height; 0 means no limit.",
			func(st *chainState) int64 { return st.MaxHeightJump }},
		{"paused", "1 if signing is paused for the chain.", func(st *chainState) int64 {
			if st.Paused {
				return 1
			}
			return 0
		}},
		{"last_signed_timestamp_seconds", "Unix time of the last accepted message.",
			func(st *chainState) int64 { return st.UpdatedAt }},
	}
	states := make([]*chainState, 0, len(chains))
	for _, chainID := range chains {
		st, err := loadState(ctx, s, chainID)
		if err != nil {
			return nil, err
		}
		states = append(states, st)
	}
	for _, g := range gauges {
		fmt.Fprintf(&w, "# HELP vsign_signer_%s %s\n# TYPE vsign_signer_%s gauge\n", g.name, g.help, g.name)
		for i, st := range states {
			fmt.Fprintf(&w, "vsign_signer_%s{chain_id=%q} %d\n", g.name, chains[i], g.value(st))
		}
	}

	b.countsMu.Lock()
	keys := make([][2]string, 0, len(b.counts))
	for k := range b.counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i][0] < keys[j][0] || keys[i][0] == keys[j][0] && keys[i][1] < keys[j][1]
	})
	w.WriteString("# HELP vsign_signer_sign_requests_total Sign requests by outcome, since this plugin process started.\n" +
		"# TYPE vsign_signer_sign_requests_total counter\n")
	for _, k := range keys {
		fmt.Fprintf(&w, "vsign_signer_sign_requests_total{chain_id=%q,result=%q} %d\n", k[0], k[1], b.counts[k])
	}
	b.countsMu.Unlock()

	return map[string]any{
		rawContentType: "text/plain; version=0.0.4; charset=utf-8",
		rawBody:        []byte(w.String()),
		rawStatusCode:  200,
	}, nil
}

// writeSettings changes a chain's operational settings. They do not affect
// what counts as a double sign, so the generation stays the same.
func (b *Backend) writeSettings(ctx context.Context, s Storage, p Params) (map[string]any, error) {
	chainID := p.String("chain_id")
	if p.Has("max_height_jump") && p.Int64("max_height_jump") < 0 {
		return nil, refuse("max_height_jump cannot be negative; 0 means no limit")
	}
	var st *chainState
	defer b.lock(statePrefix + chainID)()
	err := s.Update(ctx, func(tx Store) error {
		var err error
		if st, err = loadState(ctx, tx, chainID); err != nil {
			return err
		}
		if p.Has("paused") {
			st.Paused = p.Bool("paused")
		}
		if p.Has("max_height_jump") {
			st.MaxHeightJump = p.Int64("max_height_jump")
		}
		return putJSON(ctx, tx, statePrefix+chainID, st)
	})
	if err != nil {
		return nil, err
	}
	return st.describe(chainID), nil
}
