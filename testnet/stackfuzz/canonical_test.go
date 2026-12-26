package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"

	"github.com/Cogwheel-Validator/vsign/plugin/signer"
)

// store is an in-memory signer.Storage.
type store map[string][]byte

func (s store) Get(_ context.Context, k string) ([]byte, error)             { return bytes.Clone(s[k]), nil }
func (s store) Put(_ context.Context, k string, v []byte) error             { s[k] = bytes.Clone(v); return nil }
func (s store) Delete(_ context.Context, k string) error                    { delete(s, k); return nil }
func (s store) List(context.Context, string) ([]string, error)              { return nil, nil }
func (s store) Update(_ context.Context, fn func(signer.Store) error) error { return fn(s) }

type params map[string]any

func (p params) String(n string) string { v, _ := p[n].(string); return v }
func (p params) Int64(n string) int64   { v, _ := p[n].(int64); return v }
func (p params) Bool(n string) bool     { v, _ := p[n].(bool); return v }
func (p params) Has(n string) bool      { _, ok := p[n]; return ok }
func (p params) Caller() signer.Caller  { return signer.Caller{} }

// plugin calls the routes of the real plugin code.
type plugin struct {
	t      *testing.T
	routes []signer.Route
	store  store
}

func (p *plugin) call(prefix string, op signer.Op, args params) (map[string]any, error) {
	for _, r := range p.routes {
		if strings.HasPrefix(r.Pattern, prefix) && r.Handlers[op] != nil {
			return r.Handlers[op](context.Background(), p.store, args)
		}
	}
	p.t.Fatalf("no route %s", prefix)
	return nil, nil
}

// message is a vote or a proposal.
type message struct {
	proposal bool
	typ      cmtproto.SignedMsgType
	height   int64
	round    int32
	pol      int32
	id       cmtproto.BlockID
	time     time.Time
}

func (m message) signBytes(chain string) []byte {
	if m.proposal {
		return types.ProposalSignBytes(chain, &cmtproto.Proposal{Type: cmtproto.ProposalType, Height: m.height,
			Round: m.round, PolRound: m.pol, BlockID: m.id, Timestamp: m.time})
	}
	return types.VoteSignBytes(chain, &cmtproto.Vote{Type: m.typ, Height: m.height, Round: m.round, BlockID: m.id, Timestamp: m.time})
}

func (m message) step() string {
	return map[bool]string{true: "proposal", false: map[cmtproto.SignedMsgType]string{1: "prevote", 2: "precommit"}[m.typ]}[m.proposal]
}

// CometBFT writes sign bytes and the plugin takes them apart again. It has to
// read the same height, round and step out of them, accept a repeat with
// another timestamp, and refuse a message that differs in anything else.
func TestPluginReadsWhatCometBFTWrites(t *testing.T) {
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewSource(seed))
	random := func(n int) []byte { b := make([]byte, n); r.Read(b); return b }
	heights := []int64{1, 2, 127, 128, 1 << 14, 1 << 31, 1<<53 + 1, 1<<63 - 1}
	rounds := []int32{0, 1, 2, 127, 128, 1<<31 - 1}
	times := []time.Time{{}, time.Unix(0, 0), time.Unix(-5, 7), time.Now(), time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)}
	pick := func() time.Time { return times[r.Intn(len(times))].UTC() }

	var plugins []*plugin
	chains := []string{"a", "cosmoshub-4", "test_chain.id-1", strings.Repeat("x", 50)}
	for _, chain := range chains {
		p := &plugin{t: t, routes: signer.New().Routes(), store: store{}}
		if _, err := p.call(`keys/(`, signer.OpWrite, params{"name": "val", "chain_id": chain}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.call("config", signer.OpWrite, params{"allow_force_init": true}); err != nil {
			t.Fatal(err)
		}
		plugins = append(plugins, p)
	}

	count := 0
	for start := time.Now(); time.Since(start) < 10*time.Second; count++ {
		which := r.Intn(len(chains))
		p, chain := plugins[which], chains[which]
		m := message{
			proposal: r.Intn(3) == 0, typ: cmtproto.SignedMsgType(1 + r.Intn(2)), pol: -1,
			height: heights[r.Intn(len(heights))], round: rounds[r.Intn(len(rounds))], time: pick(),
			id: cmtproto.BlockID{Hash: random(32), PartSetHeader: cmtproto.PartSetHeader{Total: 1 + uint32(r.Int63n(1<<32-1)), Hash: random(32)}},
		}
		if m.proposal && m.round > 0 && r.Intn(2) == 0 {
			m.pol = r.Int31n(m.round)
		}
		if !m.proposal && r.Intn(4) == 0 {
			m.id = cmtproto.BlockID{}
		}

		if _, err := p.call("init/", signer.OpWrite, params{"chain_id": chain, "min_height": int64(1), "force": true}); err != nil {
			t.Fatal(err)
		}
		sign := func(m message, extra params) (map[string]any, error) {
			args := params{"name": "val", "sign_bytes": base64.StdEncoding.EncodeToString(m.signBytes(chain))}
			for k, v := range extra {
				args[k] = v
			}
			return p.call("sign/", signer.OpWrite, args)
		}
		refused := func(what string, err error) {
			t.Helper()
			var refusal *signer.RequestError
			if !errors.As(err, &refusal) {
				t.Fatalf("%s of %+v: got %v", what, m, err)
			}
		}

		// The extension belongs to precommits for a block only
		extension := params{"extension_sign_bytes": base64.StdEncoding.EncodeToString(types.VoteExtensionSignBytes(chain,
			&cmtproto.Vote{Type: m.typ, Height: m.height, Round: m.round, BlockID: m.id, Extension: random(r.Intn(300))}))}
		if m.proposal || m.typ != cmtproto.PrecommitType || len(m.id.Hash) == 0 {
			_, err := sign(m, extension)
			refused("extension", err)
			extension = nil
		}

		out, err := sign(m, extension)
		if err != nil {
			t.Fatalf("%+v: %v", m, err)
		}
		if out["height"] != m.height || out["round"] != int64(m.round) || out["step"] != m.step() || out["reused"] != false {
			t.Fatalf("%+v was read as %v", m, out)
		}
		later := m
		later.time = pick()
		if again, err := sign(later, nil); err != nil || again["signature"] != out["signature"] || again["reused"] != true {
			t.Fatalf("repeat of %+v with another time: %v", m, err)
		}

		flip := func(b []byte) []byte { b = slices.Clone(b); b[r.Intn(len(b))] ^= 1 << r.Intn(8); return b }
		other := later
		switch change := r.Intn(4); {
		case len(m.id.Hash) == 0:
			other.id = cmtproto.BlockID{Hash: random(32), PartSetHeader: cmtproto.PartSetHeader{Total: 1, Hash: random(32)}}
		case change == 0:
			other.id.Hash = flip(m.id.Hash)
		case change == 1:
			other.id.PartSetHeader.Hash = flip(m.id.PartSetHeader.Hash)
		case change == 2:
			other.id.PartSetHeader.Total ^= 1 << (1 + r.Intn(31))
			if other.id.PartSetHeader.Total == 0 {
				continue
			}
		case m.proposal && m.pol != 0:
			other.pol = m.pol - 1
			if m.pol == -1 {
				if m.round == 0 {
					continue
				}
				other.pol = 0
			}
		case m.proposal:
			other.pol = -1
		default:
			other.id = cmtproto.BlockID{}
		}
		_, err = sign(other, nil)
		refused("conflict", err)
	}
	t.Logf("%d messages", count)
}
