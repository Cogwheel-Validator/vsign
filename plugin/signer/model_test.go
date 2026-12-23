package signer

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// canon encodes sign bytes the way CometBFT does. blk 0 is a nil vote.
func canon(typ uint64, h, r int64, blk byte, ts uint64, pol int64) []byte {
	var m []byte
	m = protowire.AppendVarint(protowire.AppendTag(m, 1, protowire.VarintType), typ)
	m = protowire.AppendFixed64(protowire.AppendTag(m, 2, protowire.Fixed64Type), uint64(h))
	if r != 0 {
		m = protowire.AppendFixed64(protowire.AppendTag(m, 3, protowire.Fixed64Type), uint64(r))
	}
	n := protowire.Number(4)
	if typ == typeProposal {
		m = protowire.AppendVarint(protowire.AppendTag(m, 4, protowire.VarintType), uint64(pol))
		n = 5
	}
	if blk != 0 {
		hash := make([]byte, 32)
		hash[0] = blk
		var p, b []byte
		p = protowire.AppendVarint(protowire.AppendTag(p, 1, protowire.VarintType), 1)
		p = protowire.AppendBytes(protowire.AppendTag(p, 2, protowire.BytesType), hash)
		b = protowire.AppendBytes(protowire.AppendTag(b, 1, protowire.BytesType), hash)
		b = protowire.AppendBytes(protowire.AppendTag(b, 2, protowire.BytesType), p)
		m = protowire.AppendBytes(protowire.AppendTag(m, n, protowire.BytesType), b)
	}
	t := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), ts)
	m = protowire.AppendBytes(protowire.AppendTag(m, n+1, protowire.BytesType), t)
	m = protowire.AppendBytes(protowire.AppendTag(m, n+2, protowire.BytesType), []byte(chain))
	return protowire.AppendBytes(nil, m)
}

// flaky fails some writes, half of those after the write took effect.
type flaky struct{ *memStorage }

func (f flaky) Put(ctx context.Context, k string, v []byte) error {
	switch rand.Intn(20) {
	case 0:
		return errors.New("write lost")
	case 1:
		_ = f.memStorage.Put(ctx, k, v)
		return errors.New("outcome unknown")
	}
	return f.memStorage.Put(ctx, k, v)
}
func (f flaky) Update(_ context.Context, fn func(Store) error) error { return fn(f) }

// Racing requests, restarts and storage faults never get two different messages
// signed for one height, round and step.
func TestModelNeverEquivocates(t *testing.T) {
	runs, released := 0, 0
	for runs < 15 {
		runs++
		b, mem, pub := setup(t)
		s := flaky{mem}
		var mu sync.Mutex
		seen := map[string][]byte{}
		for phase := 0; phase < 3; phase++ { // each phase is a plugin restart
			var wg sync.WaitGroup
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 60; i++ {
						typ := []uint64{typePrevote, typePrecommit, typeProposal}[rand.Intn(3)]
						blk, r, pol := byte(rand.Intn(3)), int64(rand.Intn(3)), int64(-1)
						if typ == typeProposal {
							blk = byte(1 + rand.Intn(2))
							if r > 0 && rand.Intn(2) == 0 {
								pol = 0
							}
						}
						req := canon(typ, int64(100+phase*3+rand.Intn(4)), r, blk, uint64(1+rand.Intn(3)), pol)
						out, err := sign(b, s, req, nil)
						if err != nil {
							continue
						}
						got, _ := base64.StdEncoding.DecodeString(out["sign_bytes"].(string))
						sig, _ := base64.StdEncoding.DecodeString(out["signature"].(string))
						want, _ := parseSignBytes(req)
						have, _ := parseSignBytes(got)
						if !ed25519.Verify(pub, got, sig) || !want.sameExceptTimestamp(have) {
							t.Error("signature is not for the requested message")
						}
						k := fmt.Sprint(have.Height, have.Round, have.step())
						mu.Lock()
						released++
						if prev, ok := seen[k]; ok && string(prev) != string(got) {
							t.Errorf("EQUIVOCATION at %s", k)
						}
						seen[k] = got
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			b = New()
		}
	}
	t.Logf("%d runs, %d signatures released", runs, released)
	if released < 100 {
		t.Error("too few signatures to mean anything")
	}
}
