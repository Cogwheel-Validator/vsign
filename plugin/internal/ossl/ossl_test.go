package ossl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"debug/elf"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Both key types and every stored form must sign exactly as the Go
// implementations do, and live in the secure heap.
func TestSignsLikeGo(t *testing.T) {
	msg := []byte("a vote")
	var seed [32]byte
	rand.Read(seed[:])

	edKey := ed25519.NewKeyFromSeed(seed[:])
	pqPub, pqKey := mldsa65.NewKeyFromSeed(&seed)
	pqPacked, _ := pqKey.MarshalBinary()
	pqPubBytes, _ := pqPub.MarshalBinary()
	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(pqKey, msg, nil, false, pqSig); err != nil {
		t.Fatal(err)
	}

	if _, err := Start(); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		name              string
		typ               Type
		private, pub, sig []byte
		smallest          int
	}{
		{"ed25519", Ed25519, seed[:], edKey.Public().(ed25519.PublicKey), ed25519.Sign(edKey, msg), 32},
		{"mldsa65 seed", MLDSA65, seed[:], pqPubBytes, pqSig, mldsa65.PrivateKeySize},
		{"mldsa65 packed", MLDSA65, pqPacked, pqPubBytes, pqSig, mldsa65.PrivateKeySize},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := heapUsed()
			k, err := Load(c.typ, c.private)
			if err != nil {
				t.Fatal(err)
			}
			if got := heapUsed() - before; got < c.smallest {
				t.Fatalf("only %d bytes in the secure heap", got)
			}
			if !bytes.Equal(k.Public(), c.pub) {
				t.Fatal("wrong public key")
			}
			for range 3 {
				sig, err := k.Sign(msg)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(sig, c.sig) {
					t.Fatal("wrong signature")
				}
			}
			k.Free()
			k.Free()
			// OpenSSL also keeps some caches from the first load
			if left := heapUsed() - before; left > 0 && i > 0 {
				t.Fatalf("%d bytes of the secure heap were not released", left)
			}
			if _, err := k.Sign(msg); !errors.Is(err, ErrFreed) {
				t.Fatalf("signing after Free: %v", err)
			}
		})
	}
}

func TestLoadRefusesBadKeys(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64, 4031, 4033} {
		for _, typ := range []Type{Ed25519, MLDSA65} {
			if _, err := Load(typ, make([]byte, n)); err == nil {
				t.Errorf("type %d accepted %d bytes", typ, n)
			}
		}
	}
	// The right size, but t0 and tr don't belong to the rest
	if _, err := Load(MLDSA65, bytes.Repeat([]byte{1}, mldsa65.PrivateKeySize)); err == nil {
		t.Error("a corrupt packed key was accepted")
	}
	if _, err := Load(99, make([]byte, 32)); err == nil {
		t.Error("an unknown key type was accepted")
	}
}

// Once the heap is full, loading must fail instead of using ordinary memory.
func TestFullHeap(t *testing.T) {
	var keys []*Key
	defer func() {
		for _, k := range keys {
			k.Free()
		}
	}()
	for range heapSize/mldsa65.PrivateKeySize + 1 {
		before := heapUsed()
		k, err := Load(MLDSA65, bytes.Repeat([]byte{3}, 32))
		if err != nil {
			if len(keys) < 32 {
				t.Fatalf("full after %d keys: %v", len(keys), err)
			}
			return
		}
		keys = append(keys, k)
		if heapUsed()-before < mldsa65.PrivateKeySize {
			t.Fatalf("key %d is not in the secure heap", len(keys))
		}
	}
	t.Fatal("the heap never filled up")
}

// A PKCS#11 module that the plugin loads must keep using its own OpenSSL. It
// would use this one if the program exported its functions.
func TestOpenSSLIsNotExported(t *testing.T) {
	f, err := elf.Open("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	symbols, err := f.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range symbols {
		if s.Section != elf.SHN_UNDEF && !strings.Contains(s.Name, "cgo") && s.Name != "crosscall2" {
			t.Errorf("%s is exported", s.Name)
		}
	}
}

func TestConcurrentSignAndFree(t *testing.T) {
	for _, typ := range []Type{Ed25519, MLDSA65} {
		k, err := Load(typ, bytes.Repeat([]byte{5}, 32))
		if err != nil {
			t.Fatal(err)
		}
		want, _ := k.Sign([]byte("m"))
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Go(func() {
				for j := range 50 {
					if i == 0 && j == 25 {
						k.Free()
					}
					sig, err := k.Sign([]byte("m"))
					if err != nil && !errors.Is(err, ErrFreed) || err == nil && !bytes.Equal(sig, want) {
						t.Errorf("sig %x, err %v", sig, err)
						return
					}
				}
			})
		}
		wg.Wait()
	}
}
