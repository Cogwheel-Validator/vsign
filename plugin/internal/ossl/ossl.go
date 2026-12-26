// Package ossl keeps signing keys in OpenSSL, outside the memory that Go
// manages: Go's garbage collector frees memory without erasing it. The C code
// is in ossl.c. OpenSSL is linked statically; scripts/openssl.sh builds it.
package ossl

/*
#cgo CFLAGS: -I${SRCDIR}/../../third_party/openssl-4.1.1/include -Wall -Wextra
#cgo LDFLAGS: ${SRCDIR}/../../third_party/openssl-4.1.1/lib/libcrypto.a
#include "ossl.h"
#include <openssl/err.h>
#include <openssl/evp.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"
)

// Type is the kind of a key.
type Type int

const (
	Ed25519 Type = C.VSIGN_ED25519
	MLDSA65 Type = C.VSIGN_ML_DSA_65
)

// heapSize is fixed when the heap starts. An ML-DSA-65 key takes about 64 KiB
// of it and an Ed25519 key 1 KiB. Loading fails when it is full.
const heapSize = 4 << 20

// Larger than any public key or signature of the supported types.
const maxOutput = 4096

// ErrFreed is returned when a key is used after Free.
var ErrFreed = errors.New("the key was unloaded")

// Start starts the secure heap and checks that both key types are kept in it.
// It reports whether the heap is locked, so that it can't be swapped to disk.
// Load calls it if nothing else has.
var Start = sync.OnceValues(func() (locked bool, err error) {
	state := C.vsign_heap_start(heapSize)
	if state == 0 {
		return false, errors.New("OpenSSL could not start its secure heap")
	}
	for _, t := range []Type{Ed25519, MLDSA65} {
		before := heapUsed()
		k, err := load(t, make([]byte, 32))
		if err != nil {
			return false, fmt.Errorf("self-test: %w", err)
		}
		inHeap := heapUsed() > before
		k.Free()
		if !inHeap {
			return false, fmt.Errorf("this OpenSSL keeps keys of type %d outside its secure heap", t)
		}
	}
	return state == 1, nil
})

func heapUsed() int { return int(C.vsign_heap_used()) }

// Key is a private key in OpenSSL's secure heap. It can be used from several
// goroutines.
type Key struct {
	mu   sync.RWMutex
	pkey *C.EVP_PKEY
	pub  []byte
}

// Load copies a private key into OpenSSL: a 32-byte seed, or for ML-DSA-65
// also the 4032-byte packed private key. The caller should wipe its own copy,
// and Free the key.
func Load(t Type, private []byte) (*Key, error) {
	if _, err := Start(); err != nil {
		return nil, err
	}
	return load(t, private)
}

func load(t Type, private []byte) (*Key, error) {
	if len(private) == 0 {
		return nil, errors.New("empty key")
	}
	k := &Key{}
	if code := C.vsign_key_load(C.int(t), ptr(private), C.size_t(len(private)), &k.pkey); code != 0 {
		return nil, failed("loading the key", code)
	}
	pub := make([]byte, maxOutput)
	n := C.size_t(len(pub))
	if code := C.vsign_key_public(k.pkey, ptr(pub), &n); code != 0 {
		k.Free()
		return nil, failed("reading the public key", code)
	}
	k.pub = pub[:n:n]
	return k, nil
}

// Public returns the raw public key. It stays valid after Free.
func (k *Key) Public() []byte { return append([]byte(nil), k.pub...) }

// Sign signs msg with Ed25519, or with deterministic ML-DSA-65 and an empty
// context, so the same message always gets the same signature.
func (k *Key) Sign(msg []byte) ([]byte, error) {
	if len(msg) == 0 {
		return nil, errors.New("empty message")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.pkey == nil {
		return nil, ErrFreed
	}
	sig := make([]byte, maxOutput)
	n := C.size_t(len(sig))
	if code := C.vsign_key_sign(k.pkey, ptr(msg), C.size_t(len(msg)), ptr(sig), &n); code != 0 {
		return nil, failed("signing", code)
	}
	return sig[:n:n], nil
}

// Free wipes the key. It waits for signatures in progress; later ones fail.
func (k *Key) Free() {
	k.mu.Lock()
	defer k.mu.Unlock()
	C.EVP_PKEY_free(k.pkey)
	k.pkey = nil
}

func ptr(b []byte) *C.uchar { return (*C.uchar)(unsafe.Pointer(unsafe.SliceData(b))) }

func failed(what string, code C.ulong) error {
	var buf [256]C.char
	C.ERR_error_string_n(code, &buf[0], C.size_t(len(buf)))
	return fmt.Errorf("%s: %s", what, C.GoString(&buf[0]))
}
