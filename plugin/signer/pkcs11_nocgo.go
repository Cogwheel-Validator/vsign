//go:build !cgo

package signer

import (
	"context"
	"errors"
)

// hsm is a stand-in for builds without cgo, which can't load a PKCS#11 module.
type hsm struct{}

func (h *hsm) open(context.Context, *pkcs11Config, string, *keyEntry) (keySigner, error) {
	return nil, errors.New("this build of the plugin has no PKCS#11 support: build it with CGO_ENABLED=1")
}
