// Command vsign-signer-openbao is the vsign signer plugin for OpenBao.
//
// Everything below is glue between the signer package and the OpenBao SDK.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/pluginutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/plugin"

	"github.com/Cogwheel-Validator/vsign/plugin/internal/harden"
	"github.com/Cogwheel-Validator/vsign/plugin/internal/ossl"
	"github.com/Cogwheel-Validator/vsign/plugin/signer"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "v0.0.0-dev"

func main() {
	if err := harden.Process(); err != nil {
		os.Stderr.WriteString("vsign-signer: " + err.Error() + "\n")
		os.Exit(1)
	}
	harden.ExitWithParent()
	if locked, err := ossl.Start(); err != nil {
		os.Stderr.WriteString("vsign-signer: " + err.Error() + "\n")
		os.Exit(1)
	} else if !locked {
		os.Stderr.WriteString("[WARN] vsign-signer: the memory for keys is not locked and may be " +
			"swapped to disk: RLIMIT_MEMLOCK is too low\n")
	}
	// OpenBao asks for a lock when its own memory is locked, and ServeMultiplex
	// then takes it, failing if it can't. Otherwise lock anyway where that is
	// safe. The [WARN] prefix makes go-plugin log the line at warn level.
	if api.ReadBaoVariable(pluginutil.PluginMlockEnabled) != "true" {
		if err := harden.LockMemory(); err != nil {
			os.Stderr.WriteString("[WARN] vsign-signer: not locking memory (" + err.Error() +
				"): key material may be swapped to disk. Set RLIMIT_MEMLOCK to unlimited for " +
				"OpenBao (LimitMEMLOCK=infinity in its systemd unit) to fix this\n")
		}
	}
	if err := plugin.ServeMultiplex(&plugin.ServeOpts{BackendFactoryFunc: factory}); err != nil {
		os.Stderr.WriteString("vsign-signer: " + err.Error() + "\n")
		os.Exit(1)
	}
}

func factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	env, err := conf.System.PluginEnv(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the server version: %w", err)
	}
	if err := signer.CheckServerVersion(env.VaultVersion); err != nil {
		return nil, err
	}
	core := signer.New()
	b := &framework.Backend{
		Help:           signer.Help,
		BackendType:    logical.TypeLogical,
		RunningVersion: version,
		Clean:          core.Close,
		Invalidate:     core.Invalidate,
		PathsSpecial:   &logical.Paths{Root: signer.RootPaths, SealWrapStorage: signer.SealWrapPrefixes},
	}
	for _, route := range core.Routes() {
		b.Paths = append(b.Paths, path(route))
	}
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func path(route signer.Route) *framework.Path {
	p := &framework.Path{
		Pattern:      route.Pattern,
		HelpSynopsis: route.Summary,
		Fields:       map[string]*framework.FieldSchema{},
		Operations:   map[logical.Operation]framework.OperationHandler{},
	}
	for name, f := range route.Fields {
		p.Fields[name] = &framework.FieldSchema{Type: fieldTypes[f.Type], Description: f.Description}
	}
	for op, h := range route.Handlers {
		p.Operations[operations[op]] = &framework.PathOperation{Callback: callback(op, h)}
	}
	return p
}

var fieldTypes = map[signer.FieldType]framework.FieldType{
	signer.String: framework.TypeString,
	signer.Int64:  framework.TypeInt64,
	signer.Bool:   framework.TypeBool,
}

var operations = map[signer.Op]logical.Operation{
	signer.OpRead:   logical.ReadOperation,
	signer.OpWrite:  logical.UpdateOperation,
	signer.OpDelete: logical.DeleteOperation,
	signer.OpList:   logical.ListOperation,
}

func callback(op signer.Op, h signer.Handler) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
		data, err := h(ctx, storage{req.Storage}, params{d, req})
		var refusal *signer.RequestError
		switch {
		case errors.As(err, &refusal):
			return logical.ErrorResponse(refusal.Msg), nil
		case err != nil:
			return nil, err
		case op == signer.OpList:
			return logical.ListResponse(data["keys"].([]string)), nil
		case data == nil:
			return nil, nil
		}
		return &logical.Response{Data: data}, nil
	}
}

type params struct {
	d   *framework.FieldData
	req *logical.Request
}

func (p params) Caller() signer.Caller {
	c := signer.Caller{
		EntityID:      p.req.EntityID,
		DisplayName:   p.req.DisplayName,
		TokenAccessor: p.req.ClientTokenAccessor,
	}
	if p.req.Connection != nil {
		c.RemoteAddr = p.req.Connection.RemoteAddr
	}
	return c
}

func (p params) String(name string) string { v, _ := p.d.Get(name).(string); return v }
func (p params) Int64(name string) int64   { v, _ := p.d.Get(name).(int64); return v }
func (p params) Bool(name string) bool     { v, _ := p.d.Get(name).(bool); return v }
func (p params) Has(name string) bool      { _, ok := p.d.GetOk(name); return ok }

type storage struct{ s logical.Storage }

func (s storage) Get(ctx context.Context, key string) ([]byte, error) {
	entry, err := s.s.Get(ctx, key)
	if err != nil || entry == nil {
		return nil, err
	}
	return entry.Value, nil
}

func (s storage) Put(ctx context.Context, key string, value []byte) error {
	return s.s.Put(ctx, &logical.StorageEntry{Key: key, Value: value})
}

func (s storage) Delete(ctx context.Context, key string) error { return s.s.Delete(ctx, key) }

func (s storage) List(ctx context.Context, prefix string) ([]string, error) {
	return s.s.List(ctx, prefix)
}

// Update runs fn in a storage transaction when the storage backend has them
// (Raft does). The commit fails if another writer changed what fn read.
func (s storage) Update(ctx context.Context, fn func(signer.Store) error) error {
	return logical.WithTransaction(ctx, s.s, func(tx logical.Storage) error {
		return fn(storage{tx})
	})
}
