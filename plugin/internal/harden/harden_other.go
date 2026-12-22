//go:build !linux

// Package harden limits how the plugin process's memory can be read from
// outside it.
package harden

// Process does nothing on this platform.
func Process() error { return nil }

// LockMemory does nothing on this platform.
func LockMemory() error { return nil }
