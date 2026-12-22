// Package harden limits how the plugin process's memory can be read from
// outside it.
package harden

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Process disables core dumps and marks the process non-dumpable, which also
// stops other processes of the same user from attaching to it or reading
// /proc/<pid>/mem. Root is not stopped by this.
func Process() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("disabling core dumps: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("marking the process non-dumpable: %w", err)
	}
	return nil
}

// LockMemory keeps all of the process's memory, current and future, out of
// swap. It returns why it did not lock, for a warning.
//
// It locks only when that cannot starve the process later: with MCL_FUTURE
// every new mapping is locked too, and one that would take the locked total
// past RLIMIT_MEMLOCK fails, so the Go runtime would run out of memory in the
// middle of signing. Only an unlimited limit, or CAP_IPC_LOCK, which ignores
// it, rules that out. The limit is inherited from OpenBao.
func LockMemory() error {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		return fmt.Errorf("reading RLIMIT_MEMLOCK: %w", err)
	}
	if err := lockObstacle(lim.Cur, hasIPCLock()); err != nil {
		return err
	}
	return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE)
}

// lockObstacle says why locking with this limit could make a later
// allocation fail, if it could.
func lockObstacle(limit uint64, ipcLock bool) error {
	if ipcLock || limit == unix.RLIM_INFINITY {
		return nil
	}
	return fmt.Errorf("RLIMIT_MEMLOCK is %d bytes, and locking with a finite limit can make later allocations fail", limit)
}

func hasIPCLock() bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false
	}
	return data[unix.CAP_IPC_LOCK/32].Effective&(1<<(unix.CAP_IPC_LOCK%32)) != 0
}
