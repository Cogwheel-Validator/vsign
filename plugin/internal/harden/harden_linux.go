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
