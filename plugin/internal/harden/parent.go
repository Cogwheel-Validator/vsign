package harden

import (
	"os"
	"time"
)

// ExitWithParent ends this process soon after the one that started it is gone.
// A plugin whose server was killed would otherwise keep its keys loaded for as
// long as the machine is up.
func ExitWithParent() {
	go func() {
		waitForNewParent(os.Getppid, time.Second)
		os.Stderr.WriteString("vsign-signer: OpenBao is gone, exiting\n")
		os.Exit(1)
	}()
}

// waitForNewParent returns once the process was handed to another parent.
func waitForNewParent(getppid func() int, interval time.Duration) {
	for parent := getppid(); getppid() == parent; {
		time.Sleep(interval)
	}
}
