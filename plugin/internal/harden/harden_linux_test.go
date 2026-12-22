package harden

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProcess(t *testing.T) {
	if err := Process(); err != nil {
		t.Fatal(err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || dumpable != 0 {
		t.Fatalf("dumpable=%d err=%v", dumpable, err)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil || lim.Cur != 0 || lim.Max != 0 {
		t.Fatalf("core limit %+v err=%v", lim, err)
	}
}

func TestLockObstacle(t *testing.T) {
	if err := lockObstacle(unix.RLIM_INFINITY, false); err != nil {
		t.Fatal(err)
	}
	if err := lockObstacle(8<<20, true); err != nil {
		t.Fatal(err)
	}
	if err := lockObstacle(8<<20, false); err == nil {
		t.Fatal("a finite limit without CAP_IPC_LOCK must not lock")
	}
}

func TestLockMemoryLocksOrSaysWhy(t *testing.T) {
	err := LockMemory()
	var lim unix.Rlimit
	if gerr := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); gerr != nil {
		t.Fatal(gerr)
	}
	if lockObstacle(lim.Cur, hasIPCLock()) != nil {
		if err == nil {
			t.Fatal("locked with a limit that later allocations could hit")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	status, rerr := os.ReadFile("/proc/self/status")
	if rerr != nil {
		t.Fatal(rerr)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmLck:") {
			if strings.Fields(line)[1] == "0" {
				t.Fatalf("nothing locked: %s", line)
			}
			return
		}
	}
	t.Fatal("no VmLck line")
}
