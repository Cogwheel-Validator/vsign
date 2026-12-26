package harden

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary stands in for the plugin when this is set.
const childEnv = "HARDEN_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		ExitWithParent()
		os.Stdout.WriteString("ready\n")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestExitWithParent(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The shell is the parent that gets killed; it prints its child's PID
	parent := exec.Command("sh", "-c", `"$0" & echo $!; wait`, exe)
	parent.Env = append(os.Environ(), childEnv+"=1")
	out, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	child := 0
	for lines, ready := bufio.NewScanner(out), false; (child == 0 || !ready) && lines.Scan(); {
		if pid, err := strconv.Atoi(strings.TrimSpace(lines.Text())); err == nil {
			child = pid
		} else {
			ready = true
		}
	}
	if child == 0 {
		t.Fatal("no child")
	}
	alive := func() bool { return syscall.Kill(child, 0) == nil }
	time.Sleep(1500 * time.Millisecond)
	if !alive() {
		t.Fatal("exited while its parent was running")
	}
	_ = parent.Process.Kill()
	_ = parent.Wait()
	for range 50 {
		if !alive() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = syscall.Kill(child, syscall.SIGKILL)
	t.Fatal("still running after its parent was killed")
}
