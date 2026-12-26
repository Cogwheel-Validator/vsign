package signer

import (
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

// scrubDelay is long enough for the request that loaded a key to be over.
const scrubDelay = 3 * time.Second

var scrubbing sync.Mutex

// scrubNowAndLater runs scrub, and again once gRPC no longer uses the buffers
// that the key came in.
func scrubNowAndLater() {
	scrub()
	time.AfterFunc(scrubDelay, scrub)
}

// scrub overwrites the memory that Go has freed. A key that was read from
// storage also passed through buffers of gRPC, which can't be wiped from here,
// and the garbage collector does not erase what it frees. Without this a copy
// sometimes stays for hundreds of heights (see scripts/memory-test.sh).
//
// Go sorts allocations by size and fills the gaps of memory in use before
// taking new memory, so for each size it is enough to allocate as much as is
// free. This takes about 25 ms.
func scrub() {
	scrubbing.Lock()
	defer scrubbing.Unlock()
	runtime.GC()
	runtime.GC() // pooled buffers survive the first

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	free := int(m.HeapInuse - m.HeapAlloc)
	fill := func(size int) {
		blocks := make([][]byte, free/size+1)
		for i := range blocks {
			blocks[i] = make([]byte, size)
		}
		runtime.KeepAlive(blocks)
	}
	largest := 0
	for _, class := range m.BySize {
		// Smaller blocks can't hold a key
		if class.Size >= 32 {
			largest = int(class.Size)
			fill(largest)
		}
	}
	for size := (largest/1024 + 1) * 1024; size <= 32<<10; size += 1024 {
		fill(size)
	}
	// Anything larger has pages of its own, which this returns to the kernel
	debug.FreeOSMemory()
}
