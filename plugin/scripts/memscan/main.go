// Command memscan looks for readable copies of known private keys in the
// memory of running processes. memory-test.sh uses it, with throwaway keys.
//
//	echo "ed25519 <base64 seed>" | memscan [-v] bao vsign-signer-openbao
//
// It prints "<process> <copies in OpenSSL's secure heap> <copies elsewhere>"
// for each process and needs to be root.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var verbose = flag.Bool("v", false, "show where each copy is")

type pattern struct {
	name  string
	bytes []byte
}

func main() {
	log.SetFlags(0)
	flag.Parse()
	patterns := readKeys(os.Stdin)
	if len(patterns) == 0 {
		log.Fatal("no keys on stdin")
	}
	for _, name := range flag.Args() {
		pids := find(name)
		if len(pids) == 0 {
			log.Fatalf("no process %q", name)
		}
		var secure, elsewhere int
		for _, pid := range pids {
			s, e := scan(pid, patterns)
			secure, elsewhere = secure+s, elsewhere+e
		}
		fmt.Println(name, secure, elsewhere)
	}
}

// readKeys returns every form in which a key may show up.
func readKeys(r io.Reader) []pattern {
	var out []pattern
	for lines := bufio.NewScanner(r); lines.Scan(); {
		var kind, encoded string
		if _, err := fmt.Sscan(lines.Text(), &kind, &encoded); err != nil {
			log.Fatal(err)
		}
		seed, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(seed) != 32 {
			log.Fatal("a key is not a 32-byte base64 seed")
		}
		add := func(form string, b []byte) { out = append(out, pattern{kind + " " + form, b}) }
		add("seed", seed)
		add("hex", []byte(hex.EncodeToString(seed)))
		for shift := range 3 {
			// Base64 of the seed inside other data; the ends depend on the neighbours
			text := base64.StdEncoding.EncodeToString(append(make([]byte, shift), seed...))
			add("base64", []byte(text[4:40]))
		}
		switch kind {
		case "ed25519":
			h := sha512.Sum512(seed)
			add("nonce prefix", h[32:])
			add("scalar", bytes.Clone(h[1:31]))
		case "mldsa65":
			_, sk := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
			packed, _ := sk.MarshalBinary()
			add("K", packed[32:64])
			add("s1", packed[128:160])
		default:
			log.Fatalf("unknown key type %q", kind)
		}
	}
	return out
}

func find(name string) []string {
	exes, _ := filepath.Glob("/proc/[0-9]*/exe")
	var pids []string
	for _, exe := range exes {
		target, err := os.Readlink(exe)
		if err == nil && filepath.Base(strings.TrimSuffix(target, " (deleted)")) == name {
			pids = append(pids, strings.Split(exe, "/")[2])
		}
	}
	return pids
}

type region struct {
	start, end uint64
	name       string
	secure     bool
}

// regions lists readable memory. OpenSSL's secure heap is the only memory of
// these programs that is left out of core dumps (the flag "dd").
func regions(pid string) []region {
	smaps, err := os.ReadFile("/proc/" + pid + "/smaps")
	if err != nil {
		log.Fatal(err)
	}
	var out []region
	readable := false
	for line := range strings.Lines(string(smaps)) {
		fields := strings.Fields(line)
		if flags, ok := strings.CutPrefix(line, "VmFlags:"); ok {
			if readable && slices.Contains(strings.Fields(flags), "dd") {
				out[len(out)-1].secure = true
			}
			continue
		}
		var r region
		if n, _ := fmt.Sscanf(line, "%x-%x ", &r.start, &r.end); n != 2 || strings.HasSuffix(fields[0], ":") {
			continue
		}
		if len(fields) > 5 {
			r.name = fields[5]
		}
		if readable = strings.HasPrefix(fields[1], "r") && r.name != "[vvar]" && r.name != "[vvar_vclock]" && r.name != "[vsyscall]"; readable {
			out = append(out, r)
		}
	}
	return out
}

func scan(pid string, patterns []pattern) (secure, elsewhere int) {
	mem, err := os.Open("/proc/" + pid + "/mem")
	if err != nil {
		log.Fatal(err)
	}
	defer mem.Close()
	const overlap = 128
	buf := make([]byte, 4<<20+overlap)
	for _, r := range regions(pid) {
		for at := r.start; at < r.end; at += uint64(len(buf) - overlap) {
			n, err := mem.ReadAt(buf[:min(uint64(len(buf)), r.end-at)], int64(at))
			if n == 0 && err != nil {
				if *verbose {
					log.Printf("%s: %x-%x %s: %v", pid, r.start, r.end, r.name, err)
				}
				break
			}
			for _, p := range patterns {
				for from := 0; ; {
					i := bytes.Index(buf[from:n], p.bytes)
					// What starts in the overlap is found in the next piece
					if i < 0 || from+i >= len(buf)-overlap {
						break
					}
					i += from
					from = i + 1
					if r.secure {
						secure++
						continue
					}
					elsewhere++
					if *verbose {
						log.Printf("%s: %s at %x in %x-%x %s: %q", pid, p.name, at+uint64(i), r.start, r.end, r.name,
							buf[max(0, i-48):min(n, i+len(p.bytes)+16)])
					}
				}
			}
		}
	}
	return secure, elsewhere
}
