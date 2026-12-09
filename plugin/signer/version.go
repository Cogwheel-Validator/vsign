package signer

import (
	"fmt"
	"strconv"
	"strings"
)

// MinServerVersion is the oldest OpenBao release the plugin runs on. Older
// releases lack the storage transactions and plugin SDK this build relies on.
var MinServerVersion = [2]int{2, 7}

// CheckServerVersion refuses to run on a server older than MinServerVersion.
// version is what the server reports, e.g. "2.7.3" or "v2.8.0-beta20261201".
func CheckServerVersion(version string) error {
	parts := strings.FieldsFunc(strings.TrimPrefix(version, "v"), func(r rune) bool {
		return r == '.' || r == '-' || r == '+'
	})
	if len(parts) < 2 {
		return fmt.Errorf("can't parse the server version %q", version)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return fmt.Errorf("can't parse the server version %q", version)
	}
	if major < MinServerVersion[0] || (major == MinServerVersion[0] && minor < MinServerVersion[1]) {
		return fmt.Errorf("the server runs version %s, the signer plugin needs OpenBao %d.%d or later",
			version, MinServerVersion[0], MinServerVersion[1])
	}
	return nil
}
