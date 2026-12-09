package signer

import "testing"

func TestCheckServerVersion(t *testing.T) {
	for version, ok := range map[string]bool{
		"2.7.0":              true,
		"v2.7.3":             true,
		"2.8.0-beta20261201": true,
		"3.0.0":              true,
		"2.6.9":              false,
		"1.19.0":             false,
		"":                   false,
		"dev":                false,
	} {
		if err := CheckServerVersion(version); (err == nil) != ok {
			t.Errorf("%q: got %v", version, err)
		}
	}
}
