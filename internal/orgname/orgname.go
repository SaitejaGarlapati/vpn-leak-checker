// Package orgname compares network-operator names reported by different
// IP-intelligence services, which rarely spell them the same way
// ("Example Hosting Ltd" vs "EXAMPLE HOSTING LIMITED").
package orgname

import (
	"strings"
	"unicode"
)

// noise lists legal-form and filler words that carry no identity.
var noise = map[string]bool{
	"the": true, "inc": true, "incorporated": true, "llc": true, "llp": true,
	"ltd": true, "limited": true, "corp": true, "corporation": true,
	"co": true, "company": true, "plc": true, "gmbh": true, "ag": true,
	"bv": true, "nv": true, "sa": true, "sas": true, "sarl": true, "srl": true,
	"spa": true, "oy": true, "ab": true, "as": true, "pty": true, "kk": true,
}

// tokens returns the identifying words of an organization name, in order.
// Single-character fragments (from "B.V." or "AT&T") are dropped.
func tokens(s string) []string {
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	out := words[:0]
	for _, w := range words {
		if len([]rune(w)) > 1 && !noise[w] {
			out = append(out, w)
		}
	}
	return out
}

// Key returns a normalized form of name, suitable for grouping.
func Key(name string) string { return strings.Join(tokens(name), " ") }

// Same reports whether a and b plausibly name the same operator: after
// normalization, one name's words must be a prefix of the other's. So
// "Globex" matches "Globex Cable Communications, LLC", but "Online SAS"
// does not match "Hetzner Online GmbH". Empty names never match.
func Same(a, b string) bool {
	ta, tb := tokens(a), tokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return false
	}
	if len(ta) > len(tb) {
		ta, tb = tb, ta
	}
	for i := range ta {
		if ta[i] != tb[i] {
			return false
		}
	}
	return true
}
