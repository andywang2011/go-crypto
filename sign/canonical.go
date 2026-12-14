// Package sign provides HMAC, RSA, ECDSA and Ed25519 signers and verifiers with a shared minimum-strength policy.
package sign

import (
	"sort"
	"strings"
)

// CanonicalString builds a stable key=value&... string from a map (sorted keys).
// Empty values are omitted. '%', '&' and '=' inside keys and values are
// percent-encoded, so distinct field sets never share a canonical form.
func CanonicalString(fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for k, v := range fields {
		if v == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, canonicalEscaper.Replace(k)+"="+canonicalEscaper.Replace(fields[k]))
	}
	return strings.Join(parts, "&")
}

var canonicalEscaper = strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D")
