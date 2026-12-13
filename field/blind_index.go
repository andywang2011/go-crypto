package field

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// BlindIndexer computes versioned blind indexes while remaining able to query
// legacy unversioned Cipher.BlindIndex values.
//
// Open question: Cipher.BlindIndex keeps the legacy hex output; use BlindIndexer when
// migrating columns to versioned bN: prefixes.
type BlindIndexer struct {
	// Keys maps version number (1, 2, …) to HMAC key material (32 bytes).
	Keys map[int][]byte
	// Active is the version used by Index().
	Active int
}

// blindKeySize is the required HMAC key length. A shorter key, and above all an
// empty one, makes the index guessable offline for low-entropy values such as
// phone numbers.
const blindKeySize = 32

// Index returns "b<active>:" + hex(HMAC-SHA256(key, normalized)).
func (b BlindIndexer) Index(normalized string) (string, error) {
	key, ok := b.Keys[b.Active]
	if !ok {
		return "", fmt.Errorf("field: blind index active version %d missing", b.Active)
	}
	if len(key) != blindKeySize {
		return "", fmt.Errorf("field: blind index key %d must be %d bytes", b.Active, blindKeySize)
	}
	return formatBlind(b.Active, hmacHex(key, normalized)), nil
}

// Candidates returns all versioned indexes plus the legacy unversioned hex for
// each key (using Active key for legacy to match Cipher.BlindIndex when keys align).
// Keys that are not 32 bytes are skipped.
func (b BlindIndexer) Candidates(normalized string) []string {
	out := make([]string, 0, len(b.Keys)*2)
	for ver, key := range b.Keys {
		if len(key) != blindKeySize {
			continue // never index with a short or empty key
		}
		hx := hmacHex(key, normalized)
		out = append(out, formatBlind(ver, hx))
		out = append(out, hx) // legacy unversioned form for that key
	}
	return out
}

func formatBlind(ver int, hx string) string {
	return "b" + strconv.Itoa(ver) + ":" + hx
}

func hmacHex(key []byte, normalized string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))
}

// ParseBlindIndex splits a versioned or legacy blind index.
func ParseBlindIndex(value string) (version int, hexDigest string, versioned bool) {
	if strings.HasPrefix(value, "b") {
		idx := strings.Index(value, ":")
		if idx > 1 {
			if ver, err := strconv.Atoi(value[1:idx]); err == nil {
				return ver, value[idx+1:], true
			}
		}
	}
	return 0, value, false
}
