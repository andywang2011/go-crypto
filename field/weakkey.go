package field

import (
	"fmt"
	"math"
	"strings"
)

// lowEntropyBits is the Shannon-entropy ceiling for a weak key.
// 32 uniform random bytes sit near 5 bits; a repeated 8-byte block is 3.
const lowEntropyBits = 3.5

func rejectInsecureKey(cfg Config, name string, key []byte) error {
	if !shouldRejectWeak(cfg) {
		return nil
	}
	if isWeakKey(key) {
		return fmt.Errorf("field: %s looks like a placeholder/weak key (fail-closed)", name)
	}
	return nil
}

func shouldRejectWeak(cfg Config) bool {
	switch strings.ToLower(strings.TrimSpace(cfg.Env)) {
	case "dev", "test", "local":
		return !cfg.AllowInsecureDevKeys
	default:
		return true
	}
}

func isWeakKey(key []byte) bool {
	if len(key) == 0 || allBytesEqual(key) || isArithmetic(key) || isRepeatingBlock(key) || allPrintableASCII(key) {
		return true
	}
	return shannonEntropy(key) < lowEntropyBits
}

func allBytesEqual(key []byte) bool {
	for i := 1; i < len(key); i++ {
		if key[i] != key[0] {
			return false
		}
	}
	return true
}

func isArithmetic(key []byte) bool {
	if len(key) < 2 {
		return true
	}
	delta := int(key[1]) - int(key[0])
	for i := 2; i < len(key); i++ {
		if int(key[i])-int(key[i-1]) != delta {
			return false
		}
	}
	return true
}

func isRepeatingBlock(key []byte) bool {
	n := len(key)
	for period := 1; period <= n/2; period++ {
		if n%period != 0 {
			continue
		}
		repeated := true
		for i := period; i < n; i++ {
			if key[i] != key[i%period] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	return false
}

func allPrintableASCII(key []byte) bool {
	if len(key) == 0 {
		return true
	}
	for _, b := range key {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func shannonEntropy(key []byte) float64 {
	if len(key) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range key {
		freq[b]++
	}
	n := float64(len(key))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
