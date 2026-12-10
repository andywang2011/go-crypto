package field

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// ADV-005: one leaked key must not give away both purposes.
func TestNewRejectsBlindIndexKeyReuse(t *testing.T) {
	a, b := sha256.Sum256([]byte("separation a")), sha256.Sum256([]byte("separation b"))
	kek, err := NewLocalKEKProvider(a[:])
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"active field key":  {Keys: map[string][]byte{"v1": a[:]}, ActiveKey: "v1", BlindIndexKey: a[:]},
		"retired field key": {Keys: map[string][]byte{"v1": a[:], "v2": b[:]}, ActiveKey: "v2", BlindIndexKey: a[:]},
		"local KEK":         {KeyProvider: kek, BlindIndexKey: a[:]},
		"dev opt-in":        {Keys: map[string][]byte{"v1": a[:]}, ActiveKey: "v1", BlindIndexKey: a[:], Env: "dev", AllowInsecureDevKeys: true},
	} {
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "BlindIndexKey must differ") {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}
