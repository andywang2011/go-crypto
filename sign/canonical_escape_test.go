package sign_test

import (
	"testing"

	"github.com/andywang2011/go-crypto/sign"
)

// SEC-011: a delimiter inside a value must not read as another field.
func TestCanonicalStringIsUnambiguous(t *testing.T) {
	a := sign.CanonicalString(map[string]string{"amount": "1&to=attacker"})
	b := sign.CanonicalString(map[string]string{"amount": "1", "to": "attacker"})
	if a == b {
		t.Fatalf("collision: %q", a)
	}
	if sign.CanonicalString(map[string]string{"k": "%26"}) == sign.CanonicalString(map[string]string{"k": "&"}) {
		t.Fatal("escape collision")
	}
}
