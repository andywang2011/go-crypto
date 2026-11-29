package field

import (
	"strings"
	"testing"
)

func TestBlindIndexer(t *testing.T) {
	b := BlindIndexer{
		Keys: map[int][]byte{
			1: testKey(9),
			2: testKey(10),
		},
		Active: 2,
	}
	idx, err := b.Index("user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(idx, "b2:") {
		t.Fatalf("idx = %q", idx)
	}
	cands := b.Candidates("user@example.com")
	if len(cands) < 4 {
		t.Fatalf("candidates = %v", cands)
	}
	ver, hx, ok := ParseBlindIndex(idx)
	if !ok || ver != 2 || hx == "" {
		t.Fatalf("parse %v %q %v", ver, hx, ok)
	}
}
