package field

import (
	"crypto/rand"
	"testing"

	"github.com/andywang2011/go-crypto/keys"
)

func randKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBlindIndexer_RejectsShortOrEmptyKeys(t *testing.T) {
	good := randKey(t)
	for name, k := range map[string][]byte{"empty": nil, "short": []byte("short")} {
		b := BlindIndexer{Keys: map[int][]byte{1: k}, Active: 1}
		if _, err := b.Index("13800138000"); err == nil {
			t.Fatalf("%s key must be rejected", name)
		}
	}
	b := BlindIndexer{Keys: map[int][]byte{1: nil, 2: good}, Active: 2}
	if got := b.Candidates("x"); len(got) != 2 {
		t.Fatalf("candidates must skip the empty key, got %d", len(got))
	}
	if _, err := b.Index("x"); err != nil {
		t.Fatal(err)
	}
}

// field.LocalKEKProvider and keys.LocalKEKProvider are one type, so the
// "blind index key must differ from the KEK" check covers both.
func TestNew_BlindIndexKeyEqualToKeysPackageKEKIsRejected(t *testing.T) {
	kek := randKey(t)
	p, err := keys.NewLocalKEKProvider(kek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{BlindIndexKey: kek, KeyProvider: p}); err == nil {
		t.Fatal("blind index key equal to the KEK must be rejected")
	}
	var _ KeyProvider = p
	var _ *LocalKEKProvider = p
}

func TestLocalKEKProvider_FieldAndKeysInteroperate(t *testing.T) {
	kek := randKey(t)
	fp, _ := NewLocalKEKProvider(kek)
	kp, _ := keys.NewLocalKEKProvider(kek)
	dek := randKey(t)
	edek, err := fp.Wrap(dek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kp.Unwrap(edek)
	if err != nil || string(got) != string(dek) {
		t.Fatalf("unwrap = %x, %v", got, err)
	}
}
