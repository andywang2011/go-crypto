package keys_test

import (
	"bytes"
	"testing"

	"github.com/andywang2011/go-crypto/keys"
)

func TestKeyringRotate(t *testing.T) {
	v1 := bytes.Repeat([]byte{1}, 32)
	v2 := bytes.Repeat([]byte{2}, 32)
	r, err := keys.NewKeyring(map[string][]byte{"v1": v1}, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add("v2", v2); err != nil {
		t.Fatal(err)
	}
	if err := r.Activate("v2"); err != nil {
		t.Fatal(err)
	}
	if r.Active() != "v2" {
		t.Fatalf("active = %q", r.Active())
	}
	got, err := r.Get("v1")
	if err != nil || !bytes.Equal(got, v1) {
		t.Fatalf("v1 = %v %v", got, err)
	}
}

func TestLocalKEK(t *testing.T) {
	kek := bytes.Repeat([]byte{7}, 32)
	p, err := keys.NewLocalKEKProvider(kek)
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{3}, 32)
	edek, err := p.Wrap(dek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Unwrap(edek)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("mismatch")
	}
}
