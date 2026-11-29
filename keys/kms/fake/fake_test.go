package fake_test

import (
	"bytes"
	"testing"

	"github.com/andywang2011/go-crypto/keys/kms/fake"
)

func TestFakeKMS(t *testing.T) {
	c := fake.New()
	kek := bytes.Repeat([]byte{9}, 32)
	if err := c.PutKEK("k1", kek); err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{1}, 32)
	edek, err := c.Wrap(t.Context(), dek, "k1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Unwrap(t.Context(), edek, "k1")
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("%v %v", got, err)
	}
}
