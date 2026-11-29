package suite_test

import (
	"testing"

	"github.com/andywang2011/go-crypto/aead"
	"github.com/andywang2011/go-crypto/suite"
)

func TestGlobal(t *testing.T) {
	s, err := suite.Get(suite.Global)
	if err != nil {
		t.Fatal(err)
	}
	if s.FieldAEAD() != aead.IDAES256GCM {
		t.Fatal(s.FieldAEAD())
	}
	if _, err := suite.Get(suite.GM); err == nil {
		t.Fatal("gm should be unimplemented")
	}
}
