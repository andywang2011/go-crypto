package suite_test

import (
	"errors"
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
	if _, err := suite.Get(""); err != nil {
		t.Fatal(err)
	}
}

func TestGMNotAvailableWithoutImport(t *testing.T) {
	_, err := suite.Get(suite.GM)
	if err == nil {
		t.Fatal("gm should require blank import of go-crypto/gm")
	}
	if !errors.Is(err, suite.ErrNotAvailable) {
		t.Fatalf("want ErrNotAvailable, got %v", err)
	}
}

func TestUnknownSuite(t *testing.T) {
	if _, err := suite.Get("nope"); err == nil {
		t.Fatal("expected error")
	}
}
