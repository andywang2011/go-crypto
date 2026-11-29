package secret_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andywang2011/go-crypto/secret"
)

func TestResolvePlainAndEnvFile(t *testing.T) {
	got, err := secret.Resolve(t.Context(), "literal", nil)
	if err != nil || got != "literal" {
		t.Fatalf("%q %v", got, err)
	}
	t.Setenv("GO_CRYPTO_SECRET_TEST", "from-env")
	got, err = secret.Resolve(t.Context(), "ref:env:GO_CRYPTO_SECRET_TEST", nil)
	if err != nil || got != "from-env" {
		t.Fatalf("%q %v", got, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "s.txt")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = secret.Resolve(t.Context(), "ref:file:"+path, nil)
	if err != nil || got != "from-file" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := secret.Resolve(t.Context(), "ref:kms:x", nil); err == nil {
		t.Fatal("expected error without resolver")
	}
}
