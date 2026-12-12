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

func TestResolveFileRestrictions(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := write("ok.txt", []byte("v\n"))
	big := write("big.txt", make([]byte, secret.MaxFileBytes+1))

	for name, ref := range map[string]string{
		"relative":  "ref:file:ok.txt",
		"dotdot":    "ref:file:" + dir + "/../" + filepath.Base(dir) + "/ok.txt",
		"directory": "ref:file:" + dir,
		"too large": "ref:file:" + big,
		"missing":   "ref:file:" + filepath.Join(dir, "nope"),
	} {
		if got, err := secret.Resolve(t.Context(), ref, nil); err == nil {
			t.Errorf("%s: accepted, got %q", name, got)
		}
	}
	if got, err := secret.Resolve(t.Context(), "ref:file:"+ok, nil); err != nil || got != "v" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestResolveWithFileRoot(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "in.txt"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretOut := filepath.Join(outside, "out.txt")
	if err := os.WriteFile(secretOut, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretOut, filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	opts := secret.Options{FileRoot: root}

	if got, err := secret.ResolveWith(t.Context(), "ref:file:in.txt", nil, opts); err != nil || got != "inside" {
		t.Fatalf("%q %v", got, err)
	}
	for name, ref := range map[string]string{
		"dotdot":  "ref:file:../" + filepath.Base(outside) + "/out.txt",
		"symlink": "ref:file:link.txt",
		"abs":     "ref:file:" + secretOut,
	} {
		if got, err := secret.ResolveWith(t.Context(), ref, nil, opts); err == nil {
			t.Errorf("%s escaped the root, got %q", name, got)
		}
	}
}
