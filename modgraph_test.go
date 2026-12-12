package gocrypto_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// crypto is the leaf of the go-* graph: it must not depend on any other
// published go-* module. Other go-* modules depend on go-crypto, never the
// reverse; a back edge turns the module graph into a cycle.
const (
	otherGoModules = "github.com/andywang2011/go-"
	selfModule     = "github.com/andywang2011/go-crypto"
)

func isOtherGoModule(path string) bool {
	return strings.HasPrefix(path, otherGoModules) && !strings.HasPrefix(path, selfModule)
}

func TestGoModHasNoOtherGoModules(t *testing.T) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") || strings.HasPrefix(line, "//") {
			continue
		}
		if isOtherGoModule(strings.TrimPrefix(line, "require ")) {
			t.Errorf("go.mod:%d requires another go-* module: %q", i+1, line)
		}
	}
}

func TestSourcesDoNotImportOtherGoModules(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if isOtherGoModule(p) {
				t.Errorf("%s imports another go-* module: %s", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIsOtherGoModule(t *testing.T) {
	cases := map[string]bool{
		"github.com/andywang2011/go-libs/cryptox/pgp": true,
		"github.com/andywang2011/go-libs v0.2.1":      true,
		"github.com/andywang2011/go-crypto/pgp":       false,
		"github.com/andywang2011/go-crypto/gm":        false,
		"github.com/ProtonMail/go-crypto v1.5.2":      false,
		"golang.org/x/crypto v0.58.0":                 false,
	}
	for in, want := range cases {
		if got := isOtherGoModule(in); got != want {
			t.Errorf("isOtherGoModule(%q) = %v, want %v", in, got, want)
		}
	}
}
