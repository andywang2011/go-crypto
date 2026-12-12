// Package secret resolves configuration secret references (ref:env:, ref:file:, …).
//
// Design constraints: no viper; kms:/vault: require an injected Resolver.
package secret

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MaxFileBytes is the largest file a ref:file: reference may read. Secrets are
// short; the cap stops a mistaken or hostile path (a log, a device) from being
// slurped into memory.
const MaxFileBytes = 64 << 10

// Options tunes Resolve.
type Options struct {
	// FileRoot confines ref:file: references to this directory. The reference is
	// then a path relative to FileRoot, and neither ".." nor symlinks can leave
	// it. Empty means any absolute path is allowed.
	FileRoot string
}

// Resolver resolves opaque backends such as kms: and vault:.
type Resolver interface {
	Resolve(ctx context.Context, scheme, reference string) (string, error)
}

// Resolve expands values of the form "ref:<scheme>:<reference>".
// Plain values (no ref: prefix) are returned unchanged.
// Built-in schemes: env, file. Others require Resolver.
//
// A ref:file: path must be absolute, free of ".." elements and name a regular
// file of at most MaxFileBytes. Use ResolveWith and Options.FileRoot to confine
// file references to one directory (for example /run/secrets).
func Resolve(ctx context.Context, value string, backends Resolver) (string, error) {
	return ResolveWith(ctx, value, backends, Options{})
}

// ResolveWith is Resolve with Options.
func ResolveWith(ctx context.Context, value string, backends Resolver, opts Options) (string, error) {
	if !strings.HasPrefix(value, "ref:") {
		return value, nil
	}
	rest := strings.TrimPrefix(value, "ref:")
	idx := strings.Index(rest, ":")
	if idx <= 0 {
		return "", fmt.Errorf("secret: invalid ref %q", value)
	}
	scheme, reference := rest[:idx], rest[idx+1:]
	switch scheme {
	case "env":
		v, ok := os.LookupEnv(reference)
		if !ok {
			return "", fmt.Errorf("secret: env %q not set", reference)
		}
		return v, nil
	case "file":
		return readSecretFile(reference, opts.FileRoot)
	case "kms", "vault":
		if backends == nil {
			return "", fmt.Errorf("secret: scheme %q requires a Resolver", scheme)
		}
		return backends.Resolve(ctx, scheme, reference)
	default:
		if backends == nil {
			return "", fmt.Errorf("secret: unknown scheme %q", scheme)
		}
		return backends.Resolve(ctx, scheme, reference)
	}
}

// readSecretFile reads one regular file. With a root the path is relative to it
// and os.Root rejects any escape, symlinks included.
func readSecretFile(reference, root string) (string, error) {
	var (
		f   *os.File
		err error
	)
	if root != "" {
		var r *os.Root
		if r, err = os.OpenRoot(root); err != nil {
			return "", fmt.Errorf("secret: open file root: %w", err)
		}
		defer func() { _ = r.Close() }()
		f, err = r.Open(reference)
	} else {
		if !filepath.IsAbs(reference) {
			return "", fmt.Errorf("secret: file path must be absolute")
		}
		for _, part := range strings.FieldsFunc(reference, func(c rune) bool { return c == '/' || c == filepath.Separator }) {
			if part == ".." {
				return "", fmt.Errorf("secret: file path must not contain \"..\"")
			}
		}
		f, err = os.Open(filepath.Clean(reference)) //nolint:gosec // G304: absolute, ".."-free path from an operator-chosen ref: value
	}
	if err != nil {
		return "", fmt.Errorf("secret: read file: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("secret: read file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("secret: file is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("secret: read file: %w", err)
	}
	if len(b) > MaxFileBytes {
		return "", fmt.Errorf("secret: file exceeds %d bytes", MaxFileBytes)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
