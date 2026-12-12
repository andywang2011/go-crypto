// Package secret resolves configuration secret references (ref:env:, ref:file:, …).
//
// Design constraints: no viper; kms:/vault: require an injected Resolver.
package secret

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// Resolver resolves opaque backends such as kms: and vault:.
type Resolver interface {
	Resolve(ctx context.Context, scheme, reference string) (string, error)
}

// Resolve expands values of the form "ref:<scheme>:<reference>".
// Plain values (no ref: prefix) are returned unchanged.
// Built-in schemes: env, file. Others require Resolver.
func Resolve(ctx context.Context, value string, backends Resolver) (string, error) {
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
		b, err := os.ReadFile(reference) //nolint:gosec // G304: the path comes from a trusted ref: value chosen by the operator
		if err != nil {
			return "", fmt.Errorf("secret: read file: %w", err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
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
