// Package kms defines the cloud KMS adapter port. Concrete vendors live in
// subpackages; fake is for tests. Cloud SDKs are intentionally not required
// by the core module (open question: which vendor to add first).
package kms

import "context"

// Client wraps and unwraps DEKs via an external KMS.
type Client interface {
	Wrap(ctx context.Context, dek []byte, keyID string) (edek []byte, err error)
	Unwrap(ctx context.Context, edek []byte, keyID string) (dek []byte, err error)
}
