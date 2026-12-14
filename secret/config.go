// Package secret resolves ref:env:, ref:file: and backend references into secret values.
package secret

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
