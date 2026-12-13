package field

const (
	aesKeySize = 32
	nonceSize  = 12
	versionSep = ":"
	// envelopeVer is the ciphertext prefix for envelope encryption.
	// It must not collide with legacy key version labels such as "v1"/"v2".
	envelopeVer = "env1"
	// envelopeVer2 is the optional header that embeds algorithm ID (open question: whether to make it the default).
	envelopeVer2 = "env2"
)

// Config holds field-encryption settings.
type Config struct {
	// Keys maps version label to 32-byte AES-256 key material (v1 / legacy decrypt).
	Keys map[string][]byte
	// ActiveKey is the version label used for v1 encryption when KeyProvider is nil.
	ActiveKey string
	// BlindIndexKey is the 32-byte HMAC key for blind indexes. It must differ
	// from every entry in Keys and from a LocalKEKProvider's KEK.
	BlindIndexKey []byte
	// KeyProvider enables envelope (env1) encryption. When set, Encrypt writes env1
	// unless Algorithm is non-empty (then env2).
	KeyProvider KeyProvider
	// Algorithm, when non-empty, selects an aead registry ID and writes env2 ciphertext.
	// Empty keeps wire-compatible env1 / vN formats (default for rolling upgrades).
	Algorithm string
	// Env is an optional environment label. Empty, and any value other than
	// "dev", "test", or "local" (case-insensitive), rejects weak keys.
	Env string
	// AllowInsecureDevKeys permits weak keys only when Env is dev, test, or local.
	// The flag is ignored for every other label, including empty and production.
	AllowInsecureDevKeys bool
}
