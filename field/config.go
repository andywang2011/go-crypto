package field

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/andywang2011/go-crypto/aead"
)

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

type aesCipher struct {
	keys          map[string][]byte
	activeKey     string
	blindIndexKey []byte
	kp            KeyProvider
	algID         string
}

// New validates cfg and returns a Cipher implementation.
func New(cfg Config) (Cipher, error) {
	if len(cfg.BlindIndexKey) != aesKeySize {
		return nil, fmt.Errorf("field: BlindIndexKey must be %d bytes", aesKeySize)
	}
	bik := make([]byte, aesKeySize)
	copy(bik, cfg.BlindIndexKey)

	keys := make(map[string][]byte, len(cfg.Keys))
	for ver, key := range cfg.Keys {
		if len(key) != aesKeySize {
			return nil, fmt.Errorf("field: key %q must be %d bytes", ver, aesKeySize)
		}
		if err := rejectInsecureKey(cfg, "Keys["+ver+"]", key); err != nil {
			return nil, err
		}
		if bytes.Equal(key, bik) {
			return nil, fmt.Errorf("field: BlindIndexKey must differ from Keys[%s]", ver)
		}
		k := make([]byte, aesKeySize)
		copy(k, key)
		keys[ver] = k
	}
	if err := rejectInsecureKey(cfg, "BlindIndexKey", bik); err != nil {
		return nil, err
	}

	if local, ok := cfg.KeyProvider.(*LocalKEKProvider); ok && bytes.Equal(local.kek, bik) {
		return nil, errors.New("field: BlindIndexKey must differ from the local KEK")
	}

	if cfg.KeyProvider == nil {
		if cfg.ActiveKey == "" {
			return nil, errors.New("field: ActiveKey is required when KeyProvider is nil")
		}
		if len(keys) == 0 {
			return nil, errors.New("field: Keys must not be empty when KeyProvider is nil")
		}
		if _, ok := keys[cfg.ActiveKey]; !ok {
			return nil, fmt.Errorf("field: ActiveKey %q not found in Keys", cfg.ActiveKey)
		}
	}

	if cfg.Algorithm != "" {
		if _, err := aead.Get(cfg.Algorithm); err != nil {
			return nil, err
		}
	}

	return &aesCipher{
		keys:          keys,
		activeKey:     cfg.ActiveKey,
		blindIndexKey: bik,
		kp:            cfg.KeyProvider,
		algID:         cfg.Algorithm,
	}, nil
}

func rejectInsecureKey(cfg Config, name string, key []byte) error {
	if !shouldRejectWeak(cfg) {
		return nil
	}
	if isWeakKey(key) {
		return fmt.Errorf("field: %s looks like a placeholder/weak key (fail-closed)", name)
	}
	return nil
}

func shouldRejectWeak(cfg Config) bool {
	switch strings.ToLower(strings.TrimSpace(cfg.Env)) {
	case "dev", "test", "local":
		return !cfg.AllowInsecureDevKeys
	default:
		return true
	}
}

// lowEntropyBits is the Shannon-entropy ceiling for a weak key.
// 32 uniform random bytes sit near 5 bits; a repeated 8-byte block is 3.
const lowEntropyBits = 3.5

func isWeakKey(key []byte) bool {
	if len(key) == 0 || allBytesEqual(key) || isArithmetic(key) || isRepeatingBlock(key) || allPrintableASCII(key) {
		return true
	}
	return shannonEntropy(key) < lowEntropyBits
}

func allBytesEqual(key []byte) bool {
	for i := 1; i < len(key); i++ {
		if key[i] != key[0] {
			return false
		}
	}
	return true
}

func isArithmetic(key []byte) bool {
	if len(key) < 2 {
		return true
	}
	delta := int(key[1]) - int(key[0])
	for i := 2; i < len(key); i++ {
		if int(key[i])-int(key[i-1]) != delta {
			return false
		}
	}
	return true
}

func isRepeatingBlock(key []byte) bool {
	n := len(key)
	for period := 1; period <= n/2; period++ {
		if n%period != 0 {
			continue
		}
		repeated := true
		for i := period; i < n; i++ {
			if key[i] != key[i%period] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	return false
}

func allPrintableASCII(key []byte) bool {
	if len(key) == 0 {
		return true
	}
	for _, b := range key {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func shannonEntropy(key []byte) float64 {
	if len(key) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range key {
		freq[b]++
	}
	n := float64(len(key))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// Encrypt implements Cipher. With KeyProvider set, writes envelope; otherwise v1.
func (c *aesCipher) Encrypt(plain []byte, aad string) (string, error) {
	if aad == "" {
		return "", ErrMissingAAD
	}
	if c.kp != nil {
		if c.algID != "" {
			return c.encryptEnv2(plain, aad)
		}
		return c.encryptV2(plain, aad)
	}
	return c.encryptV1(plain, aad)
}

func (c *aesCipher) encryptV1(plain []byte, aad string) (string, error) {
	key, ok := c.keys[c.activeKey]
	if !ok {
		return "", fmt.Errorf("field: active key %q not found", c.activeKey)
	}
	nonce, ct, err := gcmSeal(key, plain, additionalData("v", c.activeKey, aad))
	if err != nil {
		return "", err
	}
	payload := make([]byte, 0, len(nonce)+len(ct))
	payload = append(payload, nonce...)
	payload = append(payload, ct...)
	return c.activeKey + versionSep + base64.RawStdEncoding.EncodeToString(payload), nil
}

func (c *aesCipher) encryptV2(plain []byte, aad string) (string, error) {
	dek := make([]byte, aesKeySize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", err
	}
	edek, err := c.kp.Wrap(dek)
	if err != nil {
		return "", err
	}
	if len(edek) > 0xffff {
		return "", errors.New("field: edek too large")
	}
	nonce, ct, err := gcmSeal(dek, plain, additionalData(envelopeVer, "", aad))
	if err != nil {
		return "", err
	}
	body := encodeEnvelopePayload(edek, nonce, ct)
	return envelopeVer + versionSep + base64.RawStdEncoding.EncodeToString(body), nil
}

func (c *aesCipher) encryptEnv2(plain []byte, aad string) (string, error) {
	alg, err := aead.Get(c.algID)
	if err != nil {
		return "", err
	}
	dek := make([]byte, alg.KeySize())
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", err
	}
	edek, err := c.kp.Wrap(dek)
	if err != nil {
		return "", err
	}
	aeadInst, err := alg.New(dek)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aeadInst.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aeadInst.Seal(nil, nonce, plain, additionalData(envelopeVer2, c.algID, aad))
	// env2 body: uint16(len(algID)) | algID | uint16(len(edek)) | edek | nonce | ct
	algID := []byte(c.algID)
	if len(algID) > math.MaxUint16 || len(edek) > math.MaxUint16 {
		return "", errors.New("field: envelope header field too large")
	}
	body := make([]byte, 2+len(algID)+2+len(edek)+len(nonce)+len(ct))
	binary.BigEndian.PutUint16(body[0:2], uint16(len(algID))) //nolint:gosec // G115: bounded by the MaxUint16 check above
	off := 2
	copy(body[off:], algID)
	off += len(algID)
	binary.BigEndian.PutUint16(body[off:off+2], uint16(len(edek))) //nolint:gosec // G115: bounded by the MaxUint16 check above
	off += 2
	copy(body[off:], edek)
	off += len(edek)
	copy(body[off:], nonce)
	off += len(nonce)
	copy(body[off:], ct)
	return envelopeVer2 + versionSep + base64.RawStdEncoding.EncodeToString(body), nil
}

func gcmSeal(key, plain, ad []byte) (nonce, ct []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ct = gcm.Seal(nil, nonce, plain, ad)
	return nonce, ct, nil
}

func parseVersionAndPayload(enc string) (version string, payload []byte, err error) {
	idx := strings.Index(enc, versionSep)
	if idx <= 0 {
		return "", nil, errors.New("field: invalid ciphertext format")
	}
	version = enc[:idx]
	b64 := enc[idx+1:]
	payload, err = base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		return "", nil, fmt.Errorf("field: decode ciphertext: %w", err)
	}
	if len(payload) < 1 {
		return "", nil, errors.New("field: ciphertext too short")
	}
	return version, payload, nil
}

// Decrypt implements Cipher. Supports legacy v1 labels, env1, and env2.
func (c *aesCipher) Decrypt(enc, aad string) ([]byte, error) {
	if aad == "" {
		return nil, ErrMissingAAD
	}
	version, payload, err := parseVersionAndPayload(enc)
	if err != nil {
		return nil, err
	}
	switch version {
	case envelopeVer:
		return c.decryptEnvelope(payload, aad)
	case envelopeVer2:
		return c.decryptEnv2(payload, aad)
	default:
		return c.decryptVersioned(version, payload, aad)
	}
}

func (c *aesCipher) decryptVersioned(version string, payload []byte, aad string) ([]byte, error) {
	if len(payload) < nonceSize+1 {
		return nil, errors.New("field: ciphertext too short")
	}
	key, ok := c.keys[version]
	if !ok {
		return nil, fmt.Errorf("field: unknown key version %q", version)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := payload[:nonceSize]
	ciphertext := payload[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, additionalData("v", version, aad))
	if err != nil {
		return nil, fmt.Errorf("field: decrypt: %w", err)
	}
	return plain, nil
}

func (c *aesCipher) decryptEnvelope(payload []byte, aad string) ([]byte, error) {
	if c.kp == nil {
		return nil, errors.New("field: env1 ciphertext requires KeyProvider")
	}
	edek, nonce, ciphertext, err := decodeEnvelopePayload(payload)
	if err != nil {
		return nil, err
	}
	dek, err := c.kp.Unwrap(edek)
	if err != nil {
		return nil, err
	}
	if len(dek) != aesKeySize {
		return nil, errors.New("field: env1 DEK must be 32 bytes")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, additionalData(envelopeVer, "", aad))
	if err != nil {
		return nil, fmt.Errorf("field: decrypt env1: %w", err)
	}
	return plain, nil
}

func (c *aesCipher) decryptEnv2(payload []byte, aad string) ([]byte, error) {
	if c.kp == nil {
		return nil, errors.New("field: env2 ciphertext requires KeyProvider")
	}
	if len(payload) < 4 {
		return nil, errors.New("field: env2 payload too short")
	}
	algLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if algLen <= 0 || 2+algLen+2 > len(payload) {
		return nil, errors.New("field: invalid env2 algorithm length")
	}
	algID := string(payload[2 : 2+algLen])
	off := 2 + algLen
	edekLen := int(binary.BigEndian.Uint16(payload[off : off+2]))
	off += 2
	if edekLen <= 0 || off+edekLen >= len(payload) {
		return nil, errors.New("field: invalid env2 edek length")
	}
	edek := payload[off : off+edekLen]
	off += edekLen
	alg, err := aead.Get(algID)
	if err != nil {
		return nil, err
	}
	dek, err := c.kp.Unwrap(edek)
	if err != nil {
		return nil, err
	}
	if len(dek) != alg.KeySize() {
		return nil, fmt.Errorf("field: env2 DEK length %d does not match %s", len(dek), algID)
	}
	aeadInst, err := alg.New(dek)
	if err != nil {
		return nil, err
	}
	ns := aeadInst.NonceSize()
	if off+ns >= len(payload) {
		return nil, errors.New("field: env2 ciphertext too short")
	}
	nonce := payload[off : off+ns]
	ct := payload[off+ns:]
	plain, err := aeadInst.Open(nil, nonce, ct, additionalData(envelopeVer2, algID, aad))
	if err != nil {
		return nil, fmt.Errorf("field: decrypt env2: %w", err)
	}
	return plain, nil
}

// BlindIndex implements Cipher.
func (c *aesCipher) BlindIndex(normalized string) string {
	mac := hmac.New(sha256.New, c.blindIndexKey)
	_, _ = mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))
}
