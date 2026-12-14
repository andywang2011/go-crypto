package field

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/andywang2011/go-crypto/aead"
)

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

	if local, ok := cfg.KeyProvider.(*LocalKEKProvider); ok && local.KEKEquals(bik) {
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

// Encrypt implements Cipher. With KeyProvider set, writes envelope; otherwise v1.
func (c *aesCipher) Encrypt(plain []byte, aad string) (string, error) {
	if aad == "" {
		return "", ErrMissingAAD
	}
	if len(plain) > MaxPlaintextBytes {
		return "", ErrTooLarge
	}
	if c.kp != nil {
		if c.algID != "" {
			return c.encryptEnv2(plain, aad)
		}
		return c.encryptV2(plain, aad)
	}
	return c.encryptV1(plain, aad)
}

// Decrypt implements Cipher. Supports legacy v1 labels, env1, and env2.
func (c *aesCipher) Decrypt(enc, aad string) ([]byte, error) {
	if aad == "" {
		return nil, ErrMissingAAD
	}
	if len(enc) > maxCiphertextChars {
		return nil, ErrTooLarge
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

// BlindIndex implements Cipher.
func (c *aesCipher) BlindIndex(normalized string) string {
	mac := hmac.New(sha256.New, c.blindIndexKey)
	_, _ = mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))
}
