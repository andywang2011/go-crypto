package field

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/andywang2011/go-crypto/aead"
)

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

// encodeEnvelopePayload packs edek + nonce + ciphertext for the env1 blob body.
func encodeEnvelopePayload(edek, nonce, ciphertext []byte) []byte {
	buf := make([]byte, 2+len(edek)+len(nonce)+len(ciphertext))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(edek))) //nolint:gosec // G115: callers reject an edek longer than MaxUint16
	off := 2
	copy(buf[off:], edek)
	off += len(edek)
	copy(buf[off:], nonce)
	off += len(nonce)
	copy(buf[off:], ciphertext)
	return buf
}

// decodeEnvelopePayload unpacks an env1 blob body.
func decodeEnvelopePayload(payload []byte) (edek, nonce, ciphertext []byte, err error) {
	if len(payload) < 2+nonceSize+1 {
		return nil, nil, nil, errors.New("field: env1 payload too short")
	}
	edekLen := int(binary.BigEndian.Uint16(payload[:2]))
	if edekLen <= 0 || 2+edekLen+nonceSize >= len(payload) {
		return nil, nil, nil, errors.New("field: invalid edek length")
	}
	off := 2
	edek = payload[off : off+edekLen]
	off += edekLen
	nonce = payload[off : off+nonceSize]
	off += nonceSize
	ciphertext = payload[off:]
	if len(ciphertext) == 0 {
		return nil, nil, nil, errors.New("field: env1 ciphertext empty")
	}
	return edek, nonce, ciphertext, nil
}
