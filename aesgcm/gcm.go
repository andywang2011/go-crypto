// Package aesgcm provides AES-GCM helpers with random nonces.
// Output layout is nonce || ciphertext || tag. Random 96-bit nonces limit one key
// to roughly 2^32 messages; rotate keys well before that.
package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// ErrCiphertextTooShort is returned when GCM input is shorter than nonce plus tag.
var ErrCiphertextTooShort = errors.New("aesgcm: ciphertext too short")

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt encrypts plaintext with AES-GCM using a random nonce.
// Output layout: nonce || ciphertext || tag.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize(), gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt decrypts data produced by Encrypt and verifies the authentication tag.
func Decrypt(key, ciphertext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns+gcm.Overhead() {
		return nil, ErrCiphertextTooShort
	}
	nonce, body := ciphertext[:ns], ciphertext[ns:]
	return gcm.Open(nil, nonce, body, nil)
}

// EncryptString encrypts plainText and returns base64(nonce || ciphertext || tag).
func EncryptString(key []byte, plainText string) (string, error) {
	out, err := Encrypt(key, []byte(plainText))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

// DecryptString decrypts base64(nonce || ciphertext || tag) produced by EncryptString.
func DecryptString(key []byte, cipherText string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(cipherText)
	if err != nil {
		return "", err
	}
	plain, err := Decrypt(key, raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
