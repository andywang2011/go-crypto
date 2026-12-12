// Package sign provides Signer/Verifier for HMAC, Ed25519, ECDSA, and RSA.
package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Signer produces a signature over a message.
type Signer interface {
	Sign(message []byte) (signature []byte, err error)
}

// Verifier verifies a signature over a message.
type Verifier interface {
	Verify(message, signature []byte) error
}

// CanonicalString builds a stable key=value&... string from a map (sorted keys).
// Empty values are omitted. '%', '&' and '=' inside keys and values are
// percent-encoded, so distinct field sets never share a canonical form.
func CanonicalString(fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for k, v := range fields {
		if v == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, canonicalEscaper.Replace(k)+"="+canonicalEscaper.Replace(fields[k]))
	}
	return strings.Join(parts, "&")
}

var canonicalEscaper = strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D")

// HMACSHA256 signs with HMAC-SHA256; signature is raw bytes.
type HMACSHA256 struct {
	Key []byte
}

// Sign returns the HMAC-SHA256 tag of message.
func (h HMACSHA256) Sign(message []byte) ([]byte, error) {
	mac := hmac.New(sha256.New, h.Key)
	_, _ = mac.Write(message)
	return mac.Sum(nil), nil
}

// Verify checks the HMAC-SHA256 tag in constant time.
func (h HMACSHA256) Verify(message, signature []byte) error {
	want, err := h.Sign(message)
	if err != nil {
		return err
	}
	if !hmac.Equal(want, signature) {
		return errors.New("sign: hmac mismatch")
	}
	return nil
}

// Ed25519Signer signs with an Ed25519 private key.
type Ed25519Signer struct {
	Private ed25519.PrivateKey
}

// Sign returns the Ed25519 signature of message.
func (s Ed25519Signer) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.Private, message), nil
}

// Ed25519Verifier verifies Ed25519 signatures.
type Ed25519Verifier struct {
	Public ed25519.PublicKey
}

// Verify checks an Ed25519 signature.
func (v Ed25519Verifier) Verify(message, signature []byte) error {
	if !ed25519.Verify(v.Public, message, signature) {
		return errors.New("sign: ed25519 verify failed")
	}
	return nil
}

// ECDSASigner signs SHA-256 digests with ECDSA (ASN.1).
type ECDSASigner struct {
	Private *ecdsa.PrivateKey
}

// Sign returns the ASN.1 ECDSA signature over the SHA-256 digest of message.
func (s ECDSASigner) Sign(message []byte) ([]byte, error) {
	sum := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, s.Private, sum[:])
}

// ECDSAVerifier verifies ECDSA ASN.1 signatures over SHA-256.
type ECDSAVerifier struct {
	Public *ecdsa.PublicKey
}

// Verify checks an ASN.1 ECDSA signature over the SHA-256 digest of message.
func (v ECDSAVerifier) Verify(message, signature []byte) error {
	sum := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(v.Public, sum[:], signature) {
		return errors.New("sign: ecdsa verify failed")
	}
	return nil
}

// RSAMode selects PKCS1v15 or PSS.
type RSAMode int

const (
	// RSAPKCS1v15 selects RSASSA-PKCS1-v1_5 signatures.
	RSAPKCS1v15 RSAMode = iota
	// RSAPSS selects RSASSA-PSS signatures.
	RSAPSS
)

// RSASigner signs with RSA.
type RSASigner struct {
	Private *rsa.PrivateKey
	Mode    RSAMode
}

// Sign returns the RSA signature over the SHA-256 digest of message using the configured mode.
func (s RSASigner) Sign(message []byte) ([]byte, error) {
	sum := sha256.Sum256(message)
	switch s.Mode {
	case RSAPSS:
		return rsa.SignPSS(rand.Reader, s.Private, crypto.SHA256, sum[:], nil)
	default:
		return rsa.SignPKCS1v15(rand.Reader, s.Private, crypto.SHA256, sum[:])
	}
}

// RSAVerifier verifies RSA signatures.
type RSAVerifier struct {
	Public *rsa.PublicKey
	Mode   RSAMode
}

// Verify checks an RSA signature over the SHA-256 digest of message using the configured mode.
func (v RSAVerifier) Verify(message, signature []byte) error {
	sum := sha256.Sum256(message)
	switch v.Mode {
	case RSAPSS:
		return rsa.VerifyPSS(v.Public, crypto.SHA256, sum[:], signature, nil)
	default:
		return rsa.VerifyPKCS1v15(v.Public, crypto.SHA256, sum[:], signature)
	}
}

// EncodeBase64 returns StdEncoding base64 of signature bytes.
func EncodeBase64(sig []byte) string {
	return base64.StdEncoding.EncodeToString(sig)
}

// DecodeBase64 decodes a StdEncoding base64 signature.
func DecodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("sign: base64: %w", err)
	}
	return b, nil
}
