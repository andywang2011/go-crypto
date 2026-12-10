package field

import (
	"sync"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"

	"github.com/andywang2011/go-crypto/aead"
)

// aes128gcmTest stands in for a 16-byte-key registry algorithm such as sm4gcm.
type aes128gcmTest struct{}

func (aes128gcmTest) ID() string   { return "test-aes128gcm" }
func (aes128gcmTest) KeySize() int { return 16 }
func (aes128gcmTest) New(key []byte) (cipher.AEAD, error) {
	if len(key) != 16 {
		return nil, aes.KeySizeError(len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLocalKEKWrapsSixteenByteDEK(t *testing.T) {
	kp, err := NewLocalKEKProvider(randBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	dek := randBytes(t, 16)
	edek, err := kp.Wrap(dek)
	if err != nil {
		t.Fatalf("Wrap 16-byte DEK: %v", err)
	}
	got, err := kp.Unwrap(edek)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap: got %x err=%v", got, err)
	}
}

func TestLocalKEKRejectsUnsupportedDEKSize(t *testing.T) {
	kp, err := NewLocalKEKProvider(randBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 15, 24, 33} {
		if _, err := kp.Wrap(make([]byte, n)); err == nil {
			t.Fatalf("Wrap accepted %d-byte DEK", n)
		}
	}
}

var registerTestAES128 = sync.OnceFunc(func() { aead.Register(aes128gcmTest{}) })

func TestEnv2RoundTripWithSixteenByteAlgorithm(t *testing.T) {
	registerTestAES128()
	kp, err := NewLocalKEKProvider(randBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{BlindIndexKey: randBytes(t, 32), KeyProvider: kp, Algorithm: "test-aes128gcm"})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Encrypt([]byte("13800138000"), "test.column")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	plain, err := c.Decrypt(enc, "test.column")
	if err != nil || string(plain) != "13800138000" {
		t.Fatalf("Decrypt: %q err=%v", plain, err)
	}
}

func TestEnv1RejectsSixteenByteDEK(t *testing.T) {
	kp, err := NewLocalKEKProvider(randBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{BlindIndexKey: randBytes(t, 32), KeyProvider: kp})
	if err != nil {
		t.Fatal(err)
	}
	dek := randBytes(t, 16)
	edek, err := kp.Wrap(dek)
	if err != nil {
		t.Skipf("Wrap rejects 16-byte DEK: %v", err)
	}
	nonce, ct, err := gcmSeal(dek, []byte("x"), additionalData(envelopeVer, "", "test.column"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.(*aesCipher).decryptEnvelope(encodeEnvelopePayload(edek, nonce, ct), "test.column"); err == nil {
		t.Fatal("env1 accepted a 16-byte DEK (AES-128) instead of requiring AES-256")
	}
}
