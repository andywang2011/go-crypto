// Command fieldcrypto shows the whole lifecycle of an encrypted database
// column: encrypt on write, look up by blind index, decrypt on read, and roll
// the key without re-encrypting every row at once.
//
// It exists because that lifecycle spans several calls and two keys, which a
// README snippet cannot show:
//
//	go run ./fieldcrypto
package main

import (
	"crypto/rand"
	"fmt"
	"log"

	"github.com/andywang2011/go-crypto/field"
)

// newKey returns 32 bytes of CSPRNG key material. In production these come
// from a secret store or a KMS (see field.Config.KeyProvider for envelope
// encryption) and are never generated at boot, or every restart would lose
// the ability to read existing rows.
func newKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	// Two independent keys: one encrypts, one derives blind indexes. The
	// library refuses a weak or placeholder key, and refuses a blind-index
	// key equal to a data key.
	dataKey := newKey()
	blindKey := newKey()

	c, err := field.New(field.Config{
		Keys:          map[string][]byte{"v1": dataKey},
		ActiveKey:     "v1",
		BlindIndexKey: blindKey,
	})
	if err != nil {
		return fmt.Errorf("new cipher: %w", err)
	}

	const phone = "+14155550123"

	// The AAD binds the ciphertext to where it lives, so a value copied from
	// one column into another fails to decrypt. Use field.Context to include
	// the owning row's identity.
	aad := field.Context("member", "phone")

	// Write path: store the ciphertext and the blind index side by side.
	normalized := field.NormalizePhoneE164(phone)
	enc, err := c.Encrypt([]byte(normalized), aad)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	idx := c.BlindIndex(normalized)

	fmt.Println("stored row:")
	fmt.Printf("  phone_enc = %s\n", enc)
	fmt.Printf("  phone_idx = %s\n", idx)
	fmt.Printf("  phone_mask = %s   (safe to show in a UI or a log)\n", field.MaskPhone(normalized))

	// Read path: an exact-match lookup uses the blind index, because the
	// ciphertext is randomised and differs on every write.
	again, err := c.Encrypt([]byte(normalized), aad)
	if err != nil {
		return fmt.Errorf("encrypt again: %w", err)
	}
	fmt.Println("\nthe same value encrypts differently each time:")
	fmt.Printf("  %t\n", enc != again)
	fmt.Println("but its blind index is stable, so WHERE phone_idx = ? still works:")
	fmt.Printf("  %t\n", c.BlindIndex(normalized) == idx)

	got, err := c.Decrypt(enc, aad)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	fmt.Printf("\ndecrypted: %s\n", got)

	// The wrong AAD must fail: that is the point of binding.
	if _, err := c.Decrypt(enc, field.Context("member", "email")); err == nil {
		return fmt.Errorf("decrypting under the wrong AAD succeeded; that is a bug")
	}
	fmt.Println("a value moved to another column does not decrypt, as it must not")

	// Key rotation: add the new key, make it active, keep the old one so rows
	// written before the roll still decrypt. Re-encrypt lazily on next write.
	rotated, err := field.New(field.Config{
		Keys: map[string][]byte{
			"v1": dataKey,
			"v2": newKey(),
		},
		ActiveKey:     "v2",
		BlindIndexKey: blindKey,
	})
	if err != nil {
		return fmt.Errorf("rotate: %w", err)
	}
	old, err := rotated.Decrypt(enc, aad)
	if err != nil {
		return fmt.Errorf("decrypt after rotation: %w", err)
	}
	fmt.Printf("\nafter rotating to v2, a v1 row still reads: %s\n", old)

	return nil
}
