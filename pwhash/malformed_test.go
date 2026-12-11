package pwhash_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/andywang2011/go-crypto/pwhash"
)

func phc(params string, salt, hash []byte) string {
	return "$argon2id$v=19$" + params + "$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(hash)
}

func TestVerifyEmptyHashSegmentDoesNotPanic(t *testing.T) {
	encoded := "$argon2id$v=19$m=65536,t=2,p=4$c2FsdHNhbHRzYWx0c2FsdA$"
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("VerifyContext panicked on empty hash segment: %v", r)
		}
	}()
	ok, _, err := pwhash.VerifyContext(t.Context(), "guess", encoded, "")
	if ok || !errors.Is(err, pwhash.ErrMalformedHash) {
		t.Fatalf("ok=%v err=%v, want ErrMalformedHash", ok, err)
	}
}

func TestVerifyRejectsStoredHashOfWrongLength(t *testing.T) {
	salt := []byte("saltsaltsaltsalt")
	full := argon2.IDKey([]byte("correct horse"), salt, 1, 8, 1, 32)
	long := argon2.IDKey([]byte("correct horse"), salt, 1, 8, 1, 64)
	cases := map[string][]byte{
		"1 byte":   full[:1],
		"31 bytes": full[:31],
		"64 bytes": long,
	}
	for name, stored := range cases {
		t.Run(name, func(t *testing.T) {
			encoded := phc("m=8,t=1,p=1", salt, stored)
			ok, _, err := pwhash.VerifyContext(t.Context(), "correct horse", encoded, "")
			if ok {
				t.Fatalf("correct password accepted against %d-byte stored hash", len(stored))
			}
			if !errors.Is(err, pwhash.ErrMalformedHash) {
				t.Fatalf("err=%v, want ErrMalformedHash", err)
			}
		})
	}
}

func TestVerifyReportsBusy(t *testing.T) {
	h := pwhash.NewHasher(pwhash.Config{Time: 8, Memory: 64 * 1024, Threads: 1, MaxConcurrent: 1, WaitTimeout: 20 * time.Millisecond})
	hash := phc("m=8,t=1,p=1", []byte("saltsaltsaltsalt"), argon2.IDKey([]byte("pw"), []byte("saltsaltsaltsalt"), 1, 8, 1, 32))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = h.HashContext(context.Background(), "hold-the-slot")
	}()
	time.Sleep(10 * time.Millisecond)
	ok, _, err := h.Verify("pw", hash, "")
	<-done
	if ok || !errors.Is(err, pwhash.ErrBusy) {
		t.Fatalf("ok=%v err=%v, want ErrBusy", ok, err)
	}
}

func TestVerifyRejectsNonPositiveParams(t *testing.T) {
	salt := []byte("saltsaltsaltsalt")
	hash := argon2.IDKey([]byte("pw"), salt, 1, 8, 1, 32)
	for _, params := range []string{"m=8,t=1,p=-1", "m=8,t=-1,p=1", "m=8,t=1,p=x"} {
		t.Run(params, func(t *testing.T) {
			ok, _, err := pwhash.VerifyContext(t.Context(), "pw", phc(params, salt, hash), "")
			if ok || !errors.Is(err, pwhash.ErrMalformedHash) {
				t.Fatalf("ok=%v err=%v, want ErrMalformedHash", ok, err)
			}
		})
	}
}
