package pwhash

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// MaxPasswordBytes is the longest password Hash accepts. Longer input is
// rejected up front so a request cannot make the server hash megabytes.
const MaxPasswordBytes = 1024

// ErrPasswordTooLong is returned by Hash when the password exceeds MaxPasswordBytes.
// Verify reports such a password as not matching, since no hash can have been made from it.
var ErrPasswordTooLong = errors.New("pwhash: password too long")

// ErrBusy is returned when the concurrency semaphore wait times out.
var ErrBusy = errors.New("pwhash: too many concurrent hash operations")

// ErrParamsTooLarge is returned when a stored hash declares unsafe parameters.
var ErrParamsTooLarge = errors.New("pwhash: hash parameters exceed safety limits")

// ErrMalformedHash is returned when a stored argon2id PHC string cannot be
// parsed, declares non-positive parameters, or its hash segment is not exactly
// 32 bytes (the length this package produces).
var ErrMalformedHash = errors.New("pwhash: malformed argon2id hash")

// Hasher hashes and verifies passwords with instance-scoped concurrency limits.
type Hasher struct {
	cfg     Config
	sem     chan struct{}
	semWait time.Duration
}

// NewHasher returns a Hasher using cfg (normalized via zero defaults). Cost
// parameters above the limits Verify enforces are clamped to them, so a Hasher
// never produces a hash it would refuse to verify; call cfg.Validate first to
// reject such a Config instead.
func NewHasher(cfg Config) *Hasher {
	n := cfg.normalized()
	n.Memory = min(n.Memory, maxArgonMemory)
	n.Time = min(n.Time, maxArgonTime)
	n.Threads = min(n.Threads, maxArgonThreads)
	return &Hasher{
		cfg:     n,
		sem:     make(chan struct{}, n.MaxConcurrent),
		semWait: n.WaitTimeout,
	}
}

func (h *Hasher) acquire(ctx context.Context) error {
	timer := time.NewTimer(h.semWait)
	defer timer.Stop()
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrBusy
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns a PHC-formatted argon2id hash using this Hasher's argon params.
func (h *Hasher) Hash(password string) (string, error) {
	return h.HashContext(context.Background(), password)
}

// HashContext is Hash with concurrency limiting.
func (h *Hasher) HashContext(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return encodeArgon2id(password, salt, h.cfg.Time, h.cfg.Memory, h.cfg.Threads), nil
}

// Verify checks password against an argon2id PHC string or a bcrypt hash.
// An unrecognized hash format never verifies (ok false, err nil).
// err is ErrBusy, ErrParamsTooLarge, or ErrMalformedHash; ok is false whenever err != nil.
func (h *Hasher) Verify(password, encoded string) (ok bool, needsUpgrade bool, err error) {
	return h.VerifyContext(context.Background(), password, encoded)
}

// VerifyContext is Verify with concurrency limiting and parameter caps.
// Malformed argon2id strings, including a hash segment that is not exactly
// 32 bytes, return ErrMalformedHash without running the KDF.
//
// needsUpgrade is true for a matching bcrypt hash and for a matching argon2id
// hash made with a lower memory or time cost than this Hasher's Config, so the
// caller can re-hash the password it just saw and raise the cost over time.
func (h *Hasher) VerifyContext(ctx context.Context, password, encoded string) (ok bool, needsUpgrade bool, err error) {
	if len(password) > MaxPasswordBytes {
		return false, false, nil
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	switch {
	case strings.HasPrefix(encoded, "$argon2id$"):
		var p argonParams
		ok, p, err = verifyArgon2idParams(password, encoded)
		return ok, ok && (p.memory < h.cfg.Memory || p.time < h.cfg.Time), err
	case strings.HasPrefix(encoded, "$2a$") || strings.HasPrefix(encoded, "$2b$") || strings.HasPrefix(encoded, "$2y$"):
		if err := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password)); err != nil {
			return false, false, nil
		}
		return true, true, nil
	default:
		return false, false, nil
	}
}

var (
	defaultOnce   sync.Once
	defaultHasher *Hasher
)

func pkgHasher() *Hasher {
	defaultOnce.Do(func() {
		defaultHasher = NewHasher(DefaultConfig())
	})
	return defaultHasher
}

// Hash returns a PHC-formatted argon2id hash using DefaultConfig (compat).
func Hash(password string) (string, error) {
	return pkgHasher().Hash(password)
}

// HashContext is Hash with concurrency limiting (DefaultConfig).
func HashContext(ctx context.Context, password string) (string, error) {
	return pkgHasher().HashContext(ctx, password)
}

// Verify checks password against argon2id PHC or bcrypt (DefaultConfig).
func Verify(password, encoded string) (ok bool, needsUpgrade bool, err error) {
	return pkgHasher().Verify(password, encoded)
}

// VerifyContext is Verify with concurrency limiting (DefaultConfig).
func VerifyContext(ctx context.Context, password, encoded string) (ok bool, needsUpgrade bool, err error) {
	return pkgHasher().VerifyContext(ctx, password, encoded)
}

func encodeArgon2id(password string, salt []byte, timeCost, memory uint32, threads uint8) string {
	hash := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, timeCost, threads, b64Salt, b64Hash)
}

// argonParams are the cost parameters a stored hash declares.
type argonParams struct {
	memory, time uint32
}

func verifyArgon2idParams(password, encoded string) (bool, argonParams, error) {
	var none argonParams
	if len(encoded) > maxEncodedLen {
		return false, none, ErrMalformedHash // a real hash is about 100 bytes; do not split or decode megabytes
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, none, ErrMalformedHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, none, ErrMalformedHash
	}
	var memory, timeCost, threads int
	for _, kv := range strings.Split(parts[3], ",") {
		key, val, found := strings.Cut(kv, "=")
		if !found {
			return false, none, ErrMalformedHash
		}
		n, err := strconv.Atoi(val)
		if err != nil {
			return false, none, ErrMalformedHash
		}
		switch key {
		case "m":
			memory = n
		case "t":
			timeCost = n
		case "p":
			threads = n
		}
	}
	if memory <= 0 || timeCost <= 0 || threads <= 0 {
		return false, none, ErrMalformedHash
	}
	if memory > maxArgonMemory || timeCost > maxArgonTime || threads > maxArgonThreads {
		return false, none, ErrParamsTooLarge
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, none, ErrMalformedHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != argonKeyLen {
		return false, none, ErrMalformedHash
	}
	got := argon2.IDKey([]byte(password), salt, uint32(timeCost), uint32(memory), uint8(threads), argonKeyLen)
	return subtle.ConstantTimeCompare(got, want) == 1, argonParams{memory: uint32(memory), time: uint32(timeCost)}, nil
}

// HashWithSalt is for golden / characterization tests (fixed salt).
// Uses DefaultConfig argon parameters.
func HashWithSalt(password string, salt []byte) (string, error) {
	if len(salt) != argonSaltLen {
		return "", fmt.Errorf("pwhash: salt must be %d bytes", argonSaltLen)
	}
	cfg := DefaultConfig().normalized()
	return encodeArgon2id(password, salt, cfg.Time, cfg.Memory, cfg.Threads), nil
}

// dummySalt is a fixed salt for DummyVerify.
var dummySalt = []byte("pwhash-dummy-slt")

// DummyVerify spends the time and memory of one real verification and returns
// nothing. Call it when the account does not exist, so a login for an unknown
// user takes as long as one for a known user and cannot be told apart by timing.
func (h *Hasher) DummyVerify(ctx context.Context, password string) error {
	if len(password) > MaxPasswordBytes {
		password = password[:MaxPasswordBytes]
	}
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer h.release()
	_ = argon2.IDKey([]byte(password), dummySalt, h.cfg.Time, h.cfg.Memory, h.cfg.Threads, argonKeyLen)
	return nil
}

// DummyVerify is Hasher.DummyVerify with DefaultConfig.
func DummyVerify(ctx context.Context, password string) error {
	return pkgHasher().DummyVerify(ctx, password)
}
