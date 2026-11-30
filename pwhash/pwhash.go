// Package pwhash provides password hashing (argon2id) and legacy verification.
//
// Design constraints: prefer NewHasher(cfg) for injectable concurrency limits;
// package-level Hash/Verify use DefaultConfig for compatibility.
package pwhash

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	defaultArgonTime    = 2
	defaultArgonMemory  = 64 * 1024
	defaultArgonThreads = 4
	argonKeyLen         = 32
	argonSaltLen        = 16

	maxArgonMemory  = 1024 * 1024 // 1 GiB KiB units → cap at 1GiB
	maxArgonTime    = 10
	maxArgonThreads = 16
)

// ErrBusy is returned when the concurrency semaphore wait times out.
var ErrBusy = errors.New("pwhash: too many concurrent hash operations")

// ErrParamsTooLarge is returned when a stored hash declares unsafe parameters.
var ErrParamsTooLarge = errors.New("pwhash: hash parameters exceed safety limits")

// Config controls argon2id parameters and concurrency for Hash / Verify.
type Config struct {
	// Time is the argon2id time parameter (iterations). Zero means 2.
	Time uint32
	// Memory is the argon2id memory parameter in KiB. Zero means 65536 (64 MiB).
	Memory uint32
	// Threads is the argon2id parallelism. Zero means 4.
	Threads uint8
	// MaxConcurrent limits simultaneous argon2/bcrypt work. Zero means CPU*2.
	MaxConcurrent int
	// WaitTimeout is how long Acquire waits. Zero means 5s.
	WaitTimeout time.Duration
}

// DefaultConfig returns time=2, 64MiB memory, 4 threads, CPU*2 concurrency, 5s wait.
func DefaultConfig() Config {
	return Config{
		Time:          defaultArgonTime,
		Memory:        defaultArgonMemory,
		Threads:       defaultArgonThreads,
		MaxConcurrent: runtime.NumCPU() * 2,
		WaitTimeout:   5 * time.Second,
	}
}

func (c Config) normalized() Config {
	out := c
	if out.Time == 0 {
		out.Time = defaultArgonTime
	}
	if out.Memory == 0 {
		out.Memory = defaultArgonMemory
	}
	if out.Threads == 0 {
		out.Threads = defaultArgonThreads
	}
	if out.MaxConcurrent <= 0 {
		out.MaxConcurrent = runtime.NumCPU() * 2
	}
	if out.WaitTimeout <= 0 {
		out.WaitTimeout = 5 * time.Second
	}
	return out
}

// Hasher hashes and verifies passwords with instance-scoped concurrency limits.
type Hasher struct {
	cfg     Config
	sem     chan struct{}
	semWait time.Duration
}

// NewHasher returns a Hasher using cfg (normalized via zero defaults).
func NewHasher(cfg Config) *Hasher {
	n := cfg.normalized()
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

// Verify checks password against argon2id PHC, bcrypt, or legacy sha256(password+salt) hex.
func (h *Hasher) Verify(password, encoded, legacySalt string) (ok bool, needsUpgrade bool) {
	ok, needsUpgrade, _ = h.VerifyContext(context.Background(), password, encoded, legacySalt)
	return ok, needsUpgrade
}

// VerifyContext is Verify with concurrency limiting and parameter caps.
func (h *Hasher) VerifyContext(ctx context.Context, password, encoded, legacySalt string) (ok bool, needsUpgrade bool, err error) {
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	switch {
	case strings.HasPrefix(encoded, "$argon2id$"):
		ok, err = verifyArgon2id(password, encoded)
		return ok, false, err
	case strings.HasPrefix(encoded, "$2a$") || strings.HasPrefix(encoded, "$2b$") || strings.HasPrefix(encoded, "$2y$"):
		if err := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password)); err != nil {
			return false, false, nil
		}
		return true, true, nil
	default:
		sum := sha256.Sum256([]byte(password + legacySalt))
		legacy := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(legacy), []byte(encoded)) == 1 {
			return true, true, nil
		}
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

// Verify checks password against argon2id PHC, bcrypt, or legacy sha256 (DefaultConfig).
func Verify(password, encoded, legacySalt string) (ok bool, needsUpgrade bool) {
	return pkgHasher().Verify(password, encoded, legacySalt)
}

// VerifyContext is Verify with concurrency limiting (DefaultConfig).
func VerifyContext(ctx context.Context, password, encoded, legacySalt string) (ok bool, needsUpgrade bool, err error) {
	return pkgHasher().VerifyContext(ctx, password, encoded, legacySalt)
}

func encodeArgon2id(password string, salt []byte, timeCost, memory uint32, threads uint8) string {
	hash := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, timeCost, threads, b64Salt, b64Hash)
}

func verifyArgon2id(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, nil
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, nil
	}
	var memory, timeCost, threads int
	for _, kv := range strings.Split(parts[3], ",") {
		switch {
		case strings.HasPrefix(kv, "m="):
			memory, _ = strconv.Atoi(strings.TrimPrefix(kv, "m="))
		case strings.HasPrefix(kv, "t="):
			timeCost, _ = strconv.Atoi(strings.TrimPrefix(kv, "t="))
		case strings.HasPrefix(kv, "p="):
			threads, _ = strconv.Atoi(strings.TrimPrefix(kv, "p="))
		}
	}
	if memory == 0 || timeCost == 0 || threads == 0 {
		return false, nil
	}
	if memory > maxArgonMemory || timeCost > maxArgonTime || threads > maxArgonThreads {
		return false, ErrParamsTooLarge
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, nil
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, nil
	}
	got := argon2.IDKey([]byte(password), salt, uint32(timeCost), uint32(memory), uint8(threads), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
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

// LegacySHA256 returns hex(sha256(password+salt)) for characterization tests.
func LegacySHA256(password, salt string) string {
	sum := sha256.Sum256([]byte(password + salt))
	return hex.EncodeToString(sum[:])
}
