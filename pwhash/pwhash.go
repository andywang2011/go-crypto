// Package pwhash provides password hashing (argon2id) and legacy verification.
//
// Design constraints: caller injects nothing global; concurrency is gated by a
// package-level semaphore sized from Config / DefaultConfig.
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
	argonTime    = 1
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16

	maxArgonMemory  = 1024 * 1024 // 1 GiB KiB units → cap at 1GiB
	maxArgonTime    = 10
	maxArgonThreads = 16
)

// ErrBusy is returned when the concurrency semaphore wait times out.
var ErrBusy = errors.New("pwhash: too many concurrent hash operations")

// ErrParamsTooLarge is returned when a stored hash declares unsafe parameters.
var ErrParamsTooLarge = errors.New("pwhash: hash parameters exceed safety limits")

// Config controls concurrency for Hash / Verify.
type Config struct {
	// MaxConcurrent limits simultaneous argon2/bcrypt work. Zero means CPU*2.
	MaxConcurrent int
	// WaitTimeout is how long Acquire waits. Zero means 5s.
	WaitTimeout time.Duration
}

// DefaultConfig returns CPU*2 concurrency and a 5s wait.
func DefaultConfig() Config {
	return Config{
		MaxConcurrent: runtime.NumCPU() * 2,
		WaitTimeout:   5 * time.Second,
	}
}

var (
	semOnce sync.Once
	sem     chan struct{}
	semWait time.Duration
)

func ensureSem(cfg Config) {
	semOnce.Do(func() {
		n := cfg.MaxConcurrent
		if n <= 0 {
			n = runtime.NumCPU() * 2
		}
		sem = make(chan struct{}, n)
		semWait = cfg.WaitTimeout
		if semWait <= 0 {
			semWait = 5 * time.Second
		}
	})
}

func acquire(ctx context.Context) error {
	ensureSem(DefaultConfig())
	timer := time.NewTimer(semWait)
	defer timer.Stop()
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrBusy
	}
}

func release() { <-sem }

// Hash returns a PHC-formatted argon2id hash (compatible with demo-* domain/auth).
func Hash(password string) (string, error) {
	return HashContext(context.Background(), password)
}

// HashContext is Hash with concurrency limiting.
func HashContext(ctx context.Context, password string) (string, error) {
	if err := acquire(ctx); err != nil {
		return "", err
	}
	defer release()
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, uint8(argonThreads), argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// Verify checks password against argon2id PHC, bcrypt, or legacy sha256(password+salt) hex.
// needsUpgrade is true for legacy or bcrypt matches (rehash to argon2id).
func Verify(password, encoded, legacySalt string) (ok bool, needsUpgrade bool) {
	ok, needsUpgrade, _ = VerifyContext(context.Background(), password, encoded, legacySalt)
	return ok, needsUpgrade
}

// VerifyContext is Verify with concurrency limiting and parameter caps.
func VerifyContext(ctx context.Context, password, encoded, legacySalt string) (ok bool, needsUpgrade bool, err error) {
	if err := acquire(ctx); err != nil {
		return false, false, err
	}
	defer release()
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
func HashWithSalt(password string, salt []byte) (string, error) {
	if len(salt) != argonSaltLen {
		return "", fmt.Errorf("pwhash: salt must be %d bytes", argonSaltLen)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, uint8(argonThreads), argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// LegacySHA256 returns hex(sha256(password+salt)) for characterization tests.
func LegacySHA256(password, salt string) string {
	sum := sha256.Sum256([]byte(password + salt))
	return hex.EncodeToString(sum[:])
}
