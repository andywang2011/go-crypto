// Package pwhash hashes and verifies passwords with argon2id (bcrypt hashes verify and flag an upgrade).
package pwhash

import (
	"runtime"
	"time"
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

	// maxEncodedLen bounds a stored hash accepted by Verify.
	maxEncodedLen = 512
)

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

// Validate reports a Config whose hashes Verify would refuse (parameters above
// the safety caps), which would lock every user out after the next restart.
func (c Config) Validate() error {
	n := c.normalized()
	if n.Memory > maxArgonMemory || n.Time > maxArgonTime || int(n.Threads) > maxArgonThreads {
		return ErrParamsTooLarge
	}
	return nil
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
