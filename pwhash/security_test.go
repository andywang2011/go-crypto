package pwhash

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A hash made with weaker argon2id parameters than the current Config must be
// flagged so the caller can re-hash it; a current one must not.
func TestVerify_NeedsUpgradeWhenArgonCostIsBelowConfig(t *testing.T) {
	weak := NewHasher(Config{Time: 1, Memory: 8 * 1024, Threads: 1})
	strong := NewHasher(Config{Time: 2, Memory: 16 * 1024, Threads: 1})
	old, err := weak.Hash("pw")
	if err != nil {
		t.Fatal(err)
	}
	ok, upgrade, err := strong.Verify("pw", old)
	if err != nil || !ok || !upgrade {
		t.Fatalf("weak hash: ok=%v upgrade=%v err=%v", ok, upgrade, err)
	}
	cur, _ := strong.Hash("pw")
	ok, upgrade, err = strong.Verify("pw", cur)
	if err != nil || !ok || upgrade {
		t.Fatalf("current hash: ok=%v upgrade=%v err=%v", ok, upgrade, err)
	}
	ok, upgrade, _ = strong.Verify("wrong", old)
	if ok || upgrade {
		t.Fatal("a wrong password must not request an upgrade")
	}
}

func TestPasswordLengthCap(t *testing.T) {
	h := NewHasher(Config{Time: 1, Memory: 8 * 1024, Threads: 1})
	long := strings.Repeat("a", MaxPasswordBytes+1)
	if _, err := h.Hash(long); err != ErrPasswordTooLong {
		t.Fatalf("Hash err = %v", err)
	}
	enc, _ := h.Hash("short")
	ok, up, err := h.Verify(long, enc)
	if ok || up || err != nil {
		t.Fatalf("over-long password must simply not match: %v %v %v", ok, up, err)
	}
	if _, err := h.Hash(strings.Repeat("a", MaxPasswordBytes)); err != nil {
		t.Fatalf("a password of exactly the cap must work: %v", err)
	}
}

func TestDummyVerifyCostsAboutOneVerification(t *testing.T) {
	h := NewHasher(Config{Time: 2, Memory: 32 * 1024, Threads: 1})
	enc, _ := h.Hash("pw")
	t0 := time.Now()
	_, _, _ = h.Verify("pw", enc)
	realCost := time.Since(t0)
	t0 = time.Now()
	if err := h.DummyVerify(context.Background(), "whatever"); err != nil {
		t.Fatal(err)
	}
	dummy := time.Since(t0)
	if dummy < realCost/3 {
		t.Fatalf("dummy (%v) is much cheaper than a real verify (%v): timing leaks account existence", dummy, realCost)
	}
}
