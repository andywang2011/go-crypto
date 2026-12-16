package pwhash_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/andywang2011/go-crypto/pwhash"
)

// Hash and Verify are the pair an application calls on sign-up and sign-in.
// The encoded string carries the algorithm, its parameters and the salt, so
// nothing else has to be stored alongside it.
func Example() {
	encoded, err := pwhash.Hash("correct horse battery staple")
	if err != nil {
		panic(err)
	}

	// Store `encoded` in the password column as is.
	fmt.Println(strings.SplitN(encoded, "$", 3)[1])

	ok, needsUpgrade, err := pwhash.Verify("correct horse battery staple", encoded)
	if err != nil {
		panic(err)
	}
	fmt.Println("ok:", ok, "needsUpgrade:", needsUpgrade)

	ok, _, err = pwhash.Verify("wrong password", encoded)
	if err != nil {
		panic(err)
	}
	fmt.Println("wrong password ok:", ok)

	// Output:
	// argon2id
	// ok: true needsUpgrade: false
	// wrong password ok: false
}

// A login handler must do the same amount of work whether or not the account
// exists, or the response time tells an attacker which emails are registered.
// DummyVerify burns a comparable amount of CPU for an unknown account.
func ExampleDummyVerify() {
	ctx := context.Background()

	lookup := func(email string) (hash string, found bool) {
		if email == "known@example.com" {
			h, err := pwhash.Hash("secret")
			if err != nil {
				panic(err)
			}
			return h, true
		}
		return "", false
	}

	login := func(email, password string) string {
		encoded, found := lookup(email)
		if !found {
			// Do not return early: hash something and discard the result.
			_ = pwhash.DummyVerify(ctx, password)
			return "invalid email or password"
		}
		ok, _, err := pwhash.Verify(password, encoded)
		if err != nil || !ok {
			return "invalid email or password"
		}
		return "signed in"
	}

	fmt.Println(login("known@example.com", "secret"))
	fmt.Println(login("known@example.com", "guess"))
	fmt.Println(login("nobody@example.com", "guess"))

	// Output:
	// signed in
	// invalid email or password
	// invalid email or password
}

// NewHasher bounds how many password hashes run at once. argon2id is
// deliberately memory-hungry, so an unbounded burst of logins is a
// denial-of-service risk against your own service.
func ExampleNewHasher() {
	h := pwhash.NewHasher(pwhash.Config{
		Time:          2,
		Memory:        19 * 1024, // 19 MiB, the OWASP minimum
		Threads:       1,
		MaxConcurrent: 4,
	})

	encoded, err := h.Hash("correct horse battery staple")
	if err != nil {
		panic(err)
	}
	ok, _, err := h.Verify("correct horse battery staple", encoded)
	if err != nil {
		panic(err)
	}
	fmt.Println(ok)
	// Output: true
}
