package sign_test

import (
	"fmt"

	"github.com/andywang2011/go-crypto/sign"
)

// CanonicalString turns a parameter map into the one byte sequence both sides
// agree to sign. Without it the two ends can order the fields differently and
// every signature mismatches.
func ExampleCanonicalString() {
	params := map[string]string{
		"amount":    "19.99",
		"currency":  "USD",
		"order_id":  "A-1001",
		"timestamp": "1700000000",
	}

	// Sorted by key, whatever order the map yields.
	msg := sign.CanonicalString(params)
	fmt.Println(msg)

	signer := sign.HMACSHA256{Key: []byte("shared-webhook-secret")}
	sig, err := signer.Sign([]byte(msg))
	if err != nil {
		panic(err)
	}
	fmt.Println("signature:", sign.EncodeBase64(sig))

	// Output:
	// amount=19.99&currency=USD&order_id=A-1001&timestamp=1700000000
	// signature: VMnXeFl4lnwL6vCIt8kR6VjGnbQG/Zo4zz4gjtSsGmM=
}

// Verify is constant time, so a caller cannot learn a valid signature by
// measuring how long a wrong one takes to reject.
func ExampleHMACSHA256_Verify() {
	h := sign.HMACSHA256{Key: []byte("shared-webhook-secret")}
	msg := []byte("order_id=A-1001")

	sig, err := h.Sign(msg)
	if err != nil {
		panic(err)
	}

	fmt.Println("genuine:", h.Verify(msg, sig) == nil)
	fmt.Println("tampered body:", h.Verify([]byte("order_id=A-1002"), sig) == nil)

	wrongKey := sign.HMACSHA256{Key: []byte("not-the-secret")}
	fmt.Println("wrong key:", wrongKey.Verify(msg, sig) == nil)

	// Output:
	// genuine: true
	// tampered body: false
	// wrong key: false
}
