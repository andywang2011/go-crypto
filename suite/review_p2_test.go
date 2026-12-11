package suite

import "testing"

// B28: a later import cannot replace a registered suite.
func TestB28_DuplicateSuiteRejected(t *testing.T) {
	s, err := Get(Global)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate registration accepted")
		}
	}()
	Register(s)
}
