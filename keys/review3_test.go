package keys

import (
	"reflect"
	"testing"
)

func TestKeyring_VersionsAreSorted(t *testing.T) {
	k := func() []byte { return make([]byte, 32) }
	r, err := NewKeyring(map[string][]byte{"v3": k(), "v1": k(), "v2": k()}, "v3")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if got := r.Versions(); !reflect.DeepEqual(got, []string{"v1", "v2", "v3"}) {
			t.Fatalf("Versions() = %v", got)
		}
	}
}

func TestLocalKEKProvider_KEKEquals(t *testing.T) {
	kek := make([]byte, 32)
	kek[0] = 7
	p, _ := NewLocalKEKProvider(kek)
	if !p.KEKEquals(kek) || p.KEKEquals(make([]byte, 32)) || p.KEKEquals(nil) {
		t.Fatal("KEKEquals wrong")
	}
}
