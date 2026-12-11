package field

import "testing"

// I18-001: other digit and width forms of one number or address must not yield
// a second blind index.
func TestNormalizeFoldsDigitAndWidthForms(t *testing.T) {
	for _, in := range []string{"+８６１３８００１３８０００", "＋86 138-0013-8000", "+٨٦١٣٨٠٠١٣٨٠٠٠"} {
		if got := NormalizePhoneE164(in); got != "+8613800138000" {
			t.Errorf("NormalizePhoneE164(%q) = %q", in, got)
		}
	}
	if got := NormalizeEmail("　Ａlice＠Example．com "); got != "alice@example.com" {
		t.Errorf("NormalizeEmail = %q", got)
	}
}
