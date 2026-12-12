package field

import (
	"strings"
	"unicode"
)

// NormalizeEmail folds full-width characters to ASCII, trims space and
// lowercases an email address.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(strings.Map(foldWidth, email)))
}

// NormalizePhoneE164 keeps digits and an optional leading '+' for E.164-style
// phones. Full-width and other decimal digits become ASCII 0-9.
func NormalizePhoneE164(phone string) string {
	phone = strings.TrimSpace(strings.Map(foldWidth, phone))
	if phone == "" {
		return ""
	}
	var b strings.Builder
	for i, r := range phone {
		if r == '+' && i == 0 {
			b.WriteRune('+')
			continue
		}
		if v, ok := digitValue(r); ok {
			b.WriteByte('0' + v)
		}
	}
	return b.String()
}

// foldWidth maps the full-width ASCII block and the ideographic space to ASCII.
func foldWidth(r rune) rune {
	switch {
	case r >= 0xFF01 && r <= 0xFF5E:
		return r - 0xFEE0
	case r == 0x3000:
		return ' '
	}
	return r
}

// digitValue returns the value of any Unicode decimal digit. Nd ranges come in
// runs of ten starting at zero.
func digitValue(r rune) (byte, bool) {
	for _, rg := range unicode.Nd.R16 {
		if r >= rune(rg.Lo) && r <= rune(rg.Hi) {
			return byte((r - rune(rg.Lo)) % 10), true //nolint:gosec // G115: the result is in 0..9
		}
	}
	for _, rg := range unicode.Nd.R32 {
		if r >= rune(rg.Lo) && r <= rune(rg.Hi) { //nolint:gosec // G115: Unicode code points fit in a rune
			return byte((r - rune(rg.Lo)) % 10), true //nolint:gosec // G115: the result is in 0..9
		}
	}
	return 0, false
}
