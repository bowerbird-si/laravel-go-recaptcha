package recaptcha

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
)

const redactedText = "[REDACTED]"

var testV2SecretDigest = sha256.Sum256([]byte(TestV2SecretKey))

// Secret holds a Google reCAPTCHA secret key without exposing its value to
// formatting, structured logging, or text/JSON encoding.
//
// Its zero value represents a missing secret key. The raw key is stored behind
// an unexported pointer so enclosing structs formatted with %v, %+v, or %#v do
// not print the key bytes. Secret is not comparable with ==.
//
// PHP equivalent: config('captcha.secret') / config('recaptchav3.secret').
type Secret struct {
	_   [0]func() // prevent == comparison
	key *string
}

// NewSecret wraps key in a redacted Secret value. An empty string yields the
// zero Secret.
func NewSecret(key string) Secret {
	if key == "" {
		return Secret{}
	}
	copied := key
	return Secret{key: &copied}
}

// IsZero reports whether the secret key is empty.
func (s Secret) IsZero() bool {
	return s.key == nil || *s.key == ""
}

// Valid reports whether the secret is 1 to [MaxKeyLen] bytes of printable
// non-whitespace ASCII (0x21..=0x7E).
func (s Secret) Valid() bool {
	if s.IsZero() {
		return false
	}
	return isPrintableASCIIBounded(*s.key, MaxKeyLen)
}

// IsTestV2Key reports whether the secret is Google's publicly documented v2
// always-pass test secret key, compared in constant time via SHA-256 digests.
func (s Secret) IsTestV2Key() bool {
	if s.IsZero() {
		return false
	}
	sum := sha256.Sum256([]byte(*s.key))
	return subtle.ConstantTimeCompare(sum[:], testV2SecretDigest[:]) == 1
}

// Equal reports whether s and other hold the same, present key. A missing key
// is never equal to anything, missing or not. The two digests are compared in
// constant time, so a mismatch does not depend on where the keys differ; the
// digests themselves take time proportional to the keys' lengths.
func (s Secret) Equal(other Secret) bool {
	if s.IsZero() || other.IsZero() {
		return false
	}
	a := sha256.Sum256([]byte(*s.key))
	b := sha256.Sum256([]byte(*other.key))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// value returns the raw key for package-internal siteverify requests only.
func (s Secret) value() string {
	if s.key == nil {
		return ""
	}
	return *s.key
}

// String implements fmt.Stringer and always returns "[REDACTED]".
func (Secret) String() string {
	return redactedText
}

// GoString implements fmt.GoStringer and always returns a redacted representation.
func (Secret) GoString() string {
	return `recaptcha.Secret("[REDACTED]")`
}

// Format implements fmt.Formatter and writes "[REDACTED]" for every format verb,
// including %x and %d.
func (Secret) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(redactedText))
}

// LogValue implements slog.LogValuer and returns a redacted string value.
func (Secret) LogValue() slog.Value {
	return slog.StringValue(redactedText)
}

// MarshalText implements encoding.TextMarshaler and always emits "[REDACTED]".
func (Secret) MarshalText() ([]byte, error) {
	return []byte(redactedText), nil
}

// MarshalJSON implements json.Marshaler and always emits `"[REDACTED]"`.
func (Secret) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redactedText + `"`), nil
}
