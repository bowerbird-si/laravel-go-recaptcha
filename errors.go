package recaptcha

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
)

// ErrorCode identifies a Google reCAPTCHA siteverify error code or a local
// validation or policy failure code.
type ErrorCode string

const (
	// Google documented siteverify error codes.

	// MissingInputSecret indicates the secret parameter is missing.
	MissingInputSecret ErrorCode = "missing-input-secret"
	// InvalidInputSecret indicates the secret parameter is invalid or malformed.
	InvalidInputSecret ErrorCode = "invalid-input-secret"
	// MissingInputResponse indicates the response parameter is missing.
	MissingInputResponse ErrorCode = "missing-input-response"
	// InvalidInputResponse indicates the response parameter is invalid or malformed.
	InvalidInputResponse ErrorCode = "invalid-input-response"
	// BadRequest indicates the request is invalid or malformed.
	BadRequest ErrorCode = "bad-request"
	// TimeoutOrDuplicate indicates the response is no longer valid (expired or used).
	TimeoutOrDuplicate ErrorCode = "timeout-or-duplicate"

	// Local fail-closed and policy error codes.

	// InternalError indicates a transport failure, timeout, non-200 status,
	// redirect, oversized body, or malformed JSON reply.
	InternalError ErrorCode = "internal-error"
	// ResponseMismatch indicates a verified response did not satisfy a claim check.
	ResponseMismatch ErrorCode = "response-mismatch"
	// ScoreTooLow indicates a v3 score was below the required threshold.
	ScoreTooLow ErrorCode = "score-too-low"
	// ActionMismatch indicates a v3 response action did not match the expected action.
	ActionMismatch ErrorCode = "action-mismatch"
	// HostnameMismatch indicates a response hostname did not match the allowed hostnames.
	HostnameMismatch ErrorCode = "hostname-mismatch"
	// MissingScore indicates a v3 response omitted the score field.
	MissingScore ErrorCode = "missing-score"
	// InvalidThreshold indicates a v3 minimum score threshold was outside [0, 1] or non-finite.
	InvalidThreshold ErrorCode = "invalid-threshold"
	// Unexpected indicates a failure without a more specific error code.
	Unexpected ErrorCode = "unexpected"
)

// IsConfigurationError reports whether c indicates a server-side secret key
// configuration problem rather than a visitor submission error.
func (c ErrorCode) IsConfigurationError() bool {
	return c == MissingInputSecret || c == InvalidInputSecret
}

// IsKnown reports whether c is one of Google's documented codes or a local
// package code. Unknown wire codes are redacted in formatted errors and logs.
func (c ErrorCode) IsKnown() bool {
	switch c {
	case MissingInputSecret,
		InvalidInputSecret,
		MissingInputResponse,
		InvalidInputResponse,
		BadRequest,
		TimeoutOrDuplicate,
		InternalError,
		ResponseMismatch,
		ScoreTooLow,
		ActionMismatch,
		HostnameMismatch,
		MissingScore,
		InvalidThreshold,
		Unexpected:
		return true
	default:
		return false
	}
}

// Sentinel errors returned directly by constructors/renderers or wrapped inside
// [*VerifyError] so callers can classify failures with [errors.Is].
var (
	// ErrMissingSecret indicates no secret key was configured.
	ErrMissingSecret = errors.New("recaptcha: missing secret key")
	// ErrInvalidSecret indicates a secret key was malformed or exceeded MaxKeyLen.
	ErrInvalidSecret = errors.New("recaptcha: invalid secret key")
	// ErrMissingSiteKey indicates no site key was supplied for HTML rendering.
	ErrMissingSiteKey = errors.New("recaptcha: missing site key")
	// ErrInvalidSiteKey indicates a site key was malformed or exceeded MaxKeyLen.
	ErrInvalidSiteKey = errors.New("recaptcha: invalid site key")
	// ErrInvalidToken indicates the response token was empty, oversized, or contained invalid bytes.
	ErrInvalidToken = errors.New("recaptcha: invalid response token")
	// ErrInvalidEndpoint indicates the origin or endpoint URL was not allowed.
	ErrInvalidEndpoint = errors.New("recaptcha: invalid origin or endpoint URL")
	// ErrInvalidOption indicates a client or verification option was invalid.
	ErrInvalidOption = errors.New("recaptcha: invalid option")
	// ErrInvalidAttr indicates an HTML attribute name, value, or duplicate was rejected.
	ErrInvalidAttr = errors.New("recaptcha: invalid HTML attribute")
	// ErrInvalidCallbackName indicates a JavaScript callback name was not a valid ASCII identifier.
	ErrInvalidCallbackName = errors.New("recaptcha: invalid callback identifier")
	// ErrInvalidLocale indicates a language/locale parameter was invalid.
	ErrInvalidLocale = errors.New("recaptcha: invalid locale")
	// ErrInvalidAction indicates a reCAPTCHA v3 action name was invalid.
	ErrInvalidAction = errors.New("recaptcha: invalid v3 action")
	// ErrInvalidFieldName indicates a reCAPTCHA v3 hidden input field name was invalid.
	ErrInvalidFieldName = errors.New("recaptcha: invalid field name")
	// ErrInvalidFormID indicates a reCAPTCHA v2 submit form ID was invalid.
	ErrInvalidFormID = errors.New("recaptcha: invalid form ID")
	// ErrInvalidElementID indicates a reCAPTCHA v3 hidden input element ID was invalid.
	ErrInvalidElementID = errors.New("recaptcha: invalid element ID")
	// ErrInvalidNonce indicates a CSP nonce attribute value was invalid.
	ErrInvalidNonce = errors.New("recaptcha: invalid CSP nonce")
	// ErrInvalidThreshold indicates a v3 minimum score threshold was non-finite, -0.0, or outside [0, 1].
	ErrInvalidThreshold = errors.New("recaptcha: invalid v3 score threshold")
	// ErrUnavailable indicates a transport, HTTP status, timeout, or response-parsing failure.
	ErrUnavailable = errors.New("recaptcha: siteverify unavailable or response malformed")
	// ErrRejected indicates Google returned success: false.
	ErrRejected = errors.New("recaptcha: verification rejected")
	// ErrMismatch indicates a verified response did not match an expected claim.
	ErrMismatch = errors.New("recaptcha: response claim mismatch")
	// ErrActionMismatch indicates a verified v3 response action did not match.
	ErrActionMismatch = errors.New("recaptcha: response action mismatch")
	// ErrHostnameMismatch indicates a verified response hostname did not match.
	ErrHostnameMismatch = errors.New("recaptcha: response hostname mismatch")
	// ErrScoreTooLow indicates a verified v3 response score was below the threshold.
	ErrScoreTooLow = errors.New("recaptcha: response score below threshold")
	// ErrMissingScore indicates a verified v3 response omitted the score field.
	ErrMissingScore = errors.New("recaptcha: v3 response missing score")
)

var sentinels = []error{
	ErrMissingSecret,
	ErrInvalidSecret,
	ErrInvalidToken,
	ErrInvalidEndpoint,
	ErrInvalidOption,
	ErrInvalidThreshold,
	ErrUnavailable,
	ErrRejected,
	ErrMismatch,
	ErrActionMismatch,
	ErrHostnameMismatch,
	ErrScoreTooLow,
	ErrMissingScore,
}

func isSentinel(err error) bool {
	return slices.Contains(sentinels, err)
}

// redactedCodes wraps error codes so formatting a dereferenced VerifyError
// value via %v, %+v, or %#v never reveals unknown wire strings while pointer
// methods on *VerifyError stay nil-safe.
type redactedCodes struct {
	list []ErrorCode
}

func (c redactedCodes) sanitizedList() []string {
	codes := c.list
	if len(codes) == 0 {
		codes = []ErrorCode{InternalError}
	}
	out := make([]string, len(codes))
	for i, code := range codes {
		if code.IsKnown() {
			out[i] = string(code)
		} else {
			out[i] = "unknown"
		}
	}
	return out
}

func (c redactedCodes) String() string {
	return "[" + strings.Join(c.sanitizedList(), ", ") + "]"
}

func (c redactedCodes) GoString() string {
	return c.String()
}

func (c redactedCodes) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

func (c redactedCodes) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

// VerifyError describes a failed token verification. Its Codes slice is never
// empty and its unwrap chain contains only sanitized package sentinels (plus
// context cancellation errors when applicable) — never secrets, tokens, raw
// URLs, transport errors, response bodies, or unknown error strings from the wire.
type VerifyError struct {
	kind   error
	extra  error
	ctxErr error
	detail string
	codes  *redactedCodes
}

// NewVerifyError builds the failure a custom verifier returns. kind must be one
// of the package's verification sentinels; nil or any other error becomes
// [ErrUnavailable] so external error text never leaks into logs. An empty codes
// slice yields [Unexpected].
func NewVerifyError(kind error, codes ...ErrorCode) *VerifyError {
	if !isSentinel(kind) {
		kind = ErrUnavailable
	}
	if len(codes) == 0 {
		codes = []ErrorCode{Unexpected}
	}
	var extra error
	if kind == ErrActionMismatch || kind == ErrHostnameMismatch {
		extra = ErrMismatch
	}
	return &VerifyError{
		kind:  kind,
		extra: extra,
		codes: &redactedCodes{list: slices.Clone(codes)},
	}
}

func newVerifyError(kind, extra, ctxErr error, detail string, codes ...ErrorCode) *VerifyError {
	if !isSentinel(kind) {
		kind = ErrUnavailable
	}
	if extra != nil && !isSentinel(extra) {
		extra = nil
	}
	if len(codes) == 0 {
		codes = []ErrorCode{Unexpected}
	}
	return &VerifyError{
		kind:   kind,
		extra:  extra,
		ctxErr: ctxErr,
		detail: detail,
		codes:  &redactedCodes{list: slices.Clone(codes)},
	}
}

// Codes returns a defensive copy of the verification error codes. The returned
// slice is guaranteed to be non-empty on any non-nil VerifyError.
func (e *VerifyError) Codes() []ErrorCode {
	if e == nil || e.codes == nil || len(e.codes.list) == 0 {
		return []ErrorCode{InternalError}
	}
	return slices.Clone(e.codes.list)
}

func (e *VerifyError) sanitizedMessage() string {
	if e == nil {
		return "<nil>"
	}
	kind := e.kind
	if kind == nil {
		kind = ErrUnavailable
	}
	base := kind.Error()
	if e.detail != "" {
		base += " (" + e.detail + ")"
	}
	var c redactedCodes
	if e.codes != nil {
		c = *e.codes
	}
	return base + " " + c.String()
}

// Error implements error without exposing secrets, tokens, or untrusted unknown
// error strings from the wire. Both nil pointers and zero-value VerifyError
// instances are safe to format without panicking.
func (e *VerifyError) Error() string {
	return e.sanitizedMessage()
}

// Unwrap returns the sanitized package sentinels and, when verification aborted
// due to caller cancellation or deadline, the corresponding context error.
func (e *VerifyError) Unwrap() []error {
	if e == nil {
		return nil
	}
	out := make([]error, 0, 3)
	kind := e.kind
	if kind == nil {
		kind = ErrUnavailable
	}
	out = append(out, kind)
	if e.extra != nil && e.extra != kind {
		out = append(out, e.extra)
	}
	if e.ctxErr != nil {
		out = append(out, e.ctxErr)
	}
	return out
}

// String implements fmt.Stringer using the sanitized representation and is nil-safe.
func (e *VerifyError) String() string {
	return e.sanitizedMessage()
}

// GoString implements fmt.GoStringer using the sanitized representation and is nil-safe.
func (e *VerifyError) GoString() string {
	if e == nil {
		return "(*recaptcha.VerifyError)(nil)"
	}
	return fmt.Sprintf("recaptcha.VerifyError(%q)", e.sanitizedMessage())
}

// Format implements fmt.Formatter so %v, %+v, and %#v cannot dump raw unexported
// error strings and nil pointers never panic.
func (e *VerifyError) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = f.Write([]byte(e.GoString()))
		return
	}
	_, _ = f.Write([]byte(e.sanitizedMessage()))
}

// LogValue implements slog.LogValuer with sanitized text only and is nil-safe.
func (e *VerifyError) LogValue() slog.Value {
	return slog.StringValue(e.sanitizedMessage())
}

// MarshalText implements encoding.TextMarshaler with sanitized text only and is nil-safe.
func (e *VerifyError) MarshalText() ([]byte, error) {
	return []byte(e.sanitizedMessage()), nil
}

// MarshalJSON implements json.Marshaler with sanitized text only and is nil-safe.
func (e *VerifyError) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", e.sanitizedMessage())), nil
}

// Codes extracts the error codes from err: nil for nil, a defensive copy of
// VerifyError.Codes() when err wraps [*VerifyError], or [InternalError] for any
// other non-nil error.
func Codes(err error) []ErrorCode {
	if err == nil {
		return nil
	}
	var ve *VerifyError
	if errors.As(err, &ve) && ve != nil {
		return ve.Codes()
	}
	return []ErrorCode{InternalError}
}

// ValidateToken checks token locally before any network request.
//
// Empty tokens return a [*VerifyError] wrapping [ErrInvalidToken] with
// [MissingInputResponse]. Tokens longer than [MaxTokenLen] bytes or containing
// whitespace, control bytes (< 0x21 or > 0x7E), or non-ASCII bytes return a
// [*VerifyError] wrapping [ErrInvalidToken] with [InvalidInputResponse].
// Unlike PHP's empty(), the literal string "0" is accepted as syntactically valid.
func ValidateToken(token string) error {
	if token == "" {
		return newVerifyError(ErrInvalidToken, nil, nil, "empty token", MissingInputResponse)
	}
	if !isPrintableASCIIBounded(token, MaxTokenLen) {
		return newVerifyError(ErrInvalidToken, nil, nil, "malformed token", InvalidInputResponse)
	}
	return nil
}

// IsValidScore reports whether score is a finite number in [0.0, 1.0] and is
// not negative zero (-0.0).
func IsValidScore(score float64) bool {
	if math.IsNaN(score) || math.IsInf(score, 0) || math.Signbit(score) {
		return false
	}
	return score >= 0.0 && score <= 1.0
}

// ValidateThreshold checks that minScore is a finite number in [0.0, 1.0] and
// is not negative zero (-0.0).
func ValidateThreshold(minScore float64) error {
	if !IsValidScore(minScore) {
		return newVerifyError(ErrInvalidThreshold, ErrInvalidOption, nil, "min score out of range", InvalidThreshold)
	}
	return nil
}
