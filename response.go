package recaptcha

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"
)

// Response holds the immutable result of a Google reCAPTCHA siteverify call.
//
// All fields are unexported and exposed through read-only accessors that return
// defensive copies so concurrent callers and test fakes cannot alias internal
// state. Its zero value represents a failed response (Success() == false).
// Formatting and logging redact untrusted wire text (hostname, action,
// apk_package_name, and unknown error codes).
type Response struct {
	success        bool
	errorCodes     []ErrorCode
	challengeTS    time.Time
	hostname       string
	apkPackageName string
	hasScore       bool
	score          float64
	rawScore       string
	hasAction      bool
	action         string
}

// NewResponse constructs a Response with the given success flag and error codes.
// To preserve fail-closed semantics, passing success=true with non-empty error
// codes yields a failed Response.
func NewResponse(success bool, errorCodes ...ErrorCode) Response {
	copied := slices.Clone(errorCodes)
	if success && len(copied) > 0 {
		success = false
	}
	return Response{
		success:    success,
		errorCodes: copied,
	}
}

// SuccessResponse returns a passing Response with no error codes.
func SuccessResponse() Response {
	return Response{success: true}
}

// FailureResponse returns a failed Response carrying errorCodes.
func FailureResponse(errorCodes ...ErrorCode) Response {
	return Response{
		success:    false,
		errorCodes: slices.Clone(errorCodes),
	}
}

// WithChallengeTS returns a copy of r with challenge_ts set to ts.
func (r Response) WithChallengeTS(ts time.Time) Response {
	r.challengeTS = ts.UTC()
	return r
}

// WithHostname returns a copy of r with hostname set.
func (r Response) WithHostname(hostname string) Response {
	r.hostname = hostname
	return r
}

// WithAPKPackageName returns a copy of r with apk_package_name set.
func (r Response) WithAPKPackageName(pkg string) Response {
	r.apkPackageName = pkg
	return r
}

// WithScore returns a copy of r with score set when score is valid in [0, 1].
// An invalid score (NaN, Inf, -0.0, < 0, > 1) clears the score so it cannot
// accidentally pass v3 verification.
func (r Response) WithScore(score float64) Response {
	if !IsValidScore(score) {
		r.hasScore = false
		r.score = 0
		r.rawScore = ""
		return r
	}
	r.hasScore = true
	r.score = score
	r.rawScore = ""
	return r
}

// WithAction returns a copy of r with action set.
func (r Response) WithAction(action string) Response {
	r.hasAction = true
	r.action = action
	return r
}

// Success reports whether Google verified the token.
func (r Response) Success() bool {
	return r.success
}

// ErrorCodes returns a defensive copy of the error codes reported for the response.
func (r Response) ErrorCodes() []ErrorCode {
	if len(r.errorCodes) == 0 {
		return []ErrorCode{}
	}
	return slices.Clone(r.errorCodes)
}

// ChallengeTS returns the UTC timestamp when the challenge was solved, or the
// zero time if Google did not return challenge_ts.
func (r Response) ChallengeTS() time.Time {
	return r.challengeTS
}

// Hostname returns the hostname where the challenge was served, if returned.
func (r Response) Hostname() string {
	return r.hostname
}

// APKPackageName returns the Android package name returned by Google, if any.
func (r Response) APKPackageName() string {
	return r.apkPackageName
}

// Score returns the v3 score in [0.0, 1.0] and true when present and valid,
// or (0, false) when absent.
func (r Response) Score() (float64, bool) {
	if !r.hasScore || !IsValidScore(r.score) {
		return 0, false
	}
	return r.score, true
}

// Action returns the v3 action returned by Google, or "" when absent.
func (r Response) Action() string {
	return r.action
}

// HasAction reports whether Google included a non-null action field.
func (r Response) HasAction() bool {
	return r.hasAction
}

type wireResponseJSON struct {
	Success        bool            `json:"success"`
	ErrorCodes     []string        `json:"error-codes,omitempty"`
	ChallengeTS    string          `json:"challenge_ts,omitempty"`
	Hostname       string          `json:"hostname,omitempty"`
	APKPackageName string          `json:"apk_package_name,omitempty"`
	Score          json.RawMessage `json:"score,omitempty"`
	Action         *string         `json:"action,omitempty"`
}

type redactedResponseJSON struct {
	Success    bool `json:"success"`
	HasScore   bool `json:"has_score"`
	ErrorCodes int  `json:"error_codes"`
}

// MarshalJSON encodes a redacted summary of r without exposing untrusted wire
// text (hostname, action, apk_package_name, or unknown error code strings).
// Use [Response.MarshalWireJSON] when you explicitly need the full Google wire
// JSON representation.
func (r Response) MarshalJSON() ([]byte, error) {
	return json.Marshal(redactedResponseJSON{
		Success:    r.success,
		HasScore:   r.hasScore,
		ErrorCodes: len(r.errorCodes),
	})
}

// MarshalText implements encoding.TextMarshaler without exposing untrusted wire text.
func (r Response) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// MarshalWireJSON explicitly encodes r in Google's full siteverify JSON format,
// including raw hostname, action, apk_package_name, and error codes.
func (r Response) MarshalWireJSON() ([]byte, error) {
	out := wireResponseJSON{
		Success:        r.success,
		Hostname:       r.hostname,
		APKPackageName: r.apkPackageName,
	}
	if len(r.errorCodes) > 0 {
		codes := make([]string, len(r.errorCodes))
		for i, c := range r.errorCodes {
			codes[i] = string(c)
		}
		out.ErrorCodes = codes
	}
	if !r.challengeTS.IsZero() {
		out.ChallengeTS = r.challengeTS.UTC().Format(time.RFC3339Nano)
	}
	if r.hasScore && IsValidScore(r.score) {
		if r.rawScore != "" {
			out.Score = json.RawMessage(r.rawScore)
		} else {
			out.Score = json.RawMessage(strconv.FormatFloat(r.score, 'g', -1, 64))
		}
	}
	if r.hasAction {
		a := r.action
		out.Action = &a
	}
	return json.Marshal(out)
}

// String implements fmt.Stringer without exposing untrusted wire text.
func (r Response) String() string {
	return fmt.Sprintf("recaptcha.Response{success:%t, has_score:%t, error_codes:%d}",
		r.success, r.hasScore, len(r.errorCodes))
}

// GoString implements fmt.GoStringer without exposing untrusted wire text.
func (r Response) GoString() string {
	return r.String()
}

// Format implements fmt.Formatter so %+v and %#v cannot dump untrusted wire text.
func (r Response) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(r.String()))
}

// LogValue implements slog.LogValuer without logging untrusted wire text.
func (r Response) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("success", r.success),
		slog.Bool("has_score", r.hasScore),
		slog.Int("error_codes", len(r.errorCodes)),
	)
}

// V3Result holds the verified result of a reCAPTCHA v3 verification, carrying
// the validated score in [0.0, 1.0] alongside the full [Response].
//
// Formatting and logging redact untrusted wire text (hostname, action, unknown
// error codes).
//
// PHP equivalent: numeric float return of RecaptchaV3::verify().
type V3Result struct {
	score float64
	resp  Response
}

// Score returns the verified reCAPTCHA v3 score in [0.0, 1.0].
func (r V3Result) Score() float64 {
	return r.score
}

// Action returns the verified response action, if present.
func (r V3Result) Action() string {
	return r.resp.Action()
}

// HasAction reports whether Google included an action field.
func (r V3Result) HasAction() bool {
	return r.resp.HasAction()
}

// Hostname returns the verified response hostname, if present.
func (r V3Result) Hostname() string {
	return r.resp.Hostname()
}

// ChallengeTS returns the verified challenge timestamp, or the zero time if absent.
func (r V3Result) ChallengeTS() time.Time {
	return r.resp.ChallengeTS()
}

// Response returns the underlying immutable [Response].
func (r V3Result) Response() Response {
	return r.resp
}

// String implements fmt.Stringer without exposing untrusted wire text.
func (r V3Result) String() string {
	return fmt.Sprintf("recaptcha.V3Result{score:%.2f, success:%t}", r.score, r.resp.success)
}

// GoString implements fmt.GoStringer without exposing untrusted wire text.
func (r V3Result) GoString() string {
	return r.String()
}

// Format implements fmt.Formatter so %+v and %#v cannot dump untrusted wire text.
func (r V3Result) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(r.String()))
}

// LogValue implements slog.LogValuer without logging untrusted wire text.
func (r V3Result) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Float64("score", r.score),
		slog.Bool("success", r.resp.success),
	)
}

// MarshalText implements encoding.TextMarshaler without exposing untrusted wire text.
func (r V3Result) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// MarshalJSON encodes a redacted summary of r without exposing untrusted wire text.
func (r V3Result) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Score   float64 `json:"score"`
		Success bool    `json:"success"`
	}{
		Score:   r.score,
		Success: r.resp.success,
	})
}

// V2Expectations configures post-verification claim checks enforced against a
// successful reCAPTCHA v2 response.
type V2Expectations struct {
	// Hostnames is an ASCII case-insensitive allowlist of expected response
	// hostnames. Empty slice accepts any hostname; any empty/blank entry fails
	// closed with [ErrInvalidOption].
	Hostnames []string
}

// V3Expectations configures post-verification claim checks enforced against a
// successful reCAPTCHA v3 response.
type V3Expectations struct {
	// Action is an exact expected response action when HasAction is true.
	Action string
	// HasAction enables strict equality checking against Action, including "0"
	// and numeric-looking strings.
	HasAction bool
	// MinScore is the minimum acceptable v3 score in [0.0, 1.0] when HasMinScore is true.
	MinScore float64
	// HasMinScore enables the score >= MinScore threshold check.
	HasMinScore bool
	// Hostnames is an ASCII case-insensitive allowlist of expected response
	// hostnames. Empty slice accepts any hostname; any empty/blank entry fails
	// closed with [ErrInvalidOption].
	Hostnames []string
}

// CheckV2Expectations verifies that resp succeeded and satisfies expect.
func CheckV2Expectations(resp Response, expect V2Expectations) error {
	if len(expect.Hostnames) > 0 {
		cleaned, err := NormalizeHostnames(expect.Hostnames)
		if err != nil {
			return newVerifyError(ErrInvalidOption, nil, nil, "invalid hostname expectation", InternalError)
		}
		if !resp.Success() {
			return failedResponseError(resp)
		}
		if resp.hostname == "" || !matchesHostname(resp.hostname, cleaned) {
			return newVerifyError(ErrHostnameMismatch, ErrMismatch, nil, "hostname", HostnameMismatch)
		}
		return nil
	}
	if !resp.Success() {
		return failedResponseError(resp)
	}
	return nil
}

// CheckV3Expectations verifies that resp succeeded, carries a valid score in
// [0.0, 1.0], and satisfies every action, score threshold, and hostname check
// configured in expect.
func CheckV3Expectations(resp Response, expect V3Expectations) (V3Result, error) {
	if expect.HasMinScore {
		if err := ValidateThreshold(expect.MinScore); err != nil {
			return V3Result{}, err
		}
	}
	var cleanedHostnames []string
	if len(expect.Hostnames) > 0 {
		var err error
		cleanedHostnames, err = NormalizeHostnames(expect.Hostnames)
		if err != nil {
			return V3Result{}, newVerifyError(ErrInvalidOption, nil, nil, "invalid hostname expectation", InternalError)
		}
	}

	if !resp.Success() {
		return V3Result{}, failedResponseError(resp)
	}

	if expect.HasAction {
		if !resp.hasAction || resp.action != expect.Action {
			return V3Result{}, newVerifyError(ErrActionMismatch, ErrMismatch, nil, "action", ActionMismatch)
		}
	}

	if len(cleanedHostnames) > 0 {
		if resp.hostname == "" || !matchesHostname(resp.hostname, cleanedHostnames) {
			return V3Result{}, newVerifyError(ErrHostnameMismatch, ErrMismatch, nil, "hostname", HostnameMismatch)
		}
	}

	score, ok := resp.Score()
	if !ok {
		return V3Result{}, newVerifyError(ErrMissingScore, nil, nil, "missing score", MissingScore)
	}

	if expect.HasMinScore {
		if resp.rawScore != "" {
			minDec := strconv.FormatFloat(expect.MinScore, 'f', -1, 64)
			if cmp, ok := compareNonNegDecimals(resp.rawScore, minDec); !ok || cmp < 0 {
				return V3Result{}, newVerifyError(ErrScoreTooLow, nil, nil, "score below threshold", ScoreTooLow)
			}
		} else if score < expect.MinScore {
			return V3Result{}, newVerifyError(ErrScoreTooLow, nil, nil, "score below threshold", ScoreTooLow)
		}
	}

	return V3Result{
		score: score,
		resp:  resp,
	}, nil
}

func failedResponseError(resp Response) *VerifyError {
	codes := resp.ErrorCodes()
	if len(codes) == 0 {
		codes = []ErrorCode{Unexpected}
	}
	return newVerifyError(ErrRejected, nil, nil, "", codes...)
}

func matchesHostname(actual string, allowed []string) bool {
	if !isPrintableASCIIBounded(actual, MaxKeyLen) {
		return false
	}
	for _, want := range allowed {
		if asciiEqualFold(actual, want) {
			return true
		}
	}
	return false
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
