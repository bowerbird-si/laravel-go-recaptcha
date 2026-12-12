package recaptcha

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// rfc3339Timestamp matches an RFC 3339 date-time: YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM).
var rfc3339Timestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)

// validTimestampOffset checks that s ends with Z or an offset within ±23:59.
func validTimestampOffset(s string) bool {
	if strings.HasSuffix(s, "Z") {
		return true
	}
	offset := s[len(s)-6:]
	hour, err := strconv.Atoi(offset[1:3])
	if err != nil || hour > 23 {
		return false
	}
	minute, err := strconv.Atoi(offset[4:6])
	return err == nil && minute <= 59
}

// ParseResponse strictly decodes a Google reCAPTCHA siteverify HTTP response.
//
// It enforces:
//   - HTTP status 200 OK only (non-200 fails closed with [ErrUnavailable] / [InternalError]);
//   - body size 1..MaxResponseBytes (64 KiB) and valid UTF-8;
//   - a single top-level RFC 7493 JSON object with no trailing tokens or garbage;
//   - rejection of duplicate JSON keys at all nesting levels (including escaped names);
//   - exact lowercase "success" boolean field (true or false);
//   - "error-codes", when present, a JSON array of non-empty strings (a success
//     with non-empty error codes fails closed; the field may be omitted);
//   - "score", when present, an exact JSON number in [0, 1] validated in decimal
//     before float64 conversion (rejecting null, strings, -0.0, -1e-400, and
//     values strictly greater than 1);
//   - optional fields that are absent, null, or of their expected type:
//     challenge_ts (RFC 3339 string with offset within ±23:59; empty string
//     counts as absent), hostname, action, and apk_package_name (strings).
//
// On success:true, err is nil and Response.Success() is true. On success:false,
// Response.Success() is false and err wraps [ErrRejected] with non-empty codes
// (falling back to [Unexpected] when error-codes is empty or omitted).
func ParseResponse(status int, body []byte) (Response, error) {
	failUnavailable := func() (Response, error) {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, nil, "", InternalError)
	}

	if status != http.StatusOK {
		return failUnavailable()
	}
	if len(body) == 0 || len(body) > MaxResponseBytes || !utf8.Valid(body) {
		return failUnavailable()
	}

	dec := jsontext.NewDecoder(bytes.NewReader(body))

	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return failUnavailable()
	}

	var (
		hasSuccess     bool
		successVal     bool
		errorCodes     []ErrorCode
		challengeTS    time.Time
		hostname       string
		apkPackageName string
		hasScore       bool
		scoreVal       float64
		scoreRoundedUp bool
		hasAction      bool
		action         string
	)

	for {
		tok, err = dec.ReadToken()
		if err != nil {
			return failUnavailable()
		}
		if tok.Kind() == '}' {
			break
		}
		if tok.Kind() != '"' {
			return failUnavailable()
		}
		key := tok.String()

		switch key {
		case "success":
			valTok, err := dec.ReadToken()
			if err != nil {
				return failUnavailable()
			}
			switch valTok.Kind() {
			case 't':
				hasSuccess = true
				successVal = true
			case 'f':
				hasSuccess = true
				successVal = false
			default:
				return failUnavailable()
			}

		case "error-codes":
			codes, ok := readErrorCodesArray(dec)
			if !ok {
				return failUnavailable()
			}
			errorCodes = codes

		case "challenge_ts":
			s, isNull, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			if !isNull && s != "" {
				if !rfc3339Timestamp.MatchString(s) || !validTimestampOffset(s) {
					return failUnavailable()
				}
				parsed, err := time.Parse(time.RFC3339Nano, s)
				if err != nil {
					return failUnavailable()
				}
				challengeTS = parsed.UTC()
			}

		case "hostname":
			s, _, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			hostname = s

		case "apk_package_name":
			s, _, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			apkPackageName = s

		case "action":
			s, isNull, ok := readOptionalString(dec)
			if !ok {
				return failUnavailable()
			}
			if !isNull {
				hasAction = true
				action = s
			}

		case "score":
			if dec.PeekKind() != '0' {
				return failUnavailable()
			}
			raw, err := dec.ReadValue()
			if err != nil {
				return failUnavailable()
			}
			parsedScore, roundedUp, ok := parseExactWireScore(raw)
			if !ok {
				return failUnavailable()
			}
			hasScore = true
			scoreVal = parsedScore
			scoreRoundedUp = roundedUp

		default:
			// skipValueBounded validates RFC 7493 syntax, rejects nested
			// duplicate keys, and enforces a maximum nesting depth of 128.
			if !skipValueBounded(dec, maxJSONDepth) {
				return failUnavailable()
			}
		}
	}

	// Enforce strict EOF with no trailing JSON value or garbage bytes.
	if _, err := dec.ReadToken(); err != io.EOF {
		return failUnavailable()
	}

	if !hasSuccess {
		return failUnavailable()
	}

	if successVal {
		if len(errorCodes) > 0 {
			return failUnavailable()
		}
		return Response{
			success:        true,
			challengeTS:    challengeTS,
			hostname:       hostname,
			apkPackageName: apkPackageName,
			hasScore:       hasScore,
			score:          scoreVal,
			scoreRoundedUp: scoreRoundedUp,
			hasAction:      hasAction,
			action:         action,
		}, nil
	}

	codesForErr := errorCodes
	if len(codesForErr) == 0 {
		codesForErr = []ErrorCode{Unexpected}
	}
	resp := Response{
		success:        false,
		errorCodes:     errorCodes,
		challengeTS:    challengeTS,
		hostname:       hostname,
		apkPackageName: apkPackageName,
		hasScore:       hasScore,
		score:          scoreVal,
		scoreRoundedUp: scoreRoundedUp,
		hasAction:      hasAction,
		action:         action,
	}
	return resp, newVerifyError(ErrRejected, nil, nil, "", codesForErr...)
}

func readErrorCodesArray(dec *jsontext.Decoder) ([]ErrorCode, bool) {
	openTok, err := dec.ReadToken()
	if err != nil || openTok.Kind() != '[' {
		return nil, false
	}
	var codes []ErrorCode
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		if tok.Kind() == ']' {
			return codes, true
		}
		if tok.Kind() != '"' {
			return nil, false
		}
		s := tok.String()
		if s == "" {
			return nil, false
		}
		codes = append(codes, ErrorCode(s))
	}
}

const maxJSONDepth = 128

func skipValueBounded(dec *jsontext.Decoder, maxDepth int) bool {
	startDepth := dec.StackDepth()
	tok, err := dec.ReadToken()
	if err != nil {
		return false
	}
	if dec.StackDepth() > maxDepth {
		return false
	}
	if tok.Kind() != '{' && tok.Kind() != '[' {
		return true
	}
	for dec.StackDepth() > startDepth {
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		if dec.StackDepth() > maxDepth {
			return false
		}
	}
	return true
}

func readOptionalString(dec *jsontext.Decoder) (string, bool, bool) {
	tok, err := dec.ReadToken()
	if err != nil {
		return "", false, false
	}
	switch tok.Kind() {
	case 'n':
		return "", true, true
	case '"':
		return tok.String(), false, true
	default:
		return "", false, false
	}
}

// parseExactWireScore validates a raw JSON number token for exact mathematical
// bounds [0, 1] before converting to float64, rejecting negative values
// (including -0, -0.0, and -1e-400) and values strictly greater than 1
// (including 1.00000000000000000001).
//
// It also returns roundedUp == true when the exact decimal value was strictly
// less than the returned float64 (for example 0.49999999999999998 rounding up
// to 0.5), so CheckV3Expectations enforces exact threshold comparisons.
func parseExactWireScore(raw []byte) (float64, bool, bool) {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return 0, false, false
	}

	s := string(raw)
	mantissa := s
	expPart := ""
	hasExp := false
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		mantissa = s[:idx]
		expPart = s[idx+1:]
		hasExp = true
	}

	intPart := mantissa
	fracPart := ""
	if idx := strings.IndexByte(mantissa, '.'); idx >= 0 {
		intPart = mantissa[:idx]
		fracPart = mantissa[idx+1:]
		if intPart == "" || fracPart == "" {
			return 0, false, false
		}
	}
	if !allASCIIDigits(intPart) || (fracPart != "" && !allASCIIDigits(fracPart)) {
		return 0, false, false
	}

	var exp int64
	if hasExp {
		if expPart == "" {
			return 0, false, false
		}
		neg := false
		digits := expPart
		switch expPart[0] {
		case '-':
			neg = true
			digits = expPart[1:]
		case '+':
			digits = expPart[1:]
		}
		if digits == "" || !allASCIIDigits(digits) {
			return 0, false, false
		}
		const maxExpMag = 1_000_000
		var mag int64
		for i := range len(digits) {
			mag = mag*10 + int64(digits[i]-'0')
			if mag > maxExpMag {
				mag = maxExpMag
			}
		}
		if neg {
			exp = -mag
		} else {
			exp = mag
		}
	}

	// Scan digits across intPart + fracPart to locate the leading non-zero digit.
	firstIdx := -1
	var firstDigit byte
	otherNonZero := false
	totalDigits := len(intPart) + len(fracPart)
	for i := range totalDigits {
		var b byte
		if i < len(intPart) {
			b = intPart[i]
		} else {
			b = fracPart[i-len(intPart)]
		}
		if b != '0' {
			if firstIdx < 0 {
				firstIdx = i
				firstDigit = b
			} else {
				otherNonZero = true
			}
		}
	}

	if firstIdx < 0 {
		// Mathematically exact zero (0, 0.0, 0e99, etc.).
		return 0.0, false, true
	}

	// Place value of the leading non-zero digit is 10^leadExp.
	leadExp := int64(len(intPart)-1-firstIdx) + exp
	if leadExp > 0 {
		// Value is >= 10 > 1.
		return 0, false, false
	}
	if leadExp == 0 {
		// Value is in [1, 10): only exact 1 is allowed.
		if firstDigit != '1' || otherNonZero {
			return 0, false, false
		}
		return 1.0, false, true
	}

	// Mathematically strictly in (0, 1).
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		// Underflow of a positive value like 1e-400 rounds down to 0.0.
		if errors.Is(err, strconv.ErrRange) && f == 0.0 {
			return 0.0, false, true
		}
		return 0, false, false
	}
	if !IsValidScore(f) {
		return 0, false, false
	}
	if f == 0.0 {
		// Positive decimal rounded down to 0.0.
		return 0.0, false, true
	}
	if f == 1.0 {
		// Strictly less than 1.0 yet rounded up to 1.0.
		return 1.0, true, true
	}

	roundedUp := decimalStrictlyLessThanFloat(intPart, fracPart, exp, f)
	return f, roundedUp, true
}

// decimalStrictlyLessThanFloat reports whether the exact positive decimal value
// (intPart.fracPart * 10^exp, already proven to lie in (0, 1)) is strictly less
// than the exact rational value of f (in (0, 1)).
//
// Every IEEE-754 float64 in (0, 1) has an exact terminating decimal expansion
// of at most 1074 fractional digits (2^-1074 = 5^1074 * 10^-1074).
func decimalStrictlyLessThanFloat(intPart, fracPart string, exp int64, f float64) bool {
	const exactFracDigits = 1074
	rat := new(big.Rat).SetFloat64(f)
	if rat == nil {
		return false
	}
	// rat.FloatString(1074) produces "0." followed by exactFracDigits digits.
	fStr := rat.FloatString(exactFracDigits)
	fFrac := fStr[2:] // strip "0."

	// Align raw digits into positions 1..exactFracDigits after the decimal point.
	var rawFrac [exactFracDigits]byte
	for i := range rawFrac {
		rawFrac[i] = '0'
	}
	hasSticky := false

	intLen := int64(len(intPart))
	total := len(intPart) + len(fracPart)
	for i := range total {
		var b byte
		if i < len(intPart) {
			b = intPart[i]
		} else {
			b = fracPart[i-len(intPart)]
		}
		if b == '0' {
			continue
		}
		// Place value is 10^(intLen - 1 - i + exp); fractional position (1-based) is -(place).
		fracPos := -(intLen - 1 - int64(i) + exp)
		if fracPos < 1 {
			// Value >= 1 (unreachable for (0,1)), definitely not less than f.
			return false
		}
		if fracPos > exactFracDigits {
			hasSticky = true
			continue
		}
		rawFrac[fracPos-1] = b
	}

	for i := range exactFracDigits {
		if rawFrac[i] != fFrac[i] {
			return rawFrac[i] < fFrac[i]
		}
	}
	// Identical through all 1074 digits: raw is >= f (strictly > if hasSticky).
	_ = hasSticky
	return false
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
