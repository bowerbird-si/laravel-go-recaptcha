package recaptcha_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

func TestParseResponseStrictRejections(t *testing.T) {
	t.Parallel()

	oversized := append([]byte(`{"success":true,"pad":"`), append(bytesRepeat('a', recaptcha.MaxResponseBytes), []byte(`"}`)...)...)

	cases := []struct {
		name   string
		status int
		body   []byte
	}{
		{"http 500", http.StatusInternalServerError, []byte(`{"success":true}`)},
		{"http 302", http.StatusFound, []byte(`{"success":true}`)},
		{"http 400", http.StatusBadRequest, []byte(`{"success":false}`)},
		{"empty body", http.StatusOK, nil},
		{"oversized body", http.StatusOK, oversized},
		{"invalid utf8", http.StatusOK, []byte("{\"success\":true,\"hostname\":\"\xff\"}")},
		{"non-object array", http.StatusOK, []byte(`[true]`)},
		{"trailing json", http.StatusOK, []byte(`{"success":true}{"extra":1}`)},
		{"trailing garbage", http.StatusOK, []byte(`{"success":true} garbage`)},
		{"missing success", http.StatusOK, []byte(`{}`)},
		{"string success", http.StatusOK, []byte(`{"success":"true"}`)},
		{"int success", http.StatusOK, []byte(`{"success":1}`)},
		{"null success", http.StatusOK, []byte(`{"success":null}`)},
		{"uppercase Success", http.StatusOK, []byte(`{"Success":true}`)},
		{"duplicate top key", http.StatusOK, []byte(`{"success":false,"success":true}`)},
		{"unicode escaped dup key", http.StatusOK, []byte(`{"\u0073uccess":false,"success":true}`)},
		{"nested duplicate key", http.StatusOK, []byte(`{"success":true,"meta":{"a":1,"a":2}}`)},
		{"success true with error codes", http.StatusOK, []byte(`{"success":true,"error-codes":["bad-request"]}`)},
		{"error codes null", http.StatusOK, []byte(`{"success":false,"error-codes":null}`)},
		{"error codes non-array", http.StatusOK, []byte(`{"success":false,"error-codes":"bad-request"}`)},
		{"error codes empty string", http.StatusOK, []byte(`{"success":false,"error-codes":[""]}`)},
		{"error codes non-string elem", http.StatusOK, []byte(`{"success":false,"error-codes":[123]}`)},
		{"score null", http.StatusOK, []byte(`{"success":true,"score":null}`)},
		{"score string", http.StatusOK, []byte(`{"success":true,"score":"0.9"}`)},
		{"score bool", http.StatusOK, []byte(`{"success":true,"score":true}`)},
		{"score negative zero", http.StatusOK, []byte(`{"success":true,"score":-0.0}`)},
		{"score negative int zero", http.StatusOK, []byte(`{"success":true,"score":-0}`)},
		{"score negative underflow", http.StatusOK, []byte(`{"success":true,"score":-1e-400}`)},
		{"score negative", http.StatusOK, []byte(`{"success":true,"score":-0.1}`)},
		{"score above one", http.StatusOK, []byte(`{"success":true,"score":1.5}`)},
		{"score tiny above one", http.StatusOK, []byte(`{"success":true,"score":1.00000000000000000001}`)},
		{"score huge exponent", http.StatusOK, []byte(`{"success":true,"score":1e999999999}`)},
		{"hostname non-string", http.StatusOK, []byte(`{"success":true,"hostname":123}`)},
		{"action non-string", http.StatusOK, []byte(`{"success":true,"action":123}`)},
		{"apk non-string", http.StatusOK, []byte(`{"success":true,"apk_package_name":false}`)},
		{"challenge_ts non-string", http.StatusOK, []byte(`{"success":true,"challenge_ts":123}`)},
		{"challenge_ts invalid", http.StatusOK, []byte(`{"success":true,"challenge_ts":"not-a-time"}`)},
		{"challenge_ts wide offset", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2026-12-12T00:00:00+25:00"}`)},
		{"deep nesting", http.StatusOK, []byte(`{"success":true,"x":` + strings.Repeat(`[`, 2000) + strings.Repeat(`]`, 2000) + `}`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp, err := recaptcha.ParseResponse(tc.status, tc.body)
			if err == nil {
				t.Fatalf("expected error, got resp=%+v", resp)
			}
			if resp.Success() {
				t.Fatal("failed parse must have resp.Success() == false")
			}
			if !errors.Is(err, recaptcha.ErrUnavailable) {
				t.Fatalf("expected ErrUnavailable, got %v", err)
			}
			codes := recaptcha.Codes(err)
			if len(codes) != 1 || codes[0] != recaptcha.InternalError {
				t.Fatalf("codes = %v, want [internal-error]", codes)
			}
		})
	}
}

func TestParseResponseValidScoresAndRedaction(t *testing.T) {
	t.Parallel()

	scoreCases := []struct {
		raw  string
		want float64
	}{
		{"0", 0.0},
		{"0.0", 0.0},
		{"0e0", 0.0},
		{"0.0e999", 0.0},
		{"1", 1.0},
		{"1.0", 1.0},
		{"1.00000000000000000000", 1.0},
		{"1e0", 1.0},
		{"0.5", 0.5},
		{"5e-1", 0.5},
		{"10e-1", 1.0},
		{"0.1e1", 1.0},
		{"1e-400", 0.0},
	}
	for _, tc := range scoreCases {
		body := []byte(`{"success":true,"score":` + tc.raw + `,"action":"register","hostname":"example.test","challenge_ts":"2026-12-12T00:00:00Z","unknown_field":{"nested":true}}`)
		resp, err := recaptcha.ParseResponse(http.StatusOK, body)
		if err != nil {
			t.Errorf("score %s unexpected error: %v", tc.raw, err)
			continue
		}
		got, ok := resp.Score()
		if !ok || got != tc.want || math.Signbit(got) {
			t.Errorf("score %s => (%v, %t), want (%v, true)", tc.raw, got, ok, tc.want)
		}
		if resp.Action() != "register" || !resp.HasAction() {
			t.Errorf("action = %q (%t), want register", resp.Action(), resp.HasAction())
		}
		if resp.Hostname() != "example.test" {
			t.Errorf("hostname = %q", resp.Hostname())
		}
		if !resp.ChallengeTS().Equal(time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("challenge_ts = %v", resp.ChallengeTS())
		}
		// Formatting must never leak wire hostname or action.
		for _, formatted := range []string{fmt.Sprintf("%v", resp), fmt.Sprintf("%+v", resp), fmt.Sprintf("%#v", resp)} {
			if strings.Contains(formatted, "example.test") || strings.Contains(formatted, "register") {
				t.Errorf("Response format leaked wire text: %q", formatted)
			}
		}
	}

	// Unknown wire error code must be redacted in VerifyError formatting, while Codes() keeps raw value.
	resp, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":false,"error-codes":["secret-wire-code-xyz"]}`))
	if !errors.Is(err, recaptcha.ErrRejected) || resp.Success() {
		t.Fatalf("expected ErrRejected, got %v", err)
	}
	if strings.Contains(err.Error(), "secret-wire-code-xyz") || strings.Contains(fmt.Sprintf("%#v", err), "secret-wire-code-xyz") {
		t.Fatalf("VerifyError leaked unknown wire code: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("expected 'unknown' placeholder in %q", err.Error())
	}
	if codes := recaptcha.Codes(err); len(codes) != 1 || codes[0] != "secret-wire-code-xyz" {
		t.Fatalf("raw Codes(err) = %v", codes)
	}
}

func TestV3StrictActionAndZeroScoreThreshold(t *testing.T) {
	t.Parallel()

	// Score 0.0 satisfies threshold 0.0.
	respZero := recaptcha.SuccessResponse().WithScore(0.0).WithAction("0")
	res, err := recaptcha.CheckV3Expectations(respZero, recaptcha.V3Expectations{
		Action:      "0",
		HasAction:   true,
		MinScore:    0.0,
		HasMinScore: true,
	})
	if err != nil || res.Score() != 0.0 {
		t.Fatalf("expected 0.0 >= 0.0 with action '0' to pass, got res=%v err=%v", res, err)
	}
	// Formatting V3Result must not expose raw action or hostname.
	resHost := recaptcha.SuccessResponse().WithScore(0.8).WithAction("sensitive_action").WithHostname("internal.host")
	v3r, err := recaptcha.CheckV3Expectations(resHost, recaptcha.V3Expectations{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	for _, s := range []string{fmt.Sprintf("%v", v3r), fmt.Sprintf("%+v", v3r), fmt.Sprintf("%#v", v3r)} {
		if strings.Contains(s, "sensitive_action") || strings.Contains(s, "internal.host") {
			t.Errorf("V3Result format leaked wire text: %q", s)
		}
	}

	// Action "0" must NOT be skipped, and "01" != "1".
	if _, err := recaptcha.CheckV3Expectations(
		recaptcha.SuccessResponse().WithScore(0.9).WithAction("other"),
		recaptcha.V3Expectations{Action: "0", HasAction: true},
	); !errors.Is(err, recaptcha.ErrActionMismatch) {
		t.Fatalf("expected ErrActionMismatch for action '0', got %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(
		recaptcha.SuccessResponse().WithScore(0.9).WithAction("1"),
		recaptcha.V3Expectations{Action: "01", HasAction: true},
	); !errors.Is(err, recaptcha.ErrActionMismatch) {
		t.Fatalf("expected ErrActionMismatch for '01' vs '1', got %v", err)
	}

	// Invalid thresholds fail closed.
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.1, 1.1, math.Copysign(0, -1)} {
		if _, err := recaptcha.CheckV3Expectations(
			recaptcha.SuccessResponse().WithScore(0.9),
			recaptcha.V3Expectations{MinScore: bad, HasMinScore: true},
		); !errors.Is(err, recaptcha.ErrInvalidThreshold) {
			t.Errorf("threshold %v expected ErrInvalidThreshold, got %v", bad, err)
		}
	}

	// Explicit empty/whitespace hostname expectation fails closed.
	if err := recaptcha.CheckV2Expectations(
		recaptcha.SuccessResponse().WithHostname("example.com"),
		recaptcha.V2Expectations{Hostnames: []string{"   "}},
	); !errors.Is(err, recaptcha.ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for blank hostname in V2Expectations, got %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(
		recaptcha.SuccessResponse().WithScore(0.9).WithHostname("example.com"),
		recaptcha.V3Expectations{Hostnames: []string{""}},
	); !errors.Is(err, recaptcha.ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for empty hostname in V3Expectations, got %v", err)
	}
}

func TestReleaseGateSecurityRegressions(t *testing.T) {
	t.Parallel()

	// 1. Response.MarshalJSON and V3Result.MarshalJSON must redact untrusted wire text;
	// MarshalWireJSON explicitly emits wire fields.
	resp := recaptcha.SuccessResponse().
		WithHostname("secret-host.internal").
		WithAction("sensitive_action").
		WithAPKPackageName("com.internal.app").
		WithScore(0.8)
	jsonBytes, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("json.Marshal(resp): %v", err)
	}
	for _, forbidden := range []string{"secret-host.internal", "sensitive_action", "com.internal.app"} {
		if strings.Contains(string(jsonBytes), forbidden) {
			t.Fatalf("Response.MarshalJSON leaked %q: %s", forbidden, jsonBytes)
		}
	}
	wireBytes, err := resp.MarshalWireJSON()
	if err != nil {
		t.Fatalf("MarshalWireJSON: %v", err)
	}
	if !strings.Contains(string(wireBytes), `"hostname":"secret-host.internal"`) {
		t.Fatalf("MarshalWireJSON missing hostname: %s", wireBytes)
	}
	v3Res, err := recaptcha.CheckV3Expectations(resp, recaptcha.V3Expectations{})
	if err != nil {
		t.Fatalf("CheckV3Expectations: %v", err)
	}
	v3JSON, err := json.Marshal(v3Res)
	if err != nil {
		t.Fatalf("json.Marshal(v3Res): %v", err)
	}
	for _, forbidden := range []string{"secret-host.internal", "sensitive_action"} {
		if strings.Contains(string(v3JSON), forbidden) {
			t.Fatalf("V3Result.MarshalJSON leaked %q: %s", forbidden, v3JSON)
		}
	}

	// 2. Zero-value and nil VerifyError must not panic; dereferenced value must redact unknown codes.
	var zeroVE recaptcha.VerifyError
	if msg := zeroVE.Error(); !strings.Contains(msg, "internal-error") {
		t.Fatalf("zero VerifyError.Error() = %q", msg)
	}
	if msg := fmt.Sprintf("%+v %#v", zeroVE, zeroVE); msg == "" {
		t.Fatal("empty zero VerifyError format")
	}
	var nilVE *recaptcha.VerifyError
	if msg := nilVE.Error(); msg != "<nil>" {
		t.Fatalf("nil VerifyError.Error() = %q", msg)
	}
	if msg := nilVE.String(); msg != "<nil>" {
		t.Fatalf("nil VerifyError.String() = %q", msg)
	}
	if msg := nilVE.GoString(); msg != "(*recaptcha.VerifyError)(nil)" {
		t.Fatalf("nil VerifyError.GoString() = %q", msg)
	}
	if lv := nilVE.LogValue().String(); lv != "<nil>" {
		t.Fatalf("nil VerifyError.LogValue() = %q", lv)
	}
	if _, err := nilVE.MarshalText(); err != nil {
		t.Fatalf("nil VerifyError.MarshalText(): %v", err)
	}
	if _, err := nilVE.MarshalJSON(); err != nil {
		t.Fatalf("nil VerifyError.MarshalJSON(): %v", err)
	}
	_ = fmt.Sprintf("%v %+v %#v", nilVE, nilVE, nilVE)

	_, wireErr := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":false,"error-codes":["secret-wire-token-999"]}`))
	var vePtr *recaptcha.VerifyError
	if !errors.As(wireErr, &vePtr) || vePtr == nil {
		t.Fatalf("expected *VerifyError, got %v", wireErr)
	}
	veVal := *vePtr
	vePtrJSON, _ := json.Marshal(vePtr)
	for _, out := range []string{
		fmt.Sprintf("%v", veVal),
		fmt.Sprintf("%+v", veVal),
		fmt.Sprintf("%#v", veVal),
		vePtr.String(),
		vePtr.GoString(),
		string(vePtrJSON),
	} {
		if strings.Contains(out, "secret-wire-token-999") {
			t.Fatalf("VerifyError leaked unknown wire code: %q", out)
		}
	}

	// 3. Hostname matching must be strictly ASCII case-insensitive (reject Unicode fold lookalikes).
	for _, unicodeHost := range []string{"e\u212aample.com", "examp\u017fe.com", "kelvin-\u212a.test"} {
		if err := recaptcha.CheckV2Expectations(
			recaptcha.SuccessResponse().WithHostname(unicodeHost),
			recaptcha.V2Expectations{Hostnames: []string{"ekample.com", "examplse.com", "kelvin-k.test"}},
		); !errors.Is(err, recaptcha.ErrHostnameMismatch) {
			t.Errorf("V2 accepted non-ASCII hostname %q", unicodeHost)
		}
		if _, err := recaptcha.CheckV3Expectations(
			recaptcha.SuccessResponse().WithScore(0.9).WithHostname(unicodeHost),
			recaptcha.V3Expectations{Hostnames: []string{"ekample.com", "examplse.com", "kelvin-k.test"}},
		); !errors.Is(err, recaptcha.ErrHostnameMismatch) {
			t.Errorf("V3 accepted non-ASCII hostname %q", unicodeHost)
		}
	}

	// 4. Wire score strictly below MinScore that rounds up in float64 must NOT pass MinScore,
	// including after a MarshalWireJSON -> ParseResponse round trip; decimal thresholds like 0.9 match 0.9.
	nearHalf, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":true,"score":0.49999999999999998,"action":"register"}`))
	if err != nil {
		t.Fatalf("ParseResponse nearHalf: %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(nearHalf, recaptcha.V3Expectations{
		Action: "register", HasAction: true, MinScore: 0.5, HasMinScore: true,
	}); !errors.Is(err, recaptcha.ErrScoreTooLow) {
		t.Fatalf("0.49999999999999998 passed MinScore(0.5); err=%v", err)
	}
	nearHalfWire, err := nearHalf.MarshalWireJSON()
	if err != nil {
		t.Fatalf("MarshalWireJSON nearHalf: %v", err)
	}
	nearHalfRT, err := recaptcha.ParseResponse(http.StatusOK, nearHalfWire)
	if err != nil {
		t.Fatalf("ParseResponse round-trip nearHalf: %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(nearHalfRT, recaptcha.V3Expectations{
		Action: "register", HasAction: true, MinScore: 0.5, HasMinScore: true,
	}); !errors.Is(err, recaptcha.ErrScoreTooLow) {
		t.Fatalf("round-tripped 0.49999999999999998 passed MinScore(0.5); wire=%s err=%v", nearHalfWire, err)
	}
	for _, exactDec := range []struct {
		raw string
		min float64
	}{
		{"0.1", 0.1},
		{"0.2", 0.2},
		{"0.3", 0.3},
		{"0.7", 0.7},
		{"0.9", 0.9},
	} {
		r, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":true,"score":`+exactDec.raw+`,"action":"register"}`))
		if err != nil {
			t.Fatalf("ParseResponse %s: %v", exactDec.raw, err)
		}
		if _, err := recaptcha.CheckV3Expectations(r, recaptcha.V3Expectations{
			Action: "register", HasAction: true, MinScore: exactDec.min, HasMinScore: true,
		}); err != nil {
			t.Errorf("exact decimal %s failed MinScore(%v): %v", exactDec.raw, exactDec.min, err)
		}
	}
	belowNine, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":true,"score":0.89999999999999999,"action":"register"}`))
	if err != nil {
		t.Fatalf("ParseResponse belowNine: %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(belowNine, recaptcha.V3Expectations{
		Action: "register", HasAction: true, MinScore: 0.9, HasMinScore: true,
	}); !errors.Is(err, recaptcha.ErrScoreTooLow) {
		t.Fatalf("0.89999999999999999 passed MinScore(0.9); err=%v", err)
	}
	nearOne, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":true,"score":0.99999999999999999,"action":"register"}`))
	if err != nil {
		t.Fatalf("ParseResponse nearOne: %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(nearOne, recaptcha.V3Expectations{
		Action: "register", HasAction: true, MinScore: 1.0, HasMinScore: true,
	}); !errors.Is(err, recaptcha.ErrScoreTooLow) {
		t.Fatalf("0.99999999999999999 passed MinScore(1.0); err=%v", err)
	}
	exactHalf, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":true,"score":0.5,"action":"register"}`))
	if err != nil {
		t.Fatalf("ParseResponse exactHalf: %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(exactHalf, recaptcha.V3Expectations{
		Action: "register", HasAction: true, MinScore: 0.5, HasMinScore: true,
	}); err != nil {
		t.Fatalf("exact 0.5 failed MinScore(0.5): %v", err)
	}
	aboveHalf, err := recaptcha.ParseResponse(http.StatusOK, []byte(`{"success":true,"score":0.50000000000000001,"action":"register"}`))
	if err != nil {
		t.Fatalf("ParseResponse aboveHalf: %v", err)
	}
	if _, err := recaptcha.CheckV3Expectations(aboveHalf, recaptcha.V3Expectations{
		Action: "register", HasAction: true, MinScore: 0.5, HasMinScore: true,
	}); err != nil {
		t.Fatalf("0.50000000000000001 failed MinScore(0.5): %v", err)
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
