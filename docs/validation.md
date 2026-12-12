# Validation

Validate reCAPTCHA v2 and v3 tokens with implicit Laravel rules, customize failure messages, or verify tokens directly.

## Implicit rules

Both `laravelrecaptcha.Captcha()` (v2) and `laravelrecaptcha.V3Rule(action)` (v3) return `Implicit() == true`. Missing, blank, non-string, or malformed tokens fail closed locally without making an HTTP request, even if you omit `rule.Required`.

## reCAPTCHA v2 rule (`Captcha`)

Attach `laravelrecaptcha.Captcha()` to the `g-recaptcha-response` field on your request struct:

```go
type ContactRequest struct {
	Message string `json:"message"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *ContactRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Captcha, laravelrecaptcha.Captcha()),
	)
}
```

Available chainable options on `CaptchaRule`:

- `.Hostnames(hosts ...string)` overrides `RECAPTCHA_HOSTNAMES` for that field. Call `.Hostnames()` with no arguments to accept any hostname on that field.
- `.RemoteIP(ip string)` sends an explicit IP address instead of `SendRemoteIP` (`""` sends none).
- `.SendRemoteIP(bool)` overrides the application's `SendRemoteIP` setting for that field.
- `.Message(msg string)` replaces every failure message on that field with one fixed string.
- `.Messages(catalog recaptcha.Messages)` replaces the per-code message map for that field.

## reCAPTCHA v3 rule (`V3Rule`)

Attach `laravelrecaptcha.V3Rule(action)` to require an exact action match and a minimum score (defaulting to `0.5`):

```go
type RegisterRequest struct {
	Email   string `json:"email"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *RegisterRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, rule.Email),
		rule.Field(&f.Captcha, laravelrecaptcha.V3Rule("register").MinScore(0.7)),
	)
}
```

`RecaptchaV3Rule` checks:

1. **Threshold validity:** `MinScore` must be a finite number in `[0.0, 1.0]` and not `-0.0`. Invalid thresholds fail closed locally with `recaptcha.InvalidThreshold` without calling Google.
2. **Token syntax:** 1 to 2048 printable non-whitespace ASCII bytes.
3. **Strict action equality:** response `action` must be present and equal `action` byte-for-byte (`"0"` is never skipped and `"01"` never equals `"1"`).
4. **Score bounds and comparison:** wire `score` must be an exact JSON number in `[0, 1]` and `score >= minScore` (including `0.0 >= 0.0`).

`RecaptchaV3Rule` supports the same `.Hostnames(...)`, `.RemoteIP(...)`, `.SendRemoteIP(...)`, `.Message(...)`, and `.Messages(...)` methods as `CaptchaRule`.

## Direct verification helpers

Inside a Laravel for Go handler you can verify tokens directly:

```go
// v2 direct token verification
resp, err := laravelrecaptcha.VerifyV2(r.Context(), token, recaptcha.RemoteIP(r.IP()))

// v2 body-only HTTP request verification (ignores URL query params)
resp, err := laravelrecaptcha.VerifyRequest(r)

// v3 direct verification returning score and response metadata
res, err := laravelrecaptcha.VerifyV3(r.Context(), token,
	recaptcha.ExpectAction("checkout"),
	recaptcha.MinScore(0.6),
)
if err == nil {
	score := res.Score()
	_ = score
}
```

`VerifyRequest` extracts `g-recaptcha-response` strictly from the request body (`application/x-www-form-urlencoded`, `multipart/form-data`, or `application/json`) and rejects tokens supplied only in URL query strings.

## Error sentinels and codes

Every failed verification returns a `*recaptcha.VerifyError` whose `recaptcha.Codes(err)` slice is non-empty and whose `errors.Is` chain matches package sentinels:

| Sentinel | Error code | Trigger |
| --- | --- | --- |
| `ErrMissingSecret` | `missing-input-secret` | No secret key configured |
| `ErrInvalidSecret` | `invalid-input-secret` | Secret malformed or >256 bytes |
| `ErrInvalidToken` | `missing-input-response` / `invalid-input-response` | Empty, non-ASCII, whitespace, or >2048-byte token |
| `ErrRejected` | Google `error-codes` (or `unexpected`) | HTTP 200 with `"success": false` |
| `ErrUnavailable` | `internal-error` | Transport error, timeout, redirect, non-200, >64 KiB body, or malformed JSON |
| `ErrHostnameMismatch` / `ErrMismatch` | `hostname-mismatch` | Response hostname not in allowlist |
| `ErrActionMismatch` / `ErrMismatch` | `action-mismatch` | v3 response action missing or different |
| `ErrMissingScore` | `missing-score` | v3 response omitted `score` |
| `ErrScoreTooLow` | `score-too-low` | v3 `score < minScore` |
| `ErrInvalidThreshold` / `ErrInvalidOption` | `invalid-threshold` | Threshold outside `[0.0, 1.0]`, `-0.0`, or non-finite |
