# Security

Review the trust boundaries, fail-closed guarantees, secret handling, and application responsibilities for `laravel-go-recaptcha`.

See the full [threat model](../design/threat-model.md) for detailed control mappings and the [security policy](../SECURITY.md) for private vulnerability reporting.

## What this package enforces

- **Fail-closed verification:** Transport errors, timeouts, HTTP redirects (`3xx` is never followed), non-200 statuses, bodies over 64 KiB, non-UTF-8 bodies, trailing JSON tokens, JSON nested deeper than 128 levels, duplicate JSON keys at any depth (including unicode-escaped duplicates), non-boolean `success`, `success: true` alongside non-empty `error-codes`, and missing, non-numeric, or out-of-range v3 scores (validated in exact decimal before `float64` conversion) all fail closed as `recaptcha.ErrUnavailable` (`internal-error`) or `recaptcha.ErrMissingScore`.
- **Isolated shared HTTP client:** By default, one `*recaptcha.Client` with its own cloned `*http.Transport` backs both `*V2Verifier` and `*V3Verifier`, with cookies cleared (`Jar = nil`), redirects disabled, validated `ConnectTimeout <= Timeout <= TotalTimeout`, and environment proxies disabled for numeric loopback origins. When a custom client is supplied with `WithHTTPClient` (or `Config.HTTPClient`), cookies are cleared and redirects remain disabled while the caller's underlying `RoundTripper` is retained and must be trusted.
- **Secret and token hygiene:** `recaptcha.Secret` is non-comparable and redacts to `[REDACTED]` in `fmt` (every verb including `%+v`, `%#v`, `%x`, `%d`), `log/slog`, `encoding.TextMarshaler`, and `encoding/json`. `V2Verifier`, `V3Verifier`, and `laravelrecaptcha.Config` redact secrets (and any site key matching a secret in constant time) across formatting, logging, and JSON/text serialization. `Response`, `V3Result`, and `VerifyError` (both values and pointers) redact untrusted wire strings across formatting, logging, and default JSON/text serialization; full wire JSON is explicit via `Response.MarshalWireJSON`. Environment secrets are read via `env.Lookup` so startup errors never echo mistyped secrets.
- **No verified token cache:** Verified tokens are never cached on the verifier; every verification contacts Google so each token is checked on its own.
- **Strict v3 action and score checks:** Expected actions compare with exact string equality (including `"0"` and numeric-looking strings). Wire scores and `MinScore` thresholds must be finite numbers in `[0.0, 1.0]` (excluding `-0.0`), and `0.0 >= 0.0` evaluates cleanly.
- **Implicit validation and body-only extraction:** Both `Captcha()` and `V3Rule(...)` are implicit rules rejecting missing, blank, non-string, or >2048-byte tokens locally. `VerifyRequest` reads tokens strictly from the request body and ignores URL query parameters.
- **Escaped HTML and CSP nonces:** Every attribute, URL (`&amp;`), site key, button label, and inline JS string literal is validated and escaped using `html/template`. Event handlers (`on*`), `style`, and reserved `data-sitekey` are rejected. Auto-generated v2 submit callbacks use injective encoding (`_` -> `__`, `-` -> `_d`), and all script tags inherit `vite.CSPNonce(ctx)` in Laravel templates.
- **Session flash protection:** `laravelrecaptcha` adds `g-recaptcha-response` (plus any `DontFlashFields`) to `DontFlash` so failed submissions do not flash tokens back into sessions.
- **Production guards:** `APP_ENV=production` refuses missing secrets, Google's public v2 test keys, `recaptchatest.Fake`, and secret/sitekey reuse (refused in all environments).
- **Fuzz testing:** Six Go fuzz targets in [`fuzz_test.go`](../fuzz_test.go) cover response parsing, token validation, origin parsing, HTTP request-body extraction, and v2/v3 HTML rendering with committed seed corpora under `testdata/fuzz/`.

## What your application must still do

- **Rate limit endpoints:** reCAPTCHA reduces automated abuse but does not replace rate limiting, account lockout, or authentication.
- **Configure trusted proxies:** `RECAPTCHA_SEND_REMOTE_IP` forwards Laravel's `r.IP()`. Ensure Laravel's trusted proxy configuration matches your load balancer or reverse proxy so spoofed `X-Forwarded-For` headers are not trusted.
- **Set `RECAPTCHA_HOSTNAMES`:** Restrict accepted response hostnames in production so tokens generated for another domain under the same key cannot be replayed against your site.
- **Deploy a strict CSP:** Provide a per-request CSP nonce via `vite.WithCSPNonce` so rendered `<script>` tags inherit it automatically.
- **Report vulnerabilities privately:** Follow [SECURITY.md](../SECURITY.md) to use GitHub private vulnerability reporting; never open a public issue for a security bug.
