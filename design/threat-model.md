# reCAPTCHA threat model

## Trust boundaries

Browsers and HTTP clients submit arbitrary `g-recaptcha-response` values, forge tokens, replay
spent tokens, omit fields, send non-string payloads, spoof forwarding headers, and submit oversized
bodies. The reCAPTCHA v2 secret key (`NOCAPTCHA_SECRET`), the v3 secret key (`RECAPTCHAV3_SECRET`),
and the verification policy (minimum v3 score, expected action, allowed hostnames) are server-side
assets. Google's `siteverify` endpoint (`https://www.google.com/recaptcha/api/siteverify` or a
configured `https://www.recaptcha.net/recaptcha/api/siteverify`) is an external network dependency
that can time out, fail transiently, redirect, or return malformed responses.

The client-side reCAPTCHA widget or script is only a browser signal. Security rests on server-side
token verification combined with the application's own rate limiting and authorization.

## Controls

### Fail-closed verification

Every one of the following fails closed and never passes:

- a transport error, disallowed endpoint, TLS failure, connection reset, or timeout (`InternalError`);
- any HTTP status other than `200`, including `3xx` redirects (redirects are disabled; `InternalError`);
- a response body exceeding 64 KiB (`MaxResponseBytes`), stopped while reading (`InternalError`);
- a response body that is not UTF-8, not a single RFC 7493 JSON object with no trailing data, or
  contains duplicate keys at any nesting depth including unicode-escaped duplicates (`InternalError`);
- deeply nested JSON exceeding the 128-level nesting limit (`InternalError`);
- `success` missing or not a JSON boolean (`"true"`, `1`, `null` are rejected), or `success: true`
  paired with non-empty `error-codes` (`InternalError`);
- `error-codes` that is not an array of non-empty strings, a present `score: null` or
  non-numeric/out-of-range wire `score` (validated in exact decimal before `float64` conversion so
  `-0.0`, `-1e-400`, and `1.00000000000000000001` are rejected), or any known optional field of the
  wrong type (`InternalError`);
- for v3, an absent `score` (`MissingScore`) or a threshold outside `[0.0, 1.0]`, `-0.0`, or `NaN`
  (`InvalidThreshold`).

Unknown JSON fields are skipped safely while still enforcing JSON syntax and rejecting nested
duplicate keys so future fields added by Google do not break verification.

### Bounded HTTP requests and origin restrictions

- By default, one dedicated `*http.Client` with its own cloned `*http.Transport` is built per
  `*recaptcha.Client` and shared between `*V2Verifier` and `*V3Verifier`, isolating verification
  requests from the application's default HTTP client. When a caller explicitly supplies a custom
  client via `WithHTTPClient` (or `Config.HTTPClient`), cookies are cleared and redirects are
  disabled on a shallow copy while the caller's underlying `http.RoundTripper` is retained and must
  be trusted with secret-bearing requests and context cancellation.
- Redirects are disabled (`CheckRedirect` returns `http.ErrUseLastResponse`), cookies are cleared
  (`Jar = nil`), and automatic retries are not performed.
- Configured `ConnectTimeout`, `Timeout`, and `TotalTimeout` are validated at construction and
  startup (`0 < ConnectTimeout <= Timeout <= TotalTimeout`).
- `Origin` requires `https://` with a non-empty host, or `http://` targeting a numeric loopback IP
  (`127.0.0.0/8` or `[::1]`) for local test servers. DNS names such as `http://localhost` are
  refused so host resolution cannot transmit secrets in cleartext. Credentials, query strings,
  fragments, and control characters are rejected. Numeric loopback origins disable environment
  proxies on the default transport (`Proxy = nil`).
- Every outbound `siteverify` request targets `origin.VerifyURL()` exclusively.

### Secret and token hygiene

- `Secret` stores its key behind an unexported pointer, is non-comparable (`==` is a compile error),
  and emits `[REDACTED]` across `fmt.Stringer`, `fmt.GoStringer`, `fmt.Formatter` (including `%+v`,
  `%#v`, `%x`, `%d`), `slog.LogValuer`, `encoding.TextMarshaler`, and `json.Marshaler`.
- `V2Verifier`, `V3Verifier`, and `laravelrecaptcha.Config` redact secrets across all formatting
  and encoding methods. `Config` also redacts any site key that matches a configured secret key
  (checked in constant time via SHA-256 digests).
- `Response`, `V3Result`, and `VerifyError` (both values and pointers) redact untrusted wire text
  across `fmt`, `slog`, `encoding.TextMarshaler`, and `encoding/json` (unknown error codes print as
  `"unknown"`); raw values remain available only via explicit accessors or `Response.MarshalWireJSON`.
- `laravelrecaptcha.Config` redacts both secrets and any site key matching a secret across `fmt`,
  `slog`, `encoding.TextMarshaler`, and `encoding/json`.
- Environment secret keys are read via `env.Lookup` before validation so startup errors never echo
  a mistyped secret value.
- `laravelrecaptcha.Package` registers `g-recaptcha-response` (and any configured `DontFlashFields`)
  in Laravel's `DontFlash` list so failed form submissions do not flash tokens back into session data.
- In `config.Production`, startup validation refuses missing secrets, Google's publicly documented
  v2 always-pass test keys (`TestV2SiteKey` / `TestV2SecretKey`), `recaptchatest.Fake` verifiers,
  and any configuration where a site key equals a secret key (which is refused in every environment).

### No verified token cache

Verified tokens are never cached on `Client`, `V2Verifier`, or `V3Verifier`. Every verification
call contacts Google's `siteverify` endpoint so each token is verified fresh on its own.

### Strict action and score verification (v3)

- Expected v3 actions always compare with exact string equality (`resp.HasAction() && resp.Action() == expected`),
  including `"0"` and numeric-looking strings.
- `score` and `MinScore` must be finite numbers in `[0.0, 1.0]` (excluding `-0.0`), and
  `score >= minScore` evaluates cleanly at `0.0`.

### Implicit validation and input bounds

- Both `laravelrecaptcha.Captcha()` and `laravelrecaptcha.V3Rule(...)` return `Implicit() == true`,
  so missing, blank, or non-string values fail closed even if `rule.Required` is omitted.
- Tokens must be 1 to 2048 bytes of printable non-whitespace ASCII (`0x21..=0x7E`); invalid tokens
  fail locally without making an HTTP request.
- `VerifyRequest` reads `g-recaptcha-response` strictly from the HTTP request body (form or JSON)
  and never accepts URL query parameters.
- `remoteip` in the Laravel adapter is captured from Laravel's `r.IP()` (which respects trusted
  proxies) and omitted when unspecified or invalid.

### Escaped HTML and safe inline scripts

- Every site key, URL (`&amp;`), attribute value, and button label rendered by `RenderJS`,
  `Display`, `DisplayWidget`, `DisplaySubmit`, `InitJS`, and `Field` is validated and escaped with
  Go's `html/template` escaping helpers (`template.HTMLEscapeString` and `template.JSEscapeString`).
- Attribute names are validated against strict per-element allowlists; `on*` event attributes,
  `style`, reserved `data-sitekey`, and case-insensitive duplicate attributes are rejected.
- Callback names (`^[A-Za-z_][A-Za-z0-9_]*$`), form IDs (`^[A-Za-z0-9_-]+$`), v3 actions
  (`^[A-Za-z0-9_/]+$`), field names (`^[A-Za-z0-9_.-]+$`), and element IDs (`^[A-Za-z0-9_-]+$`)
  are validated before rendering.
- Auto-generated v2 submit callback names use an injective encoding (`_` -> `__`, `-` -> `_d`) so
  distinct form IDs cannot collide on the same global handler; v3 fields receive unique IDs per
  field (monotonic atomic sequence in core, cryptographically random hex in the Laravel adapter).
- Optional CSP `nonce` attributes are supported on every rendered `<script>` tag and automatically
  inherited from `vite.CSPNonce(ctx)` in Laravel template helpers when not overridden.

### Test fake containment

- `recaptchatest.Fake` (and its `V2()` / `V3()` views) carries the `IsRecaptchaTestFake() bool`
  marker, and `laravelrecaptcha` refuses to boot any verifier carrying that marker in
  `config.Production`.

### Fuzzing

Six Go fuzz targets in `fuzz_test.go` exercise all untrusted input parsers (`FuzzParseResponse`,
`FuzzValidateToken`, `FuzzParseOrigin`, `FuzzExtractRequestToken`, `FuzzHTMLV2`, `FuzzHTMLV3`)
with committed corpora under `testdata/fuzz/`.
