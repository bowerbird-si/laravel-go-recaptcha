# Troubleshooting

Diagnose startup failures, template rendering errors, validation rejections, and unexpected `internal-error` responses.

## Startup errors in `laravelrecaptcha.Package.Register`

### `no reCAPTCHA secret configured` in production

- **Cause:** `APP_ENV=production` is active and neither `NOCAPTCHA_SECRET` nor `RECAPTCHAV3_SECRET` (nor a custom verifier) is configured.
- **Fix:** Set `NOCAPTCHA_SECRET` and/or `RECAPTCHAV3_SECRET` to your real reCAPTCHA secret key(s).

### `NOCAPTCHA_SITEKEY equals a configured secret key`

- **Cause:** A site key matches a configured secret key. Site keys are rendered in public HTML.
- **Fix:** Check `.env` and ensure `NOCAPTCHA_SITEKEY` / `RECAPTCHAV3_SITEKEY` hold public site keys and `NOCAPTCHA_SECRET` / `RECAPTCHAV3_SECRET` hold private secret keys.

### `Google's public v2 test site key` or `test secret key` in production

- **Cause:** Google's publicly documented always-pass v2 test keys (`6LeIxAcTAAAA...`) are configured while `APP_ENV=production`.
- **Fix:** Replace the test keys with your site's own keys from the reCAPTCHA admin console.

### `NOCAPTCHA_SITEKEY is not set` in production for an API-only service

- **Cause:** A secret is set in production without a matching site key, and `Config.APIOnly` is false.
- **Fix:** Set `cfg.APIOnly = true` in `laravelrecaptcha.New(...)` when your Go backend renders no HTML widgets or fields.

### `RECAPTCHAV3_ORIGIN: recaptcha: invalid origin or endpoint URL`

- **Cause:** `RECAPTCHAV3_ORIGIN` uses plain `http://` with a DNS name (including `http://localhost`), carries credentials/query/fragment, or is malformed.
- **Fix:** Use `https://www.google.com/recaptcha`, `https://www.recaptcha.net/recaptcha`, or a numeric loopback address such as `http://127.0.0.1:8080` in tests.

### `RECAPTCHA_HOSTNAMES: recaptcha: invalid option`

- **Cause:** `RECAPTCHA_HOSTNAMES` contains an empty entry (for example `"example.com, "`) or non-printable ASCII characters.
- **Fix:** Remove trailing commas and blank entries from `RECAPTCHA_HOSTNAMES`.

## Template rendering errors

### `NOCAPTCHA_SITEKEY is not set: recaptcha: missing site key`

- **Cause:** `{{ recaptchaWidget }}` or `{{ recaptchaSubmit }}` ran without `NOCAPTCHA_SITEKEY` configured (or `{{ recaptchaV3JS }}` / `{{ recaptchaV3Field }}` without `RECAPTCHAV3_SITEKEY`).
- **Fix:** Configure the corresponding `*_SITEKEY` environment variable.

### `recaptcha: invalid HTML attribute`

- **Cause:** An attribute passed to `Display`, `DisplaySubmit`, or `recaptchaWidget` is not allowlisted (`on*`, `style`, `data-sitekey`), has invalid characters, or appears twice (case-insensitively).
- **Fix:** Remove event handlers and reserved attributes; pass `data-callback` with a valid ASCII JavaScript identifier (`^[A-Za-z_][A-Za-z0-9_]*$`).

### `recaptcha: invalid v3 action`

- **Cause:** The action passed to `Field` or `recaptchaV3Field` contains characters outside `^[A-Za-z0-9_/]+$` (for example hyphens or spaces).
- **Fix:** Use ASCII letters, digits, underscores, and slashes (such as `register` or `auth/login`).

## Runtime verification failures

### Verification fails with `internal-error` (`ErrUnavailable`)

- **Cause:** Network error, timeout, HTTP redirect (`3xx`), non-200 HTTP status, response body over 64 KiB, duplicate JSON keys, or malformed JSON.
- **Fix:** Verify outbound HTTPS reachability to `RECAPTCHAV3_ORIGIN`, confirm `RECAPTCHA_TIMEOUT` is adequate (default `30s`), and inspect network proxies or firewalls.

### Verification fails with `missing-input-response` on `VerifyRequest`

- **Cause:** The client sent `g-recaptcha-response` only in the URL query string or used an unsupported `Content-Type`.
- **Fix:** Send `g-recaptcha-response` in the HTTP request body (`application/x-www-form-urlencoded`, `multipart/form-data`, or `application/json`).

### Second call with the same token fails with `timeout-or-duplicate`

- **Cause:** Google reCAPTCHA tokens are single-use, and this package verifies every call freshly without caching verified tokens.
- **Fix:** Validate the token once per request rather than calling `VerifyV2` or the validation rule twice on the same submission.
