# Configuration

Configure reCAPTCHA v2 and v3 keys, shared origins, locales, hostnames, timeouts, and production startup checks.

## Widget and message languages

The v2 and v3 scripts use Laravel’s current language when [Google supports it](https://developers.google.com/recaptcha/docs/language).
For example, `fr_CA` becomes `fr-CA`. A regional tag can also use its supported base language.
An unsupported language leaves the choice to Google. A template argument takes priority,
followed by `RECAPTCHAV3_LOCALE` for v3. To translate a validation error, use the English
message as the key in Laravel’s language JSON file. Custom messages still win.

## Environment variables

`laravelrecaptcha.New()` reads these variables from `app.Env()` before applying any configure callbacks passed in code:

| Variable | Config field | Default | Notes |
| --- | --- | --- | --- |
| `NOCAPTCHA_SITEKEY` | `V2SiteKey` | `""` | Public v2 site key. Required by v2 HTML helpers and in production when `V2Secret` is set (unless `APIOnly` is true). |
| `NOCAPTCHA_SECRET` | `V2Secret` | zero `Secret` | Private v2 secret key. Never printed in logs or errors. |
| `RECAPTCHAV3_SITEKEY` | `V3SiteKey` | `""` | Public v3 site key. Required by v3 HTML helpers and in production when `V3Secret` is set (unless `APIOnly` is true). |
| `RECAPTCHAV3_SECRET` | `V3Secret` | zero `Secret` | Private v3 secret key. Never printed in logs or errors. |
| `RECAPTCHAV3_ORIGIN` | `Origin` | `https://www.google.com/recaptcha` | Shared base origin for both v2 and v3 (for example `https://www.recaptcha.net/recaptcha`). |
| `RECAPTCHAV3_LOCALE` | `V3Locale` | `""` | Optional `hl` language parameter for `recaptchaV3JS`. |
| `RECAPTCHA_HOSTNAMES` | `Hostnames` | `nil` | Comma-separated ASCII case-insensitive hostname allowlist. Empty accepts any hostname. |
| `RECAPTCHA_SEND_REMOTE_IP` | `SendRemoteIP` | `true` | Forwards Laravel's trusted-proxy resolved client IP as `remoteip`. |
| `RECAPTCHA_CONNECT_TIMEOUT` | `ConnectTimeout` | `5s` | Positive Go duration (`5s`, `500ms`) bounding TCP dial time. |
| `RECAPTCHA_TIMEOUT` | `Timeout` | `30s` | Positive Go duration bounding each `siteverify` HTTP request and body read. |
| `RECAPTCHA_TOTAL_TIMEOUT` | `TotalTimeout` | `30s` | Positive Go duration bounding one verification end to end. |

## Changing settings in code

Pass one or more callbacks to `laravelrecaptcha.New(...)` to override environment values or set code-only fields (`Messages`, `DontFlashFields`, `V2Verifier`, `V3Verifier`, `HTTPClient`, `APIOnly`):

```go
pkg := laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
	cfg.Hostnames = []string{"example.com", "www.example.com"}
	cfg.ConnectTimeout = 3 * time.Second
	cfg.Timeout = 10 * time.Second
	cfg.TotalTimeout = 10 * time.Second
	cfg.DontFlashFields = []string{"contact.g-recaptcha-response"}
})
```

## Origin rules

`Origin` applies to both v2 and v3 requests and script URLs. `recaptcha.ParseOrigin` trims trailing slashes and accepts only:

- `https://` URLs with a non-empty host; or
- `http://` URLs targeting a numeric loopback IP (`127.0.0.0/8` or `[::1]`) for local test servers.

DNS names over plain `http://` (including `http://localhost`), credentials, query strings, fragments, `@`, backslashes, `..` path segments, and control characters fail with `recaptcha.ErrInvalidEndpoint`. When the origin is numeric loopback, the default transport disables environment proxies (`Proxy = nil`).

## Timeout ordering

Startup and `recaptcha.NewClient` enforce:

```text
0 < ConnectTimeout <= Timeout <= TotalTimeout
```

Invalid durations fail with `recaptcha.ErrInvalidOption` at boot instead of waiting for a live request.

## Production startup checks

In every environment, `laravelrecaptcha` refuses to boot if any site key equals any configured secret key (compared in constant time via SHA-256 digests).

When `APP_ENV=production`, startup also fails if:

- neither a v2 nor a v3 secret/verifier is configured;
- `NOCAPTCHA_SITEKEY` or `RECAPTCHAV3_SITEKEY` is set without its matching secret/verifier;
- `NOCAPTCHA_SECRET` or `RECAPTCHAV3_SECRET` is set without its matching site key (unless `cfg.APIOnly = true`);
- any key is Google's publicly documented v2 always-pass test key (`TestV2SiteKey` or `TestV2SecretKey`);
- a `recaptchatest.Fake` verifier is installed.

Outside production, omitting a secret boots cleanly and installs a zero verifier that fails closed locally with `recaptcha.ErrMissingSecret` (`missing-input-secret`) without making HTTP calls.
