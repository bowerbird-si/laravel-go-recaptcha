# Migrating from PHP

Map calls, validation rules, config keys, and template helpers from `anhskohbo/no-captcha` and `josiasmontag/laravel-recaptchav3` to Go.

## Mapping table: `anhskohbo/no-captcha` (v2)

| PHP (`anhskohbo/no-captcha` 3.8.0) | Go (`recaptcha` / `laravelrecaptcha`) |
| --- | --- |
| `NoCaptcha::CLIENT_API` | `recaptcha.ClientAPI` |
| `NoCaptcha::VERIFY_URL` | `recaptcha.VerifyURL` |
| `config('captcha.sitekey')` / `NOCAPTCHA_SITEKEY` | `Config.V2SiteKey` / `NOCAPTCHA_SITEKEY` |
| `config('captcha.secret')` / `NOCAPTCHA_SECRET` | `Config.V2Secret` / `NOCAPTCHA_SECRET` |
| `config('captcha.options.timeout')` (`30`) | `Config.Timeout` (`30s`), `ConnectTimeout` (`5s`), `TotalTimeout` (`30s`) |
| `NoCaptcha::getJsLink($lang, $cb, $onload)` | `recaptcha.JSLink(...)` |
| `NoCaptcha::renderJs($lang, $cb, $onload)` | `recaptcha.RenderJS(...)` / `{{ recaptchaJS ... }}` |
| `NoCaptcha::display($attrs)` | `recaptcha.Display(siteKey, attrs...)` / `{{ recaptchaWidget ... }}` |
| `NoCaptcha::displayWidget($attrs)` | `recaptcha.DisplayWidget(siteKey, attrs...)` / `{{ recaptchaWidget ... }}` |
| `NoCaptcha::displaySubmit($id, $text, $attrs)` | `recaptcha.DisplaySubmit(siteKey, id, text, ...)` / `{{ recaptchaSubmit ... }}` |
| `NoCaptcha::verifyResponse($token, $ip)` | `v2.Verify(ctx, token, recaptcha.RemoteIP(ip))` / `laravelrecaptcha.VerifyV2(...)` |
| `NoCaptcha::verifyRequest($request)` | `v2.VerifyRequest(r)` / `laravelrecaptcha.VerifyRequest(r)` |
| `'g-recaptcha-response' => 'required\|captcha'` | `rule.Field(&f.Captcha, laravelrecaptcha.Captcha())` |
| `Form::macro('captcha', ...)` | `{{ recaptchaWidget ... }}` |
| `NoCaptcha::shouldReceive(...)` | `recaptchatest.New()` (`cfg.V2Verifier = fake.V2()`) |

## Mapping table: `josiasmontag/laravel-recaptchav3` (v3)

| PHP (`josiasmontag/laravel-recaptchav3` 1.0.5) | Go (`recaptcha` / `laravelrecaptcha`) |
| --- | --- |
| `config('recaptchav3.origin')` / `RECAPTCHAV3_ORIGIN` | `Config.Origin` / `RECAPTCHAV3_ORIGIN` (shared with v2) |
| `config('recaptchav3.sitekey')` / `RECAPTCHAV3_SITEKEY` | `Config.V3SiteKey` / `RECAPTCHAV3_SITEKEY` |
| `config('recaptchav3.secret')` / `RECAPTCHAV3_SECRET` | `Config.V3Secret` / `RECAPTCHAV3_SECRET` |
| `config('recaptchav3.locale')` / `RECAPTCHAV3_LOCALE` | `Config.V3Locale` / `RECAPTCHAV3_LOCALE` |
| `RecaptchaV3::sitekey()` | `laravelrecaptcha.V3SiteKey(ctx)` / `{{ recaptchaV3SiteKey }}` |
| `RecaptchaV3::initJs()` | `recaptcha.InitJS(siteKey, ...)` / `{{ recaptchaV3JS ... }}` |
| `RecaptchaV3::field($action, $name)` | `recaptcha.Field(siteKey, action, ...)` / `{{ recaptchaV3Field ... }}` |
| `RecaptchaV3::verify($token, $action)` | `v3.Verify(ctx, token, recaptcha.ExpectAction(action))` / `laravelrecaptcha.VerifyV3(...)` |
| `'g-recaptcha-response' => 'required\|recaptchav3:register,0.5'` | `rule.Field(&f.Captcha, laravelrecaptcha.V3Rule("register").MinScore(0.5))` |
| `RecaptchaV3::shouldReceive('verify')` | `recaptchatest.New()` (`cfg.V3Verifier = fake.V3()`) |

## Before and after

PHP (Laravel):

```php
$request->validate([
    'email' => 'required|email',
    'g-recaptcha-response' => 'required|recaptchav3:register,0.5',
]);
```

Go (Laravel for Go):

```go
type RegisterRequest struct {
	Email   string `json:"email"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *RegisterRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, rule.Email),
		rule.Field(&f.Captcha, laravelrecaptcha.V3Rule("register").MinScore(0.5)),
	)
}
```

## Deliberate differences and migration traps

Every `diverged` row in [`parity.toml`](../parity.toml) is an intentional security or Go-idiom change:

1. **No verified token cache (`nocaptcha.verify.cache`):** Verified tokens are never cached on the verifier; every call is verified with Google. Verify once per request rather than calling `VerifyV2` twice on the same token inside one handler.
2. **Implicit validation rules (`nocaptcha.rule.captcha.implicit`, `v3.rule.recaptchav3.implicit`):** PHP skips `captcha` and `recaptchav3` when the field is absent unless `required` is also listed. Both Go rules are implicit and fail closed on missing, blank, or non-string input.
3. **Escaped HTML, strict identifiers, and collision-free callbacks (`nocaptcha.js.render`, `nocaptcha.html.display-submit`, `nocaptcha.html.escaping`, `v3.html.init-js`, `v3.html.field`):** Every attribute, URL (`&amp;`), site key, button label, and inline JS string is escaped with `html/template`; `on*`, `style`, and `data-sitekey` attributes are rejected; callbacks, form IDs, field names, element IDs, and v3 actions (`^[A-Za-z0-9_/]+$`) are validated; and auto-generated v2 submit callbacks encode `_` as `__` and `-` as `_d` so `sign-up` (`onSubmitsign_dup`) and `signup` (`onSubmitsignup`) never collide.
4. **Missing keys fail closed (`nocaptcha.config.secret`, `nocaptcha.config.sitekey`, `v3.config.secret`, `v3.config.sitekey`):** Missing secrets fail locally with `missing-input-secret` without an HTTP call, missing site keys return `ErrMissingSiteKey` from view helpers, and production boot requires real keys (unless `APIOnly` skips site keys).
5. **Strict v3 action and score validation (`v3.verify.action`, `v3.verify.score`):** Expected actions always compare with exact string equality (never skipping `"0"` and never equating `"01"` with `"1"`). Wire scores must be exact JSON numbers in `[0, 1]`, and score `0.0` satisfies threshold `0.0`. Invalid `MinScore` values fail closed locally.
6. **Body-only `VerifyRequest` and token syntax bounds (`nocaptcha.verify.empty`, `nocaptcha.verify.request-helper`, `v3.verify.request`):** Tokens must be 1 to 2048 printable non-whitespace ASCII bytes (accepting `"0"` as syntactically valid). `VerifyRequest` reads only the HTTP request body and rejects query-only tokens.
7. **Fail-closed transport and parsing (`nocaptcha.verify.fail-closed`, `v3.verify.fail-closed`):** Redirects are never followed, bodies are capped at 64 KiB, duplicate JSON keys and malformed replies are rejected, and transport/non-200 errors return `ErrUnavailable` (`internal-error`).
8. **Shared validated origin, typed timeouts, and v3 locale (`nocaptcha.config.options`, `v3.config.origin`, `v3.config.locale`):** `RECAPTCHAV3_ORIGIN` applies to both v2 and v3 and requires `https://` or numeric loopback `http://`. Timeouts are typed Go durations (`ConnectTimeout`, `Timeout`, `TotalTimeout`). `RECAPTCHAV3_LOCALE` defaults to `""` without falling back to an application locale.
9. **English default messages (`nocaptcha.rule.captcha`, `v3.rule.recaptchav3`):** Rules return descriptive English messages keyed by `ErrorCode` instead of unlocalized `validation.captcha` / `validation.recaptchav3` keys; customize with `.Message(...)` or `.Messages(...)`.
10. **Template functions instead of `Form::macro` (`nocaptcha.provider.form-macro`):** Use `{{ recaptchaWidget ... }}` in `html/template` views.
