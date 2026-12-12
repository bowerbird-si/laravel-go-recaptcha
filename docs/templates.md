# Templates and HTML

Render escaped reCAPTCHA v2 scripts, checkbox widgets, invisible submit buttons, and reCAPTCHA v3 scripts and hidden fields with automatic CSP nonces.

## Laravel template functions

`laravelrecaptcha.Package` registers seven functions in Laravel's `html/template` function map:

| Template function | Core function | PHP equivalent |
| --- | --- | --- |
| `{{ recaptchaJS ... }}` | `recaptcha.RenderJS(...)` | `NoCaptcha::renderJs(...)` |
| `{{ recaptchaWidget ... }}` | `recaptcha.Display(...)` | `NoCaptcha::display(...)` / `displayWidget(...)` |
| `{{ recaptchaSubmit formID ... }}` | `recaptcha.DisplaySubmit(...)` | `NoCaptcha::displaySubmit(...)` |
| `{{ recaptchaSiteKey }}` | — | `config('captcha.sitekey')` |
| `{{ recaptchaV3JS ... }}` | `recaptcha.InitJS(...)` | `RecaptchaV3::initJs()` |
| `{{ recaptchaV3Field action ... }}` | `recaptcha.Field(...)` | `RecaptchaV3::field(...)` |
| `{{ recaptchaV3SiteKey }}` | — | `RecaptchaV3::sitekey()` |

### reCAPTCHA v2 checkbox widget

```html
{{ recaptchaJS "lang" "en" }}
<form method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message"></textarea>
  {{ recaptchaWidget "data-theme" "dark" "class" "mt-4" }}
  <button type="submit">Send</button>
</form>
```

For explicit rendering with a JavaScript callback, pass `"onload"`:

```html
{{ recaptchaJS "lang" "fr" "onload" "initRecaptcha" }}
```

Or pass `"callback" "true"` to use the default `onloadCallBack` identifier.

### reCAPTCHA v2 invisible submit button

```html
{{ recaptchaJS }}
<form id="contact-form" method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message"></textarea>
  {{ recaptchaSubmit "contact-form" "Send message" "data-badge" "inline" "class" "btn" }}
</form>
```

When you do not pass `data-callback`, `recaptchaSubmit` generates a collision-free callback name (`onSubmit` + form ID with `_` encoded as `__` and `-` encoded as `_d`, so `sign-up` becomes `onSubmitsign_dup` and never collides with `signup`) and appends the matching `<script>` tag. Passing a custom `"data-callback" "myHandler"` omits the inline script completely.

### reCAPTCHA v3 script and hidden field

```html
{{ recaptchaV3JS }}
<form method="post" action="/register">
  {{ csrfField }}
  <input type="email" name="email">
  {{ recaptchaV3Field "register" }}
  <button type="submit">Register</button>
</form>
```

Optional key-value pairs on `recaptchaV3JS`:

- `"locale" "de"` overrides `RECAPTCHAV3_LOCALE` for this tag.
- `"nonce" "custom-nonce"` overrides the request's CSP nonce.

Optional key-value pairs on `recaptchaV3Field`:

- `"name" "captcha_token"` overrides the hidden input name (default `g-recaptcha-response`).
- `"id" "register-captcha"` sets a fixed element ID. When omitted, `recaptchaV3Field` generates a random 16-character hex suffix (`<name>-<hex>`).
- `"nonce" "custom-nonce"` overrides the request's CSP nonce.

## CSP nonces

Every `<script>` tag emitted by `recaptchaJS`, `recaptchaSubmit`, `recaptchaV3JS`, and `recaptchaV3Field` inherits `vite.CSPNonce(ctx)` automatically when no `"nonce"` option is passed. In standalone Go, pass `WithV2Nonce`, `WithSubmitNonce`, `WithV3Nonce`, or `WithFieldNonce`.

## Escaping and allowlist rules

All helpers validate and escape everything they emit using Go's `html/template` escaping helpers:

- Every attribute value, script URL (`&amp;`), site key, and button label is HTML-escaped.
- Inline JavaScript string literals in `DisplaySubmit` and `Field` are escaped with `template.JSEscapeString`.
- Attribute names are checked against strict allowlists: `on*` event attributes, `style`, reserved `data-sitekey`, and case-insensitive duplicate attributes fail with `recaptcha.ErrInvalidAttr`.
- Callback names match `^[A-Za-z_][A-Za-z0-9_]*$`, form IDs and element IDs match `^[A-Za-z0-9_-]+$`, field names match `^[A-Za-z0-9_.-]+$`, and v3 actions match Google's `^[A-Za-z0-9_/]+$` syntax.
- Missing site keys return an error wrapping `recaptcha.ErrMissingSiteKey` naming `NOCAPTCHA_SITEKEY` or `RECAPTCHAV3_SITEKEY` instead of emitting empty attributes.
