# Cookbook

Complete worked recipes for protecting contact forms, invisible v2 buttons, v3 score-gated endpoints, custom origins, and standard-library handlers.

## 1. Contact form with reCAPTCHA v2 checkbox and `DontFlash`

**Goal:** Protect a web form with a visible v2 checkbox, preserve user input on validation failure, and keep the spent token out of flashed session data.

**Setup:** Configure `NOCAPTCHA_SITEKEY` and `NOCAPTCHA_SECRET`, and register `laravelrecaptcha.New()` in `laravel.Options.Packages`. `laravelrecaptcha` automatically adds `g-recaptcha-response` to `DontFlash`.

**Complete code:**

```go
type ContactForm struct {
	Message string `json:"message"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *ContactForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Captcha, laravelrecaptcha.Captcha()),
	)
}
```

```html
{{ recaptchaJS "lang" "en" }}
<form method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message">{{ old "message" }}</textarea>
  {{ recaptchaWidget "data-theme" "light" }}
  <button type="submit">Send</button>
</form>
```

**How it works and pitfalls:** Because `Captcha()` is implicit, omitting `g-recaptcha-response` fails validation without calling Google. When validation fails, Laravel flashes `message` back to the form while keeping `g-recaptcha-response` out of the session so a spent token is never re-submitted.

## 2. Invisible v2 submit button with CSP nonce

**Goal:** Protect a form with an invisible v2 submit button without relaxing your Content Security Policy.

**Setup:** Attach your request CSP nonce with `vite.WithCSPNonce` middleware and configure `NOCAPTCHA_SITEKEY` and `NOCAPTCHA_SECRET`.

**Complete code:**

```html
{{ recaptchaJS }}
<form id="newsletter-signup" method="post" action="/newsletter">
  {{ csrfField }}
  <input type="email" name="email" required>
  {{ recaptchaSubmit "newsletter-signup" "Subscribe" "data-badge" "inline" "class" "btn-primary" }}
</form>
```

**How it works and pitfalls:** Both `recaptchaJS` and `recaptchaSubmit` inherit `vite.CSPNonce(ctx)` automatically on their `<script>` tags. The auto-generated callback encodes `-` as `_d` (`onSubmitnewsletter_dsignup`), so hyphenated form IDs never collide with non-hyphenated ones. Pass `"data-callback" "myHandler"` if you manage submission in an external script file and want no inline `<script>` emitted.

## 3. Score-gated v3 registration with custom message

**Goal:** Require reCAPTCHA v3 action `"register"` with a minimum score of `0.7` and return a tailored validation message on rejection.

**Setup:** Configure `RECAPTCHAV3_SITEKEY` and `RECAPTCHAV3_SECRET`.

**Complete code:**

```go
type RegisterForm struct {
	Email   string `json:"email"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *RegisterForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, rule.Email),
		rule.Field(&f.Captcha, laravelrecaptcha.V3Rule("register").
			MinScore(0.7).
			Message("Automated submission check failed. Please try again.")),
	)
}
```

```html
{{ recaptchaV3JS }}
<form method="post" action="/register">
  {{ csrfField }}
  <input type="email" name="email" required>
  {{ recaptchaV3Field "register" }}
  <button type="submit">Create account</button>
</form>
```

**How it works and pitfalls:** Always match the action passed to `recaptchaV3Field` with the action passed to `V3Rule`. Google's v3 action syntax permits only ASCII letters, digits, underscores, and slashes (`^[A-Za-z0-9_/]+$`).

## 4. API-only backend verifying tokens from a separate frontend

**Goal:** Verify v2 and v3 tokens submitted to a JSON API in production without rendering server-side templates or setting site keys.

**Setup:** Set `APP_ENV=production`, `NOCAPTCHA_SECRET`, `RECAPTCHAV3_SECRET`, and `RECAPTCHA_HOSTNAMES=app.example.com`, and enable `cfg.APIOnly = true`.

**Complete code:**

```go
pkg := laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
	cfg.APIOnly = true
})
```

```go
route.Post("/api/checkout", func(r *web.Request) *web.Response {
	var body struct {
		Token string `json:"g-recaptcha-response"`
	}
	if err := r.JSONInto(&body); err != nil {
		return web.Fail(err)
	}
	res, err := laravelrecaptcha.VerifyV3(r.Context(), body.Token,
		recaptcha.ExpectAction("checkout"),
		recaptcha.MinScore(0.6),
		recaptcha.RemoteIP(r.IP()),
	)
	if err != nil {
		return web.Invalid(recaptcha.ResponseField, recaptcha.EnglishMessages().For(recaptcha.Codes(err)[0]))
	}
	return web.JSON(map[string]any{"score": res.Score()})
})
```

**How it works and pitfalls:** `cfg.APIOnly = true` lets production boot without `NOCAPTCHA_SITEKEY` or `RECAPTCHAV3_SITEKEY` while still requiring real secret keys and blocking Google test keys and test fakes.

## 5. Custom global origin (`recaptcha.net`) in regions where `google.com` is blocked

**Goal:** Route both v2 and v3 script tags and `siteverify` calls through `https://www.recaptcha.net/recaptcha`.

**Setup:** Set `RECAPTCHAV3_ORIGIN=https://www.recaptcha.net/recaptcha` in `.env`, or pass `recaptcha.WithOrigin("https://www.recaptcha.net/recaptcha")` to `recaptcha.NewClient`.

**Complete code:**

```go
client, err := recaptcha.NewClient(
	recaptcha.WithOrigin("https://www.recaptcha.net/recaptcha"),
	recaptcha.WithHostnames("example.com"),
)
if err != nil {
	log.Fatal(err)
}
v2, err := client.V2(recaptcha.NewSecret(os.Getenv("NOCAPTCHA_SECRET")))
if err != nil {
	log.Fatal(err)
}
v3, err := client.V3(recaptcha.NewSecret(os.Getenv("RECAPTCHAV3_SECRET")))
if err != nil {
	log.Fatal(err)
}
_, _ = v2, v3
```

**How it works and pitfalls:** One validated `Origin` governs both v2 and v3 verifiers and all script helpers (`recaptchaJS`, `recaptchaV3JS`). Plain `http://` origins are rejected unless they target a numeric loopback IP (`127.0.0.0/8` or `[::1]`).
