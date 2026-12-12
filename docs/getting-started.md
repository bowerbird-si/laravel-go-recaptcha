# Getting started

Install `laravel-go-recaptcha`, configure your v2 or v3 keys, and protect a form in Go or Laravel for Go in minutes.

## Prerequisites

- Go 1.27 or newer.
- A Google reCAPTCHA v2 site key and secret key (for `anhskohbo/no-captcha` flows), a reCAPTCHA v3 site key and secret key (for `josiasmontag/laravel-recaptchav3` flows), or both.
- For the Laravel adapter: `go.laravel.com` v0.3.0.

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-recaptcha
```

## Configure environment variables

Set the keys for the reCAPTCHA version(s) your application uses:

```dotenv
# reCAPTCHA v2 (checkbox or invisible)
NOCAPTCHA_SITEKEY=your-v2-site-key
NOCAPTCHA_SECRET=your-v2-secret-key

# reCAPTCHA v3 (score and action)
RECAPTCHAV3_SITEKEY=your-v3-site-key
RECAPTCHAV3_SECRET=your-v3-secret-key
```

## Protect forms in Laravel for Go

Register `laravelrecaptcha.New()` in `laravel.Options.Packages` and add `laravelrecaptcha.Captcha()` (v2) or `laravelrecaptcha.V3Rule("register").MinScore(0.5)` (v3) to your request struct:

```go
package main

import (
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-recaptcha/laravelrecaptcha"
)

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

func main() {
	pkg := laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
		cfg.Hostnames = []string{"example.com"}
	})

	laravel.Run(laravel.Options{
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/contact", func(r *web.Request) *web.Response {
					if _, err := r.Validate[ContactRequest](); err != nil {
						return web.Fail(err)
					}
					return web.Text("Message received.")
				})
				route.Post("/register", func(r *web.Request) *web.Response {
					if _, err := r.Validate[RegisterRequest](); err != nil {
						return web.Fail(err)
					}
					return web.Text("Registration received.")
				})
			},
		},
	})
}
```

Render the matching widget or hidden field in your HTML templates:

```html
<!-- reCAPTCHA v2 -->
{{ recaptchaJS }}
<form method="post" action="/contact">
  {{ csrfField }}
  <textarea name="message"></textarea>
  {{ recaptchaWidget "data-theme" "light" }}
  <button type="submit">Send</button>
</form>

<!-- reCAPTCHA v3 -->
{{ recaptchaV3JS }}
<form method="post" action="/register">
  {{ csrfField }}
  <input type="email" name="email">
  {{ recaptchaV3Field "register" }}
  <button type="submit">Register</button>
</form>
```

## Use without Laravel (standard library only)

The root package `recaptcha` imports only the Go standard library. Create one shared `*recaptcha.Client` and derive v2 and v3 verifiers from it:

```go
client, err := recaptcha.NewClient(recaptcha.WithHostnames("example.com"))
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
```

See [`example_test.go`](../example_test.go) and [`laravelrecaptcha/example_test.go`](../laravelrecaptcha/example_test.go) for the full compiled quick-start programs.

## Next

- [Configuration](configuration.md) for all environment variables, timeouts, origins, and production startup checks.
- [Validation](validation.md) for rule options, custom messages, and direct verification helpers.
- [Templates and HTML](templates.md) for all v2 and v3 rendering options and CSP nonce support.
- [Testing](testing.md) for using `recaptchatest.New()` without network calls.
