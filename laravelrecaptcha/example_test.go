package laravelrecaptcha_test

import (
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-recaptcha/laravelrecaptcha"
)

// ContactRequest is a form protected by reCAPTCHA v2 (anhskohbo/no-captcha).
type ContactRequest struct {
	Message string `json:"message"`
	Captcha string `json:"g-recaptcha-response"`
}

// Rules validates the v2 contact form. Captcha is implicit, so missing or blank
// tokens fail closed even without rule.Required.
func (f *ContactRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Captcha, laravelrecaptcha.Captcha()),
	)
}

// RegisterRequest is a form protected by reCAPTCHA v3 (josiasmontag/laravel-recaptchav3).
type RegisterRequest struct {
	Email   string `json:"email"`
	Captcha string `json:"g-recaptcha-response"`
}

// Rules validates the v3 registration form with action "register" and minimum
// score 0.5.
func (f *RegisterRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, rule.Email),
		rule.Field(&f.Captcha, laravelrecaptcha.V3Rule("register").MinScore(0.5)),
	)
}

// Example installs laravelrecaptcha in a Laravel for Go application with both
// v2 and v3 protected routes. It compiles in CI and does not run on its own.
func Example() {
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
