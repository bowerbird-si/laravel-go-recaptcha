# laravel-go-recaptcha

Go port of [`anhskohbo/no-captcha`](https://github.com/anhskohbo/no-captcha) (v2) and [`josiasmontag/laravel-recaptchav3`](https://github.com/josiasmontag/laravel-recaptchav3) (v3) for Go and Laravel for Go.

This module verifies Google reCAPTCHA v2 and v3 tokens over one shared HTTP client, renders escaped widget, submit-button, and v3 field markup using `html/template`, validates forms with implicit rules, and includes an in-memory testing fake.

| Package | What |
| --- | --- |
| `recaptcha` | Shared HTTP client, v2 and v3 verifiers, strict `siteverify` parser, HTML helpers, and default English messages. Standard library only. |
| `laravelrecaptcha` | Laravel for Go adapter: environment settings, implicit validation rules, `DontFlash`, client IP middleware, and template functions. |
| `recaptchatest` | Concurrent-safe in-memory fake for v2 and v3 tests. |

| If you want to... | Read |
| --- | --- |
| Install the module and protect your first v2 or v3 form | [Getting started](getting-started.md) |
| Configure keys, custom origins, locales, hostnames, and timeouts | [Configuration](configuration.md) |
| Use the `Captcha` and `V3Rule` rules or verify tokens directly | [Validation](validation.md) |
| Render v2 scripts, widgets, submit buttons, and v3 hidden fields | [Templates and HTML](templates.md) |
| Fake v2 and v3 verification in application tests | [Testing](testing.md) |
| Copy complete worked recipes for forms, APIs, and stdlib handlers | [Cookbook](cookbook.md) |
| Map PHP calls and config keys from `no-captcha` and `laravel-recaptchav3` | [Migrating from PHP](migrating-from-php.md) |
| Diagnose startup errors, template errors, and rejected tokens | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, escaping guarantees, and fail-closed controls | [Security](security.md) |

Community package, not affiliated with Laravel.
