# laravel-go-recaptcha

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-recaptcha/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-recaptcha/actions/workflows/ci.yml) [![status: pre-release](https://img.shields.io/badge/status-pre--release-orange?style=flat)](#status-and-licence) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://github.com/bowerbird-si/laravel-go-recaptcha/blob/main/docs/index.md) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20105%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE)
<!-- /kit:badges -->

Go port of [`anhskohbo/no-captcha`](https://github.com/anhskohbo/no-captcha) (v2) and [`josiasmontag/laravel-recaptchav3`](https://github.com/josiasmontag/laravel-recaptchav3) (v3): Google reCAPTCHA v2 and v3 verification, implicit validation rules, escaped HTML helpers and a testing fake. Community package, not affiliated with Laravel.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

**Status:** in development, not released yet.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-recaptcha
```

```go
package recaptcha_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(recaptcha.Version != "")
	// Output: true
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [anhskohbo/no-captcha](https://github.com/anhskohbo/no-captcha) 3.8.0 (commit `43dd871ac4e6`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 40 | 15 | 25 | 0 | 105 | 2026-12-12 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-recaptcha/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

None yet. Every deliberate difference is listed here, with its reason.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-recaptcha/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-recaptcha` | `go.laravel.com` v0.3.0 | v0.3.0 | v0.3.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
29 tests · 105 PHP fixtures · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-recaptcha`](https://github.com/bowerbird-si/laravel-rust-recaptcha): the Rust version of this package.
- [`laravel-go-turnstile`](https://github.com/bowerbird-si/laravel-go-turnstile) ([docs](https://oss.bowerbird.si/go-turnstile/)): cloudflare Turnstile verification for Laravel for Go.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [anhskohbo/no-captcha](https://github.com/anhskohbo/no-captcha) 3.8.0 and [josiasmontag/laravel-recaptchav3](https://github.com/josiasmontag/laravel-recaptchav3) 1.0.5. Their MIT licence notices are preserved in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
