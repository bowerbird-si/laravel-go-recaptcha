# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-12

Requires Go 1.27 and `go.laravel.com` v0.3.0 (for `laravelrecaptcha`).

### Added

- Framework-free, stdlib-only root package `recaptcha`: `Secret` and `Origin` validation, one shared `*Client` backing `*V2Verifier` and `*V3Verifier`, strict `encoding/json/jsontext` `ParseResponse` with exact decimal v3 score validation, body-only `ExtractRequestToken` and `VerifyRequest`, `html/template`-escaped v2/v3 HTML helpers (`JSLink`, `RenderJS`, `Display`, `DisplayWidget`, `DisplaySubmit`, `InitJS`, `Field`) with CSP nonce support, and default English `Messages`.
- Laravel for Go v0.3.0 adapter `laravelrecaptcha`: environment configuration (`NOCAPTCHA_*`, `RECAPTCHAV3_*`, `RECAPTCHA_*`) with redacted formatting and production startup guards, `DontFlash` exclusion for `g-recaptcha-response`, trusted client IP middleware, implicit `Captcha()` and `V3Rule(...)` validation rules, direct verification helpers (`VerifyV2`, `VerifyV3`, `VerifyRequest`), and `html/template` view functions with automatic `vite.CSPNonce(ctx)` inheritance.
- In-memory concurrent-safe testing package `recaptchatest` supporting both v2 and v3 verification.
- Full PHP parity across `anhskohbo/no-captcha` 3.8.0 (`nocaptcha.*`) and `josiasmontag/laravel-recaptchav3` 1.0.5 (`v3.*`): 40 abilities (15 covered, 25 deliberate divergences) verified against 105 shared PHP 8.5 fixtures.
- Threat model (`design/threat-model.md`), six Go fuzz targets with committed corpora under `testdata/fuzz/`, and user documentation under `docs/`.
