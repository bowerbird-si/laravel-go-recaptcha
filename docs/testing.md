# Testing

Test reCAPTCHA v2 and v3 protected handlers without making network calls using `recaptchatest.Fake` or an `httptest` server.

## Install `recaptchatest.Fake`

`recaptchatest.New()` builds one concurrent-safe in-memory fake that serves both v2 (`fake.V2()`) and v3 (`fake.V3()`) verifiers. By default it passes well-formed v2 tokens and passes well-formed v3 tokens with score `0.9` (echoing any expected action):

```go
fake := recaptchatest.New()

client := laraveltest.New(t, laravel.Options{
	Packages: []laravel.Package{
		laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
			cfg.V2Verifier = fake.V2()
			cfg.V3Verifier = fake.V3()
		}),
	},
	Routes: routes,
})

client.PostJSON("/api/contact", map[string]any{
	"message":               "hello",
	recaptcha.ResponseField: "synthetic-v2-token",
}).AssertOK()

if fake.V2CallCount() != 1 {
	t.Fatalf("expected 1 v2 verification call, got %d", fake.V2CallCount())
}
```

## Scripting failures, scores, and actions

Change v2 and v3 outcomes independently:

```go
// Reject v2 tokens as expired or already used.
fake.FailV2(recaptcha.TimeoutOrDuplicate)

// Return a low v3 score for a specific action.
fake.PassV3(0.2, "register")

// Or supply a complete custom Response and error.
fake.RespondV3(
	recaptcha.SuccessResponse().WithScore(0.85).WithAction("checkout").WithHostname("example.test"),
	nil,
)
```

`Fake` still runs `recaptcha.PrepareV2`, `recaptcha.PrepareV3`, `CheckV2Expectations`, and `CheckV3Expectations`, so missing tokens, malformed tokens, action mismatches, low scores, and hostname mismatches behave identically to the real client.

## Inspecting calls and running in parallel

Create a dedicated `recaptchatest.New()` inside each `t.Parallel()` test so tests stay isolated. Inspect recorded attempts with `fake.V2Calls()`, `fake.V3Calls()`, `fake.V2CallCount()`, and `fake.V3CallCount()`, and clear history with `fake.Reset()`.

## Production safeguard

`recaptchatest.Fake` (and its `V2()` and `V3()` views) carries the `IsRecaptchaTestFake() bool` marker. `laravelrecaptcha` refuses to boot any application in `APP_ENV=production` if a test fake is installed.

## Testing against a local `httptest` server

To test the real HTTP wire path end to end without contacting Google, start `httptest.NewServer` (which binds to numeric loopback `127.0.0.1`) and point `RECAPTCHAV3_ORIGIN` at `srv.URL`:

```go
srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"success":true,"score":0.9,"action":"register"}`))
}))
defer srv.Close()

client, err := recaptcha.NewClient(recaptcha.WithOrigin(srv.URL))
```
