package laravelrecaptcha_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/vite"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/bowerbird-si/laravel-go-recaptcha"
	"github.com/bowerbird-si/laravel-go-recaptcha/laravelrecaptcha"
	"github.com/bowerbird-si/laravel-go-recaptcha/recaptchatest"
)

const (
	synthV2SiteKey = "synthetic-v2-sitekey"
	synthV2Secret  = "synthetic-v2-secret"
	synthV3SiteKey = "synthetic-v3-sitekey"
	synthV3Secret  = "synthetic-v3-secret"
)

type v2Form struct {
	Message string `json:"message"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *v2Form) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Message, rule.Required),
		rule.Field(&f.Captcha, laravelrecaptcha.Captcha()),
	)
}

type v3Form struct {
	Email   string `json:"email"`
	Captcha string `json:"g-recaptcha-response"`
}

func (f *v3Form) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required),
		rule.Field(&f.Captcha, laravelrecaptcha.V3Rule("register")),
	)
}

type anyTokenForm struct {
	Captcha any `json:"g-recaptcha-response"`
}

const fullView = `<form id="contact-form" method="post" action="/contact">
<input name="message" value="{{old "message"}}">
{{ recaptchaJS }}
{{ recaptchaJS "lang" "fr" "onload" "myCb" }}
{{ recaptchaJS "nonce" "explicit-nonce" }}
{{ recaptchaWidget "data-theme" "dark" "class" "extra" }}
{{ recaptchaSubmit "contact-form" "Send" "data-badge" "inline" }}
v2key={{ recaptchaSiteKey }}
{{ recaptchaV3JS }}
{{ recaptchaV3JS "locale" "de" }}
{{ recaptchaV3Field "register" }}
{{ recaptchaV3Field "checkout" "name" "captcha_token" "id" "fixed-id" }}
v3key={{ recaptchaV3SiteKey }}
</form>`

type testAppOpts struct {
	translations fstest.MapFS
	pkg          laravel.Package
	env          map[string]string
	nonce        string
	views        fstest.MapFS
	v2Rule       *laravelrecaptcha.CaptchaRule
	v3Rule       *laravelrecaptcha.RecaptchaV3Rule
}

func bootTestApp(t *testing.T, opts testAppOpts) *laraveltest.Client {
	t.Helper()
	views := opts.views
	if views == nil {
		views = fstest.MapFS{"form.html": &fstest.MapFile{Data: []byte(fullView)}}
	}
	lo := laravel.Options{
		Packages: []laravel.Package{opts.pkg},
		Views:    views,
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/form", func(r *web.Request) *web.Response {
					return web.View("form", nil)
				})
				route.Post("/v2", func(r *web.Request) *web.Response {
					if _, err := r.Validate[v2Form](); err != nil {
						return web.Fail(err)
					}
					return web.Text("v2-ok")
				})
				route.Post("/verify-request", func(r *web.Request) *web.Response {
					if _, err := laravelrecaptcha.VerifyRequest(r); err != nil {
						res := web.Text(string(recaptcha.Codes(err)[0]))
						res.Status = http.StatusUnprocessableEntity
						return res
					}
					return web.Text("verified-request")
				})
			},
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/v2", func(r *web.Request) *web.Response {
					var f v2Form
					v2r := laravelrecaptcha.Captcha()
					if opts.v2Rule != nil {
						v2r = *opts.v2Rule
					}
					err := r.ValidateInto(&f,
						rule.Field(&f.Message, rule.Required),
						rule.Field(&f.Captcha, v2r),
					)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/v2-any", func(r *web.Request) *web.Response {
					var f anyTokenForm
					v2r := laravelrecaptcha.Captcha()
					if opts.v2Rule != nil {
						v2r = *opts.v2Rule
					}
					if err := r.ValidateInto(&f, rule.Field(&f.Captcha, v2r)); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/v3", func(r *web.Request) *web.Response {
					var f v3Form
					v3r := laravelrecaptcha.V3Rule("register")
					if opts.v3Rule != nil {
						v3r = *opts.v3Rule
					}
					err := r.ValidateInto(&f,
						rule.Field(&f.Email, rule.Required),
						rule.Field(&f.Captcha, v3r),
					)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Post("/v3-any", func(r *web.Request) *web.Response {
					var f anyTokenForm
					v3r := laravelrecaptcha.V3Rule("register")
					if opts.v3Rule != nil {
						v3r = *opts.v3Rule
					}
					if err := r.ValidateInto(&f, rule.Field(&f.Captcha, v3r)); err != nil {
						return web.Fail(err)
					}
					return web.Text("ok")
				})
				route.Get("/singleton", func(r *web.Request) *web.Response {
					v2a := laravelrecaptcha.V2(r.Context())
					v2b := laravelrecaptcha.V2(r.Context())
					v3a := laravelrecaptcha.V3(r.Context())
					v3b := laravelrecaptcha.V3(r.Context())
					return web.JSON(map[string]any{
						"v2_same": v2a == v2b,
						"v3_same": v3a == v3b,
						"v2_key":  laravelrecaptcha.V2SiteKey(r.Context()),
						"v3_key":  laravelrecaptcha.V3SiteKey(r.Context()),
					})
				})
			},
		},
	}
	if opts.nonce != "" {
		nonce := opts.nonce
		lo.Middleware = func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Append(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				return next(r.WithContext(vite.WithCSPNonce(r.Context(), nonce)))
			}))
		}
	}
	if opts.translations != nil {
		lo.Translations = opts.translations
	}
	return laraveltest.New(t, lo, laraveltest.Env(opts.env))
}

func validationErrors(t *testing.T, res *webtest.Response, field string) []string {
	t.Helper()
	var body struct {
		Errors map[string][]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		t.Fatalf("decode validation response %q: %v", res.Body, err)
	}
	return body.Errors[field]
}

func TestConfigRedactionAndProductionBootRules(t *testing.T) {
	t.Parallel()

	// Config redacts secrets and any site key equal to a secret.
	cfg := laravelrecaptcha.Config{
		V2SiteKey: synthV2Secret, // accidentally pasted secret into sitekey
		V2Secret:  recaptcha.NewSecret(synthV2Secret),
		V3SiteKey: synthV3SiteKey,
		V3Secret:  recaptcha.NewSecret(synthV3Secret),
		Origin:    recaptcha.DefaultOrigin,
	}
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal(cfg): %v", err)
	}
	cfgText, err := cfg.MarshalText()
	if err != nil {
		t.Fatalf("cfg.MarshalText(): %v", err)
	}
	for _, s := range []string{cfg.String(), cfg.GoString(), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg), string(cfgJSON), string(cfgText)} {
		if strings.Contains(s, synthV2Secret) || strings.Contains(s, synthV3Secret) {
			t.Fatalf("Config leaked secret: %q", s)
		}
		if !strings.Contains(s, synthV3SiteKey) {
			t.Fatalf("Config redacted unrelated public sitekey: %q", s)
		}
	}

	// Cross-version secret pasted into site key must also redact in JSON.
	crossCfg := laravelrecaptcha.Config{
		V2SiteKey: synthV3Secret,
		V3SiteKey: synthV2Secret,
		V2Secret:  recaptcha.NewSecret(synthV2Secret),
		V3Secret:  recaptcha.NewSecret(synthV3Secret),
	}
	crossJSON, err := json.Marshal(crossCfg)
	if err != nil {
		t.Fatalf("json.Marshal(crossCfg): %v", err)
	}
	if strings.Contains(string(crossJSON), synthV2Secret) || strings.Contains(string(crossJSON), synthV3Secret) {
		t.Fatalf("cross-version Config JSON leaked secret: %s", crossJSON)
	}

	// Secret == sitekey fails in EVERY environment (including testing).
	badSame := func(env map[string]string, pkg laravel.Package, wantSubstr string) {
		t.Helper()
		_, err := laravel.New(laravel.Options{
			Packages: []laravel.Package{pkg},
			Env:      config.NewEnv(env),
		})
		if err == nil {
			t.Fatalf("expected startup error containing %q, got nil", wantSubstr)
		}
		if !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("startup error = %q, want substring %q", err.Error(), wantSubstr)
		}
	}

	badSame(map[string]string{
		"APP_ENV":           "testing",
		"NOCAPTCHA_SITEKEY": synthV2Secret,
		"NOCAPTCHA_SECRET":  synthV2Secret,
	}, laravelrecaptcha.New(), "equals a configured secret key")

	badSame(map[string]string{
		"APP_ENV":             "testing",
		"RECAPTCHAV3_SITEKEY": synthV3Secret,
		"RECAPTCHAV3_SECRET":  synthV3Secret,
	}, laravelrecaptcha.New(), "equals a configured secret key")

	// Production rules: missing secrets, test keys, fake verifier, missing sitekey unless APIOnly.
	badSame(map[string]string{
		"APP_ENV": "production",
		"APP_KEY": "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	}, laravelrecaptcha.New(), "no reCAPTCHA secret configured")

	badSame(map[string]string{
		"APP_ENV":           "production",
		"APP_KEY":           "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"NOCAPTCHA_SITEKEY": recaptcha.TestV2SiteKey,
		"NOCAPTCHA_SECRET":  synthV2Secret,
	}, laravelrecaptcha.New(), "test site key")

	badSame(map[string]string{
		"APP_ENV":           "production",
		"APP_KEY":           "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"NOCAPTCHA_SITEKEY": synthV2SiteKey,
		"NOCAPTCHA_SECRET":  recaptcha.TestV2SecretKey,
	}, laravelrecaptcha.New(), "test secret key")

	fake := recaptchatest.New()
	badSame(map[string]string{
		"APP_ENV": "production",
		"APP_KEY": "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	}, laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
		cfg.V2Verifier = fake.V2()
	}), "test fake")

	badSame(map[string]string{
		"APP_ENV":          "production",
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"NOCAPTCHA_SECRET": synthV2Secret,
	}, laravelrecaptcha.New(), "NOCAPTCHA_SITEKEY is not set")

	// APIOnly allows production boot without sitekey when secret is present.
	app, err := laravel.New(laravel.Options{
		Packages: []laravel.Package{laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
			cfg.APIOnly = true
		})},
		Env: config.NewEnv(map[string]string{
			"APP_ENV":          "production",
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"NOCAPTCHA_SECRET": synthV2Secret,
		}),
	})
	if err != nil {
		t.Fatalf("APIOnly production boot failed: %v", err)
	}
	_ = app.Close()

	// Invalid timeouts, origin, and malformed hostnames fail at boot.
	badSame(map[string]string{
		"APP_ENV":            "testing",
		"RECAPTCHAV3_ORIGIN": "http://example.com/recaptcha",
	}, laravelrecaptcha.New(), "RECAPTCHAV3_ORIGIN")
	badSame(map[string]string{
		"APP_ENV":             "testing",
		"RECAPTCHA_HOSTNAMES": "example.com, ",
	}, laravelrecaptcha.New(), "RECAPTCHA_HOSTNAMES")
	badSame(map[string]string{
		"APP_ENV": "testing",
	}, laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
		cfg.ConnectTimeout = 40 * time.Second
		cfg.Timeout = 10 * time.Second
	}), "invalid option")
}

func TestViewsRenderV2AndV3HelpersWithCSPNonceAndRequireSiteKeys(t *testing.T) {
	t.Parallel()

	client := bootTestApp(t, testAppOpts{
		pkg:   laravelrecaptcha.New(),
		nonce: "ctx-nonce-42",
		env: map[string]string{
			"NOCAPTCHA_SITEKEY":   synthV2SiteKey,
			"RECAPTCHAV3_SITEKEY": synthV3SiteKey,
			"RECAPTCHAV3_ORIGIN":  "https://www.recaptcha.net/recaptcha",
			"RECAPTCHAV3_LOCALE":  "en",
		},
	})

	res := client.Get("/form").AssertOK()
	body := res.Body
	checks := []string{
		`<script src="https://www.recaptcha.net/recaptcha/api.js?hl=en" async defer nonce="ctx-nonce-42"></script>`,
		`<script src="https://www.recaptcha.net/recaptcha/api.js?render=explicit&amp;onload=myCb&amp;hl=fr" async defer nonce="ctx-nonce-42"></script>`,
		`<script src="https://www.recaptcha.net/recaptcha/api.js?hl=en" async defer nonce="explicit-nonce"></script>`,
		`<div data-theme="dark" class="g-recaptcha extra" data-sitekey="synthetic-v2-sitekey"></div>`,
		`<button data-badge="inline" data-callback="onSubmitcontact_dform" data-sitekey="synthetic-v2-sitekey" class="g-recaptcha"><span>Send</span></button><script nonce="ctx-nonce-42">function onSubmitcontact_dform(){document.getElementById("contact-form").submit();}</script>`,
		`v2key=synthetic-v2-sitekey`,
		`<script src="https://www.recaptcha.net/recaptcha/api.js?hl=en&amp;render=synthetic-v3-sitekey" nonce="ctx-nonce-42"></script>`,
		`<script src="https://www.recaptcha.net/recaptcha/api.js?hl=de&amp;render=synthetic-v3-sitekey" nonce="ctx-nonce-42"></script>`,
		`<input type="hidden" name="captcha_token" id="fixed-id"><script nonce="ctx-nonce-42">`,
		`grecaptcha.execute('synthetic-v3-sitekey', {action: 'checkout'})`,
		`v3key=synthetic-v3-sitekey`,
	}
	for _, want := range checks {
		if !strings.Contains(body, want) {
			t.Errorf("view output missing %q\nfull body:\n%s", want, body)
		}
	}

	// Missing site keys fail view rendering instead of rendering empty attributes.
	noV2 := bootTestApp(t, testAppOpts{
		pkg:   laravelrecaptcha.New(),
		views: fstest.MapFS{"form.html": &fstest.MapFile{Data: []byte(`{{ recaptchaWidget }}`)}},
	})
	noV2.Get("/form").AssertStatus(http.StatusInternalServerError)

	noV3 := bootTestApp(t, testAppOpts{
		pkg:   laravelrecaptcha.New(),
		views: fstest.MapFS{"form.html": &fstest.MapFile{Data: []byte(`{{ recaptchaV3JS }}`)}},
	})
	noV3.Get("/form").AssertStatus(http.StatusInternalServerError)
}

func TestSharedClientHTTPFlowDontFlashAndVerifyRequest(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	var lastBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), synthV2Secret) {
			if strings.Contains(string(b), "expired") {
				_, _ = w.Write([]byte(`{"success":false,"error-codes":["timeout-or-duplicate"]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"hostname":"example.test"}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"score":0.8,"action":"register","hostname":"example.test"}`))
	}))
	defer srv.Close()

	client := bootTestApp(t, testAppOpts{
		pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
			cfg.HTTPClient = srv.Client()
		}),
		env: map[string]string{
			"NOCAPTCHA_SITEKEY":   synthV2SiteKey,
			"NOCAPTCHA_SECRET":    synthV2Secret,
			"RECAPTCHAV3_SITEKEY": synthV3SiteKey,
			"RECAPTCHAV3_SECRET":  synthV3Secret,
			"RECAPTCHAV3_ORIGIN":  srv.URL,
			"RECAPTCHA_HOSTNAMES": "example.test",
		},
	})

	// Shared singleton bindings.
	client.Get("/api/singleton").AssertOK().
		AssertSee(`"v2_same":true`).
		AssertSee(`"v3_same":true`).
		AssertSee(`"v2_key":"synthetic-v2-sitekey"`).
		AssertSee(`"v3_key":"synthetic-v3-sitekey"`)

	// v2 web flow passes, and failed submission does NOT flash g-recaptcha-response.
	client.From("/form").Post("/v2", url.Values{
		"message":               {"hello"},
		recaptcha.ResponseField: {"good-v2-token"},
	}).AssertOK().AssertSee("v2-ok")

	client.From("/form").Post("/v2", url.Values{
		"message":               {"keep-me"},
		recaptcha.ResponseField: {"expired-token"},
	}).AssertRedirect("/form").
		AssertSessionHasInput("message", "keep-me").
		AssertSessionMissingInput(recaptcha.ResponseField)

	// v3 API flow passes through the same shared client.
	client.PostJSON("/api/v3", map[string]any{
		"email":                 "a@example.test",
		recaptcha.ResponseField: "good-v3-token",
	}).AssertOK().AssertSee("ok")

	// VerifyRequest rejects query-only token without calling siteverify.
	beforeHits := hits.Load()
	client.Post("/verify-request?g-recaptcha-response=query-only", url.Values{}).
		AssertStatus(http.StatusUnprocessableEntity).
		AssertSee("missing-input-response")
	if hits.Load() != beforeHits {
		t.Fatal("query-only VerifyRequest contacted siteverify")
	}

	// VerifyRequest accepts form body token and forwards client IP.
	client.Post("/verify-request", url.Values{
		recaptcha.ResponseField: {"body-v2-token"},
	}).AssertOK().AssertSee("verified-request")
	if body := lastBody.Load().(string); !strings.Contains(body, "response=body-v2-token") || !strings.Contains(body, "remoteip=") {
		t.Fatalf("VerifyRequest body = %q", body)
	}
}

func TestImplicitRulesAndInvalidThresholdFailClosed(t *testing.T) {
	t.Parallel()

	fake := recaptchatest.New()
	client := bootTestApp(t, testAppOpts{
		pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
			cfg.V2Verifier = fake.V2()
			cfg.V3Verifier = fake.V3()
		}),
	})

	// Missing, blank, and non-string tokens fail closed locally (0 HTTP / fake calls? Wait: submittedToken fails BEFORE calling verifier!).
	for _, payload := range []map[string]any{
		{},
		{recaptcha.ResponseField: ""},
		{recaptcha.ResponseField: "   "},
		{recaptcha.ResponseField: 12345},
		{recaptcha.ResponseField: []string{"tok"}},
	} {
		client.PostJSON("/api/v2-any", payload).AssertStatus(http.StatusUnprocessableEntity)
		client.PostJSON("/api/v3-any", payload).AssertStatus(http.StatusUnprocessableEntity)
	}
	if fake.V2CallCount() != 0 || fake.V3CallCount() != 0 {
		t.Fatalf("invalid/missing tokens reached verifier: v2=%d v3=%d", fake.V2CallCount(), fake.V3CallCount())
	}

	// Invalid v3 thresholds (NaN, -0.0, <0, >1) fail closed locally without calling verifier.
	for _, bad := range []float64{math.NaN(), math.Inf(1), -0.1, 1.1, math.Copysign(0, -1)} {
		r := laravelrecaptcha.V3Rule("register").MinScore(bad)
		app := bootTestApp(t, testAppOpts{
			pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
				cfg.V3Verifier = fake.V3()
			}),
			v3Rule: &r,
		})
		app.PostJSON("/api/v3", map[string]any{
			"email":                 "a@example.test",
			recaptcha.ResponseField: "valid-token",
		}).AssertStatus(http.StatusUnprocessableEntity)
	}
	if fake.V3CallCount() != 0 {
		t.Fatalf("invalid threshold called verifier %d times, want 0", fake.V3CallCount())
	}

	// Missing secret outside production fails closed locally with missing-input-secret.
	noSecretApp := bootTestApp(t, testAppOpts{
		pkg: laravelrecaptcha.New(),
	})
	noSecretApp.PostJSON("/api/v2-any", map[string]any{recaptcha.ResponseField: "tok"}).
		AssertStatus(http.StatusUnprocessableEntity)
	noSecretApp.PostJSON("/api/v3-any", map[string]any{recaptcha.ResponseField: "tok"}).
		AssertStatus(http.StatusUnprocessableEntity)

	// Custom verifier that returns wrong action/score/hostname is still caught by rule re-check.
	sneakyV3 := stubV3Verifier{
		res: mustV3Result(t, recaptcha.SuccessResponse().WithScore(0.2).WithAction("wrong").WithHostname("evil.test")),
	}
	r := laravelrecaptcha.V3Rule("register").MinScore(0.5).Hostnames("example.test")
	sneakyApp := bootTestApp(t, testAppOpts{
		pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
			cfg.V3Verifier = sneakyV3
		}),
		v3Rule: &r,
	})
	res := sneakyApp.PostJSON("/api/v3", map[string]any{
		"email":                 "a@example.test",
		recaptcha.ResponseField: "valid-token",
	}).AssertStatus(http.StatusUnprocessableEntity)
	msgs := validationErrors(t, res, recaptcha.ResponseField)
	if len(msgs) == 0 || msgs[0] != recaptcha.EnglishMessages().For(recaptcha.ActionMismatch) {
		t.Fatalf("unexpected error messages: %v", msgs)
	}
}

type stubV3Verifier struct {
	res recaptcha.V3Result
	err error
}

func (s stubV3Verifier) Verify(context.Context, string, ...recaptcha.V3VerifyOption) (recaptcha.V3Result, error) {
	return s.res, s.err
}

func mustV3Result(t *testing.T, resp recaptcha.Response) recaptcha.V3Result {
	t.Helper()
	res, err := recaptcha.CheckV3Expectations(resp, recaptcha.V3Expectations{})
	if err != nil {
		t.Fatalf("CheckV3Expectations: %v", err)
	}
	return res
}

func TestVerifyHelpersReturnErrorsWhenUnconfigured(t *testing.T) {
	t.Parallel()

	// Exercise direct VerifyV2 / VerifyV3 helpers via route handler.
	fake := recaptchatest.New().PassV2().PassV3(0.75, "login")
	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
			cfg.V2Verifier = fake.V2()
			cfg.V3Verifier = fake.V3()
		})},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Post("/direct", func(r *web.Request) *web.Response {
					if _, err := laravelrecaptcha.VerifyV2(r.Context(), "tok-v2"); err != nil {
						res := web.Text(err.Error())
						res.Status = http.StatusUnprocessableEntity
						return res
					}
					res, err := laravelrecaptcha.VerifyV3(r.Context(), "tok-v3", recaptcha.ExpectAction("login"), recaptcha.MinScore(0.5))
					if err != nil {
						res := web.Text(err.Error())
						res.Status = http.StatusUnprocessableEntity
						return res
					}
					return web.JSON(map[string]any{"score": res.Score()})
				})
			},
		},
	})
	client.PostJSON("/api/direct", nil).AssertOK().AssertSee(`"score":0.75`)

	// Direct VerifyV2 and VerifyV3 must enforce token validation, configured hostnames,
	// action, and MinScore independently even when backed by a permissive custom verifier.
	permissiveV2 := stubV2Verifier{resp: recaptcha.SuccessResponse().WithHostname("evil.test")}
	v3BadAction := stubV3Verifier{res: mustV3Result(t, recaptcha.SuccessResponse().WithScore(0.9).WithAction("wrong").WithHostname("example.com"))}
	v3BadScore := stubV3Verifier{res: mustV3Result(t, recaptcha.SuccessResponse().WithScore(0.3).WithAction("register").WithHostname("example.com"))}
	v3BadHost := stubV3Verifier{res: mustV3Result(t, recaptcha.SuccessResponse().WithScore(0.9).WithAction("register").WithHostname("evil.test"))}

	checkV3Violation := func(name string, v3 stubV3Verifier, wantCode recaptcha.ErrorCode) {
		t.Helper()
		app := laraveltest.New(t, laravel.Options{
			Packages: []laravel.Package{laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
				cfg.Hostnames = []string{"example.com"}
				cfg.V2Verifier = permissiveV2
				cfg.V3Verifier = v3
			})},
			Routes: laravel.Routes{
				API: func(route *routing.Router, _ *config.Config) {
					route.Post("/check", func(r *web.Request) *web.Response {
						if _, err := laravelrecaptcha.VerifyV2(r.Context(), ""); err == nil {
							return web.Text("v2-accepted-empty")
						}
						if _, err := laravelrecaptcha.VerifyV2(r.Context(), "good-tok"); err == nil {
							return web.Text("v2-skipped-hostname")
						}
						_, err := laravelrecaptcha.VerifyV3(r.Context(), "good-tok",
							recaptcha.ExpectAction("register"), recaptcha.MinScore(0.5))
						if err == nil {
							return web.Text("v3-skipped-" + name)
						}
						return web.Text(string(recaptcha.Codes(err)[0]))
					})
				},
			},
		})
		app.PostJSON("/api/check", nil).AssertOK().AssertSee(string(wantCode))
	}
	checkV3Violation("action", v3BadAction, recaptcha.ActionMismatch)
	checkV3Violation("score", v3BadScore, recaptcha.ScoreTooLow)
	checkV3Violation("host", v3BadHost, recaptcha.HostnameMismatch)
}

type stubV2Verifier struct {
	resp recaptcha.Response
	err  error
}

func (s stubV2Verifier) Verify(context.Context, string, ...recaptcha.V2VerifyOption) (recaptcha.Response, error) {
	return s.resp, s.err
}

func TestApplicationLanguageForScripts(t *testing.T) {
	for tag, want := range map[string]string{"fr_CA": "fr-CA", "de-DE": "de", "zz": ""} {
		client := bootTestApp(t, testAppOpts{views: fstest.MapFS{"form.html": &fstest.MapFile{Data: []byte(`{{ recaptchaJS }}|{{ recaptchaV3JS }}`)}}, pkg: laravelrecaptcha.New(), env: map[string]string{"APP_LOCALE": tag, "NOCAPTCHA_SITEKEY": synthV2SiteKey, "RECAPTCHAV3_SITEKEY": synthV3SiteKey}})
		body := client.Get("/form").AssertOK().Body
		if want == "" {
			if strings.Count(body, "hl=") != 1 || !strings.Contains(body, "hl=&amp;render=") {
				t.Errorf("unexpected fallback for %s", tag)
			}
		} else if strings.Count(body, "hl="+want) != 2 {
			t.Errorf("wrong script language for %s", tag)
		}
	}
}

func TestTranslatedRuleMessage(t *testing.T) {
	client := bootTestApp(t, testAppOpts{pkg: laravelrecaptcha.New(), env: map[string]string{"APP_LOCALE": "fr"}, translations: fstest.MapFS{"fr.json": &fstest.MapFile{Data: []byte(`{"Please complete the reCAPTCHA verification.":"Vérifiez le formulaire."}`)}}})
	client.From("/form").Post("/v2", url.Values{"message": {"hello"}}).AssertInvalidMessage(recaptcha.ResponseField, "Vérifiez le formulaire.")
}
