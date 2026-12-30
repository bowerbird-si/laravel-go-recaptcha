// Package laravelrecaptcha integrates Google reCAPTCHA v2 (anhskohbo/no-captcha)
// and reCAPTCHA v3 (josiasmontag/laravel-recaptchav3) with Laravel for Go:
// fail-closed implicit validation rules, escaped template functions with CSP
// nonce inheritance, and environment-based configuration backed by one shared
// HTTP client.
//
// Install it with laravel.Options.Packages. The framework-free verification
// logic and HTML helpers live in the root package recaptcha.
//
// Community package, not affiliated with Laravel.
//
// PHP equivalents:
//   - Anhskohbo\NoCaptcha\NoCaptchaServiceProvider
//   - Lunaweb\RecaptchaV3\Providers\RecaptchaV3ServiceProvider
package laravelrecaptcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// V2Verifier verifies reCAPTCHA v2 tokens. [*recaptcha.V2Verifier] and
// [*recaptchatest.V2Fake] implement it.
type V2Verifier interface {
	Verify(ctx context.Context, token string, opts ...recaptcha.V2VerifyOption) (recaptcha.Response, error)
}

// V3Verifier verifies reCAPTCHA v3 tokens. [*recaptcha.V3Verifier] and
// [*recaptchatest.V3Fake] implement it.
type V3Verifier interface {
	Verify(ctx context.Context, token string, opts ...recaptcha.V3VerifyOption) (recaptcha.V3Result, error)
}

// testFake marks a verifier that must never run in production.
type testFake interface {
	IsRecaptchaTestFake() bool
}

// Config is the package's settings for both reCAPTCHA v2 and v3. New reads
// them from the environment; each configure function passed to [New] then
// changes them in code.
//
// PHP equivalents: config/captcha.php (NOCAPTCHA_*) and config/recaptchav3.php
// (RECAPTCHAV3_*).
type Config struct {
	// V2SiteKey is the public reCAPTCHA v2 site key (NOCAPTCHA_SITEKEY).
	// PHP: config('captcha.sitekey').
	V2SiteKey string
	// V2Secret is the reCAPTCHA v2 secret key (NOCAPTCHA_SECRET).
	// PHP: config('captcha.secret').
	V2Secret recaptcha.Secret
	// V3SiteKey is the public reCAPTCHA v3 site key (RECAPTCHAV3_SITEKEY).
	// PHP: config('recaptchav3.sitekey').
	V3SiteKey string
	// V3Secret is the reCAPTCHA v3 secret key (RECAPTCHAV3_SECRET).
	// PHP: config('recaptchav3.secret').
	V3Secret recaptcha.Secret
	// Origin is the shared base reCAPTCHA origin for both v2 and v3
	// (RECAPTCHAV3_ORIGIN, default https://www.google.com/recaptcha). Must be
	// https:// or http:// on a numeric loopback address.
	// PHP: config('recaptchav3.origin').
	Origin string
	// V3Locale is the optional hl language code for v3 script loading
	// (RECAPTCHAV3_LOCALE, default "").
	// PHP: config('recaptchav3.locale').
	V3Locale string
	// Hostnames restricts successful verifications to responses whose hostname
	// matches one of them, ASCII case-insensitively (RECAPTCHA_HOSTNAMES,
	// comma-separated).
	Hostnames []string
	// SendRemoteIP forwards the visitor's IP address, as Laravel resolved it
	// through its trusted proxies, on verification calls (RECAPTCHA_SEND_REMOTE_IP).
	// Defaults to true, matching both PHP upstreams.
	SendRemoteIP bool
	// Messages are the validation error messages keyed by [recaptcha.ErrorCode].
	// Defaults to [recaptcha.EnglishMessages].
	Messages recaptcha.Messages
	// ConnectTimeout bounds TCP connection establishment (RECAPTCHA_CONNECT_TIMEOUT,
	// default 5s).
	ConnectTimeout time.Duration
	// Timeout bounds each siteverify request including reading the response body
	// (RECAPTCHA_TIMEOUT, default 30s, matching PHP captcha.options.timeout => 30).
	Timeout time.Duration
	// TotalTimeout bounds one verification call end to end (RECAPTCHA_TOTAL_TIMEOUT,
	// default 30s).
	TotalTimeout time.Duration
	// DontFlashFields lists additional input paths holding tokens to exclude from
	// flashed old input. [recaptcha.ResponseField] ("g-recaptcha-response") is
	// always excluded.
	DontFlashFields []string
	// V2Verifier replaces the v2 verifier (for example a test fake or custom verifier).
	V2Verifier V2Verifier
	// V3Verifier replaces the v3 verifier (for example a test fake or custom verifier).
	V3Verifier V3Verifier
	// HTTPClient supplies a custom *http.Client for the shared underlying
	// *recaptcha.Client. Only set in code, never read from the environment.
	HTTPClient *http.Client
	// APIOnly marks an application that renders no widgets or fields, so site
	// keys are not required in production.
	APIOnly bool
}

func defaultConfig() Config {
	return Config{
		Origin:         recaptcha.DefaultOrigin,
		SendRemoteIP:   true,
		ConnectTimeout: 5 * time.Second,
		Timeout:        30 * time.Second,
		TotalTimeout:   30 * time.Second,
	}
}

func (c *Config) readFrom(env *config.Env) {
	c.V2SiteKey = env.String("NOCAPTCHA_SITEKEY", c.V2SiteKey)
	if secret, ok := env.Lookup("NOCAPTCHA_SECRET"); ok {
		c.V2Secret = recaptcha.NewSecret(secret)
	}
	c.V3SiteKey = env.String("RECAPTCHAV3_SITEKEY", c.V3SiteKey)
	if secret, ok := env.Lookup("RECAPTCHAV3_SECRET"); ok {
		c.V3Secret = recaptcha.NewSecret(secret)
	}
	c.Origin = env.String("RECAPTCHAV3_ORIGIN", c.Origin)
	c.V3Locale = env.String("RECAPTCHAV3_LOCALE", c.V3Locale)
	// Preserve empty entries so malformed lists such as "," fail validation
	// instead of silently disabling hostname checks.
	if raw, ok := env.Lookup("RECAPTCHA_HOSTNAMES"); ok && strings.TrimSpace(raw) != "" {
		c.Hostnames = strings.Split(raw, ",")
	}
	c.SendRemoteIP = env.Bool("RECAPTCHA_SEND_REMOTE_IP", c.SendRemoteIP)
	c.ConnectTimeout = env.Value("RECAPTCHA_CONNECT_TIMEOUT", c.ConnectTimeout, positiveDuration)
	c.Timeout = env.Value("RECAPTCHA_TIMEOUT", c.Timeout, positiveDuration)
	c.TotalTimeout = env.Value("RECAPTCHA_TOTAL_TIMEOUT", c.TotalTimeout, positiveDuration)
}

func positiveDuration(value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, errors.New("isn't a positive duration such as 30s or 500ms")
	}
	return d, nil
}

const redacted = "[REDACTED]"

// String redacts both secrets and any site key that matches a configured secret.
func (c Config) String() string {
	v2Site := c.V2SiteKey
	if c.matchesAnySecret(v2Site) {
		v2Site = redacted
	}
	v3Site := c.V3SiteKey
	if c.matchesAnySecret(v3Site) {
		v3Site = redacted
	}
	return fmt.Sprintf("laravelrecaptcha.Config{V2SiteKey:%q, V2Secret:%s, V3SiteKey:%q, V3Secret:%s, "+
		"Origin:%q, V3Locale:%q, Hostnames:%v, SendRemoteIP:%t, ConnectTimeout:%s, Timeout:%s, TotalTimeout:%s, APIOnly:%t}",
		v2Site, redacted, v3Site, redacted, c.Origin, c.V3Locale, c.Hostnames, c.SendRemoteIP,
		c.ConnectTimeout, c.Timeout, c.TotalTimeout, c.APIOnly)
}

func (c Config) matchesAnySecret(candidate string) bool {
	if candidate == "" {
		return false
	}
	cand := recaptcha.NewSecret(candidate)
	if c.V2Secret.Equal(cand) || c.V3Secret.Equal(cand) {
		return true
	}
	if v2, ok := c.V2Verifier.(*recaptcha.V2Verifier); ok && v2.SecretEqual(cand) {
		return true
	}
	if v3, ok := c.V3Verifier.(*recaptcha.V3Verifier); ok && v3.SecretEqual(cand) {
		return true
	}
	return false
}

// GoString redacts secrets.
func (c Config) GoString() string { return c.String() }

// Format writes the redacted representation for every format verb.
func (c Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// LogValue redacts secrets.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalText implements encoding.TextMarshaler with secrets and secret-matching
// site keys redacted.
func (c Config) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// MarshalJSON implements json.Marshaler so encoding a Config (even before
// Register validates it) never discloses secrets or a site key that matches a
// configured secret.
func (c Config) MarshalJSON() ([]byte, error) {
	v2Site := c.V2SiteKey
	if c.matchesAnySecret(v2Site) {
		v2Site = redacted
	}
	v3Site := c.V3SiteKey
	if c.matchesAnySecret(v3Site) {
		v3Site = redacted
	}
	return json.Marshal(struct {
		V2SiteKey      string        `json:"v2_site_key"`
		V2Secret       string        `json:"v2_secret"`
		V3SiteKey      string        `json:"v3_site_key"`
		V3Secret       string        `json:"v3_secret"`
		Origin         string        `json:"origin"`
		V3Locale       string        `json:"v3_locale"`
		Hostnames      []string      `json:"hostnames,omitempty"`
		SendRemoteIP   bool          `json:"send_remote_ip"`
		ConnectTimeout time.Duration `json:"connect_timeout"`
		Timeout        time.Duration `json:"timeout"`
		TotalTimeout   time.Duration `json:"total_timeout"`
		APIOnly        bool          `json:"api_only"`
	}{
		V2SiteKey:      v2Site,
		V2Secret:       redacted,
		V3SiteKey:      v3Site,
		V3Secret:       redacted,
		Origin:         c.Origin,
		V3Locale:       c.V3Locale,
		Hostnames:      slices.Clone(c.Hostnames),
		SendRemoteIP:   c.SendRemoteIP,
		ConnectTimeout: c.ConnectTimeout,
		Timeout:        c.Timeout,
		TotalTimeout:   c.TotalTimeout,
		APIOnly:        c.APIOnly,
	})
}

// Package installs Google reCAPTCHA v2 and v3 in a Laravel for Go application.
// Its zero value installs the defaults. It is immutable: Register builds fresh
// state for each application so tests run safely in parallel.
//
// PHP equivalents: NoCaptchaServiceProvider and RecaptchaV3ServiceProvider.
type Package struct {
	configure []func(cfg *Config)
}

// New returns the package. Each configure function modifies cfg after
// environment variables have been read.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the shared v2/v3 verifiers, DontFlash exclusion for
// g-recaptcha-response, trusted client IP middleware, and view template
// functions. It returns an error on invalid configuration, stopping boot.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelrecaptcha: the package is nil: create it with New")
	}
	cfg := defaultConfig()
	cfg.readFrom(app.Env())
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := newService(cfg, app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laravelrecaptcha: %w", err)
	}

	app.Services(svc)
	app.Errors(web.Errors{DontFlash: slices.Clone(svc.dontFlash)})
	app.Middleware(func(m *laravel.Middleware) {
		m.Global.Append(web.MiddlewareFunc(captureClientIP))
	})
	app.ViewFuncs(svc.viewFuncs)
	return nil
}

// service is the immutable per-application service registered in the container.
type service struct {
	translate    bool
	client       *recaptcha.Client
	v2           V2Verifier
	v3           V3Verifier
	v2SiteKey    string
	v3SiteKey    string
	origin       recaptcha.Origin
	v3Locale     string
	hostnames    []string
	sendRemoteIP bool
	messages     recaptcha.Messages
	dontFlash    []string
}

func newService(cfg Config, env config.Environment) (*service, error) {
	production := env == config.Production

	origin, err := recaptcha.ParseOrigin(cfg.Origin)
	if err != nil {
		return nil, fmt.Errorf("RECAPTCHAV3_ORIGIN: %w", err)
	}
	if cfg.V3Locale != "" && !recaptcha.IsValidLocale(cfg.V3Locale) {
		return nil, fmt.Errorf("RECAPTCHAV3_LOCALE: %w", recaptcha.ErrInvalidLocale)
	}
	hostnames, err := recaptcha.NormalizeHostnames(cfg.Hostnames)
	if err != nil {
		return nil, fmt.Errorf("RECAPTCHA_HOSTNAMES: %w", err)
	}

	if cfg.V2SiteKey != "" {
		if err := recaptcha.ValidateSiteKey(cfg.V2SiteKey); err != nil {
			return nil, fmt.Errorf("NOCAPTCHA_SITEKEY: %w", err)
		}
	}
	if cfg.V3SiteKey != "" {
		if err := recaptcha.ValidateSiteKey(cfg.V3SiteKey); err != nil {
			return nil, fmt.Errorf("RECAPTCHAV3_SITEKEY: %w", err)
		}
	}
	if !cfg.V2Secret.IsZero() && !cfg.V2Secret.Valid() {
		return nil, fmt.Errorf("NOCAPTCHA_SECRET: %w", recaptcha.ErrInvalidSecret)
	}
	if !cfg.V3Secret.IsZero() && !cfg.V3Secret.Valid() {
		return nil, fmt.Errorf("RECAPTCHAV3_SECRET: %w", recaptcha.ErrInvalidSecret)
	}

	// Refuse publishing a secret as a site key in every environment.
	if cfg.matchesAnySecret(cfg.V2SiteKey) {
		return nil, errors.New("NOCAPTCHA_SITEKEY equals a configured secret key: site keys are public")
	}
	if cfg.matchesAnySecret(cfg.V3SiteKey) {
		return nil, errors.New("RECAPTCHAV3_SITEKEY equals a configured secret key: site keys are public")
	}

	if production {
		if recaptcha.IsTestV2SiteKey(cfg.V2SiteKey) {
			return nil, errors.New("NOCAPTCHA_SITEKEY is Google's public v2 test site key: set the site's own key")
		}
		if recaptcha.IsTestV2SiteKey(cfg.V3SiteKey) {
			return nil, errors.New("RECAPTCHAV3_SITEKEY is Google's public v2 test site key: set the site's own key")
		}
		if cfg.V2Secret.IsTestV2Key() {
			return nil, errors.New("NOCAPTCHA_SECRET is Google's public v2 test secret key: set the site's own key")
		}
		if cfg.V3Secret.IsTestV2Key() {
			return nil, errors.New("RECAPTCHAV3_SECRET is Google's public v2 test secret key: set the site's own key")
		}
		if fake, ok := cfg.V2Verifier.(testFake); ok && fake.IsRecaptchaTestFake() {
			return nil, errors.New("a test fake cannot be installed as V2Verifier in production")
		}
		if fake, ok := cfg.V3Verifier.(testFake); ok && fake.IsRecaptchaTestFake() {
			return nil, errors.New("a test fake cannot be installed as V3Verifier in production")
		}
		if v2, ok := cfg.V2Verifier.(*recaptcha.V2Verifier); ok {
			switch v2.KeyState() {
			case recaptcha.NoKey:
				return nil, errors.New("Config.V2Verifier has no secret key")
			case recaptcha.TestV2Key:
				return nil, errors.New("Config.V2Verifier holds Google's public v2 test secret key")
			}
		}
		if v3, ok := cfg.V3Verifier.(*recaptcha.V3Verifier); ok {
			switch v3.KeyState() {
			case recaptcha.NoKey:
				return nil, errors.New("Config.V3Verifier has no secret key")
			case recaptcha.TestV2Key:
				return nil, errors.New("Config.V3Verifier holds Google's public v2 test secret key")
			}
		}
	}

	// Build one shared *recaptcha.Client used by both v2 and v3 verifiers.
	clientOpts := []recaptcha.Option{
		recaptcha.WithOrigin(origin.String()),
		recaptcha.WithConnectTimeout(cfg.ConnectTimeout),
		recaptcha.WithTimeout(cfg.Timeout),
		recaptcha.WithTotalTimeout(cfg.TotalTimeout),
		recaptcha.WithHostnames(hostnames...),
	}
	if cfg.HTTPClient != nil {
		clientOpts = append(clientOpts, recaptcha.WithHTTPClient(cfg.HTTPClient))
	}
	client, err := recaptcha.NewClient(clientOpts...)
	if err != nil {
		return nil, err
	}

	hasV2 := cfg.V2Verifier != nil || !cfg.V2Secret.IsZero()
	hasV3 := cfg.V3Verifier != nil || !cfg.V3Secret.IsZero()
	if production {
		if !hasV2 && !hasV3 {
			return nil, errors.New("no reCAPTCHA secret configured: set NOCAPTCHA_SECRET and/or RECAPTCHAV3_SECRET")
		}
		if cfg.V2SiteKey != "" && !hasV2 {
			return nil, errors.New("NOCAPTCHA_SITEKEY is set without NOCAPTCHA_SECRET")
		}
		if cfg.V3SiteKey != "" && !hasV3 {
			return nil, errors.New("RECAPTCHAV3_SITEKEY is set without RECAPTCHAV3_SECRET")
		}
		if !cfg.APIOnly {
			if !cfg.V2Secret.IsZero() && cfg.V2SiteKey == "" {
				return nil, errors.New("NOCAPTCHA_SITEKEY is not set: set it, or Config.APIOnly for an API-only application")
			}
			if !cfg.V3Secret.IsZero() && cfg.V3SiteKey == "" {
				return nil, errors.New("RECAPTCHAV3_SITEKEY is not set: set it, or Config.APIOnly for an API-only application")
			}
		}
	}

	var v2Verifier V2Verifier
	switch {
	case cfg.V2Verifier != nil:
		v2Verifier = cfg.V2Verifier
	case cfg.V2Secret.IsZero():
		// Outside production, an unconfigured v2 verifier fails closed locally with missing-input-secret.
		v2Verifier = &recaptcha.V2Verifier{}
	default:
		v2, err := client.V2(cfg.V2Secret)
		if err != nil {
			return nil, err
		}
		v2Verifier = v2
	}

	var v3Verifier V3Verifier
	switch {
	case cfg.V3Verifier != nil:
		v3Verifier = cfg.V3Verifier
	case cfg.V3Secret.IsZero():
		// Outside production, an unconfigured v3 verifier fails closed locally with missing-input-secret.
		v3Verifier = &recaptcha.V3Verifier{}
	default:
		v3, err := client.V3(cfg.V3Secret)
		if err != nil {
			return nil, err
		}
		v3Verifier = v3
	}

	messages := cfg.Messages
	if messages == nil {
		messages = recaptcha.EnglishMessages()
	} else {
		messages = messages.Clone()
	}

	dontFlash := make([]string, 0, 1+len(cfg.DontFlashFields))
	dontFlash = append(dontFlash, recaptcha.ResponseField)
	dontFlash = append(dontFlash, cfg.DontFlashFields...)

	return &service{
		client:       client,
		v2:           v2Verifier,
		v3:           v3Verifier,
		v2SiteKey:    cfg.V2SiteKey,
		v3SiteKey:    cfg.V3SiteKey,
		origin:       origin,
		v3Locale:     cfg.V3Locale,
		hostnames:    hostnames,
		sendRemoteIP: cfg.SendRemoteIP,
		messages:     messages,
		translate:    cfg.Messages == nil,
		dontFlash:    dontFlash,
	}, nil
}

// V2 returns the application's reCAPTCHA v2 verifier.
//
// Like laravel.ServicesOf, it panics when ctx carries no application that
// registered this package.
//
// PHP equivalent: resolving the 'captcha' singleton (NoCaptcha facade).
func V2(ctx context.Context) V2Verifier {
	return serviceFrom(ctx).v2
}

// V3 returns the application's reCAPTCHA v3 verifier.
//
// Like laravel.ServicesOf, it panics when ctx carries no application that
// registered this package.
//
// PHP equivalent: resolving the RecaptchaV3 singleton (RecaptchaV3 facade).
func V3(ctx context.Context) V3Verifier {
	return serviceFrom(ctx).v3
}

// VerifyV2 validates token and options locally, applies the application's
// configured hostnames when not overridden, verifies with the application's v2
// verifier, and re-enforces hostname expectations on the returned response.
//
// Like laravel.ServicesOf, it panics when ctx carries no application that
// registered this package.
//
// PHP equivalent: NoCaptcha::verifyResponse($response, $clientIp).
func VerifyV2(ctx context.Context, token string, opts ...recaptcha.V2VerifyOption) (recaptcha.Response, error) {
	svc := serviceFrom(ctx)
	params, err := recaptcha.PrepareV2(token, opts...)
	if err != nil {
		return recaptcha.FailureResponse(recaptcha.Codes(err)...), err
	}

	callOpts := slices.Clone(opts)
	hostnames := svc.hostnames
	if params.HasHostnames {
		hostnames = params.Hostnames
	} else if len(hostnames) > 0 {
		callOpts = append(callOpts, recaptcha.ExpectHostnames(hostnames...))
	}

	resp, err := svc.v2.Verify(ctx, token, callOpts...)
	if err == nil {
		if checkErr := recaptcha.CheckV2Expectations(resp, recaptcha.V2Expectations{Hostnames: hostnames}); checkErr != nil {
			return recaptcha.FailureResponse(recaptcha.Codes(checkErr)...), checkErr
		}
	}
	return resp, err
}

// VerifyV3 validates token and options locally, applies the application's
// configured hostnames when not overridden, verifies with the application's v3
// verifier, and re-enforces action, score threshold, and hostname expectations
// on the returned response.
//
// Like laravel.ServicesOf, it panics when ctx carries no application that
// registered this package.
//
// PHP equivalent: RecaptchaV3::verify($token, $action).
func VerifyV3(ctx context.Context, token string, opts ...recaptcha.V3VerifyOption) (recaptcha.V3Result, error) {
	svc := serviceFrom(ctx)
	params, err := recaptcha.PrepareV3(token, opts...)
	if err != nil {
		return recaptcha.V3Result{}, err
	}

	callOpts := slices.Clone(opts)
	hostnames := svc.hostnames
	if params.HasHostnames {
		hostnames = params.Hostnames
	} else if len(hostnames) > 0 {
		callOpts = append(callOpts, recaptcha.ExpectHostnames(hostnames...))
	}

	res, err := svc.v3.Verify(ctx, token, callOpts...)
	if err == nil {
		res, err = recaptcha.CheckV3Expectations(res.Response(), recaptcha.V3Expectations{
			Action:      params.Action,
			HasAction:   params.HasAction,
			MinScore:    params.MinScore,
			HasMinScore: params.HasMinScore,
			Hostnames:   hostnames,
		})
	}
	return res, err
}

// VerifyRequest reads g-recaptcha-response strictly from r's request body
// (rejecting query-only tokens), forwards r.IP() when SendRemoteIP is enabled
// and no explicit [recaptcha.RemoteIP] option is passed, and verifies with the
// application's v2 verifier.
//
// Like laravel.ServicesOf, it panics when r's context carries no application
// that registered this package.
//
// PHP equivalent: NoCaptcha::verifyRequest(Request $request).
func VerifyRequest(r *web.Request, opts ...recaptcha.V2VerifyOption) (recaptcha.Response, error) {
	if r == nil || r.Request == nil {
		err := recaptcha.NewVerifyError(recaptcha.ErrInvalidToken, recaptcha.MissingInputResponse)
		return recaptcha.FailureResponse(recaptcha.MissingInputResponse), err
	}
	svc := serviceFrom(r.Context())

	token, err := recaptcha.ExtractRequestToken(r.Request)
	if err != nil {
		return recaptcha.FailureResponse(recaptcha.Codes(err)...), err
	}
	resolved, err := recaptcha.ResolveV2VerifyOptions(opts...)
	if err != nil {
		ve := recaptcha.NewVerifyError(recaptcha.ErrInvalidOption, recaptcha.InternalError)
		return recaptcha.FailureResponse(ve.Codes()...), ve
	}

	callOpts := slices.Clone(opts)
	hostnames := svc.hostnames
	if resolved.HasHostnames {
		hostnames = resolved.Hostnames
	} else if len(hostnames) > 0 {
		callOpts = append(callOpts, recaptcha.ExpectHostnames(hostnames...))
	}
	if !resolved.HasRemoteIP && svc.sendRemoteIP {
		if ip, ok := recaptcha.NormalizeRemoteIP(r.IP()); ok {
			callOpts = append(callOpts, recaptcha.RemoteIP(ip))
		}
	}

	resp, err := svc.v2.Verify(r.Context(), token, callOpts...)
	if err == nil {
		if checkErr := recaptcha.CheckV2Expectations(resp, recaptcha.V2Expectations{Hostnames: hostnames}); checkErr != nil {
			return recaptcha.FailureResponse(recaptcha.Codes(checkErr)...), checkErr
		}
	}
	return resp, err
}

// V2SiteKey returns the application's configured v2 site key, or "" when unset.
//
// Like laravel.ServicesOf, it panics when ctx carries no application that
// registered this package.
//
// PHP equivalent: config('captcha.sitekey').
func V2SiteKey(ctx context.Context) string {
	return serviceFrom(ctx).v2SiteKey
}

// V3SiteKey returns the application's configured v3 site key, or "" when unset.
//
// Like laravel.ServicesOf, it panics when ctx carries no application that
// registered this package.
//
// PHP equivalent: RecaptchaV3::sitekey().
func V3SiteKey(ctx context.Context) string {
	return serviceFrom(ctx).v3SiteKey
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

type clientIPKey struct{}

// captureClientIP stores Laravel's trusted-proxy resolved IP in context for
// validation rules when SendRemoteIP is enabled.
func captureClientIP(r *web.Request, next web.Next) *web.Response {
	return next(r.WithContext(context.WithValue(r.Context(), clientIPKey{}, r.IP())))
}

func clientIP(ctx context.Context) string {
	ip, _ := ctx.Value(clientIPKey{}).(string)
	return strings.TrimSpace(ip)
}
