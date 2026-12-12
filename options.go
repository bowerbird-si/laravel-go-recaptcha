package recaptcha

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	defaultConnectTimeout = 5 * time.Second
	defaultTimeout        = 30 * time.Second
	defaultTotalTimeout   = 30 * time.Second
)

type clientOptions struct {
	httpClient     *http.Client
	origin         Origin
	hasOrigin      bool
	connectTimeout time.Duration
	timeout        time.Duration
	totalTimeout   time.Duration
	hostnames      []string
	err            error
}

// Option configures a shared [*Client] passed to [NewClient].
type Option func(*clientOptions)

// WithOrigin sets the base Google reCAPTCHA origin used by both v2 and v3
// verifiers created from the client (for example https://www.recaptcha.net/recaptcha
// or an httptest loopback server http://127.0.0.1:PORT).
//
// PHP equivalent: config('recaptchav3.origin') / RECAPTCHAV3_ORIGIN.
func WithOrigin(raw string) Option {
	return func(o *clientOptions) {
		origin, err := ParseOrigin(raw)
		if err != nil {
			if o.err == nil {
				o.err = err
			}
			return
		}
		o.origin = origin
		o.hasOrigin = true
	}
}

// WithHTTPClient supplies a custom [*http.Client] for siteverify requests.
//
// NewClient shallow-copies c, clears Jar so cookies are never stored or
// forwarded, sets CheckRedirect to forbid redirects, and enforces deadlines via
// request contexts (Timeout is cleared on the copy). The underlying Transport
// remains shared with c and must honor request context cancellation.
func WithHTTPClient(c *http.Client) Option {
	return func(o *clientOptions) {
		if c == nil {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.httpClient = c
	}
}

// WithConnectTimeout sets the TCP dial timeout for the default transport.
// Defaults to 5 seconds. Must be > 0 and <= per-request timeout.
func WithConnectTimeout(d time.Duration) Option {
	return func(o *clientOptions) {
		if d <= 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.connectTimeout = d
	}
}

// WithTimeout sets the per-request timeout covering headers and full response
// body reads. Defaults to 30 seconds (matching anhskohbo/no-captcha's
// options.timeout => 30). Must be > 0 and <= total timeout.
func WithTimeout(d time.Duration) Option {
	return func(o *clientOptions) {
		if d <= 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.timeout = d
	}
}

// WithTotalTimeout sets the outer deadline covering one verification call.
// Defaults to 30 seconds. Must be > 0 and >= per-request timeout.
func WithTotalTimeout(d time.Duration) Option {
	return func(o *clientOptions) {
		if d <= 0 {
			if o.err == nil {
				o.err = ErrInvalidOption
			}
			return
		}
		o.totalTimeout = d
	}
}

// WithHostnames restricts successful verifications to responses whose hostname
// matches one of hosts, ASCII case-insensitively. Each entry is trimmed and
// must be non-empty printable ASCII, or [NewClient] fails with [ErrInvalidOption].
func WithHostnames(hosts ...string) Option {
	return func(o *clientOptions) {
		cleaned, err := NormalizeHostnames(hosts)
		if err != nil {
			if o.err == nil {
				o.err = err
			}
			return
		}
		o.hostnames = cleaned
	}
}

// NormalizeHostnames trims each hostname and checks that it is non-empty
// printable non-whitespace ASCII. An empty input slice returns nil, nil.
func NormalizeHostnames(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	cleaned := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if !isPrintableASCIIBounded(h, MaxKeyLen) {
			return nil, fmt.Errorf("%w: hostname is empty or not printable ASCII", ErrInvalidOption)
		}
		cleaned = append(cleaned, h)
	}
	return cleaned, nil
}

// V2VerifyOption configures per-call parameters and claim expectations for
// [V2Verifier.Verify] and custom v2 verifiers.
type V2VerifyOption interface {
	applyV2(*v2VerifyConfig)
}

// V3VerifyOption configures per-call parameters and claim expectations for
// [V3Verifier.Verify] and custom v3 verifiers.
type V3VerifyOption interface {
	applyV3(*v3VerifyConfig)
}

type v2VerifyConfig struct {
	remoteIP     string
	hasRemoteIP  bool
	hostnames    []string
	hasHostnames bool
	err          error
}

type v3VerifyConfig struct {
	remoteIP     string
	hasRemoteIP  bool
	hostnames    []string
	hasHostnames bool
	action       string
	hasAction    bool
	minScore     float64
	hasMinScore  bool
	err          error
}

type commonVerifyOption struct {
	fn func(remoteIP *string, hasRemoteIP *bool, hostnames *[]string, hasHostnames *bool, err *error)
}

func (o commonVerifyOption) applyV2(cfg *v2VerifyConfig) {
	o.fn(&cfg.remoteIP, &cfg.hasRemoteIP, &cfg.hostnames, &cfg.hasHostnames, &cfg.err)
}

func (o commonVerifyOption) applyV3(cfg *v3VerifyConfig) {
	o.fn(&cfg.remoteIP, &cfg.hasRemoteIP, &cfg.hostnames, &cfg.hasHostnames, &cfg.err)
}

type v3OnlyOption struct {
	fn func(*v3VerifyConfig)
}

func (o v3OnlyOption) applyV3(cfg *v3VerifyConfig) {
	o.fn(cfg)
}

// CommonVerifyOption implements both [V2VerifyOption] and [V3VerifyOption].
type CommonVerifyOption interface {
	V2VerifyOption
	V3VerifyOption
}

// RemoteIP sends ip as Google's optional remoteip form parameter.
//
// Passing "" clears remoteip (omits the parameter). Any non-empty value must
// parse as a valid non-unspecified IPv4 or IPv6 address (IPv4-mapped IPv6
// addresses are unmapped to IPv4 and zone identifiers are stripped), or
// verification fails closed with [ErrInvalidOption].
func RemoteIP(ip string) CommonVerifyOption {
	return commonVerifyOption{
		fn: func(remoteIP *string, hasRemoteIP *bool, _ *[]string, _ *bool, errOut *error) {
			*hasRemoteIP = true
			trimmed := strings.TrimSpace(ip)
			if trimmed == "" {
				*remoteIP = ""
				return
			}
			norm, ok := NormalizeRemoteIP(trimmed)
			if !ok {
				if *errOut == nil {
					*errOut = ErrInvalidOption
				}
				return
			}
			*remoteIP = norm
		},
	}
}

// NormalizeRemoteIP parses ip as an IPv4 or IPv6 address, unmaps IPv4-mapped
// IPv6 addresses, strips zone IDs, and rejects unspecified addresses (0.0.0.0, ::).
func NormalizeRemoteIP(ip string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsUnspecified() {
		return "", false
	}
	return addr.String(), true
}

// ExpectHostnames overrides the client's hostname allowlist for one call.
//
// Passing no arguments explicitly accepts any hostname for this call. Passing
// an empty or non-printable-ASCII entry fails closed with [ErrInvalidOption].
func ExpectHostnames(hosts ...string) CommonVerifyOption {
	return commonVerifyOption{
		fn: func(_ *string, _ *bool, hostnames *[]string, hasHostnames *bool, errOut *error) {
			*hasHostnames = true
			if len(hosts) == 0 {
				*hostnames = nil
				return
			}
			cleaned, err := NormalizeHostnames(hosts)
			if err != nil {
				if *errOut == nil {
					*errOut = err
				}
				return
			}
			*hostnames = cleaned
		},
	}
}

// ExpectAction requires the reCAPTCHA v3 response's action field to equal
// action using strict string equality (never skipping "0" or equating "01" and "1").
func ExpectAction(action string) V3VerifyOption {
	return v3OnlyOption{
		fn: func(cfg *v3VerifyConfig) {
			cfg.hasAction = true
			cfg.action = action
		},
	}
}

// MinScore requires the reCAPTCHA v3 response's score to be >= score.
//
// Score must be a finite number in [0.0, 1.0] and not -0.0, or verification
// fails closed with [ErrInvalidThreshold]. Score 0.0 passes cleanly against
// MinScore(0.0).
func MinScore(score float64) V3VerifyOption {
	return v3OnlyOption{
		fn: func(cfg *v3VerifyConfig) {
			cfg.hasMinScore = true
			cfg.minScore = score
			if !IsValidScore(score) {
				if cfg.err == nil {
					cfg.err = ErrInvalidThreshold
				}
			}
		},
	}
}

// V2VerifyParams holds the validated parameters of one v2 verification call.
type V2VerifyParams struct {
	RemoteIP     string
	HasRemoteIP  bool
	Hostnames    []string
	HasHostnames bool
}

// V3VerifyParams holds the validated parameters of one v3 verification call.
type V3VerifyParams struct {
	RemoteIP     string
	HasRemoteIP  bool
	Hostnames    []string
	HasHostnames bool
	Action       string
	HasAction    bool
	MinScore     float64
	HasMinScore  bool
}

// ResolveV2VerifyOptions evaluates and validates opts for a v2 verification call.
func ResolveV2VerifyOptions(opts ...V2VerifyOption) (V2VerifyParams, error) {
	var cfg v2VerifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt.applyV2(&cfg)
		}
	}
	if cfg.err != nil {
		return V2VerifyParams{}, cfg.err
	}
	return V2VerifyParams{
		RemoteIP:     cfg.remoteIP,
		HasRemoteIP:  cfg.hasRemoteIP,
		Hostnames:    slices.Clone(cfg.hostnames),
		HasHostnames: cfg.hasHostnames,
	}, nil
}

// ResolveV3VerifyOptions evaluates and validates opts for a v3 verification call.
func ResolveV3VerifyOptions(opts ...V3VerifyOption) (V3VerifyParams, error) {
	var cfg v3VerifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt.applyV3(&cfg)
		}
	}
	if cfg.err != nil {
		return V3VerifyParams{}, cfg.err
	}
	return V3VerifyParams{
		RemoteIP:     cfg.remoteIP,
		HasRemoteIP:  cfg.hasRemoteIP,
		Hostnames:    slices.Clone(cfg.hostnames),
		HasHostnames: cfg.hasHostnames,
		Action:       cfg.action,
		HasAction:    cfg.hasAction,
		MinScore:     cfg.minScore,
		HasMinScore:  cfg.hasMinScore,
	}, nil
}

// PrepareV2 validates token and opts before any network request so custom v2
// verifiers and fakes match [*V2Verifier].
func PrepareV2(token string, opts ...V2VerifyOption) (V2VerifyParams, error) {
	if err := ValidateToken(token); err != nil {
		return V2VerifyParams{}, err
	}
	params, err := ResolveV2VerifyOptions(opts...)
	if err != nil {
		return V2VerifyParams{}, optionVerifyError(err)
	}
	return params, nil
}

// PrepareV3 validates token and opts before any network request so custom v3
// verifiers and fakes match [*V3Verifier].
func PrepareV3(token string, opts ...V3VerifyOption) (V3VerifyParams, error) {
	params, optErr := ResolveV3VerifyOptions(opts...)
	if optErr != nil {
		return V3VerifyParams{}, optionVerifyError(optErr)
	}
	if err := ValidateToken(token); err != nil {
		return V3VerifyParams{}, err
	}
	return params, nil
}

func optionVerifyError(err error) *VerifyError {
	if errors.Is(err, ErrInvalidThreshold) {
		return newVerifyError(ErrInvalidThreshold, ErrInvalidOption, nil, "invalid score threshold", InvalidThreshold)
	}
	return newVerifyError(ErrInvalidOption, nil, nil, "invalid verification option", InternalError)
}
