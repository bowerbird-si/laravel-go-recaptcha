package recaptcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxVerifyRequestBodyBytes = 1 << 20 // 1 MiB cap for VerifyRequest body parsing

// KeyState reports which kind of secret key a verifier holds, allowing startup
// validation to inspect key hygiene without exposing the secret itself.
type KeyState int

const (
	// NoKey indicates no usable secret key is configured.
	NoKey KeyState = iota
	// TestV2Key indicates Google's publicly documented v2 test secret key.
	TestV2Key
	// LiveKey indicates a non-empty, valid, non-test secret key.
	LiveKey
)

// Client holds one isolated HTTP client, validated reCAPTCHA origin, timeout
// policy, and default hostname allowlist shared by [V2Verifier] and [V3Verifier].
//
// Client is immutable and safe for concurrent use across goroutines. Verified
// tokens are never cached: every call verifies freshly with the configured
// siteverify endpoint.
type Client struct {
	httpClient   *http.Client
	origin       Origin
	timeout      time.Duration
	totalTimeout time.Duration
	hostnames    []string
}

// NewClient constructs a shared Client configured with opts.
//
// By default it uses [DefaultOrigin] (https://www.google.com/recaptcha),
// a 5s connect timeout, a 30s request timeout, and a 30s total timeout, with
// HTTP redirects disabled and cookies cleared. When targeting a numeric
// loopback origin, environment proxies are disabled on the default transport.
func NewClient(opts ...Option) (*Client, error) {
	cfg := clientOptions{
		origin:         defaultOrigin,
		connectTimeout: defaultConnectTimeout,
		timeout:        defaultTimeout,
		totalTimeout:   defaultTotalTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return nil, cfg.err
	}
	if cfg.connectTimeout > cfg.timeout || cfg.timeout > cfg.totalTimeout {
		return nil, ErrInvalidOption
	}

	var hc *http.Client
	if cfg.httpClient != nil {
		copied := *cfg.httpClient
		copied.Jar = nil
		copied.CheckRedirect = forbidRedirect
		copied.Timeout = 0 // request context enforces timeout
		hc = &copied
	} else {
		base, ok := http.DefaultTransport.(*http.Transport)
		var tr *http.Transport
		if ok {
			tr = base.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.DialContext = (&net.Dialer{
			Timeout:   cfg.connectTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext
		if cfg.origin.IsLoopback() {
			tr.Proxy = nil
		}
		hc = &http.Client{
			Transport:     tr,
			CheckRedirect: forbidRedirect,
		}
	}

	return &Client{
		httpClient:   hc,
		origin:       cfg.origin,
		timeout:      cfg.timeout,
		totalTimeout: cfg.totalTimeout,
		hostnames:    slices.Clone(cfg.hostnames),
	}, nil
}

func forbidRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// Origin returns the validated base origin configured on c.
func (c *Client) Origin() Origin {
	if c == nil || c.origin.base == "" {
		return defaultOrigin
	}
	return c.origin
}

// Hostnames returns a defensive copy of the client's default hostname allowlist.
func (c *Client) Hostnames() []string {
	if c == nil || len(c.hostnames) == 0 {
		return nil
	}
	return slices.Clone(c.hostnames)
}

// V2 returns a reCAPTCHA v2 verifier backed by c and authenticated with secret.
//
// It fails with [ErrInvalidOption] if c is nil or uninitialized,
// [ErrMissingSecret] if secret is empty, or [ErrInvalidSecret] if secret is
// longer than [MaxKeyLen] bytes or contains whitespace/non-printable ASCII.
//
// PHP equivalent: new Anhskohbo\NoCaptcha\NoCaptcha($secret, $sitekey, $options).
func (c *Client) V2(secret Secret) (*V2Verifier, error) {
	if c == nil || c.httpClient == nil {
		return nil, ErrInvalidOption
	}
	if secret.IsZero() {
		return nil, ErrMissingSecret
	}
	if !secret.Valid() {
		return nil, ErrInvalidSecret
	}
	return &V2Verifier{
		client: c,
		secret: secret,
	}, nil
}

// V3 returns a reCAPTCHA v3 verifier backed by c and authenticated with secret.
//
// It fails with [ErrInvalidOption] if c is nil or uninitialized,
// [ErrMissingSecret] if secret is empty, or [ErrInvalidSecret] if secret is
// longer than [MaxKeyLen] bytes or contains whitespace/non-printable ASCII.
//
// PHP equivalent: new Lunaweb\RecaptchaV3\RecaptchaV3(...).
func (c *Client) V3(secret Secret) (*V3Verifier, error) {
	if c == nil || c.httpClient == nil {
		return nil, ErrInvalidOption
	}
	if secret.IsZero() {
		return nil, ErrMissingSecret
	}
	if !secret.Valid() {
		return nil, ErrInvalidSecret
	}
	return &V3Verifier{
		client: c,
		secret: secret,
	}, nil
}

// String implements fmt.Stringer without exposing secrets.
func (c *Client) String() string {
	if c == nil {
		return "recaptcha.Client(<nil>)"
	}
	return fmt.Sprintf("recaptcha.Client{origin:%q, timeout:%s, total_timeout:%s}",
		c.Origin().String(), c.timeout, c.totalTimeout)
}

// GoString implements fmt.GoStringer.
func (c *Client) GoString() string {
	return c.String()
}

// Format implements fmt.Formatter.
func (c *Client) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue implements slog.LogValuer.
func (c *Client) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("recaptcha.Client(<nil>)")
	}
	return slog.GroupValue(
		slog.String("origin", c.Origin().String()),
		slog.Duration("timeout", c.timeout),
		slog.Duration("total_timeout", c.totalTimeout),
	)
}

// encodeSiteverifyForm encodes secret, response, and optional remoteip in
// Google/PHP order: secret, response, remoteip.
func encodeSiteverifyForm(secret Secret, token, remoteIP string) string {
	var b strings.Builder
	b.WriteString("secret=")
	b.WriteString(url.QueryEscape(secret.value()))
	b.WriteString("&response=")
	b.WriteString(url.QueryEscape(token))
	if remoteIP != "" {
		b.WriteString("&remoteip=")
		b.WriteString(url.QueryEscape(remoteIP))
	}
	return b.String()
}

// doSiteverify posts a single siteverify request pinned strictly to
// c.origin.VerifyURL() and parses the response fail-closed.
func (c *Client) doSiteverify(ctx context.Context, secret Secret, token, remoteIP string) (Response, error) {
	if ctx == nil {
		return FailureResponse(InternalError), newVerifyError(ErrInvalidOption, nil, nil, "nil context", InternalError)
	}
	if c == nil || c.httpClient == nil {
		return FailureResponse(MissingInputSecret), newVerifyError(ErrMissingSecret, nil, nil, "", MissingInputSecret)
	}
	if secret.IsZero() {
		return FailureResponse(MissingInputSecret), newVerifyError(ErrMissingSecret, nil, nil, "", MissingInputSecret)
	}
	if !secret.Valid() {
		return FailureResponse(InvalidInputSecret), newVerifyError(ErrInvalidSecret, nil, nil, "", InvalidInputSecret)
	}

	deadline := c.timeout
	if c.totalTimeout > 0 && (deadline <= 0 || c.totalTimeout < deadline) {
		deadline = c.totalTimeout
	}
	reqCtx := ctx
	var cancel context.CancelFunc
	if deadline > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, deadline)
		defer cancel()
	}

	formBody := encodeSiteverifyForm(secret, token, remoteIP)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.origin.VerifyURL(), strings.NewReader(formBody))
	if err != nil {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, contextError(ctx), "", InternalError)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	httpResp, err := c.httpClient.Do(req)
	if err != nil {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, contextError(ctx), "", InternalError)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, MaxResponseBytes+1))
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, nil, "", InternalError)
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxResponseBytes+1))
	if err != nil {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, contextError(ctx), "", InternalError)
	}
	if len(body) > MaxResponseBytes {
		return FailureResponse(InternalError), newVerifyError(ErrUnavailable, nil, nil, "", InternalError)
	}

	return ParseResponse(httpResp.StatusCode, body)
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return nil
}

// V2Verifier verifies Google reCAPTCHA v2 tokens (checkbox and invisible).
//
// V2Verifier is immutable and safe for concurrent use across goroutines. Its
// zero value and nil pointer fail closed with [ErrMissingSecret] and never
// panic. Verified tokens are never cached. Formatting and logging redact the
// secret key.
//
// PHP equivalent: Anhskohbo\NoCaptcha\NoCaptcha.
type V2Verifier struct {
	client *Client
	secret Secret
}

// KeyState reports which kind of secret key v holds.
func (v *V2Verifier) KeyState() KeyState {
	if v == nil || !v.secret.Valid() {
		return NoKey
	}
	if v.secret.IsTestV2Key() {
		return TestV2Key
	}
	return LiveKey
}

// SecretEqual reports whether v's secret key equals other in constant time.
func (v *V2Verifier) SecretEqual(other Secret) bool {
	return v != nil && v.secret.Equal(other)
}

// Verify checks token against Google's siteverify endpoint and validates any
// configured hostname expectations.
//
// Verify fails closed: err == nil if and only if Google returned HTTP 200 with
// strict boolean "success": true and hostname expectations matched.
//
// PHP equivalent: NoCaptcha::verifyResponse($response, $clientIp).
func (v *V2Verifier) Verify(ctx context.Context, token string, opts ...V2VerifyOption) (Response, error) {
	params, err := PrepareV2(token, opts...)
	if err != nil {
		return FailureResponse(Codes(err)...), err
	}
	if v == nil || v.client == nil || v.secret.IsZero() {
		return FailureResponse(MissingInputSecret), newVerifyError(ErrMissingSecret, nil, nil, "", MissingInputSecret)
	}
	if !v.secret.Valid() {
		return FailureResponse(InvalidInputSecret), newVerifyError(ErrInvalidSecret, nil, nil, "", InvalidInputSecret)
	}

	resp, err := v.client.doSiteverify(ctx, v.secret, token, params.RemoteIP)
	if err != nil {
		return resp, err
	}

	hostnames := v.client.hostnames
	if params.HasHostnames {
		hostnames = params.Hostnames
	}
	if err := CheckV2Expectations(resp, V2Expectations{Hostnames: hostnames}); err != nil {
		return FailureResponse(Codes(err)...), err
	}
	return resp, nil
}

// VerifyRequest extracts the reCAPTCHA token strictly from the HTTP request
// body (ignoring URL query parameters) and verifies it with [V2Verifier.Verify].
//
// Supported request body media types are application/x-www-form-urlencoded,
// multipart/form-data, and application/json (for the field
// "g-recaptcha-response"). When no explicit [RemoteIP] option is passed, the
// host portion of r.RemoteAddr is forwarded as remoteip if it is a valid
// non-unspecified IP address; spoofable forwarding headers are not read here.
//
// PHP equivalent: NoCaptcha::verifyRequest(Request $request).
func (v *V2Verifier) VerifyRequest(r *http.Request, opts ...V2VerifyOption) (Response, error) {
	if r == nil {
		err := newVerifyError(ErrInvalidToken, nil, nil, "nil request", MissingInputResponse)
		return FailureResponse(MissingInputResponse), err
	}
	token, err := ExtractRequestToken(r)
	if err != nil {
		return FailureResponse(Codes(err)...), err
	}

	resolved, err := ResolveV2VerifyOptions(opts...)
	if err != nil {
		ve := optionVerifyError(err)
		return FailureResponse(ve.Codes()...), ve
	}

	callOpts := slices.Clone(opts)
	if !resolved.HasRemoteIP {
		if ip := remoteAddrIP(r.RemoteAddr); ip != "" {
			callOpts = append(callOpts, RemoteIP(ip))
		}
	}
	return v.Verify(r.Context(), token, callOpts...)
}

// String implements fmt.Stringer and redacts the secret key.
func (v *V2Verifier) String() string {
	if v == nil || v.client == nil {
		return "recaptcha.V2Verifier{secret:" + redactedText + "}"
	}
	return fmt.Sprintf("recaptcha.V2Verifier{origin:%q, secret:%s}", v.client.Origin().String(), redactedText)
}

// GoString implements fmt.GoStringer and redacts the secret key.
func (v *V2Verifier) GoString() string { return v.String() }

// Format implements fmt.Formatter so %+v, %#v, %x, and %d cannot expose the secret.
func (v *V2Verifier) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(v.String())) }

// LogValue implements slog.LogValuer and redacts the secret key.
func (v *V2Verifier) LogValue() slog.Value { return slog.StringValue(v.String()) }

// MarshalText implements encoding.TextMarshaler with redacted output.
func (v *V2Verifier) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// MarshalJSON implements json.Marshaler with redacted output.
func (v *V2Verifier) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(v.String())), nil }

// V3Verifier verifies Google reCAPTCHA v3 tokens and validates score, action,
// and hostname expectations.
//
// V3Verifier is immutable and safe for concurrent use across goroutines. Its
// zero value and nil pointer fail closed with [ErrMissingSecret] and never
// panic. Verified tokens are never cached. Formatting and logging redact the
// secret key.
//
// PHP equivalent: Lunaweb\RecaptchaV3\RecaptchaV3.
type V3Verifier struct {
	client *Client
	secret Secret
}

// KeyState reports which kind of secret key v holds.
func (v *V3Verifier) KeyState() KeyState {
	if v == nil || !v.secret.Valid() {
		return NoKey
	}
	if v.secret.IsTestV2Key() {
		return TestV2Key
	}
	return LiveKey
}

// SecretEqual reports whether v's secret key equals other in constant time.
func (v *V3Verifier) SecretEqual(other Secret) bool {
	return v != nil && v.secret.Equal(other)
}

// Verify checks token against Google's siteverify endpoint and validates the
// required score along with any configured action, threshold, and hostname
// expectations.
//
// PHP equivalent: RecaptchaV3::verify($token, $action).
func (v *V3Verifier) Verify(ctx context.Context, token string, opts ...V3VerifyOption) (V3Result, error) {
	params, err := PrepareV3(token, opts...)
	if err != nil {
		return V3Result{}, err
	}
	if v == nil || v.client == nil || v.secret.IsZero() {
		return V3Result{}, newVerifyError(ErrMissingSecret, nil, nil, "", MissingInputSecret)
	}
	if !v.secret.Valid() {
		return V3Result{}, newVerifyError(ErrInvalidSecret, nil, nil, "", InvalidInputSecret)
	}

	resp, err := v.client.doSiteverify(ctx, v.secret, token, params.RemoteIP)
	if err != nil {
		return V3Result{}, err
	}

	hostnames := v.client.hostnames
	if params.HasHostnames {
		hostnames = params.Hostnames
	}
	return CheckV3Expectations(resp, V3Expectations{
		Action:      params.Action,
		HasAction:   params.HasAction,
		MinScore:    params.MinScore,
		HasMinScore: params.HasMinScore,
		Hostnames:   hostnames,
	})
}

// String implements fmt.Stringer and redacts the secret key.
func (v *V3Verifier) String() string {
	if v == nil || v.client == nil {
		return "recaptcha.V3Verifier{secret:" + redactedText + "}"
	}
	return fmt.Sprintf("recaptcha.V3Verifier{origin:%q, secret:%s}", v.client.Origin().String(), redactedText)
}

// GoString implements fmt.GoStringer and redacts the secret key.
func (v *V3Verifier) GoString() string { return v.String() }

// Format implements fmt.Formatter so %+v, %#v, %x, and %d cannot expose the secret.
func (v *V3Verifier) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(v.String())) }

// LogValue implements slog.LogValuer and redacts the secret key.
func (v *V3Verifier) LogValue() slog.Value { return slog.StringValue(v.String()) }

// MarshalText implements encoding.TextMarshaler with redacted output.
func (v *V3Verifier) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// MarshalJSON implements json.Marshaler with redacted output.
func (v *V3Verifier) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(v.String())), nil }

// ExtractRequestToken extracts [ResponseField] ("g-recaptcha-response") strictly
// from the HTTP request body (application/x-www-form-urlencoded,
// multipart/form-data, or application/json), ignoring URL query parameters.
//
// Returns a [*VerifyError] wrapping [ErrInvalidToken] if the request is nil or
// the body token is missing, non-string, or malformed.
func ExtractRequestToken(r *http.Request) (string, error) {
	if r == nil {
		return "", newVerifyError(ErrInvalidToken, nil, nil, "nil request", MissingInputResponse)
	}
	token, code := extractBodyToken(r, ResponseField)
	if code != "" {
		return "", newVerifyError(ErrInvalidToken, nil, nil, "missing or invalid request body token", code)
	}
	if err := ValidateToken(token); err != nil {
		return "", err
	}
	return token, nil
}

// extractBodyToken extracts fieldName strictly from the HTTP request body,
// never from URL query parameters.
//
// Extraction selects the path by Content-Type media type first (so an empty
// PostForm initialized by an earlier Request.ParseForm call on a JSON or
// multipart request does not mask the unread body) and enforces the 1 MiB body
// size cap before returning any pre-parsed values.
func extractBodyToken(r *http.Request, fieldName string) (string, ErrorCode) {
	if r.ContentLength > maxVerifyRequestBodyBytes {
		return "", InvalidInputResponse
	}

	mediaType := ""
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return "", InvalidInputResponse
		}
		mediaType = strings.ToLower(mt)
	}

	switch mediaType {
	case "multipart/form-data":
		if r.MultipartForm != nil {
			if multipartFormExceedsCap(r.MultipartForm, maxVerifyRequestBodyBytes) {
				return "", InvalidInputResponse
			}
			vals, ok := r.MultipartForm.Value[fieldName]
			if !ok || len(vals) == 0 || vals[0] == "" {
				return "", MissingInputResponse
			}
			return vals[0], ""
		}
		if r.Body == nil {
			return "", MissingInputResponse
		}
		limited := http.MaxBytesReader(nil, r.Body, maxVerifyRequestBodyBytes)
		clone := r.Clone(r.Context())
		clone.Body = limited
		clone.PostForm = nil
		clone.Form = nil
		clone.MultipartForm = nil
		clone.URL = &url.URL{} // prevent query parameters from entering ParseMultipartForm
		if err := clone.ParseMultipartForm(maxVerifyRequestBodyBytes); err != nil {
			return "", InvalidInputResponse
		}
		if clone.MultipartForm != nil {
			defer func() { _ = clone.MultipartForm.RemoveAll() }()
			vals, ok := clone.MultipartForm.Value[fieldName]
			if !ok || len(vals) == 0 || vals[0] == "" {
				return "", MissingInputResponse
			}
			return vals[0], ""
		}
		return "", MissingInputResponse

	case "application/json":
		if r.Body == nil {
			return "", MissingInputResponse
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxVerifyRequestBodyBytes+1))
		if err != nil || len(raw) > maxVerifyRequestBodyBytes {
			return "", InvalidInputResponse
		}
		if len(raw) == 0 {
			return "", MissingInputResponse
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			return "", InvalidInputResponse
		}
		val, ok := payload[fieldName]
		if !ok || val == nil {
			return "", MissingInputResponse
		}
		tok, ok := val.(string)
		if !ok {
			return "", InvalidInputResponse
		}
		if tok == "" {
			return "", MissingInputResponse
		}
		return tok, ""

	case "", "application/x-www-form-urlencoded":
		if r.PostForm != nil {
			if urlValuesExceedCap(r.PostForm, maxVerifyRequestBodyBytes) {
				return "", InvalidInputResponse
			}
			if vals, ok := r.PostForm[fieldName]; ok {
				if len(vals) == 0 || vals[0] == "" {
					return "", MissingInputResponse
				}
				return vals[0], ""
			}
			// If PostForm was already populated with other form keys, the body was consumed.
			if len(r.PostForm) > 0 {
				return "", MissingInputResponse
			}
		}
		if r.Body == nil {
			return "", MissingInputResponse
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxVerifyRequestBodyBytes+1))
		if err != nil || len(raw) > maxVerifyRequestBodyBytes {
			return "", InvalidInputResponse
		}
		if len(raw) == 0 {
			return "", MissingInputResponse
		}
		values, err := url.ParseQuery(string(raw))
		if err != nil {
			return "", InvalidInputResponse
		}
		vals, ok := values[fieldName]
		if !ok || len(vals) == 0 || vals[0] == "" {
			return "", MissingInputResponse
		}
		return vals[0], ""

	default:
		return "", InvalidInputResponse
	}
}

func urlValuesExceedCap(vals url.Values, limit int) bool {
	total := 0
	for k, vs := range vals {
		for _, v := range vs {
			total += len(k) + len(v) + 2
			if total > limit {
				return true
			}
		}
	}
	return false
}

func multipartFormExceedsCap(form *multipart.Form, limit int) bool {
	total := int64(0)
	cap64 := int64(limit)
	for k, vs := range form.Value {
		for _, v := range vs {
			total += int64(len(k)) + int64(len(v))
			if total > cap64 {
				return true
			}
		}
	}
	for k, fhs := range form.File {
		for _, fh := range fhs {
			total += int64(len(k))
			if fh != nil && fh.Size > 0 {
				total += fh.Size
			}
			if total > cap64 {
				return true
			}
		}
	}
	return false
}

func remoteAddrIP(remoteAddr string) string {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	norm, ok := NormalizeRemoteIP(host)
	if !ok {
		return ""
	}
	return norm
}
