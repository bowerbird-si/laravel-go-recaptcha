package recaptcha

import (
	"fmt"
	"html/template"
	"net/url"
	"strings"
	"sync/atomic"
)

var fieldIDCounter atomic.Uint64

// Attr is one HTML attribute for [Display], [DisplayWidget], or [DisplaySubmit].
type Attr struct {
	Name  string
	Value string
}

var allowedV2WidgetAttrs = map[string]struct{}{
	"class":                 {},
	"id":                    {},
	"title":                 {},
	"dir":                   {},
	"lang":                  {},
	"tabindex":              {},
	"role":                  {},
	"data-theme":            {},
	"data-size":             {},
	"data-type":             {},
	"data-badge":            {},
	"data-tabindex":         {},
	"data-callback":         {},
	"data-expired-callback": {},
	"data-error-callback":   {},
	"data-isolated":         {},
}

var allowedV2SubmitAttrs = map[string]struct{}{
	"class":                 {},
	"id":                    {},
	"name":                  {},
	"value":                 {},
	"type":                  {},
	"disabled":              {},
	"title":                 {},
	"dir":                   {},
	"lang":                  {},
	"tabindex":              {},
	"role":                  {},
	"data-theme":            {},
	"data-size":             {},
	"data-type":             {},
	"data-badge":            {},
	"data-tabindex":         {},
	"data-callback":         {},
	"data-expired-callback": {},
	"data-error-callback":   {},
	"data-isolated":         {},
}

var v2CallbackAttrs = map[string]struct{}{
	"data-callback":         {},
	"data-expired-callback": {},
	"data-error-callback":   {},
}

// V2ScriptOption configures [JSLink] and [RenderJS].
type V2ScriptOption func(*v2ScriptConfig)

type v2ScriptConfig struct {
	origin       Origin
	lang         string
	withCallback bool
	onload       string
	nonce        string
	err          error
}

// WithV2Origin sets the base reCAPTCHA origin for [JSLink] and [RenderJS].
func WithV2Origin(raw string) V2ScriptOption {
	return func(c *v2ScriptConfig) {
		origin, err := ParseOrigin(raw)
		if err != nil {
			if c.err == nil {
				c.err = err
			}
			return
		}
		c.origin = origin
	}
}

// WithLang sets the optional hl query parameter for [JSLink] and [RenderJS].
// An empty string omits hl.
func WithLang(lang string) V2ScriptOption {
	return func(c *v2ScriptConfig) {
		if lang != "" && !IsValidLocale(lang) {
			if c.err == nil {
				c.err = ErrInvalidLocale
			}
			return
		}
		c.lang = lang
	}
}

// WithDefaultOnload enables explicit rendering with Google's default callback
// name ([DefaultOnloadCallback] = "onloadCallBack").
func WithDefaultOnload() V2ScriptOption {
	return func(c *v2ScriptConfig) {
		c.withCallback = true
		c.onload = DefaultOnloadCallback
	}
}

// WithOnload enables explicit rendering with the given JavaScript callback
// identifier (render=explicit&onload=<callback>).
func WithOnload(callback string) V2ScriptOption {
	return func(c *v2ScriptConfig) {
		if !IsValidCallbackName(callback) {
			if c.err == nil {
				c.err = ErrInvalidCallbackName
			}
			return
		}
		c.withCallback = true
		c.onload = callback
	}
}

// WithV2Nonce attaches a validated CSP nonce attribute to the <script> tag
// rendered by [RenderJS]. An empty string omits the attribute.
func WithV2Nonce(nonce string) V2ScriptOption {
	return func(c *v2ScriptConfig) {
		if nonce != "" && !IsValidNonce(nonce) {
			if c.err == nil {
				c.err = ErrInvalidNonce
			}
			return
		}
		c.nonce = nonce
	}
}

// JSLink returns the reCAPTCHA v2 JavaScript API URL.
//
// Parameter order matches PHP's NoCaptcha::getJsLink($lang, $callback, $onLoadClass):
// render=explicit and onload=<callback> come before hl=<lang>, and when no
// parameters are set the URL ends with "?".
//
// PHP equivalent: NoCaptcha::getJsLink().
func JSLink(opts ...V2ScriptOption) (string, error) {
	cfg := v2ScriptConfig{
		origin: defaultOrigin,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return "", cfg.err
	}

	return jsLinkFromConfig(cfg), nil
}

func jsLinkFromConfig(cfg v2ScriptConfig) string {
	var params []string
	if cfg.withCallback {
		params = append(params, "render=explicit", "onload="+url.QueryEscape(cfg.onload))
	}
	if cfg.lang != "" {
		params = append(params, "hl="+url.QueryEscape(cfg.lang))
	}
	return cfg.origin.ClientAPIURL() + "?" + strings.Join(params, "&")
}

// RenderJS renders the reCAPTCHA v2 <script> tag with async, defer, an
// HTML-escaped src attribute (&amp;), and an optional CSP nonce.
//
// PHP equivalent: NoCaptcha::renderJs().
func RenderJS(opts ...V2ScriptOption) (template.HTML, error) {
	cfg := v2ScriptConfig{
		origin: defaultOrigin,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return "", cfg.err
	}

	link := jsLinkFromConfig(cfg)

	var b strings.Builder
	b.WriteString(`<script src="`)
	b.WriteString(template.HTMLEscapeString(link))
	b.WriteString(`" async defer`)
	if cfg.nonce != "" {
		b.WriteString(` nonce="`)
		b.WriteString(template.HTMLEscapeString(cfg.nonce))
		b.WriteByte('"')
	}
	b.WriteString("></script>\n")
	return template.HTML(b.String()), nil
}

// Display renders the reCAPTCHA v2 checkbox widget container <div>.
//
// It requires a valid non-empty siteKey, enforces a strict attribute allowlist
// (rejecting event handlers, style, reserved data-sitekey, and case-insensitive
// duplicates with [ErrInvalidAttr]), validates callback attribute values as
// JavaScript identifiers, merges class with "g-recaptcha", and HTML-escapes
// every value.
//
// PHP equivalent: NoCaptcha::display($attributes).
func Display(siteKey string, attrs ...Attr) (template.HTML, error) {
	if err := ValidateSiteKey(siteKey); err != nil {
		return "", err
	}
	prepared, err := prepareV2Attrs(siteKey, attrs, allowedV2WidgetAttrs, "")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("<div")
	writeEscapedAttrs(&b, prepared)
	b.WriteString("></div>")
	return template.HTML(b.String()), nil
}

// DisplayWidget is an alias for [Display].
//
// PHP equivalent: NoCaptcha::displayWidget($attributes).
func DisplayWidget(siteKey string, attrs ...Attr) (template.HTML, error) {
	return Display(siteKey, attrs...)
}

// SubmitOption configures [DisplaySubmit].
type SubmitOption func(*submitConfig)

type submitConfig struct {
	attrs []Attr
	nonce string
	err   error
}

// WithSubmitAttrs adds HTML attributes to the <button> rendered by [DisplaySubmit].
func WithSubmitAttrs(attrs ...Attr) SubmitOption {
	return func(c *submitConfig) {
		c.attrs = append(c.attrs, attrs...)
	}
}

// WithSubmitNonce attaches a validated CSP nonce attribute to the inline
// <script> rendered by [DisplaySubmit] (when no custom data-callback is set).
func WithSubmitNonce(nonce string) SubmitOption {
	return func(c *submitConfig) {
		if nonce != "" && !IsValidNonce(nonce) {
			if c.err == nil {
				c.err = ErrInvalidNonce
			}
			return
		}
		c.nonce = nonce
	}
}

// DisplaySubmit renders an invisible reCAPTCHA v2 submit <button> and, when no
// custom data-callback attribute is provided, an inline callback <script>
// submitting the form identified by formID.
//
// Auto-generated callback names use the collision-free encoding
// "onSubmit" + [EncodeSubmitCallback](formID) ("_" -> "__", "-" -> "_d"),
// keeping alphanumeric IDs identical ("onSubmittest") while ensuring distinct
// form IDs such as "sign-up" and "signup" never collide. Every attribute,
// button label, and inline JavaScript string literal is validated and escaped.
//
// PHP equivalent: NoCaptcha::displaySubmit($formIdentifier, $text, $attributes).
func DisplaySubmit(siteKey, formID, text string, opts ...SubmitOption) (template.HTML, error) {
	if err := ValidateSiteKey(siteKey); err != nil {
		return "", err
	}
	if !IsValidFormID(formID) {
		return "", ErrInvalidFormID
	}

	var cfg submitConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return "", cfg.err
	}

	hasCustomCallback := false
	for _, a := range cfg.attrs {
		if strings.EqualFold(a.Name, "data-callback") {
			hasCustomCallback = true
			break
		}
	}

	autoCallback := ""
	if !hasCustomCallback {
		autoCallback = "onSubmit" + EncodeSubmitCallback(formID)
	}

	prepared, err := prepareV2Attrs(siteKey, cfg.attrs, allowedV2SubmitAttrs, autoCallback)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("<button")
	writeEscapedAttrs(&b, prepared)
	b.WriteString("><span>")
	b.WriteString(template.HTMLEscapeString(text))
	b.WriteString("</span></button>")

	if autoCallback != "" {
		b.WriteString("<script")
		if cfg.nonce != "" {
			b.WriteString(` nonce="`)
			b.WriteString(template.HTMLEscapeString(cfg.nonce))
			b.WriteByte('"')
		}
		b.WriteString(">function ")
		b.WriteString(autoCallback)
		b.WriteString(`(){document.getElementById("`)
		b.WriteString(template.JSEscapeString(formID))
		b.WriteString(`").submit();}</script>`)
	}

	return template.HTML(b.String()), nil
}

// V3ScriptOption configures [InitJS].
type V3ScriptOption func(*v3ScriptConfig)

type v3ScriptConfig struct {
	origin Origin
	locale string
	nonce  string
	err    error
}

// WithV3Origin sets the base reCAPTCHA origin for [InitJS].
func WithV3Origin(raw string) V3ScriptOption {
	return func(c *v3ScriptConfig) {
		origin, err := ParseOrigin(raw)
		if err != nil {
			if c.err == nil {
				c.err = err
			}
			return
		}
		c.origin = origin
	}
}

// WithV3Locale sets the hl query parameter for [InitJS]. Empty omits the value
// ("hl=").
func WithV3Locale(locale string) V3ScriptOption {
	return func(c *v3ScriptConfig) {
		if locale != "" && !IsValidLocale(locale) {
			if c.err == nil {
				c.err = ErrInvalidLocale
			}
			return
		}
		c.locale = locale
	}
}

// WithV3Nonce attaches a validated CSP nonce attribute to the <script> tag
// rendered by [InitJS].
func WithV3Nonce(nonce string) V3ScriptOption {
	return func(c *v3ScriptConfig) {
		if nonce != "" && !IsValidNonce(nonce) {
			if c.err == nil {
				c.err = ErrInvalidNonce
			}
			return
		}
		c.nonce = nonce
	}
}

// InitJS renders the reCAPTCHA v3 <script> tag loading
// {origin}/api.js?hl={locale}&render={siteKey} with URL-encoded query
// parameters, an HTML-escaped src attribute (&amp;), and an optional CSP nonce.
//
// PHP equivalent: RecaptchaV3::initJs().
func InitJS(siteKey string, opts ...V3ScriptOption) (template.HTML, error) {
	if err := ValidateSiteKey(siteKey); err != nil {
		return "", err
	}
	cfg := v3ScriptConfig{
		origin: defaultOrigin,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return "", cfg.err
	}

	src := cfg.origin.ClientAPIURL() + "?hl=" + url.QueryEscape(cfg.locale) + "&render=" + url.QueryEscape(siteKey)
	var b strings.Builder
	b.WriteString(`<script src="`)
	b.WriteString(template.HTMLEscapeString(src))
	b.WriteByte('"')
	if cfg.nonce != "" {
		b.WriteString(` nonce="`)
		b.WriteString(template.HTMLEscapeString(cfg.nonce))
		b.WriteByte('"')
	}
	b.WriteString("></script>")
	return template.HTML(b.String()), nil
}

// V3FieldOption configures [Field].
type V3FieldOption func(*v3FieldConfig)

type v3FieldConfig struct {
	name  string
	id    string
	nonce string
	err   error
}

// WithFieldName overrides the hidden input name rendered by [Field].
// Defaults to [ResponseField] ("g-recaptcha-response").
func WithFieldName(name string) V3FieldOption {
	return func(c *v3FieldConfig) {
		if !IsValidFieldName(name) {
			if c.err == nil {
				c.err = ErrInvalidFieldName
			}
			return
		}
		c.name = name
	}
}

// WithFieldID sets an explicit HTML id attribute for the hidden input rendered
// by [Field]. When omitted, [Field] assigns a unique monotonic element ID.
func WithFieldID(id string) V3FieldOption {
	return func(c *v3FieldConfig) {
		if !IsValidElementID(id) {
			if c.err == nil {
				c.err = ErrInvalidElementID
			}
			return
		}
		c.id = id
	}
}

// WithFieldNonce attaches a validated CSP nonce attribute to the inline
// <script> tag rendered by [Field].
func WithFieldNonce(nonce string) V3FieldOption {
	return func(c *v3FieldConfig) {
		if nonce != "" && !IsValidNonce(nonce) {
			if c.err == nil {
				c.err = ErrInvalidNonce
			}
			return
		}
		c.nonce = nonce
	}
}

// Field renders the reCAPTCHA v3 hidden <input> and inline <script> that
// populates it with a token for action.
//
// Site key, action (^[A-Za-z0-9_/]+$), field name (^[A-Za-z0-9_.-]+$), element
// ID (^[A-Za-z0-9_-]+$), and optional CSP nonce are validated; HTML attributes
// and JavaScript string literals are escaped with html/template helpers.
//
// PHP equivalent: RecaptchaV3::field($action, $name).
func Field(siteKey, action string, opts ...V3FieldOption) (template.HTML, error) {
	if err := ValidateSiteKey(siteKey); err != nil {
		return "", err
	}
	if !IsValidAction(action) {
		return "", ErrInvalidAction
	}

	cfg := v3FieldConfig{
		name: ResponseField,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.err != nil {
		return "", cfg.err
	}

	fieldID := cfg.id
	if fieldID == "" {
		seq := fieldIDCounter.Add(1)
		prefix := strings.ReplaceAll(cfg.name, ".", "-")
		fieldID = fmt.Sprintf("%s-%d", prefix, seq)
		if len(fieldID) > MaxIdentifierLen {
			fieldID = fmt.Sprintf("recaptcha-%d", seq)
		}
	}

	var b strings.Builder
	b.WriteString(`<input type="hidden" name="`)
	b.WriteString(template.HTMLEscapeString(cfg.name))
	b.WriteString(`" id="`)
	b.WriteString(template.HTMLEscapeString(fieldID))
	b.WriteString(`"><script`)
	if cfg.nonce != "" {
		b.WriteString(` nonce="`)
		b.WriteString(template.HTMLEscapeString(cfg.nonce))
		b.WriteByte('"')
	}
	b.WriteString(">\n  grecaptcha.ready(function() {\n      grecaptcha.execute('")
	b.WriteString(template.JSEscapeString(siteKey))
	b.WriteString("', {action: '")
	b.WriteString(template.JSEscapeString(action))
	b.WriteString("'}).then(function(token) {\n         document.getElementById('")
	b.WriteString(template.JSEscapeString(fieldID))
	b.WriteString("').value = token;\n      });\n  });\n  </script>")
	return template.HTML(b.String()), nil
}

// EncodeSubmitCallback converts a validated form ID (matching ^[A-Za-z0-9_-]+$)
// into an injective JavaScript identifier suffix by encoding "_" as "__" and
// "-" as "_d", while leaving ASCII letters and digits unchanged.
func EncodeSubmitCallback(formID string) string {
	var b strings.Builder
	b.Grow(len(formID))
	for i := range len(formID) {
		switch formID[i] {
		case '_':
			b.WriteString("__")
		case '-':
			b.WriteString("_d")
		default:
			b.WriteByte(formID[i])
		}
	}
	return b.String()
}

// IsValidCallbackName reports whether s matches strict ASCII
// ^[A-Za-z_][A-Za-z0-9_]*$ with length 1..MaxIdentifierLen.
func IsValidCallbackName(s string) bool {
	if len(s) == 0 || len(s) > MaxIdentifierLen {
		return false
	}
	first := s[0]
	if !(isASCIILetter(first) || first == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !(isASCIIAlnum(s[i]) || s[i] == '_') {
			return false
		}
	}
	return true
}

// IsValidLocale reports whether s is 1..MaxLocaleLen printable non-whitespace
// ASCII bytes suitable for an hl query parameter.
func IsValidLocale(s string) bool {
	return isPrintableASCIIBounded(s, MaxLocaleLen)
}

// IsValidFormID reports whether s matches ^[A-Za-z0-9_-]+$ with length
// 1..MaxIdentifierLen.
func IsValidFormID(s string) bool {
	if len(s) == 0 || len(s) > MaxIdentifierLen {
		return false
	}
	for i := range len(s) {
		if !(isASCIIAlnum(s[i]) || s[i] == '_' || s[i] == '-') {
			return false
		}
	}
	return true
}

// IsValidAction reports whether s matches Google's reCAPTCHA v3 action syntax
// ^[A-Za-z0-9_/]+$ with length 1..MaxIdentifierLen.
func IsValidAction(s string) bool {
	if len(s) == 0 || len(s) > MaxIdentifierLen {
		return false
	}
	for i := range len(s) {
		if !(isASCIIAlnum(s[i]) || s[i] == '_' || s[i] == '/') {
			return false
		}
	}
	return true
}

// IsValidFieldName reports whether s matches ^[A-Za-z0-9_.-]+$ with length
// 1..MaxIdentifierLen.
func IsValidFieldName(s string) bool {
	if len(s) == 0 || len(s) > MaxIdentifierLen {
		return false
	}
	for i := range len(s) {
		if !(isASCIIAlnum(s[i]) || s[i] == '_' || s[i] == '.' || s[i] == '-') {
			return false
		}
	}
	return true
}

// IsValidElementID reports whether s matches ^[A-Za-z0-9_-]+$ with length
// 1..MaxIdentifierLen.
func IsValidElementID(s string) bool {
	return IsValidFormID(s)
}

// IsValidNonce reports whether s is 1..MaxNonceLen printable non-whitespace
// ASCII bytes without quotes or angle brackets.
func IsValidNonce(s string) bool {
	if !isPrintableASCIIBounded(s, MaxNonceLen) {
		return false
	}
	for i := range len(s) {
		switch s[i] {
		case '"', '\'', '<', '>':
			return false
		}
	}
	return true
}

func prepareV2Attrs(siteKey string, attrs []Attr, allowed map[string]struct{}, autoCallback string) ([]Attr, error) {
	seen := make(map[string]struct{}, len(attrs)+3)
	out := make([]Attr, 0, len(attrs)+3)
	classIdx := -1

	for _, a := range attrs {
		name, ok := normalizeAttrName(a.Name)
		if !ok {
			return nil, ErrInvalidAttr
		}
		if name == "data-sitekey" || strings.HasPrefix(name, "on") {
			return nil, ErrInvalidAttr
		}
		if !isAllowedV2Attr(name, allowed) {
			return nil, ErrInvalidAttr
		}
		if _, dup := seen[name]; dup {
			return nil, ErrInvalidAttr
		}
		seen[name] = struct{}{}

		if _, isCallback := v2CallbackAttrs[name]; isCallback {
			if !IsValidCallbackName(a.Value) {
				return nil, ErrInvalidCallbackName
			}
		}

		if name == "class" {
			classIdx = len(out)
			merged := "g-recaptcha"
			if extra := strings.TrimSpace(a.Value); extra != "" {
				merged = "g-recaptcha " + extra
			}
			out = append(out, Attr{Name: "class", Value: merged})
			continue
		}

		out = append(out, Attr{Name: name, Value: a.Value})
	}

	if autoCallback != "" {
		out = append(out, Attr{Name: "data-callback", Value: autoCallback})
	}
	out = append(out, Attr{Name: "data-sitekey", Value: siteKey})
	if classIdx < 0 {
		out = append(out, Attr{Name: "class", Value: "g-recaptcha"})
	}
	return out, nil
}

func writeEscapedAttrs(b *strings.Builder, attrs []Attr) {
	for _, a := range attrs {
		b.WriteByte(' ')
		b.WriteString(a.Name)
		b.WriteString(`="`)
		b.WriteString(template.HTMLEscapeString(a.Value))
		b.WriteByte('"')
	}
}

func normalizeAttrName(name string) (string, bool) {
	if len(name) == 0 || len(name) > MaxIdentifierLen {
		return "", false
	}
	if !isASCIILetter(name[0]) {
		return "", false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !(isASCIIAlnum(c) || c == '-') {
			return "", false
		}
	}
	return strings.ToLower(name), true
}

func isAllowedV2Attr(name string, allowed map[string]struct{}) bool {
	if _, ok := allowed[name]; ok {
		return true
	}
	if strings.HasPrefix(name, "data-") && len(name) > len("data-") {
		return name != "data-sitekey"
	}
	if strings.HasPrefix(name, "aria-") && len(name) > len("aria-") {
		return true
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIAlnum(b byte) bool {
	return isASCIILetter(b) || (b >= '0' && b <= '9')
}
