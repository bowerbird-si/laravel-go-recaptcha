package laravelrecaptcha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"strings"

	"go.laravel.com/lang"
	"go.laravel.com/vite"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// viewFuncs returns the package's HTML template functions bound to the render's
// context so every rendered <script> tag automatically inherits vite.CSPNonce(ctx)
// unless an explicit "nonce" pair overrides it.
//
// Template functions registered:
//   - recaptchaJS:      NoCaptcha::renderJs()
//   - recaptchaWidget:  NoCaptcha::display() / displayWidget()
//   - recaptchaSubmit:  NoCaptcha::displaySubmit()
//   - recaptchaSiteKey: config('captcha.sitekey')
//   - recaptchaV3JS:    RecaptchaV3::initJs()
//   - recaptchaV3Field: RecaptchaV3::field()
//   - recaptchaV3SiteKey: RecaptchaV3::sitekey()
func (s *service) viewFuncs(ctx context.Context) template.FuncMap {
	return template.FuncMap{
		"recaptchaJS": func(pairs ...string) (template.HTML, error) {
			return s.renderV2JS(ctx, pairs...)
		},
		"recaptchaWidget": func(pairs ...string) (template.HTML, error) {
			return s.renderV2Widget(pairs...)
		},
		"recaptchaSubmit": func(formID string, args ...string) (template.HTML, error) {
			return s.renderV2Submit(ctx, formID, args...)
		},
		"recaptchaSiteKey": func() string {
			return s.v2SiteKey
		},
		"recaptchaV3JS": func(pairs ...string) (template.HTML, error) {
			return s.renderV3JS(ctx, pairs...)
		},
		"recaptchaV3Field": func(action string, pairs ...string) (template.HTML, error) {
			return s.renderV3Field(ctx, action, pairs...)
		},
		"recaptchaV3SiteKey": func() string {
			return s.v3SiteKey
		},
	}
}

func (s *service) renderV2JS(ctx context.Context, pairs ...string) (template.HTML, error) {
	if len(pairs)%2 != 0 {
		return "", errors.New("recaptchaJS: options come in name and value pairs, such as \"lang\" \"fr\"")
	}
	opts := []recaptcha.V2ScriptOption{
		recaptcha.WithV2Origin(s.origin.String()),
		recaptcha.WithLang(widgetLanguage(lang.Locale(ctx))),
	}
	hasNonce := false
	for i := 0; i < len(pairs); i += 2 {
		key := strings.ToLower(pairs[i])
		val := pairs[i+1]
		switch key {
		case "lang", "hl":
			opts = append(opts, recaptcha.WithLang(val))
		case "onload":
			opts = append(opts, recaptcha.WithOnload(val))
		case "callback":
			switch strings.ToLower(val) {
			case "true", "1":
				opts = append(opts, recaptcha.WithDefaultOnload())
			case "false", "0", "":
				// explicit callback disabled
			default:
				opts = append(opts, recaptcha.WithOnload(val))
			}
		case "nonce":
			hasNonce = true
			if val != "" {
				opts = append(opts, recaptcha.WithV2Nonce(val))
			}
		default:
			return "", fmt.Errorf("recaptchaJS: unsupported option %q", pairs[i])
		}
	}
	if !hasNonce {
		if nonce := vite.CSPNonce(ctx); nonce != "" {
			opts = append(opts, recaptcha.WithV2Nonce(nonce))
		}
	}
	return recaptcha.RenderJS(opts...)
}

func (s *service) renderV2Widget(pairs ...string) (template.HTML, error) {
	if s.v2SiteKey == "" {
		return "", fmt.Errorf("NOCAPTCHA_SITEKEY is not set: %w", recaptcha.ErrMissingSiteKey)
	}
	attrs, err := attrPairs(pairs)
	if err != nil {
		return "", err
	}
	return recaptcha.Display(s.v2SiteKey, attrs...)
}

func (s *service) renderV2Submit(ctx context.Context, formID string, args ...string) (template.HTML, error) {
	if s.v2SiteKey == "" {
		return "", fmt.Errorf("NOCAPTCHA_SITEKEY is not set: %w", recaptcha.ErrMissingSiteKey)
	}
	text := recaptcha.DefaultSubmitText
	var attrArgs []string
	if len(args) > 0 {
		text = args[0]
		attrArgs = args[1:]
	}
	if len(attrArgs)%2 != 0 {
		return "", errors.New("recaptchaSubmit: attributes come in name and value pairs after the button text")
	}

	var (
		attrs    []recaptcha.Attr
		nonce    string
		hasNonce bool
	)
	for i := 0; i < len(attrArgs); i += 2 {
		if strings.EqualFold(attrArgs[i], "nonce") {
			hasNonce = true
			nonce = attrArgs[i+1]
			continue
		}
		attrs = append(attrs, recaptcha.Attr{Name: attrArgs[i], Value: attrArgs[i+1]})
	}
	if !hasNonce {
		nonce = vite.CSPNonce(ctx)
	}

	var opts []recaptcha.SubmitOption
	if len(attrs) > 0 {
		opts = append(opts, recaptcha.WithSubmitAttrs(attrs...))
	}
	if nonce != "" {
		opts = append(opts, recaptcha.WithSubmitNonce(nonce))
	}
	return recaptcha.DisplaySubmit(s.v2SiteKey, formID, text, opts...)
}

func (s *service) renderV3JS(ctx context.Context, pairs ...string) (template.HTML, error) {
	if s.v3SiteKey == "" {
		return "", fmt.Errorf("RECAPTCHAV3_SITEKEY is not set: %w", recaptcha.ErrMissingSiteKey)
	}
	if len(pairs)%2 != 0 {
		return "", errors.New("recaptchaV3JS: options come in name and value pairs, such as \"locale\" \"en\"")
	}
	locale := s.v3Locale
	if locale == "" {
		locale = widgetLanguage(lang.Locale(ctx))
	}
	hasNonce := false
	nonce := ""
	for i := 0; i < len(pairs); i += 2 {
		switch strings.ToLower(pairs[i]) {
		case "locale", "hl":
			locale = pairs[i+1]
		case "nonce":
			hasNonce = true
			nonce = pairs[i+1]
		default:
			return "", fmt.Errorf("recaptchaV3JS: unsupported option %q", pairs[i])
		}
	}
	if !hasNonce {
		nonce = vite.CSPNonce(ctx)
	}
	opts := []recaptcha.V3ScriptOption{
		recaptcha.WithV3Origin(s.origin.String()),
		recaptcha.WithV3Locale(locale),
	}
	if nonce != "" {
		opts = append(opts, recaptcha.WithV3Nonce(nonce))
	}
	return recaptcha.InitJS(s.v3SiteKey, opts...)
}

func (s *service) renderV3Field(ctx context.Context, action string, pairs ...string) (template.HTML, error) {
	if s.v3SiteKey == "" {
		return "", fmt.Errorf("RECAPTCHAV3_SITEKEY is not set: %w", recaptcha.ErrMissingSiteKey)
	}
	if len(pairs)%2 != 0 {
		return "", errors.New("recaptchaV3Field: options come in name and value pairs, such as \"name\" \"captcha_token\"")
	}
	name := recaptcha.ResponseField
	explicitID := ""
	hasNonce := false
	nonce := ""
	for i := 0; i < len(pairs); i += 2 {
		switch strings.ToLower(pairs[i]) {
		case "name":
			name = pairs[i+1]
		case "id":
			explicitID = pairs[i+1]
		case "nonce":
			hasNonce = true
			nonce = pairs[i+1]
		default:
			return "", fmt.Errorf("recaptchaV3Field: unsupported option %q", pairs[i])
		}
	}
	if !hasNonce {
		nonce = vite.CSPNonce(ctx)
	}

	opts := []recaptcha.V3FieldOption{
		recaptcha.WithFieldName(name),
	}
	if explicitID != "" {
		opts = append(opts, recaptcha.WithFieldID(explicitID))
	} else {
		id, err := randomFieldID(name)
		if err != nil {
			return "", err
		}
		opts = append(opts, recaptcha.WithFieldID(id))
	}
	if nonce != "" {
		opts = append(opts, recaptcha.WithFieldNonce(nonce))
	}
	return recaptcha.Field(s.v3SiteKey, action, opts...)
}

func randomFieldID(name string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("recaptcha: generate random field id: %w", err)
	}
	prefix := strings.ReplaceAll(name, ".", "-")
	suffix := hex.EncodeToString(raw[:])
	id := prefix + "-" + suffix
	if len(id) > recaptcha.MaxIdentifierLen {
		id = "recaptcha-" + suffix
	}
	return id, nil
}

func attrPairs(pairs []string) ([]recaptcha.Attr, error) {
	if len(pairs)%2 != 0 {
		return nil, errors.New("recaptcha: attributes come in name and value pairs, such as \"data-theme\" \"dark\"")
	}
	attrs := make([]recaptcha.Attr, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		attrs = append(attrs, recaptcha.Attr{Name: pairs[i], Value: pairs[i+1]})
	}
	return attrs, nil
}

// https://developers.google.com/recaptcha/docs/language
func widgetLanguage(locale string) string {
	tag := strings.ReplaceAll(locale, "_", "-")
	base, _, _ := strings.Cut(tag, "-")
	if strings.EqualFold(base, "he") {
		return "iw"
	}
	const supported = "af sq am ar hy as az eu be bn bg my ca zh-HK zh-CN zh-TW hr cs da nl en-GB en et fil fi fr fr-CA gl ka de de-AT de-CH el gu iw hi hu is id ga it ja kn kk km ko ky lo lv lt mk ms ml mr mn ne no or fa pl pt pt-BR pt-PT ro ru sr si sk sl es es-419 sw sv ta te th tr uk ur uz vi cy zu"
	fallback := ""
	for code := range strings.FieldsSeq(supported) {
		if strings.EqualFold(code, tag) {
			return code
		}
		if strings.EqualFold(code, base) {
			fallback = code
		}
	}
	return fallback
}
