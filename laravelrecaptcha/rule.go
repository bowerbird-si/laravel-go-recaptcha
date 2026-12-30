package laravelrecaptcha

import (
	"context"
	"errors"
	"go.laravel.com/lang"
	"log/slog"
	"slices"

	"go.laravel.com/validation"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// CaptchaRule is the implicit reCAPTCHA v2 validation rule (PHP's 'captcha'
// rule from anhskohbo/no-captcha).
//
// Because Implicit returns true, missing, blank, non-string, or malformed
// tokens fail closed without making an HTTP request even if rule.Required is
// omitted.
type CaptchaRule struct {
	hostnames     []string
	hasHostnames  bool
	remoteIP      string
	hasRemoteIP   bool
	sendRemoteIP  *bool
	messages      recaptcha.Messages
	customMessage string
}

// Captcha returns the reCAPTCHA v2 validation rule.
//
// PHP equivalent: 'captcha' validation rule.
func Captcha() CaptchaRule {
	return CaptchaRule{}
}

// Hostnames overrides the application's RECAPTCHA_HOSTNAMES allowlist for this
// field. Pass no arguments to accept any hostname.
func (r CaptchaRule) Hostnames(hostnames ...string) CaptchaRule {
	r.hostnames = slices.Clone(hostnames)
	r.hasHostnames = true
	return r
}

// RemoteIP sends ip as Google's remoteip parameter in place of SendRemoteIP.
// Pass "" to send none. An invalid non-empty IP makes verification fail closed.
func (r CaptchaRule) RemoteIP(ip string) CaptchaRule {
	r.remoteIP = ip
	r.hasRemoteIP = true
	return r
}

// SendRemoteIP overrides the application's SendRemoteIP setting for this field.
func (r CaptchaRule) SendRemoteIP(send bool) CaptchaRule {
	r.sendRemoteIP = &send
	return r
}

// Messages replaces the validation message catalog for this field.
func (r CaptchaRule) Messages(messages recaptcha.Messages) CaptchaRule {
	r.messages = messages.Clone()
	return r
}

// Message overrides the failure message for any rejection on this field,
// matching Laravel's custom validation message for g-recaptcha-response.captcha.
func (r CaptchaRule) Message(msg string) CaptchaRule {
	r.customMessage = msg
	return r
}

// Implicit makes the rule run even when the token field is missing or blank.
func (CaptchaRule) Implicit() bool {
	return true
}

// Validate checks the field's reCAPTCHA v2 token.
func (r CaptchaRule) Validate(ctx context.Context, field validation.Field) error {
	svc := serviceFrom(ctx)
	messages := svc.messages
	if r.messages != nil {
		messages = r.messages
	}
	failMsg := func(code recaptcha.ErrorCode) string {
		if r.customMessage != "" {
			return r.customMessage
		}
		if svc.translate && r.messages == nil {
			return lang.Get(ctx, messages.For(code))
		}
		return messages.For(code)
	}

	token, code := submittedToken(field)
	if code != "" {
		return field.Fail(failMsg(code))
	}

	hostnames := svc.hostnames
	if r.hasHostnames {
		var err error
		if hostnames, err = recaptcha.NormalizeHostnames(r.hostnames); err != nil {
			return field.Fail(failMsg(recaptcha.InternalError))
		}
	}

	opts := make([]recaptcha.V2VerifyOption, 0, 2)
	if r.hasHostnames || len(hostnames) > 0 {
		opts = append(opts, recaptcha.ExpectHostnames(hostnames...))
	}

	sendRemoteIP := svc.sendRemoteIP
	if r.sendRemoteIP != nil {
		sendRemoteIP = *r.sendRemoteIP
	}
	switch {
	case r.hasRemoteIP:
		opts = append(opts, recaptcha.RemoteIP(r.remoteIP))
	case sendRemoteIP:
		if ip, ok := recaptcha.NormalizeRemoteIP(clientIP(ctx)); ok {
			opts = append(opts, recaptcha.RemoteIP(ip))
		}
	}

	if _, err := recaptcha.ResolveV2VerifyOptions(opts...); err != nil {
		return field.Fail(failMsg(recaptcha.InternalError))
	}

	resp, err := svc.v2.Verify(ctx, token, opts...)
	if err == nil {
		// Re-check expectations so custom verifiers cannot bypass hostname rules.
		err = recaptcha.CheckV2Expectations(resp, recaptcha.V2Expectations{
			Hostnames: hostnames,
		})
	}
	if err == nil {
		return nil
	}

	return handleRuleError(ctx, field, err, failMsg)
}

// RecaptchaV3Rule is the implicit reCAPTCHA v3 validation rule (PHP's
// 'recaptchav3:action,score' rule from josiasmontag/laravel-recaptchav3).
//
// Default minimum score is 0.5 ([recaptcha.DefaultV3MinScore]). Because
// Implicit returns true, missing, blank, non-string, malformed tokens, and
// invalid score thresholds fail closed locally without making an HTTP request.
type RecaptchaV3Rule struct {
	action        string
	minScore      float64
	hostnames     []string
	hasHostnames  bool
	remoteIP      string
	hasRemoteIP   bool
	sendRemoteIP  *bool
	messages      recaptcha.Messages
	customMessage string
}

// V3Rule returns the reCAPTCHA v3 validation rule requiring action and the
// default minimum score of 0.5.
//
// PHP equivalent: 'recaptchav3:<action>,0.5' validation rule.
func V3Rule(action string) RecaptchaV3Rule {
	return RecaptchaV3Rule{
		action:   action,
		minScore: recaptcha.DefaultV3MinScore,
	}
}

// MinScore sets the required minimum score in [0.0, 1.0]. Non-finite values,
// -0.0, or values outside [0.0, 1.0] fail closed without calling Google.
func (r RecaptchaV3Rule) MinScore(score float64) RecaptchaV3Rule {
	r.minScore = score
	return r
}

// Hostnames overrides the application's RECAPTCHA_HOSTNAMES allowlist for this
// field. Pass no arguments to accept any hostname.
func (r RecaptchaV3Rule) Hostnames(hostnames ...string) RecaptchaV3Rule {
	r.hostnames = slices.Clone(hostnames)
	r.hasHostnames = true
	return r
}

// RemoteIP sends ip as Google's remoteip parameter in place of SendRemoteIP.
// Pass "" to send none. An invalid non-empty IP makes verification fail closed.
func (r RecaptchaV3Rule) RemoteIP(ip string) RecaptchaV3Rule {
	r.remoteIP = ip
	r.hasRemoteIP = true
	return r
}

// SendRemoteIP overrides the application's SendRemoteIP setting for this field.
func (r RecaptchaV3Rule) SendRemoteIP(send bool) RecaptchaV3Rule {
	r.sendRemoteIP = &send
	return r
}

// Messages replaces the validation message catalog for this field.
func (r RecaptchaV3Rule) Messages(messages recaptcha.Messages) RecaptchaV3Rule {
	r.messages = messages.Clone()
	return r
}

// Message overrides the failure message for any rejection on this field,
// matching Laravel's custom validation message for g-recaptcha-response.recaptchav3.
func (r RecaptchaV3Rule) Message(msg string) RecaptchaV3Rule {
	r.customMessage = msg
	return r
}

// Implicit makes the rule run even when the token field is missing or blank.
func (RecaptchaV3Rule) Implicit() bool {
	return true
}

// Validate checks the field's reCAPTCHA v3 token, action, and score threshold.
func (r RecaptchaV3Rule) Validate(ctx context.Context, field validation.Field) error {
	svc := serviceFrom(ctx)
	messages := svc.messages
	if r.messages != nil {
		messages = r.messages
	}
	failMsg := func(code recaptcha.ErrorCode) string {
		if r.customMessage != "" {
			return r.customMessage
		}
		if svc.translate && r.messages == nil {
			return lang.Get(ctx, messages.For(code))
		}
		return messages.For(code)
	}

	// Validate threshold first so invalid rules fail closed locally without HTTP.
	if err := recaptcha.ValidateThreshold(r.minScore); err != nil {
		return field.Fail(failMsg(recaptcha.InvalidThreshold))
	}

	token, code := submittedToken(field)
	if code != "" {
		return field.Fail(failMsg(code))
	}

	hostnames := svc.hostnames
	if r.hasHostnames {
		var err error
		if hostnames, err = recaptcha.NormalizeHostnames(r.hostnames); err != nil {
			return field.Fail(failMsg(recaptcha.InternalError))
		}
	}

	opts := make([]recaptcha.V3VerifyOption, 0, 4)
	opts = append(opts,
		recaptcha.ExpectAction(r.action),
		recaptcha.MinScore(r.minScore),
	)
	if r.hasHostnames || len(hostnames) > 0 {
		opts = append(opts, recaptcha.ExpectHostnames(hostnames...))
	}

	sendRemoteIP := svc.sendRemoteIP
	if r.sendRemoteIP != nil {
		sendRemoteIP = *r.sendRemoteIP
	}
	switch {
	case r.hasRemoteIP:
		opts = append(opts, recaptcha.RemoteIP(r.remoteIP))
	case sendRemoteIP:
		if ip, ok := recaptcha.NormalizeRemoteIP(clientIP(ctx)); ok {
			opts = append(opts, recaptcha.RemoteIP(ip))
		}
	}

	if _, err := recaptcha.ResolveV3VerifyOptions(opts...); err != nil {
		return field.Fail(failMsg(recaptcha.InternalError))
	}

	res, err := svc.v3.Verify(ctx, token, opts...)
	if err == nil {
		// Re-check expectations so custom verifiers cannot skip action, score, or hostname checks.
		_, err = recaptcha.CheckV3Expectations(res.Response(), recaptcha.V3Expectations{
			Action:      r.action,
			HasAction:   true,
			MinScore:    r.minScore,
			HasMinScore: true,
			Hostnames:   hostnames,
		})
	}
	if err == nil {
		return nil
	}

	return handleRuleError(ctx, field, err, failMsg)
}

func handleRuleError(ctx context.Context, field validation.Field, err error, failMsg func(recaptcha.ErrorCode) string) error {
	var verdict *recaptcha.VerifyError
	if !errors.As(err, &verdict) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, recaptcha.ErrMissingSecret) {
		slog.ErrorContext(ctx, "recaptcha: no secret key is configured, so verification fails",
			"field", field.Path)
	} else if codes := recaptcha.Codes(err); slices.ContainsFunc(codes, recaptcha.ErrorCode.IsConfigurationError) {
		slog.ErrorContext(ctx, "recaptcha: Google rejected the configured secret key",
			"codes", configCodeNames(codes), "field", field.Path)
	}

	var failures []error
	for _, code := range recaptcha.Codes(err) {
		failures = append(failures, field.Fail(failMsg(code)))
	}
	return errors.Join(failures...)
}

func submittedToken(field validation.Field) (string, recaptcha.ErrorCode) {
	if field.Value == nil {
		return "", recaptcha.MissingInputResponse
	}
	token, ok := field.Value.(string)
	if !ok {
		return "", recaptcha.InvalidInputResponse
	}
	if err := recaptcha.ValidateToken(token); err != nil {
		return "", recaptcha.Codes(err)[0]
	}
	return token, ""
}

func configCodeNames(codes []recaptcha.ErrorCode) []string {
	var names []string
	for _, c := range codes {
		if c.IsConfigurationError() {
			names = append(names, string(c))
		}
	}
	return names
}
