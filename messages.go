package recaptcha

import "maps"

// Messages maps reCAPTCHA [ErrorCode] values to human-readable validation
// messages.
//
// PHP's anhskohbo/no-captcha and josiasmontag/laravel-recaptchav3 fall back to
// unlocalized validation.captcha and validation.recaptchav3 keys; these defaults
// provide descriptive English messages out of the box and can be customized per
// application or per rule.
type Messages map[ErrorCode]string

const defaultUnexpectedEnglish = "The reCAPTCHA verification failed. Please try again."

// EnglishMessages returns a fresh copy of the default English validation
// messages keyed by [ErrorCode].
func EnglishMessages() Messages {
	return Messages{
		MissingInputSecret:   "Unable to verify reCAPTCHA right now. Please try again.",
		InvalidInputSecret:   "Unable to verify reCAPTCHA right now. Please try again.",
		MissingInputResponse: "Please complete the reCAPTCHA verification.",
		InvalidInputResponse: "The reCAPTCHA token is invalid.",
		BadRequest:           "The reCAPTCHA request was malformed. Please try again.",
		TimeoutOrDuplicate:   "The reCAPTCHA token has expired. Please try again.",
		InternalError:        "Unable to verify reCAPTCHA right now. Please try again.",
		ScoreTooLow:          "The reCAPTCHA verification score was too low. Please try again.",
		ActionMismatch:       "The reCAPTCHA verification action did not match.",
		HostnameMismatch:     "The reCAPTCHA verification hostname did not match.",
		MissingScore:         "The reCAPTCHA v3 verification did not return a score.",
		InvalidThreshold:     "Unable to verify reCAPTCHA right now. Please try again.",
		ResponseMismatch:     "The reCAPTCHA verification failed. Please try again.",
		Unexpected:           defaultUnexpectedEnglish,
	}
}

// Clone returns a shallow copy of m so callers can customize entries without
// mutating a shared map.
func (m Messages) Clone() Messages {
	if m == nil {
		return nil
	}
	return maps.Clone(m)
}

// For returns the message configured for code, falling back to m[Unexpected],
// and finally to the default English message.
func (m Messages) For(code ErrorCode) string {
	if msg, ok := m[code]; ok && msg != "" {
		return msg
	}
	if msg, ok := m[Unexpected]; ok && msg != "" {
		return msg
	}
	return defaultUnexpectedEnglish
}
