package recaptcha

// Version is the current version of this module.
const Version = "0.0.0-dev"

const (
	// DefaultOrigin is Google's default reCAPTCHA base origin.
	//
	// PHP equivalent: config('recaptchav3.origin').
	DefaultOrigin = "https://www.google.com/recaptcha"

	// ClientAPI is Google's default reCAPTCHA v2/v3 script URL.
	//
	// PHP equivalent: NoCaptcha::CLIENT_API.
	ClientAPI = "https://www.google.com/recaptcha/api.js"

	// VerifyURL is Google's default reCAPTCHA siteverify endpoint URL.
	//
	// PHP equivalent: NoCaptcha::VERIFY_URL.
	VerifyURL = "https://www.google.com/recaptcha/api/siteverify"

	// ResponseField is the default HTML form field carrying a reCAPTCHA token.
	//
	// PHP equivalent: 'g-recaptcha-response'.
	ResponseField = "g-recaptcha-response"

	// DefaultV3MinScore is the default minimum reCAPTCHA v3 score threshold.
	//
	// PHP equivalent: RecaptchaV3ServiceProvider default score (0.5).
	DefaultV3MinScore = 0.5

	// DefaultOnloadCallback is the default JavaScript callback name when
	// explicit rendering is enabled for reCAPTCHA v2.
	//
	// PHP equivalent: NoCaptcha::getJsLink() / renderJs() $onLoadClass default.
	DefaultOnloadCallback = "onloadCallBack"

	// DefaultSubmitText is the default label for invisible reCAPTCHA v2 submit
	// buttons.
	//
	// PHP equivalent: NoCaptcha::displaySubmit() $text default.
	DefaultSubmitText = "submit"

	// MaxKeyLen is the maximum accepted length of a site key or secret key in bytes.
	MaxKeyLen = 256

	// MaxTokenLen is the maximum accepted length of a reCAPTCHA response token in bytes.
	MaxTokenLen = 2048

	// MaxResponseBytes is the maximum siteverify HTTP response body size in bytes (64 KiB).
	MaxResponseBytes = 64 * 1024

	// MaxIdentifierLen is the maximum accepted length of a callback name, form ID,
	// action, field name, element ID, or attribute name in bytes.
	MaxIdentifierLen = 128

	// MaxLocaleLen is the maximum accepted length of a language/locale parameter in bytes.
	MaxLocaleLen = 64

	// MaxNonceLen is the maximum accepted length of a CSP nonce attribute value in bytes.
	MaxNonceLen = 256

	// TestV2SiteKey is Google's publicly documented reCAPTCHA v2 always-pass
	// test site key. Never use it in production.
	TestV2SiteKey = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"

	// TestV2SecretKey is Google's publicly documented reCAPTCHA v2 always-pass
	// test secret key. Never use it in production.
	TestV2SecretKey = "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"
)

// IsTestV2SiteKey reports whether siteKey is Google's publicly documented v2
// test site key.
func IsTestV2SiteKey(siteKey string) bool {
	return siteKey == TestV2SiteKey
}

// ValidateSiteKey checks that siteKey is 1 to [MaxKeyLen] bytes of printable
// non-whitespace ASCII (0x21..=0x7E).
//
// An empty string returns [ErrMissingSiteKey]; any other invalid value returns
// [ErrInvalidSiteKey].
func ValidateSiteKey(siteKey string) error {
	if siteKey == "" {
		return ErrMissingSiteKey
	}
	if !isPrintableASCIIBounded(siteKey, MaxKeyLen) {
		return ErrInvalidSiteKey
	}
	return nil
}

// isPrintableASCIIBounded reports whether s has length 1..maxLen and consists
// solely of printable non-whitespace ASCII bytes (0x21..=0x7E).
func isPrintableASCIIBounded(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}
