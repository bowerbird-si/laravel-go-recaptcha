package recaptcha

import (
	"net/netip"
	"net/url"
	"strings"
)

// Origin is a validated Google reCAPTCHA base origin such as
// https://www.google.com/recaptcha or https://www.recaptcha.net/recaptcha.
//
// Only https:// URLs with a non-empty host or http:// URLs targeting a numeric
// loopback IP address (127.0.0.0/8 or [::1]) are accepted. Credentials, query
// strings, fragments, whitespace, and control characters are rejected.
//
// PHP equivalent: config('recaptchav3.origin') / RECAPTCHAV3_ORIGIN.
type Origin struct {
	base     string
	loopback bool
}

var defaultOrigin = Origin{
	base:     DefaultOrigin,
	loopback: false,
}

// DefaultOriginValue returns the validated default Google reCAPTCHA [Origin].
func DefaultOriginValue() Origin {
	return defaultOrigin
}

// ParseOrigin validates and normalizes raw as a reCAPTCHA base origin by
// stripping trailing slashes.
//
// It returns [ErrInvalidEndpoint] if raw is empty, contains control characters
// or whitespace, uses a disallowed scheme or non-loopback http host (including
// DNS names such as http://localhost), or carries userinfo, query parameters,
// or a fragment.
func ParseOrigin(raw string) (Origin, error) {
	if raw == "" || len(raw) > MaxTokenLen {
		return Origin{}, ErrInvalidEndpoint
	}
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c >= 0x7F || c == '?' || c == '#' || c == '@' || c == '\\' {
			return Origin{}, ErrInvalidEndpoint
		}
	}

	u, err := url.Parse(raw)
	if err != nil {
		return Origin{}, ErrInvalidEndpoint
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return Origin{}, ErrInvalidEndpoint
	}
	if strings.Contains(u.Path, "..") {
		return Origin{}, ErrInvalidEndpoint
	}

	host := u.Hostname()
	if host == "" {
		return Origin{}, ErrInvalidEndpoint
	}
	if port := u.Port(); port != "" {
		if !isValidPort(port) {
			return Origin{}, ErrInvalidEndpoint
		}
	}

	// Reject a bare trailing colon like "https://example.com:".
	if strings.HasSuffix(u.Host, ":") {
		return Origin{}, ErrInvalidEndpoint
	}

	addr, isIP := parseNumericHost(host)
	isLoopback := isIP && addr.IsLoopback()

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Allowed for any non-empty host.
	case "http":
		// Allowed only for numeric loopback IPs (127.0.0.0/8 or ::1), never DNS names.
		if !isLoopback {
			return Origin{}, ErrInvalidEndpoint
		}
	default:
		return Origin{}, ErrInvalidEndpoint
	}

	// Normalize scheme lowercase and strip trailing slashes on the base path.
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""

	return Origin{
		base:     u.String(),
		loopback: isLoopback,
	}, nil
}

// String returns the normalized base origin without a trailing slash.
func (o Origin) String() string {
	if o.base == "" {
		return DefaultOrigin
	}
	return o.base
}

// ClientAPIURL returns the reCAPTCHA script URL ({origin}/api.js).
func (o Origin) ClientAPIURL() string {
	return o.String() + "/api.js"
}

// VerifyURL returns the reCAPTCHA siteverify endpoint URL ({origin}/api/siteverify).
func (o Origin) VerifyURL() string {
	return o.String() + "/api/siteverify"
}

// IsLoopback reports whether o targets a numeric loopback IP address.
func (o Origin) IsLoopback() bool {
	return o.loopback
}

func parseNumericHost(host string) (netip.Addr, bool) {
	// Reject zone IDs on IPv6 literals to avoid ambiguous hostnames.
	if strings.Contains(host, "%") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func isValidPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	n := 0
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}
