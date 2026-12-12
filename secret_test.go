package recaptcha_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

func TestSecretRedactionAcrossEncoders(t *testing.T) {
	t.Parallel()

	raw := "synthetic-super-secret-value-12345"
	sec := recaptcha.NewSecret(raw)

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("secret-check", "secret", sec)

	jsonBytes, err := json.Marshal(struct {
		S recaptcha.Secret `json:"s"`
	}{S: sec})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	textBytes, err := sec.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}

	outputs := map[string]string{
		"String":      sec.String(),
		"GoString":    sec.GoString(),
		"%s":          fmt.Sprintf("%s", sec),
		"%v":          fmt.Sprintf("%v", sec),
		"%+v":         fmt.Sprintf("%+v", sec),
		"%#v":         fmt.Sprintf("%#v", sec),
		"%q":          fmt.Sprintf("%q", sec),
		"%x":          fmt.Sprintf("%x", sec),
		"%d":          fmt.Sprintf("%d", sec),
		"slog":        buf.String(),
		"MarshalText": string(textBytes),
		"MarshalJSON": string(jsonBytes),
		"struct %+v":  fmt.Sprintf("%+v", struct{ Key recaptcha.Secret }{Key: sec}),
	}

	for name, out := range outputs {
		if strings.Contains(out, raw) {
			t.Errorf("%s leaked raw secret: %q", name, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s did not contain [REDACTED]: %q", name, out)
		}
	}
}

func TestSecretValidationEqualityAndTestKey(t *testing.T) {
	t.Parallel()

	var zero recaptcha.Secret
	if !zero.IsZero() || zero.Valid() || zero.IsTestV2Key() {
		t.Fatal("zero secret must report IsZero=true, Valid=false, IsTestV2Key=false")
	}
	if zero.Equal(zero) {
		t.Fatal("zero.Equal(zero) must be false")
	}

	s1 := recaptcha.NewSecret("synthetic-secret-a")
	s2 := recaptcha.NewSecret("synthetic-secret-a")
	s3 := recaptcha.NewSecret("synthetic-secret-b")
	if !s1.Valid() || !s1.Equal(s2) || s1.Equal(s3) || s1.Equal(zero) {
		t.Fatal("unexpected secret Valid/Equal behavior")
	}

	if recaptcha.NewSecret("bad secret").Valid() {
		t.Fatal("secret with space must be invalid")
	}
	if recaptcha.NewSecret("bad\nsecret").Valid() {
		t.Fatal("secret with newline must be invalid")
	}
	if recaptcha.NewSecret(strings.Repeat("x", recaptcha.MaxKeyLen+1)).Valid() {
		t.Fatal("oversized secret must be invalid")
	}
	if !recaptcha.NewSecret(strings.Repeat("x", recaptcha.MaxKeyLen)).Valid() {
		t.Fatal("MaxKeyLen secret must be valid")
	}

	testKey := recaptcha.NewSecret(recaptcha.TestV2SecretKey)
	if !testKey.IsTestV2Key() {
		t.Fatal("TestV2SecretKey must report IsTestV2Key=true")
	}
	if !recaptcha.IsTestV2SiteKey(recaptcha.TestV2SiteKey) || recaptcha.IsTestV2SiteKey("synthetic-sitekey") {
		t.Fatal("IsTestV2SiteKey mismatch")
	}
}

func TestParseOrigin(t *testing.T) {
	t.Parallel()

	valid := []struct {
		raw      string
		want     string
		loopback bool
	}{
		{"https://www.google.com/recaptcha", "https://www.google.com/recaptcha", false},
		{"https://www.google.com/recaptcha/", "https://www.google.com/recaptcha", false},
		{"https://www.recaptcha.net/recaptcha///", "https://www.recaptcha.net/recaptcha", false},
		{"HTTPS://www.recaptcha.net/recaptcha", "https://www.recaptcha.net/recaptcha", false},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", true},
		{"http://127.0.0.2:18080/recaptcha/", "http://127.0.0.2:18080/recaptcha", true},
		{"http://[::1]:8080/recaptcha", "http://[::1]:8080/recaptcha", true},
		{"https://127.0.0.1:8443", "https://127.0.0.1:8443", true},
	}
	for _, tc := range valid {
		o, err := recaptcha.ParseOrigin(tc.raw)
		if err != nil {
			t.Errorf("ParseOrigin(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if o.String() != tc.want {
			t.Errorf("ParseOrigin(%q).String() = %q, want %q", tc.raw, o.String(), tc.want)
		}
		if o.IsLoopback() != tc.loopback {
			t.Errorf("ParseOrigin(%q).IsLoopback() = %t, want %t", tc.raw, o.IsLoopback(), tc.loopback)
		}
		if o.VerifyURL() != tc.want+"/api/siteverify" {
			t.Errorf("VerifyURL = %q", o.VerifyURL())
		}
		if o.ClientAPIURL() != tc.want+"/api.js" {
			t.Errorf("ClientAPIURL = %q", o.ClientAPIURL())
		}
	}

	invalid := []string{
		"",
		"http://www.google.com/recaptcha",
		"http://localhost:8080",
		"http://localhost/recaptcha",
		"http://0.0.0.0:8080",
		"ftp://www.google.com/recaptcha",
		"javascript:alert(1)",
		"https://user:pass@www.google.com/recaptcha",
		"https://www.google.com/recaptcha?a=1",
		"https://www.google.com/recaptcha?",
		"https://www.google.com/recaptcha#frag",
		"https://www.google.com/recaptcha\n",
		"https://www.google.com/recaptcha ",
		"https://",
		"https://www.google.com:",
		"http://[::1%25lo]:8080",
	}
	for _, raw := range invalid {
		if _, err := recaptcha.ParseOrigin(raw); err == nil {
			t.Errorf("ParseOrigin(%q) succeeded, want ErrInvalidEndpoint", raw)
		}
	}
}
