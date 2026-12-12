package recaptcha_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

func TestV2WidgetSubmitAndScriptHardening(t *testing.T) {
	t.Parallel()

	// Missing / invalid sitekey fails closed; printable special chars are escaped.
	if _, err := recaptcha.Display(""); !errors.Is(err, recaptcha.ErrMissingSiteKey) {
		t.Fatalf("Display('') err = %v, want ErrMissingSiteKey", err)
	}
	if _, err := recaptcha.Display("bad sitekey"); !errors.Is(err, recaptcha.ErrInvalidSiteKey) {
		t.Fatalf("Display(space key) err = %v, want ErrInvalidSiteKey", err)
	}
	escapedKeyHTML, err := recaptcha.Display(`key"<script>`)
	if err != nil {
		t.Fatalf("Display(printable key with special chars) err = %v", err)
	}
	if strings.Contains(string(escapedKeyHTML), "<script>") {
		t.Fatalf("Display failed to escape sitekey: %s", escapedKeyHTML)
	}

	// Reserved data-sitekey, event handlers, style, duplicates rejected.
	badAttrs := [][]recaptcha.Attr{
		{{Name: "data-sitekey", Value: "override"}},
		{{Name: "DATA-SITEKEY", Value: "override"}},
		{{Name: "onclick", Value: "alert(1)"}},
		{{Name: "ONLOAD", Value: "alert(1)"}},
		{{Name: "style", Value: "display:none"}},
		{{Name: "data-theme", Value: "dark"}, {Name: "DATA-THEME", Value: "light"}},
		{{Name: "data-callback", Value: "bad();"}},
		{{Name: "bad attr", Value: "x"}},
		{{Name: "data-", Value: "x"}},
	}
	for _, attrs := range badAttrs {
		if _, err := recaptcha.Display("synthetic-v2-sitekey", attrs...); err == nil {
			t.Errorf("Display(%v) succeeded, want error", attrs)
		}
	}

	// Escaped attribute values.
	out, err := recaptcha.Display("synthetic-v2-sitekey", recaptcha.Attr{Name: "data-theme", Value: `dark" onclick="alert(1)`})
	if err != nil {
		t.Fatalf("Display escaped attr failed: %v", err)
	}
	if strings.Contains(string(out), `" onclick="`) {
		t.Fatalf("Display did not escape quotes: %s", out)
	}

	// Injective submit callback encoding: sign-up != signup != sign_up.
	cb1 := recaptcha.EncodeSubmitCallback("sign-up")
	cb2 := recaptcha.EncodeSubmitCallback("signup")
	cb3 := recaptcha.EncodeSubmitCallback("sign_up")
	cb4 := recaptcha.EncodeSubmitCallback("sign_dup")
	if cb1 == cb2 || cb1 == cb3 || cb1 == cb4 || cb2 == cb3 {
		t.Fatalf("callback collision: %q %q %q %q", cb1, cb2, cb3, cb4)
	}
	if recaptcha.EncodeSubmitCallback("test") != "test" {
		t.Fatalf("alphanumeric callback changed: %q", recaptcha.EncodeSubmitCallback("test"))
	}

	// DisplaySubmit with CSP nonce, escaped text, and invalid form ID rejection.
	btn, err := recaptcha.DisplaySubmit("synthetic-v2-sitekey", "sign-up", "<b>Send & Go</b>", recaptcha.WithSubmitNonce("nonce123"))
	if err != nil {
		t.Fatalf("DisplaySubmit failed: %v", err)
	}
	s := string(btn)
	if !strings.Contains(s, `data-callback="onSubmitsign_dup"`) ||
		!strings.Contains(s, `<span>&lt;b&gt;Send &amp; Go&lt;/b&gt;</span>`) ||
		!strings.Contains(s, `<script nonce="nonce123">function onSubmitsign_dup(){document.getElementById("sign-up").submit();}</script>`) {
		t.Fatalf("unexpected DisplaySubmit output: %s", s)
	}
	if _, err := recaptcha.DisplaySubmit("synthetic-v2-sitekey", "f);alert(1);//", "Send"); !errors.Is(err, recaptcha.ErrInvalidFormID) {
		t.Fatalf("expected ErrInvalidFormID, got %v", err)
	}

	// RenderJS escapes & and supports CSP nonce.
	js, err := recaptcha.RenderJS(recaptcha.WithLang("fr"), recaptcha.WithOnload("myCb"), recaptcha.WithV2Nonce("n1"))
	if err != nil {
		t.Fatalf("RenderJS failed: %v", err)
	}
	wantJS := "<script src=\"https://www.google.com/recaptcha/api.js?render=explicit&amp;onload=myCb&amp;hl=fr\" async defer nonce=\"n1\"></script>\n"
	if string(js) != wantJS {
		t.Fatalf("RenderJS = %q, want %q", string(js), wantJS)
	}
	if _, err := recaptcha.RenderJS(recaptcha.WithOnload("bad;cb")); !errors.Is(err, recaptcha.ErrInvalidCallbackName) {
		t.Fatalf("expected ErrInvalidCallbackName, got %v", err)
	}
	if _, err := recaptcha.RenderJS(recaptcha.WithV2Nonce(`bad"nonce`)); !errors.Is(err, recaptcha.ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce, got %v", err)
	}
}

func TestV3InitJSAndFieldHardening(t *testing.T) {
	t.Parallel()

	js, err := recaptcha.InitJS("synthetic-v3-sitekey",
		recaptcha.WithV3Origin("https://www.recaptcha.net/recaptcha"),
		recaptcha.WithV3Locale("en"),
		recaptcha.WithV3Nonce("csp42"),
	)
	if err != nil {
		t.Fatalf("InitJS failed: %v", err)
	}
	want := `<script src="https://www.recaptcha.net/recaptcha/api.js?hl=en&amp;render=synthetic-v3-sitekey" nonce="csp42"></script>`
	if string(js) != want {
		t.Fatalf("InitJS = %q, want %q", string(js), want)
	}

	// Distinct calls without explicit ID produce unique monotonic IDs.
	f1, err := recaptcha.Field("synthetic-v3-sitekey", "auth/login")
	if err != nil {
		t.Fatalf("Field 1 failed: %v", err)
	}
	f2, err := recaptcha.Field("synthetic-v3-sitekey", "auth/login")
	if err != nil {
		t.Fatalf("Field 2 failed: %v", err)
	}
	if f1 == f2 {
		t.Fatalf("two Field calls produced identical IDs: %s", f1)
	}

	// Field rejects invalid actions, field names, element IDs, and nonces.
	if _, err := recaptcha.Field("synthetic-v3-sitekey", "reg'});alert(1);//"); !errors.Is(err, recaptcha.ErrInvalidAction) {
		t.Fatalf("expected ErrInvalidAction, got %v", err)
	}
	if _, err := recaptcha.Field("synthetic-v3-sitekey", "bad-dash"); !errors.Is(err, recaptcha.ErrInvalidAction) {
		t.Fatalf("expected ErrInvalidAction for hyphen in action, got %v", err)
	}
	if _, err := recaptcha.Field("synthetic-v3-sitekey", "register", recaptcha.WithFieldName(`tok" onclick="x`)); !errors.Is(err, recaptcha.ErrInvalidFieldName) {
		t.Fatalf("expected ErrInvalidFieldName, got %v", err)
	}
	if _, err := recaptcha.Field("synthetic-v3-sitekey", "register", recaptcha.WithFieldID("bad id")); !errors.Is(err, recaptcha.ErrInvalidElementID) {
		t.Fatalf("expected ErrInvalidElementID, got %v", err)
	}
	if _, err := recaptcha.Field("synthetic-v3-sitekey", "register", recaptcha.WithFieldNonce("a b")); !errors.Is(err, recaptcha.ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce, got %v", err)
	}
}
