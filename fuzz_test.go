package recaptcha

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzParseResponse(f *testing.F) {
	f.Add(http.StatusOK, []byte(`{"success":true}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"score":0.5,"action":"register","hostname":"example.com","challenge_ts":"2026-12-12T00:00:00Z"}`))
	f.Add(http.StatusOK, []byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
	f.Add(http.StatusOK, []byte(`{"success":false,"success":true}`))
	f.Add(http.StatusOK, []byte(`{"\u0073uccess":false,"success":true}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"score":-0.0}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"score":-1e-400}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"score":1.00000000000000000001}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"score":null}`))
	f.Add(http.StatusOK, []byte(`{"success":true,"error-codes":["bad-request"]}`))
	f.Add(http.StatusOK, []byte(`{"success":true}{"extra":1}`))
	f.Add(http.StatusInternalServerError, []byte(`{"success":true}`))

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		resp, err := ParseResponse(status, body)
		if err == nil {
			if status != http.StatusOK {
				t.Fatalf("succeeded on non-200 status %d", status)
			}
			if !resp.Success() {
				t.Fatal("err == nil with resp.Success() == false")
			}
			if len(resp.ErrorCodes()) != 0 {
				t.Fatalf("err == nil with error codes %v", resp.ErrorCodes())
			}
			if len(body) == 0 || len(body) > MaxResponseBytes || !utf8.Valid(body) {
				t.Fatalf("succeeded on invalid/oversized body len=%d", len(body))
			}
			if score, ok := resp.Score(); ok {
				if !IsValidScore(score) || math.Signbit(score) {
					t.Fatalf("accepted invalid score %v", score)
				}
			}
			dec := jsontext.NewDecoder(bytes.NewReader(body))
			val, decErr := dec.ReadValue()
			if decErr != nil || val.Kind() != '{' {
				t.Fatalf("independent jsontext rejected accepted body: %v", decErr)
			}
			if _, tailErr := dec.ReadToken(); tailErr != io.EOF {
				t.Fatalf("accepted body with trailing data: %v", tailErr)
			}
		} else {
			if resp.Success() {
				t.Fatalf("err != nil (%v) with resp.Success() == true", err)
			}
			if len(Codes(err)) == 0 {
				t.Fatalf("err != nil (%v) produced empty Codes", err)
			}
		}
	})
}

func FuzzValidateToken(f *testing.F) {
	f.Add("")
	f.Add("0")
	f.Add("valid-token")
	f.Add("   ")
	f.Add("bad\ntoken")
	f.Add(strings.Repeat("a", MaxTokenLen))
	f.Add(strings.Repeat("a", MaxTokenLen+1))
	f.Add("bad\xffutf8")

	f.Fuzz(func(t *testing.T, token string) {
		err := ValidateToken(token)
		acceptable := len(token) > 0 && len(token) <= MaxTokenLen
		for i := range len(token) {
			if token[i] < 0x21 || token[i] > 0x7E {
				acceptable = false
			}
		}
		if (err == nil) != acceptable {
			t.Fatalf("ValidateToken(%q) err=%v acceptable=%t", token, err, acceptable)
		}
		if err != nil && (!errors.Is(err, ErrInvalidToken) || len(Codes(err)) == 0) {
			t.Fatalf("ValidateToken(%q) err=%v want ErrInvalidToken with codes", token, err)
		}
	})
}

func FuzzParseOrigin(f *testing.F) {
	f.Add("https://www.google.com/recaptcha")
	f.Add("https://www.recaptcha.net/recaptcha/")
	f.Add("http://127.0.0.1:8080")
	f.Add("http://[::1]:8080/recaptcha")
	f.Add("http://localhost:8080")
	f.Add("http://example.com")
	f.Add("https://user:pass@example.com")
	f.Add("https://example.com?x=1")
	f.Add("https://example.com#frag")
	f.Add("javascript:alert(1)")

	f.Fuzz(func(t *testing.T, raw string) {
		o, err := ParseOrigin(raw)
		if err != nil {
			if !errors.Is(err, ErrInvalidEndpoint) {
				t.Fatalf("ParseOrigin(%q) err=%v want ErrInvalidEndpoint", raw, err)
			}
			return
		}
		s := o.String()
		if !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
			t.Fatalf("accepted unexpected scheme: %q", s)
		}
		if strings.HasPrefix(s, "http://") && !o.IsLoopback() {
			t.Fatalf("accepted non-loopback http origin: %q", s)
		}
		if strings.ContainsAny(s, "?#@ \r\n\t") {
			t.Fatalf("accepted forbidden characters in origin: %q", s)
		}
	})
}

func FuzzExtractRequestToken(f *testing.F) {
	f.Add("application/x-www-form-urlencoded", []byte("g-recaptcha-response=valid-token"), false)
	f.Add("application/x-www-form-urlencoded", []byte("g-recaptcha-response=valid-token"), true)
	f.Add("application/json", []byte(`{"g-recaptcha-response":"json-token"}`), true)
	f.Add("application/json", []byte(`{"g-recaptcha-response":123}`), false)
	f.Add("multipart/form-data; boundary=abc", []byte("--abc\r\nContent-Disposition: form-data; name=\"g-recaptcha-response\"\r\n\r\nmp-token\r\n--abc--\r\n"), true)
	f.Add("text/plain", []byte("g-recaptcha-response=ignored"), false)
	f.Add("", []byte(""), true)

	f.Fuzz(func(t *testing.T, contentType string, body []byte, callParseForm bool) {
		req := httptest.NewRequest(http.MethodPost, "/submit?g-recaptcha-response=query-only-forbidden", bytes.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if callParseForm {
			_ = req.ParseForm()
		}
		tok, err := ExtractRequestToken(req)
		if err == nil {
			if tok == "query-only-forbidden" && !bytes.Contains(body, []byte("query-only-forbidden")) {
				t.Fatalf("ExtractRequestToken accepted query-only token for Content-Type=%q", contentType)
			}
			if ValidateToken(tok) != nil {
				t.Fatalf("ExtractRequestToken returned invalid token %q", tok)
			}
		} else {
			if !errors.Is(err, ErrInvalidToken) || len(Codes(err)) == 0 {
				t.Fatalf("ExtractRequestToken error = %v, want ErrInvalidToken with codes", err)
			}
		}
	})
}

func FuzzHTMLV2(f *testing.F) {
	f.Add("synthetic-v2-sitekey", "contact-form", "Send", "data-theme", "dark", "nonce1")
	f.Add(`key"<script>`, "f);alert(1);//", "<b>Send</b>", "onclick", "alert(1)", `bad"nonce`)
	f.Add("synthetic-v2-sitekey", "sign-up", "Go", "data-callback", "myCb", "")
	f.Add("synthetic-v2-sitekey", "signup", "Go", "data-sitekey", "evil", "")

	f.Fuzz(func(t *testing.T, siteKey, formID, text, attrName, attrVal, nonce string) {
		if htmlOut, err := Display(siteKey, Attr{Name: attrName, Value: attrVal}); err == nil {
			s := string(htmlOut)
			if !strings.HasPrefix(s, "<div ") || !strings.HasSuffix(s, "></div>") {
				t.Fatalf("unexpected Display shape: %q", s)
			}
			if strings.Contains(s, "<script") {
				t.Fatalf("Display emitted script tag: %q", s)
			}
		}

		if htmlOut, err := DisplaySubmit(siteKey, formID, text,
			WithSubmitAttrs(Attr{Name: attrName, Value: attrVal}),
			WithSubmitNonce(nonce),
		); err == nil {
			s := string(htmlOut)
			if !strings.HasPrefix(s, "<button ") {
				t.Fatalf("unexpected DisplaySubmit shape: %q", s)
			}
			if !IsValidFormID(formID) {
				t.Fatalf("DisplaySubmit accepted invalid formID %q", formID)
			}
		}

		if htmlOut, err := RenderJS(WithLang(attrVal), WithOnload(formID), WithV2Nonce(nonce)); err == nil {
			s := string(htmlOut)
			if !strings.HasPrefix(s, `<script src="`) || !strings.HasSuffix(s, "</script>\n") {
				t.Fatalf("unexpected RenderJS shape: %q", s)
			}
		}
	})
}

func FuzzHTMLV3(f *testing.F) {
	f.Add("synthetic-v3-sitekey", "register", "g-recaptcha-response", "el-1", "en", "nonce1")
	f.Add(`key'</script>`, "reg'});alert(1);//", `tok" onclick="x`, "bad id", "fr&x=1", `bad"nonce`)
	f.Add("synthetic-v3-sitekey", "auth/login", "captcha.token", "field_1", "", "")

	f.Fuzz(func(t *testing.T, siteKey, action, fieldName, elemID, locale, nonce string) {
		if htmlOut, err := InitJS(siteKey, WithV3Locale(locale), WithV3Nonce(nonce)); err == nil {
			s := string(htmlOut)
			if !strings.HasPrefix(s, `<script src="`) || !strings.HasSuffix(s, "></script>") {
				t.Fatalf("unexpected InitJS shape: %q", s)
			}
		}

		if htmlOut, err := Field(siteKey, action,
			WithFieldName(fieldName),
			WithFieldID(elemID),
			WithFieldNonce(nonce),
		); err == nil {
			s := string(htmlOut)
			if !IsValidAction(action) {
				t.Fatalf("Field accepted invalid action %q", action)
			}
			if !IsValidFieldName(fieldName) {
				t.Fatalf("Field accepted invalid fieldName %q", fieldName)
			}
			if !IsValidElementID(elemID) {
				t.Fatalf("Field accepted invalid elemID %q", elemID)
			}
			if strings.Count(s, "</script>") != 1 {
				t.Fatalf("Field emitted unexpected </script> count: %q", s)
			}
		}
	})
}
