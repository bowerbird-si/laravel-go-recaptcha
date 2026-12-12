package recaptcha_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

func TestSharedClientV2AndV3OverLoopback(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	var lastBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/api/siteverify" {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method %q", r.Method)
		}
		body, _ := io.ReadAll(r.Body)
		lastBody.Store(string(body))
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "synthetic-v2-secret") {
			_, _ = w.Write([]byte(`{"success":true,"hostname":"example.test"}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"score":0.85,"action":"register","hostname":"example.test"}`))
	}))
	defer srv.Close()

	client, err := recaptcha.NewClient(
		recaptcha.WithOrigin(srv.URL),
		recaptcha.WithHostnames("EXAMPLE.TEST"),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	v2, err := client.V2(recaptcha.NewSecret("synthetic-v2-secret"))
	if err != nil {
		t.Fatalf("client.V2: %v", err)
	}
	v3, err := client.V3(recaptcha.NewSecret("synthetic-v3-secret"))
	if err != nil {
		t.Fatalf("client.V3: %v", err)
	}

	resp, err := v2.Verify(context.Background(), "tok-v2", recaptcha.RemoteIP("198.51.100.10"))
	if err != nil || !resp.Success() {
		t.Fatalf("v2.Verify failed: resp=%v err=%v", resp, err)
	}
	if got := lastBody.Load().(string); got != "secret=synthetic-v2-secret&response=tok-v2&remoteip=198.51.100.10" {
		t.Fatalf("v2 form body = %q", got)
	}

	// Verified tokens are never cached: a second call makes a second HTTP request.
	if _, err := v2.Verify(context.Background(), "tok-v2"); err != nil {
		t.Fatalf("second v2.Verify failed: %v", err)
	}
	if requests.Load() != 2 {
		t.Fatalf("expected 2 requests (no cache), got %d", requests.Load())
	}

	res, err := v3.Verify(context.Background(), "tok-v3",
		recaptcha.ExpectAction("register"),
		recaptcha.MinScore(0.5),
		recaptcha.RemoteIP("203.0.113.5"),
	)
	if err != nil || res.Score() != 0.85 || res.Action() != "register" {
		t.Fatalf("v3.Verify failed: res=%v err=%v", res, err)
	}
	if got := lastBody.Load().(string); got != "secret=synthetic-v3-secret&response=tok-v3&remoteip=203.0.113.5" {
		t.Fatalf("v3 form body = %q", got)
	}
	if requests.Load() != 3 {
		t.Fatalf("expected 3 requests total, got %d", requests.Load())
	}
}

func TestClientRefusesRedirectsWithZeroTargetHits(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"score":0.9,"action":"login"}`))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/redirected", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := recaptcha.NewClient(recaptcha.WithOrigin(redirector.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	v2, _ := client.V2(recaptcha.NewSecret("synthetic-v2-secret"))
	v3, _ := client.V3(recaptcha.NewSecret("synthetic-v3-secret"))

	if _, err := v2.Verify(context.Background(), "tok-1"); !errors.Is(err, recaptcha.ErrUnavailable) {
		t.Fatalf("v2 redirect expected ErrUnavailable, got %v", err)
	}
	if _, err := v3.Verify(context.Background(), "tok-2", recaptcha.ExpectAction("login")); !errors.Is(err, recaptcha.ErrUnavailable) {
		t.Fatalf("v3 redirect expected ErrUnavailable, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d hits, want 0", targetHits.Load())
	}
}

func TestClientTimeoutsOversizedAndNilZeroSafety(t *testing.T) {
	t.Parallel()

	// Oversized response fails closed.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"pad":"` + strings.Repeat("x", recaptcha.MaxResponseBytes+10) + `"}`))
	}))
	defer big.Close()

	client, err := recaptcha.NewClient(recaptcha.WithOrigin(big.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	v2, _ := client.V2(recaptcha.NewSecret("synthetic-v2-secret"))
	if _, err := v2.Verify(context.Background(), "tok-big"); !errors.Is(err, recaptcha.ErrUnavailable) {
		t.Fatalf("oversized body expected ErrUnavailable, got %v", err)
	}

	// Timeout fails closed.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(500 * time.Millisecond):
			_, _ = w.Write([]byte(`{"success":true}`))
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()

	fastClient, err := recaptcha.NewClient(
		recaptcha.WithOrigin(slow.URL),
		recaptcha.WithConnectTimeout(50*time.Millisecond),
		recaptcha.WithTimeout(50*time.Millisecond),
		recaptcha.WithTotalTimeout(50*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("NewClient fast: %v", err)
	}
	v2Fast, _ := fastClient.V2(recaptcha.NewSecret("synthetic-v2-secret"))
	if _, err := v2Fast.Verify(context.Background(), "tok-slow"); !errors.Is(err, recaptcha.ErrUnavailable) {
		t.Fatalf("slow server expected ErrUnavailable, got %v", err)
	}

	// Invalid timeout order rejected.
	if _, err := recaptcha.NewClient(recaptcha.WithConnectTimeout(10*time.Second), recaptcha.WithTimeout(5*time.Second)); !errors.Is(err, recaptcha.ErrInvalidOption) {
		t.Fatalf("connect > timeout expected ErrInvalidOption, got %v", err)
	}
	if _, err := recaptcha.NewClient(recaptcha.WithTimeout(20*time.Second), recaptcha.WithTotalTimeout(10*time.Second)); !errors.Is(err, recaptcha.ErrInvalidOption) {
		t.Fatalf("timeout > total expected ErrInvalidOption, got %v", err)
	}

	// Nil and zero-value verifiers fail closed without panicking and never leak secrets.
	var nilV2 *recaptcha.V2Verifier
	var zeroV2 recaptcha.V2Verifier
	var nilV3 *recaptcha.V3Verifier
	var zeroV3 recaptcha.V3Verifier
	if _, err := nilV2.Verify(context.Background(), "tok"); !errors.Is(err, recaptcha.ErrMissingSecret) {
		t.Fatalf("nilV2 expected ErrMissingSecret, got %v", err)
	}
	if _, err := zeroV2.Verify(context.Background(), "tok"); !errors.Is(err, recaptcha.ErrMissingSecret) {
		t.Fatalf("zeroV2 expected ErrMissingSecret, got %v", err)
	}
	if _, err := nilV3.Verify(context.Background(), "tok"); !errors.Is(err, recaptcha.ErrMissingSecret) {
		t.Fatalf("nilV3 expected ErrMissingSecret, got %v", err)
	}
	if _, err := zeroV3.Verify(context.Background(), "tok"); !errors.Is(err, recaptcha.ErrMissingSecret) {
		t.Fatalf("zeroV3 expected ErrMissingSecret, got %v", err)
	}

	// Formatting verifiers redacts secrets.
	secretRaw := "synthetic-never-print-me-999"
	v2Real, _ := client.V2(recaptcha.NewSecret(secretRaw))
	v3Real, _ := client.V3(recaptcha.NewSecret(secretRaw))
	for _, s := range []string{
		fmt.Sprintf("%v", v2Real), fmt.Sprintf("%+v", v2Real), fmt.Sprintf("%#v", v2Real),
		fmt.Sprintf("%v", v3Real), fmt.Sprintf("%+v", v3Real), fmt.Sprintf("%#v", v3Real),
	} {
		if strings.Contains(s, secretRaw) {
			t.Fatalf("verifier formatting leaked secret: %q", s)
		}
	}
}

func TestVerifyRequestBodyOnlyAndRemoteAddr(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	var gotBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		gotBody.Store(string(b))
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	client, err := recaptcha.NewClient(recaptcha.WithOrigin(srv.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	v2, _ := client.V2(recaptcha.NewSecret("synthetic-v2-secret"))

	// Query-only token MUST be rejected without hitting siteverify.
	qReq := httptest.NewRequest(http.MethodPost, "/contact?g-recaptcha-response=query-only-token", nil)
	qReq.RemoteAddr = "198.51.100.77:54321"
	if _, err := v2.VerifyRequest(qReq); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("query-only token expected ErrInvalidToken, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("query-only request made %d HTTP calls, want 0", hits.Load())
	}

	// Form body token succeeds and forwards RemoteAddr IP.
	formReq := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader("g-recaptcha-response=body-token"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.RemoteAddr = "198.51.100.77:54321"
	if resp, err := v2.VerifyRequest(formReq); err != nil || !resp.Success() {
		t.Fatalf("form body VerifyRequest failed: resp=%v err=%v", resp, err)
	}
	if body := gotBody.Load().(string); body != "secret=synthetic-v2-secret&response=body-token&remoteip=198.51.100.77" {
		t.Fatalf("form VerifyRequest body = %q", body)
	}

	// JSON body token succeeds too.
	jsonReq := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader(`{"g-recaptcha-response":"json-token"}`))
	jsonReq.Header.Set("Content-Type", "application/json")
	jsonReq.RemoteAddr = "203.0.113.9:1234"
	if resp, err := v2.VerifyRequest(jsonReq); err != nil || !resp.Success() {
		t.Fatalf("json body VerifyRequest failed: resp=%v err=%v", resp, err)
	}
	if body := gotBody.Load().(string); body != "secret=synthetic-v2-secret&response=json-token&remoteip=203.0.113.9" {
		t.Fatalf("json VerifyRequest body = %q", body)
	}

	// Non-string JSON token fails locally.
	badJSON := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader(`{"g-recaptcha-response":123}`))
	badJSON.Header.Set("Content-Type", "application/json")
	if _, err := v2.VerifyRequest(badJSON); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("non-string json expected ErrInvalidToken, got %v", err)
	}

	// Calling r.ParseForm() before ExtractRequestToken must NOT break JSON or multipart bodies.
	parsedJSON := httptest.NewRequest(http.MethodPost, "/contact?g-recaptcha-response=query-wrong", strings.NewReader(`{"g-recaptcha-response":"json-after-parseform"}`))
	parsedJSON.Header.Set("Content-Type", "application/json")
	_ = parsedJSON.ParseForm()
	if tok, err := recaptcha.ExtractRequestToken(parsedJSON); err != nil || tok != "json-after-parseform" {
		t.Fatalf("JSON after ParseForm => (%q, %v), want (json-after-parseform, nil)", tok, err)
	}

	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField(recaptcha.ResponseField, "multipart-after-parseform")
	_ = mw.Close()
	parsedMP := httptest.NewRequest(http.MethodPost, "/contact?g-recaptcha-response=query-wrong", &mpBuf)
	parsedMP.Header.Set("Content-Type", mw.FormDataContentType())
	_ = parsedMP.ParseForm()
	if tok, err := recaptcha.ExtractRequestToken(parsedMP); err != nil || tok != "multipart-after-parseform" {
		t.Fatalf("multipart after ParseForm => (%q, %v), want (multipart-after-parseform, nil)", tok, err)
	}

	// Pre-parsed urlencoded form with ContentLength > 1 MiB must be rejected.
	hugePreParsed := httptest.NewRequest(http.MethodPost, "/contact", nil)
	hugePreParsed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hugePreParsed.ContentLength = (1 << 20) + 1
	hugePreParsed.PostForm = url.Values{recaptcha.ResponseField: {"tok-ok"}}
	if _, err := recaptcha.ExtractRequestToken(hugePreParsed); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("oversized pre-parsed request expected ErrInvalidToken, got %v", err)
	}

	// Unknown-length streaming JSON body exceeding 1 MiB must be rejected.
	hugeStream := httptest.NewRequest(http.MethodPost, "/contact",
		strings.NewReader(`{"g-recaptcha-response":"tok","pad":"`+strings.Repeat("a", (1<<20)+10)+`"}`))
	hugeStream.Header.Set("Content-Type", "application/json")
	hugeStream.ContentLength = -1
	if _, err := recaptcha.ExtractRequestToken(hugeStream); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("oversized streaming JSON expected ErrInvalidToken, got %v", err)
	}

	// Pre-parsed urlencoded body at exact 1 MiB bound passes; unknown-length pre-parsed fails closed.
	exactPreParsed := httptest.NewRequest(http.MethodPost, "/contact", nil)
	exactPreParsed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exactPreParsed.ContentLength = 1 << 20
	exactPreParsed.PostForm = url.Values{recaptcha.ResponseField: {"exact-cap-tok"}}
	if tok, err := recaptcha.ExtractRequestToken(exactPreParsed); err != nil || tok != "exact-cap-tok" {
		t.Fatalf("exact 1 MiB pre-parsed form => (%q, %v), want (exact-cap-tok, nil)", tok, err)
	}
	unknownLenPreParsed := httptest.NewRequest(http.MethodPost, "/contact", nil)
	unknownLenPreParsed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unknownLenPreParsed.ContentLength = -1
	unknownLenPreParsed.PostForm = url.Values{recaptcha.ResponseField: {"tok"}}
	if _, err := recaptcha.ExtractRequestToken(unknownLenPreParsed); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("unknown-length pre-parsed form expected ErrInvalidToken, got %v", err)
	}

	// Streaming multipart with trailing epilogue beyond 1 MiB after closing boundary fails closed.
	var epilogueBuf bytes.Buffer
	emw := multipart.NewWriter(&epilogueBuf)
	_ = emw.WriteField(recaptcha.ResponseField, "epilogue-tok")
	_ = emw.Close()
	epilogueBuf.WriteString(strings.Repeat("x", (1<<20)+10))
	epilogueReq := httptest.NewRequest(http.MethodPost, "/contact", &epilogueBuf)
	epilogueReq.Header.Set("Content-Type", emw.FormDataContentType())
	epilogueReq.ContentLength = -1
	if _, err := recaptcha.ExtractRequestToken(epilogueReq); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("oversized multipart epilogue expected ErrInvalidToken, got %v", err)
	}
}
