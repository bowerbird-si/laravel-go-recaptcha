package recaptcha_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

type fixtureGroup struct {
	Group       string        `json:"group"`
	Description string        `json:"description"`
	Cases       []fixtureCase `json:"cases"`
}

type fixtureCase struct {
	ID          string           `json:"id"`
	Ability     string           `json:"ability"`
	Description string           `json:"description"`
	Case        json.RawMessage  `json:"case"`
	Output      json.RawMessage  `json:"output"`
	Requests    []fixtureRequest `json:"requests"`
}

type fixtureRequest struct {
	Method      string `json:"method"`
	URI         string `json:"uri"`
	ContentType string `json:"content_type"`
	RawBody     string `json:"raw_body"`
}

func loadFixtureGroup(t *testing.T, name string) fixtureGroup {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "conformance", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	var g fixtureGroup
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", name, err)
	}
	if len(g.Cases) == 0 {
		t.Fatalf("fixture %s has no cases", name)
	}
	return g
}

// orderedAttr preserves JSON object key order when reading fixture attributes.
type orderedAttr struct {
	Name  string
	Value string
}

func parseOrderedAttrs(t *testing.T, raw json.RawMessage) []orderedAttr {
	t.Helper()
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		t.Fatalf("expected JSON object for attributes: %s", string(raw))
	}
	var out []orderedAttr
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			t.Fatalf("attr key: %v", err)
		}
		vTok, err := dec.Token()
		if err != nil {
			t.Fatalf("attr value: %v", err)
		}
		out = append(out, orderedAttr{Name: kTok.(string), Value: vTok.(string)})
	}
	return out
}

func toRecaptchaAttrs(in []orderedAttr) []recaptcha.Attr {
	out := make([]recaptcha.Attr, len(in))
	for i, a := range in {
		out[i] = recaptcha.Attr{Name: a.Name, Value: a.Value}
	}
	return out
}

func TestConformanceNoCaptchaHTML(t *testing.T) {
	t.Parallel()
	group := loadFixtureGroup(t, "nocaptcha_html.json")

	for _, fc := range group.Cases {
		t.Run(fc.ID, func(t *testing.T) {
			t.Parallel()

			var spec struct {
				Op         string          `json:"op"`
				Lang       *string         `json:"lang"`
				Callback   bool            `json:"callback"`
				Onload     *string         `json:"onload"`
				Sitekey    *string         `json:"sitekey"`
				HasSitekey bool            `json:"-"`
				FormID     string          `json:"form_id"`
				Text       *string         `json:"text"`
				Attributes json.RawMessage `json:"attributes"`
			}
			if err := json.Unmarshal(fc.Case, &spec); err != nil {
				t.Fatalf("unmarshal case: %v", err)
			}
			var rawMap map[string]json.RawMessage
			_ = json.Unmarshal(fc.Case, &rawMap)
			_, hasSitekeyField := rawMap["sitekey"]

			siteKey := "synthetic-v2-sitekey"
			if hasSitekeyField {
				if spec.Sitekey == nil {
					siteKey = ""
				} else {
					siteKey = *spec.Sitekey
				}
			}

			switch spec.Op {
			case "constants":
				var want struct {
					ClientAPI string `json:"client_api"`
					VerifyURL string `json:"verify_url"`
				}
				if err := json.Unmarshal(fc.Output, &want); err != nil {
					t.Fatalf("unmarshal constants output: %v", err)
				}
				if recaptcha.ClientAPI != want.ClientAPI || recaptcha.VerifyURL != want.VerifyURL {
					t.Fatalf("constants = (%q, %q), want (%q, %q)",
						recaptcha.ClientAPI, recaptcha.VerifyURL, want.ClientAPI, want.VerifyURL)
				}

			case "js_link":
				var want string
				if err := json.Unmarshal(fc.Output, &want); err != nil {
					t.Fatalf("unmarshal js_link output: %v", err)
				}
				var opts []recaptcha.V2ScriptOption
				if spec.Lang != nil {
					opts = append(opts, recaptcha.WithLang(*spec.Lang))
				}
				if spec.Callback {
					if spec.Onload != nil {
						opts = append(opts, recaptcha.WithOnload(*spec.Onload))
					} else {
						opts = append(opts, recaptcha.WithDefaultOnload())
					}
				}
				got, err := recaptcha.JSLink(opts...)
				if err != nil {
					t.Fatalf("JSLink error: %v", err)
				}
				if got != want {
					t.Fatalf("JSLink = %q, want %q", got, want)
				}

			case "render_js":
				var wantPHP string
				if err := json.Unmarshal(fc.Output, &wantPHP); err != nil {
					t.Fatalf("unmarshal render_js output: %v", err)
				}
				var opts []recaptcha.V2ScriptOption
				if spec.Lang != nil {
					opts = append(opts, recaptcha.WithLang(*spec.Lang))
				}
				if spec.Callback {
					if spec.Onload != nil {
						opts = append(opts, recaptcha.WithOnload(*spec.Onload))
					} else {
						opts = append(opts, recaptcha.WithDefaultOnload())
					}
				}
				got, err := recaptcha.RenderJS(opts...)
				if err != nil {
					t.Fatalf("RenderJS error: %v", err)
				}
				// Safe single-parameter script tags match verbatim; multi-parameter src escapes & to &amp;.
				wantEscaped := strings.ReplaceAll(wantPHP, "&", "&amp;")
				if string(got) != wantEscaped {
					t.Fatalf("RenderJS = %q, want %q", string(got), wantEscaped)
				}

			case "display", "display_widget":
				var wantPHP string
				if err := json.Unmarshal(fc.Output, &wantPHP); err != nil {
					t.Fatalf("unmarshal display output: %v", err)
				}
				attrs := toRecaptchaAttrs(parseOrderedAttrs(t, spec.Attributes))
				call := recaptcha.Display
				if spec.Op == "display_widget" {
					call = recaptcha.DisplayWidget
				}
				got, err := call(siteKey, attrs...)

				switch fc.ID {
				case "nocaptcha_display_empty_sitekey":
					if !errors.Is(err, recaptcha.ErrMissingSiteKey) {
						t.Fatalf("empty sitekey expected ErrMissingSiteKey, got html=%q err=%v", got, err)
					}
				case "nocaptcha_display_overwrites_sitekey", "nocaptcha_escape_event_attr":
					if !errors.Is(err, recaptcha.ErrInvalidAttr) {
						t.Fatalf("expected ErrInvalidAttr, got html=%q err=%v", got, err)
					}
				case "nocaptcha_escape_display_attr":
					if err != nil {
						t.Fatalf("expected escaped output, got err=%v", err)
					}
					if strings.Contains(string(got), `" onclick="`) {
						t.Fatalf("attribute quote not escaped: %s", got)
					}
				case "nocaptcha_escape_display_sitekey":
					if err != nil {
						t.Fatalf("expected escaped output, got err=%v", err)
					}
					if strings.Contains(string(got), "<script>") {
						t.Fatalf("sitekey not escaped: %s", got)
					}
				default:
					if err != nil {
						t.Fatalf("%s unexpected error: %v", spec.Op, err)
					}
					if string(got) != wantPHP {
						t.Fatalf("%s = %q, want %q", spec.Op, string(got), wantPHP)
					}
				}

			case "display_submit":
				var wantPHP string
				if err := json.Unmarshal(fc.Output, &wantPHP); err != nil {
					t.Fatalf("unmarshal display_submit output: %v", err)
				}
				text := recaptcha.DefaultSubmitText
				if spec.Text != nil {
					text = *spec.Text
				}
				attrs := toRecaptchaAttrs(parseOrderedAttrs(t, spec.Attributes))
				got, err := recaptcha.DisplaySubmit(siteKey, spec.FormID, text, recaptcha.WithSubmitAttrs(attrs...))

				switch fc.ID {
				case "nocaptcha_escape_submit_form_id":
					if !errors.Is(err, recaptcha.ErrInvalidFormID) {
						t.Fatalf("expected ErrInvalidFormID, got html=%q err=%v", got, err)
					}
				case "nocaptcha_submit_hyphenated_form_id":
					if err != nil {
						t.Fatalf("unexpected err: %v", err)
					}
					// Injective callback encoding: my-form-id -> onSubmitmy_dform_did.
					want := `<button data-callback="onSubmitmy_dform_did" data-sitekey="synthetic-v2-sitekey" class="g-recaptcha"><span>Send</span></button><script>function onSubmitmy_dform_did(){document.getElementById("my-form-id").submit();}</script>`
					if string(got) != want {
						t.Fatalf("got %q, want %q", string(got), want)
					}
				case "nocaptcha_escape_submit_text":
					if err != nil {
						t.Fatalf("unexpected err: %v", err)
					}
					if strings.Contains(string(got), "<b>Send & Go</b>") || !strings.Contains(string(got), "&lt;b&gt;Send &amp; Go&lt;/b&gt;") {
						t.Fatalf("button text not escaped: %s", got)
					}
				default:
					if err != nil {
						t.Fatalf("DisplaySubmit unexpected error: %v", err)
					}
					if string(got) != wantPHP {
						t.Fatalf("DisplaySubmit = %q, want %q", string(got), wantPHP)
					}
				}

			default:
				t.Fatalf("unhandled nocaptcha_html op %q", spec.Op)
			}
		})
	}
}

func TestConformanceNoCaptchaVerify(t *testing.T) {
	t.Parallel()
	group := loadFixtureGroup(t, "nocaptcha_verify.json")

	for _, fc := range group.Cases {
		t.Run(fc.ID, func(t *testing.T) {
			t.Parallel()

			var spec struct {
				Op         string  `json:"op"`
				Secret     *string `json:"secret"`
				Token      *string `json:"token"`
				RemoteIP   *string `json:"remote_ip"`
				HTTPStatus int     `json:"http_status"`
				HTTPBody   string  `json:"http_body"`
				HTTPError  string  `json:"http_error"`
			}
			if err := json.Unmarshal(fc.Case, &spec); err != nil {
				t.Fatalf("unmarshal case: %v", err)
			}
			var rawMap map[string]json.RawMessage
			_ = json.Unmarshal(fc.Case, &rawMap)
			_, hasSecretField := rawMap["secret"]

			secretVal := "synthetic-v2-secret"
			if hasSecretField {
				if spec.Secret == nil {
					secretVal = ""
				} else {
					secretVal = *spec.Secret
				}
			}

			var hits atomic.Int32
			var recordedBody atomic.Value
			var recordedCT atomic.Value
			var redirectHits atomic.Int32

			redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				redirectHits.Add(1)
				_, _ = w.Write([]byte(`{"success":true}`))
			}))
			defer redirectTarget.Close()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				b, _ := io.ReadAll(r.Body)
				recordedBody.Store(string(b))
				recordedCT.Store(r.Header.Get("Content-Type"))
				if spec.Op == "verify_redirect" {
					http.Redirect(w, r, redirectTarget.URL+"/redirected", http.StatusFound)
					return
				}
				status := spec.HTTPStatus
				if status == 0 {
					status = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				if spec.Op == "verify_cache" {
					_, _ = w.Write([]byte(`{"success":true}`))
					return
				}
				_, _ = w.Write([]byte(spec.HTTPBody))
			}))
			defer srv.Close()

			origin := srv.URL
			if spec.HTTPError == "connect" {
				srv.Close() // closed loopback listener triggers immediate connection refused
			}

			client, err := recaptcha.NewClient(recaptcha.WithOrigin(origin))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			var v2 *recaptcha.V2Verifier
			if secretVal == "" {
				v2 = &recaptcha.V2Verifier{} // zero verifier represents missing secret
			} else {
				v2, err = client.V2(recaptcha.NewSecret(secretVal))
				if err != nil {
					t.Fatalf("client.V2: %v", err)
				}
			}

			switch spec.Op {
			case "verify_cache":
				token := *spec.Token
				if _, err := v2.Verify(context.Background(), token); err != nil {
					t.Fatalf("first verify failed: %v", err)
				}
				if _, err := v2.Verify(context.Background(), token); err != nil {
					t.Fatalf("second verify failed: %v", err)
				}
				// Deliberate divergence: verified tokens are never cached, so both calls hit siteverify.
				if hits.Load() != 2 {
					t.Fatalf("expected 2 HTTP calls (no token cache), got %d", hits.Load())
				}

			case "verify_redirect":
				if _, err := v2.Verify(context.Background(), *spec.Token); !errors.Is(err, recaptcha.ErrUnavailable) {
					t.Fatalf("redirect expected ErrUnavailable, got %v", err)
				}
				if hits.Load() != 1 || redirectHits.Load() != 0 {
					t.Fatalf("hits=%d redirectHits=%d, want 1 and 0", hits.Load(), redirectHits.Load())
				}

			case "verify_request":
				var bodyReader io.Reader
				if spec.Token != nil {
					bodyReader = strings.NewReader("g-recaptcha-response=" + *spec.Token)
				}
				req := httptest.NewRequest(http.MethodPost, "/submit", bodyReader)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if spec.RemoteIP != nil {
					req.RemoteAddr = *spec.RemoteIP + ":40000"
				}
				resp, err := v2.VerifyRequest(req)
				if spec.Token == nil {
					if !errors.Is(err, recaptcha.ErrInvalidToken) || hits.Load() != 0 {
						t.Fatalf("missing token expected ErrInvalidToken and 0 hits, got err=%v hits=%d", err, hits.Load())
					}
				} else {
					if err != nil || !resp.Success() || hits.Load() != 1 {
						t.Fatalf("VerifyRequest failed: resp=%v err=%v hits=%d", resp, err, hits.Load())
					}
					if len(fc.Requests) == 1 && recordedBody.Load().(string) != fc.Requests[0].RawBody {
						t.Fatalf("raw_body = %q, want %q", recordedBody.Load().(string), fc.Requests[0].RawBody)
					}
				}

			case "verify_response":
				token := ""
				if spec.Token != nil {
					token = *spec.Token
				}
				var opts []recaptcha.V2VerifyOption
				if spec.RemoteIP != nil {
					opts = append(opts, recaptcha.RemoteIP(*spec.RemoteIP))
				}
				resp, err := v2.Verify(context.Background(), token, opts...)

				switch fc.ID {
				case "nocaptcha_verify_empty_string", "nocaptcha_verify_null_token":
					if !errors.Is(err, recaptcha.ErrInvalidToken) || hits.Load() != 0 {
						t.Fatalf("empty token expected ErrInvalidToken & 0 hits, got err=%v hits=%d", err, hits.Load())
					}
				case "nocaptcha_verify_zero_string":
					// Deliberate divergence: literal "0" is a syntactically valid token, so it reaches siteverify.
					if hits.Load() != 1 {
						t.Fatalf("literal '0' expected 1 HTTP call, got %d (err=%v)", hits.Load(), err)
					}
				case "nocaptcha_verify_whitespace_token":
					// Deliberate divergence: whitespace-only token fails locally before HTTP.
					if !errors.Is(err, recaptcha.ErrInvalidToken) || hits.Load() != 0 {
						t.Fatalf("whitespace token expected ErrInvalidToken & 0 hits, got err=%v hits=%d", err, hits.Load())
					}
				case "nocaptcha_verify_missing_secret":
					// Deliberate divergence: missing secret fails locally with missing-input-secret.
					if !errors.Is(err, recaptcha.ErrMissingSecret) || hits.Load() != 0 {
						t.Fatalf("missing secret expected ErrMissingSecret & 0 hits, got err=%v hits=%d", err, hits.Load())
					}
				case "nocaptcha_verify_malformed_json", "nocaptcha_verify_http_500", "nocaptcha_verify_http_400", "nocaptcha_verify_connection_error":
					if !errors.Is(err, recaptcha.ErrUnavailable) {
						t.Fatalf("fail-closed case expected ErrUnavailable, got err=%v", err)
					}
					if codes := recaptcha.Codes(err); len(codes) != 1 || codes[0] != recaptcha.InternalError {
						t.Fatalf("codes = %v, want [internal-error]", codes)
					}
				case "nocaptcha_verify_strict_bool_string_true", "nocaptcha_verify_strict_bool_int_one",
					"nocaptcha_verify_strict_bool_null", "nocaptcha_verify_strict_bool_missing":
					if err == nil || resp.Success() || !errors.Is(err, recaptcha.ErrUnavailable) {
						t.Fatalf("strict bool case expected ErrUnavailable, got resp=%v err=%v", resp, err)
					}
				default:
					var want struct {
						Passed       *bool `json:"passed"`
						HTTPRequests int32 `json:"http_requests"`
					}
					if err := json.Unmarshal(fc.Output, &want); err != nil {
						t.Fatalf("unmarshal output: %v", err)
					}
					if hits.Load() != want.HTTPRequests {
						t.Fatalf("http_requests = %d, want %d", hits.Load(), want.HTTPRequests)
					}
					if want.Passed != nil && *want.Passed {
						if err != nil || !resp.Success() {
							t.Fatalf("expected pass, got resp=%v err=%v", resp, err)
						}
					} else {
						if err == nil || resp.Success() || !errors.Is(err, recaptcha.ErrRejected) {
							t.Fatalf("expected ErrRejected, got resp=%v err=%v", resp, err)
						}
						if fc.ID == "nocaptcha_verify_failure_codes" {
							if codes := recaptcha.Codes(err); len(codes) != 1 || codes[0] != recaptcha.InvalidInputResponse {
								t.Fatalf("codes = %v, want [invalid-input-response]", codes)
							}
						}
						if fc.ID == "nocaptcha_verify_failure_timeout_duplicate" {
							if codes := recaptcha.Codes(err); len(codes) != 1 || codes[0] != recaptcha.TimeoutOrDuplicate {
								t.Fatalf("codes = %v, want [timeout-or-duplicate]", codes)
							}
						}
					}
					if len(fc.Requests) == 1 && hits.Load() == 1 {
						if got := recordedBody.Load().(string); got != fc.Requests[0].RawBody {
							t.Fatalf("raw_body = %q, want %q", got, fc.Requests[0].RawBody)
						}
						if ct := recordedCT.Load().(string); ct != fc.Requests[0].ContentType {
							t.Fatalf("content-type = %q, want %q", ct, fc.Requests[0].ContentType)
						}
					}
				}

			default:
				t.Fatalf("unhandled nocaptcha_verify op %q", spec.Op)
			}
		})
	}
}

func TestConformanceV3HTML(t *testing.T) {
	t.Parallel()
	group := loadFixtureGroup(t, "v3_html.json")

	fieldIDRe := regexp.MustCompile(`id="([^"]+)"`)

	for _, fc := range group.Cases {
		t.Run(fc.ID, func(t *testing.T) {
			t.Parallel()

			var spec struct {
				Op      string  `json:"op"`
				Origin  *string `json:"origin"`
				Locale  *string `json:"locale"`
				Sitekey *string `json:"sitekey"`
				Action  string  `json:"action"`
				Name    *string `json:"name"`
			}
			if err := json.Unmarshal(fc.Case, &spec); err != nil {
				t.Fatalf("unmarshal case: %v", err)
			}
			var rawMap map[string]json.RawMessage
			_ = json.Unmarshal(fc.Case, &rawMap)
			_, hasSitekeyField := rawMap["sitekey"]

			siteKey := "synthetic-v3-sitekey"
			if hasSitekeyField {
				if spec.Sitekey == nil {
					siteKey = ""
				} else {
					siteKey = *spec.Sitekey
				}
			}

			switch spec.Op {
			case "sitekey":
				var want string
				if err := json.Unmarshal(fc.Output, &want); err != nil {
					t.Fatalf("unmarshal output: %v", err)
				}
				if err := recaptcha.ValidateSiteKey(want); err != nil {
					t.Fatalf("ValidateSiteKey(%q) = %v", want, err)
				}

			case "init_js":
				var wantPHP string
				if err := json.Unmarshal(fc.Output, &wantPHP); err != nil {
					t.Fatalf("unmarshal output: %v", err)
				}
				var opts []recaptcha.V3ScriptOption
				if spec.Origin != nil {
					opts = append(opts, recaptcha.WithV3Origin(*spec.Origin))
				}
				if spec.Locale != nil {
					opts = append(opts, recaptcha.WithV3Locale(*spec.Locale))
				}
				got, err := recaptcha.InitJS(siteKey, opts...)
				switch fc.ID {
				case "v3_init_js_empty_sitekey":
					if !errors.Is(err, recaptcha.ErrMissingSiteKey) {
						t.Fatalf("empty sitekey expected ErrMissingSiteKey, got html=%q err=%v", got, err)
					}
				case "v3_init_js_null_locale_fallback":
					// Deliberate divergence: core/Go has no implicit app locale fallback; defaults to hl=.
					if err != nil {
						t.Fatalf("InitJS error: %v", err)
					}
					want := `<script src="https://www.google.com/recaptcha/api.js?hl=&amp;render=synthetic-v3-sitekey"></script>`
					if string(got) != want {
						t.Fatalf("InitJS = %q, want %q", string(got), want)
					}
				default:
					if err != nil {
						t.Fatalf("InitJS error: %v", err)
					}
					wantEscaped := strings.ReplaceAll(wantPHP, "&", "&amp;")
					if string(got) != wantEscaped {
						t.Fatalf("InitJS = %q, want %q", string(got), wantEscaped)
					}
				}

			case "field":
				var want struct {
					FieldName      string `json:"field_name"`
					IDPrefix       string `json:"id_prefix"`
					HTMLNormalized string `json:"html_normalized"`
				}
				if err := json.Unmarshal(fc.Output, &want); err != nil {
					t.Fatalf("unmarshal field output: %v", err)
				}
				var opts []recaptcha.V3FieldOption
				if spec.Name != nil {
					opts = append(opts, recaptcha.WithFieldName(*spec.Name))
				}
				got, err := recaptcha.Field(siteKey, spec.Action, opts...)
				switch fc.ID {
				case "v3_field_unescaped_action":
					if !errors.Is(err, recaptcha.ErrInvalidAction) {
						t.Fatalf("expected ErrInvalidAction, got html=%q err=%v", got, err)
					}
				case "v3_field_unescaped_name":
					if !errors.Is(err, recaptcha.ErrInvalidFieldName) {
						t.Fatalf("expected ErrInvalidFieldName, got html=%q err=%v", got, err)
					}
				default:
					if err != nil {
						t.Fatalf("Field error: %v", err)
					}
					m := fieldIDRe.FindStringSubmatch(string(got))
					if len(m) != 2 {
						t.Fatalf("could not find id in %q", string(got))
					}
					id := m[1]
					if !strings.HasPrefix(id, want.IDPrefix) {
						t.Fatalf("id %q does not start with %q", id, want.IDPrefix)
					}
					normalized := strings.ReplaceAll(string(got), id, want.IDPrefix+"<UNIQID>")
					// Note: template.JSEscapeString preserves safe sitekeys and actions verbatim.
					_ = template.HTML(normalized)
					if normalized != want.HTMLNormalized {
						t.Fatalf("Field normalized =\n%s\nwant =\n%s", normalized, want.HTMLNormalized)
					}
				}

			default:
				t.Fatalf("unhandled v3_html op %q", spec.Op)
			}
		})
	}
}

func TestConformanceV3Verify(t *testing.T) {
	t.Parallel()
	group := loadFixtureGroup(t, "v3_verify.json")

	for _, fc := range group.Cases {
		t.Run(fc.ID, func(t *testing.T) {
			t.Parallel()

			var spec struct {
				Op         string  `json:"op"`
				Origin     *string `json:"origin"`
				Secret     *string `json:"secret"`
				Token      string  `json:"token"`
				Action     *string `json:"action"`
				HTTPStatus int     `json:"http_status"`
				HTTPBody   string  `json:"http_body"`
				HTTPError  string  `json:"http_error"`
			}
			if err := json.Unmarshal(fc.Case, &spec); err != nil {
				t.Fatalf("unmarshal case: %v", err)
			}
			var rawMap map[string]json.RawMessage
			_ = json.Unmarshal(fc.Case, &rawMap)
			_, hasSecretField := rawMap["secret"]

			secretVal := "synthetic-v3-secret"
			if hasSecretField {
				if spec.Secret == nil {
					secretVal = ""
				} else {
					secretVal = *spec.Secret
				}
			}

			var hits atomic.Int32
			var recordedBody atomic.Value
			var redirectHits atomic.Int32

			redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				redirectHits.Add(1)
				_, _ = w.Write([]byte(`{"success":true,"score":0.9,"action":"register"}`))
			}))
			defer redirectTarget.Close()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				b, _ := io.ReadAll(r.Body)
				recordedBody.Store(string(b))
				if spec.Op == "verify_redirect" {
					http.Redirect(w, r, redirectTarget.URL+"/redirected", http.StatusFound)
					return
				}
				status := spec.HTTPStatus
				if status == 0 {
					status = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(spec.HTTPBody))
			}))
			defer srv.Close()

			// Validate custom origin option when fixture specifies one.
			if spec.Origin != nil {
				o, err := recaptcha.ParseOrigin(*spec.Origin)
				if err != nil {
					t.Fatalf("ParseOrigin(%q) failed: %v", *spec.Origin, err)
				}
				if len(fc.Requests) == 1 && o.VerifyURL() != fc.Requests[0].URI {
					t.Fatalf("VerifyURL = %q, want %q", o.VerifyURL(), fc.Requests[0].URI)
				}
			}

			origin := srv.URL
			if spec.HTTPError == "connect" {
				srv.Close()
			}

			client, err := recaptcha.NewClient(recaptcha.WithOrigin(origin))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			var v3 *recaptcha.V3Verifier
			if secretVal == "" {
				v3 = &recaptcha.V3Verifier{}
			} else {
				v3, err = client.V3(recaptcha.NewSecret(secretVal))
				if err != nil {
					t.Fatalf("client.V3: %v", err)
				}
			}

			opts := []recaptcha.V3VerifyOption{recaptcha.RemoteIP("127.0.0.1")}
			if spec.Action != nil {
				opts = append(opts, recaptcha.ExpectAction(*spec.Action))
			}

			res, err := v3.Verify(context.Background(), spec.Token, opts...)

			switch fc.ID {
			case "v3_verify_empty_secret":
				if !errors.Is(err, recaptcha.ErrMissingSecret) || hits.Load() != 0 {
					t.Fatalf("empty secret expected ErrMissingSecret & 0 hits, got err=%v hits=%d", err, hits.Load())
				}
			case "v3_verify_action_loose_comparison", "v3_verify_action_falsy_zero",
				"v3_verify_action_mismatch", "v3_verify_action_missing_in_response":
				if !errors.Is(err, recaptcha.ErrActionMismatch) {
					t.Fatalf("expected ErrActionMismatch, got res=%v err=%v", res, err)
				}
			case "v3_verify_score_out_of_range", "v3_verify_score_string",
				"v3_verify_failure_string_true", "v3_verify_malformed_json",
				"v3_verify_http_500", "v3_verify_connection_error":
				if !errors.Is(err, recaptcha.ErrUnavailable) {
					t.Fatalf("expected ErrUnavailable, got res=%v err=%v", res, err)
				}
			case "v3_verify_http_302":
				if !errors.Is(err, recaptcha.ErrUnavailable) || hits.Load() != 1 || redirectHits.Load() != 0 {
					t.Fatalf("redirect expected ErrUnavailable, 1 hit, 0 target hits; got err=%v hits=%d target=%d",
						err, hits.Load(), redirectHits.Load())
				}
			case "v3_verify_failure_missing_score":
				if !errors.Is(err, recaptcha.ErrMissingScore) {
					t.Fatalf("expected ErrMissingScore, got res=%v err=%v", res, err)
				}
			case "v3_verify_failure_invalid_token":
				if !errors.Is(err, recaptcha.ErrRejected) {
					t.Fatalf("expected ErrRejected, got res=%v err=%v", res, err)
				}
			default:
				var want struct {
					Result       float64 `json:"result"`
					ResultType   string  `json:"result_type"`
					HTTPRequests int32   `json:"http_requests"`
				}
				if err := json.Unmarshal(fc.Output, &want); err != nil {
					t.Fatalf("unmarshal v3 output: %v", err)
				}
				if err != nil {
					t.Fatalf("expected pass with score %v, got err=%v", want.Result, err)
				}
				if res.Score() != want.Result {
					t.Fatalf("score = %v, want %v", res.Score(), want.Result)
				}
				if hits.Load() != want.HTTPRequests {
					t.Fatalf("hits = %d, want %d", hits.Load(), want.HTTPRequests)
				}
				if len(fc.Requests) == 1 && recordedBody.Load().(string) != fc.Requests[0].RawBody {
					t.Fatalf("raw_body = %q, want %q", recordedBody.Load().(string), fc.Requests[0].RawBody)
				}
			}
		})
	}
}
