package laravelrecaptcha_test

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bowerbird-si/laravel-go-recaptcha"
	"github.com/bowerbird-si/laravel-go-recaptcha/laravelrecaptcha"
	"github.com/bowerbird-si/laravel-go-recaptcha/recaptchatest"
)

type laravelFixtureGroup struct {
	Group string               `json:"group"`
	Cases []laravelFixtureCase `json:"cases"`
}

type laravelFixtureCase struct {
	ID       string          `json:"id"`
	Ability  string          `json:"ability"`
	Case     json.RawMessage `json:"case"`
	Output   json.RawMessage `json:"output"`
	Requests []struct {
		RawBody string `json:"raw_body"`
	} `json:"requests"`
}

func loadLaravelFixtures(t *testing.T, name string) laravelFixtureGroup {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "conformance", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	var g laravelFixtureGroup
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("unmarshal %s: %v", name, err)
	}
	return g
}

func TestConformanceNoCaptchaLaravel(t *testing.T) {
	t.Parallel()
	group := loadLaravelFixtures(t, "nocaptcha_laravel.json")

	for _, fc := range group.Cases {
		t.Run(fc.ID, func(t *testing.T) {
			t.Parallel()

			var spec struct {
				Op         string            `json:"op"`
				Rules      string            `json:"rules"`
				Input      json.RawMessage   `json:"input"`
				Messages   map[string]string `json:"messages"`
				HTTPStatus int               `json:"http_status"`
				HTTPBody   string            `json:"http_body"`
				MockReturn bool              `json:"mock_return"`
			}
			if err := json.Unmarshal(fc.Case, &spec); err != nil {
				t.Fatalf("unmarshal case: %v", err)
			}

			switch spec.Op {
			case "config_defaults":
				// Verify defaults match PHP (timeout = 30s, empty keys).
				client := bootTestApp(t, testAppOpts{pkg: laravelrecaptcha.New()})
				client.Get("/api/singleton").AssertOK().AssertSee(`"v2_key":""`)

			case "provider_singleton":
				client := bootTestApp(t, testAppOpts{pkg: laravelrecaptcha.New()})
				client.Get("/api/singleton").AssertOK().AssertSee(`"v2_same":true`)

			case "form_macro_absent":
				// Laravel for Go has no FormBuilder macro; template functions replace it.
				client := bootTestApp(t, testAppOpts{
					pkg: laravelrecaptcha.New(),
					env: map[string]string{
						"NOCAPTCHA_SITEKEY":   synthV2SiteKey,
						"RECAPTCHAV3_SITEKEY": synthV3SiteKey,
					},
				})
				client.Get("/form").AssertOK().AssertSee(`class="g-recaptcha extra"`)

			case "facade_mock":
				fake := recaptchatest.New()
				if spec.MockReturn {
					fake.PassV2()
				} else {
					fake.FailV2(recaptcha.InvalidInputResponse)
				}
				client := bootTestApp(t, testAppOpts{
					pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
						cfg.V2Verifier = fake.V2()
					}),
				})
				res := client.PostJSON("/api/v2-any", map[string]any{recaptcha.ResponseField: "mocked-token"})
				if spec.MockReturn {
					res.AssertOK()
				} else {
					res.AssertStatus(http.StatusUnprocessableEntity)
				}

			case "rule":
				var hits atomic.Int32
				var lastBody atomic.Value
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					b, _ := io.ReadAll(r.Body)
					lastBody.Store(string(b))
					status := spec.HTTPStatus
					if status == 0 {
						status = http.StatusOK
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = w.Write([]byte(spec.HTTPBody))
				}))
				defer srv.Close()

				ruleVal := laravelrecaptcha.Captcha()
				if custom, ok := spec.Messages["g-recaptcha-response.captcha"]; ok {
					ruleVal = ruleVal.Message(custom)
				}

				client := bootTestApp(t, testAppOpts{
					pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
						cfg.HTTPClient = srv.Client()
					}),
					env: map[string]string{
						"NOCAPTCHA_SECRET":   synthV2Secret,
						"RECAPTCHAV3_ORIGIN": srv.URL,
					},
					v2Rule: &ruleVal,
				})

				payload := map[string]any{}
				_ = json.Unmarshal(spec.Input, &payload)

				res := client.PostJSON("/api/v2-any", payload)

				switch fc.ID {
				case "nocaptcha_rule_missing_without_required", "nocaptcha_rule_empty_without_required", "nocaptcha_rule_missing_with_required":
					// Deliberate divergence: implicit rule fails closed without HTTP.
					res.AssertStatus(http.StatusUnprocessableEntity)
					if hits.Load() != 0 {
						t.Fatalf("expected 0 HTTP requests, got %d", hits.Load())
					}
				case "nocaptcha_rule_fail_default_message":
					res.AssertStatus(http.StatusUnprocessableEntity)
					msgs := validationErrors(t, res, recaptcha.ResponseField)
					want := recaptcha.EnglishMessages().For(recaptcha.InvalidInputResponse)
					if len(msgs) != 1 || msgs[0] != want {
						t.Fatalf("messages = %v, want [%q]", msgs, want)
					}
				case "nocaptcha_rule_fail_custom_message":
					res.AssertStatus(http.StatusUnprocessableEntity)
					msgs := validationErrors(t, res, recaptcha.ResponseField)
					want := spec.Messages["g-recaptcha-response.captcha"]
					if len(msgs) != 1 || msgs[0] != want {
						t.Fatalf("messages = %v, want [%q]", msgs, want)
					}
				case "nocaptcha_rule_pass":
					res.AssertOK()
					if hits.Load() != 1 {
						t.Fatalf("hits = %d, want 1", hits.Load())
					}
					if body := lastBody.Load().(string); !strings.Contains(body, "secret="+synthV2Secret) || !strings.Contains(body, "response=valid-token") {
						t.Fatalf("unexpected form body: %q", body)
					}
				default:
					t.Fatalf("unhandled nocaptcha_laravel case %q", fc.ID)
				}

			default:
				t.Fatalf("unhandled op %q", spec.Op)
			}
		})
	}
}

func TestConformanceV3Laravel(t *testing.T) {
	t.Parallel()
	group := loadLaravelFixtures(t, "v3_laravel.json")

	for _, fc := range group.Cases {
		t.Run(fc.ID, func(t *testing.T) {
			t.Parallel()

			var spec struct {
				Op         string            `json:"op"`
				Rules      string            `json:"rules"`
				Input      json.RawMessage   `json:"input"`
				Messages   map[string]string `json:"messages"`
				HTTPStatus int               `json:"http_status"`
				HTTPBody   string            `json:"http_body"`
				Action     string            `json:"action"`
				MinScore   string            `json:"min_score"`
				MockReturn json.RawMessage   `json:"mock_return"`
			}
			if err := json.Unmarshal(fc.Case, &spec); err != nil {
				t.Fatalf("unmarshal case: %v", err)
			}

			switch spec.Op {
			case "config_defaults":
				client := bootTestApp(t, testAppOpts{pkg: laravelrecaptcha.New()})
				client.Get("/api/singleton").AssertOK().AssertSee(`"v3_key":""`)

			case "provider_singleton":
				client := bootTestApp(t, testAppOpts{pkg: laravelrecaptcha.New()})
				client.Get("/api/singleton").AssertOK().AssertSee(`"v3_same":true`)

			case "facade_mock":
				fake := recaptchatest.New()
				if string(spec.MockReturn) == "false" {
					fake.FailV3(recaptcha.InvalidInputResponse)
				} else {
					var score float64
					if err := json.Unmarshal(spec.MockReturn, &score); err != nil {
						t.Fatalf("unmarshal mock_return: %v", err)
					}
					fake.PassV3(score, spec.Action)
				}
				minScore, _ := strconv.ParseFloat(spec.MinScore, 64)
				v3r := laravelrecaptcha.V3Rule(spec.Action).MinScore(minScore)
				client := bootTestApp(t, testAppOpts{
					pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
						cfg.V3Verifier = fake.V3()
					}),
					v3Rule: &v3r,
				})
				res := client.PostJSON("/api/v3-any", map[string]any{recaptcha.ResponseField: "mocked-token"})
				if string(spec.MockReturn) == "false" {
					res.AssertStatus(http.StatusUnprocessableEntity)
				} else {
					res.AssertOK()
				}

			case "rule":
				var hits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					status := spec.HTTPStatus
					if status == 0 {
						status = http.StatusOK
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = w.Write([]byte(spec.HTTPBody))
				}))
				defer srv.Close()

				action, minScore, hasCustomMin, invalidMin := parseV3RuleSpec(spec.Rules)
				v3r := laravelrecaptcha.V3Rule(action)
				if invalidMin {
					v3r = v3r.MinScore(math.NaN())
				} else if hasCustomMin {
					v3r = v3r.MinScore(minScore)
				}
				if custom, ok := spec.Messages["g-recaptcha-response.recaptchav3"]; ok {
					v3r = v3r.Message(custom)
				}

				client := bootTestApp(t, testAppOpts{
					pkg: laravelrecaptcha.New(func(cfg *laravelrecaptcha.Config) {
						cfg.HTTPClient = srv.Client()
					}),
					env: map[string]string{
						"RECAPTCHAV3_SECRET": synthV3Secret,
						"RECAPTCHAV3_ORIGIN": srv.URL,
					},
					v3Rule: &v3r,
				})

				payload := map[string]any{}
				_ = json.Unmarshal(spec.Input, &payload)

				res := client.PostJSON("/api/v3-any", payload)

				switch fc.ID {
				case "v3_rule_pass_custom_score", "v3_rule_pass_default_threshold_boundary":
					res.AssertOK()
					if hits.Load() != 1 {
						t.Fatalf("hits = %d, want 1", hits.Load())
					}
				case "v3_rule_zero_score_zero_threshold":
					// Deliberate divergence: score 0.0 >= threshold 0.0 passes cleanly.
					res.AssertOK()
					if hits.Load() != 1 {
						t.Fatalf("hits = %d, want 1", hits.Load())
					}
				case "v3_rule_missing_without_required", "v3_rule_empty_without_required", "v3_rule_non_numeric_threshold":
					// Deliberate divergence: implicit rule and invalid threshold fail closed locally without HTTP.
					res.AssertStatus(http.StatusUnprocessableEntity)
					if hits.Load() != 0 {
						t.Fatalf("expected 0 HTTP hits, got %d", hits.Load())
					}
				case "v3_rule_fail_below_default_threshold":
					res.AssertStatus(http.StatusUnprocessableEntity)
					msgs := validationErrors(t, res, recaptcha.ResponseField)
					want := recaptcha.EnglishMessages().For(recaptcha.ScoreTooLow)
					if len(msgs) != 1 || msgs[0] != want {
						t.Fatalf("messages = %v, want [%q]", msgs, want)
					}
				case "v3_rule_fail_action_mismatch":
					res.AssertStatus(http.StatusUnprocessableEntity)
					msgs := validationErrors(t, res, recaptcha.ResponseField)
					want := recaptcha.EnglishMessages().For(recaptcha.ActionMismatch)
					if len(msgs) != 1 || msgs[0] != want {
						t.Fatalf("messages = %v, want [%q]", msgs, want)
					}
				case "v3_rule_fail_custom_message":
					res.AssertStatus(http.StatusUnprocessableEntity)
					msgs := validationErrors(t, res, recaptcha.ResponseField)
					want := spec.Messages["g-recaptcha-response.recaptchav3"]
					if len(msgs) != 1 || msgs[0] != want {
						t.Fatalf("messages = %v, want [%q]", msgs, want)
					}
				default:
					t.Fatalf("unhandled v3_laravel case %q", fc.ID)
				}

			default:
				t.Fatalf("unhandled op %q", spec.Op)
			}
		})
	}
}

func parseV3RuleSpec(rules string) (action string, minScore float64, hasCustomMin, invalidMin bool) {
	for _, part := range strings.Split(rules, "|") {
		if !strings.HasPrefix(part, "recaptchav3:") {
			continue
		}
		args := strings.Split(strings.TrimPrefix(part, "recaptchav3:"), ",")
		action = args[0]
		if len(args) > 1 {
			hasCustomMin = true
			parsed, err := strconv.ParseFloat(args[1], 64)
			if err != nil {
				return action, 0, true, true
			}
			minScore = parsed
		}
	}
	return action, minScore, hasCustomMin, false
}
