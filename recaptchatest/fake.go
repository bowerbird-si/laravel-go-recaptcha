package recaptchatest

import (
	"context"
	"slices"
	"sync"

	"github.com/bowerbird-si/laravel-go-recaptcha"
)

// V2Call records one reCAPTCHA v2 verification attempt observed by a [*Fake].
type V2Call struct {
	Token    string
	RemoteIP string
	Passed   bool
	Codes    []recaptcha.ErrorCode
}

// V3Call records one reCAPTCHA v3 verification attempt observed by a [*Fake].
type V3Call struct {
	Token          string
	RemoteIP       string
	ExpectedAction string
	HasAction      bool
	MinScore       float64
	HasMinScore    bool
	Score          float64
	Passed         bool
	Codes          []recaptcha.ErrorCode
}

type outcomeMode uint8

const (
	modePass outcomeMode = iota
	modeFail
	modeRespond
)

// Fake is an in-memory reCAPTCHA v2 and v3 verifier safe for concurrent use
// across goroutines and t.Parallel() tests.
//
// Its zero value is ready to use: v2 passes well-formed tokens and v3 passes
// well-formed tokens with score 0.9 (echoing the expected action when none is
// explicitly scripted). Configure v2 and v3 outcomes independently with
// PassV2/FailV2/RespondV2 and PassV3/FailV3/RespondV3.
//
// PHP equivalent: NoCaptcha::shouldReceive(...) and RecaptchaV3::shouldReceive(...).
type Fake struct {
	mu sync.Mutex

	v2Mode  outcomeMode
	v2Codes []recaptcha.ErrorCode
	v2Resp  recaptcha.Response
	v2Err   error
	v2Calls []V2Call

	v3Mode      outcomeMode
	v3Score     float64
	v3HasScore  bool
	v3Action    string
	v3HasAction bool
	v3Hostname  string
	v3Codes     []recaptcha.ErrorCode
	v3Resp      recaptcha.Response
	v3Err       error
	v3Calls     []V3Call
	v2Hostname  string
}

// New returns a Fake configured to pass well-formed v2 tokens and well-formed
// v3 tokens (default score 0.9).
func New() *Fake {
	return &Fake{
		v2Mode:     modePass,
		v3Mode:     modePass,
		v3Score:    0.9,
		v3HasScore: true,
	}
}

// V2 returns a v2 verifier view backed by f.
func (f *Fake) V2() *V2Fake {
	return &V2Fake{fake: f}
}

// V3 returns a v3 verifier view backed by f.
func (f *Fake) V3() *V3Fake {
	return &V3Fake{fake: f}
}

// IsRecaptchaTestFake marks Fake as a test-only verifier so the Laravel adapter
// refuses to boot it in production environments.
func (*Fake) IsRecaptchaTestFake() bool {
	return true
}

// PassV2 configures v2 verification to pass subsequent well-formed tokens.
func (f *Fake) PassV2() *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v2Mode = modePass
	f.v2Codes = nil
	f.v2Resp = recaptcha.Response{}
	f.v2Err = nil
	return f
}

// WithV2Hostname sets the hostname returned on passing v2 fake responses.
func (f *Fake) WithV2Hostname(hostname string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v2Hostname = hostname
	return f
}

// FailV2 configures v2 verification to reject subsequent tokens with codes
// (defaulting to [recaptcha.InvalidInputResponse]).
func (f *Fake) FailV2(codes ...recaptcha.ErrorCode) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(codes) == 0 {
		codes = []recaptcha.ErrorCode{recaptcha.InvalidInputResponse}
	}
	f.v2Mode = modeFail
	f.v2Codes = slices.Clone(codes)
	f.v2Resp = recaptcha.Response{}
	f.v2Err = nil
	return f
}

// RespondV2 configures v2 verification to return the scripted response and error
// for subsequent well-formed tokens.
func (f *Fake) RespondV2(resp recaptcha.Response, err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v2Mode = modeRespond
	f.v2Resp = resp
	f.v2Err = err
	f.v2Codes = nil
	return f
}

// PassV3 configures v3 verification to pass subsequent well-formed tokens with
// score. If action is non-empty, the fake response carries that exact action;
// if action is empty, the fake echoes any expected action from the call.
func (f *Fake) PassV3(score float64, action string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v3Mode = modePass
	f.v3Score = score
	f.v3HasScore = true
	f.v3Action = action
	f.v3HasAction = action != ""
	f.v3Codes = nil
	f.v3Resp = recaptcha.Response{}
	f.v3Err = nil
	return f
}

// WithV3Hostname sets the hostname returned on passing v3 fake responses.
func (f *Fake) WithV3Hostname(hostname string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v3Hostname = hostname
	return f
}

// FailV3 configures v3 verification to reject subsequent tokens with codes
// (defaulting to [recaptcha.InvalidInputResponse]).
func (f *Fake) FailV3(codes ...recaptcha.ErrorCode) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(codes) == 0 {
		codes = []recaptcha.ErrorCode{recaptcha.InvalidInputResponse}
	}
	f.v3Mode = modeFail
	f.v3Codes = slices.Clone(codes)
	f.v3Resp = recaptcha.Response{}
	f.v3Err = nil
	return f
}

// RespondV3 configures v3 verification to evaluate expectations against resp
// (or fail immediately with err when err != nil).
func (f *Fake) RespondV3(resp recaptcha.Response, err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v3Mode = modeRespond
	f.v3Resp = resp
	f.v3Err = err
	f.v3Codes = nil
	return f
}

// VerifyV2 checks token and opts using the same local validation and
// expectation checks as [*recaptcha.V2Verifier], records the call, and returns
// the configured fake outcome.
func (f *Fake) VerifyV2(ctx context.Context, token string, opts ...recaptcha.V2VerifyOption) (recaptcha.Response, error) {
	if ctx == nil {
		err := recaptcha.NewVerifyError(recaptcha.ErrInvalidOption, recaptcha.InternalError)
		return recaptcha.FailureResponse(recaptcha.InternalError), err
	}
	if err := ctx.Err(); err != nil {
		return recaptcha.FailureResponse(recaptcha.InternalError), err
	}

	params, prepErr := recaptcha.PrepareV2(token, opts...)
	if prepErr != nil {
		codes := recaptcha.Codes(prepErr)
		f.recordV2(V2Call{Token: token, Passed: false, Codes: codes})
		return recaptcha.FailureResponse(codes...), prepErr
	}

	f.mu.Lock()
	mode := f.v2Mode
	codes := slices.Clone(f.v2Codes)
	scriptedResp := f.v2Resp
	scriptedErr := f.v2Err
	hostname := f.v2Hostname
	f.mu.Unlock()

	var (
		resp recaptcha.Response
		err  error
	)
	switch mode {
	case modeFail:
		if len(codes) == 0 {
			codes = []recaptcha.ErrorCode{recaptcha.InvalidInputResponse}
		}
		resp = recaptcha.FailureResponse(codes...)
		err = recaptcha.NewVerifyError(recaptcha.ErrRejected, codes...)
	case modeRespond:
		resp = scriptedResp
		err = scriptedErr
		if err == nil {
			err = recaptcha.CheckV2Expectations(resp, recaptcha.V2Expectations{
				Hostnames: params.Hostnames,
			})
			if err != nil {
				resp = recaptcha.FailureResponse(recaptcha.Codes(err)...)
			}
		} else if resp.Success() {
			resp = recaptcha.FailureResponse(recaptcha.Codes(err)...)
		}
	default:
		resp = recaptcha.SuccessResponse()
		if hostname != "" {
			resp = resp.WithHostname(hostname)
		} else if len(params.Hostnames) > 0 {
			resp = resp.WithHostname(params.Hostnames[0])
		}
		err = recaptcha.CheckV2Expectations(resp, recaptcha.V2Expectations{
			Hostnames: params.Hostnames,
		})
		if err != nil {
			resp = recaptcha.FailureResponse(recaptcha.Codes(err)...)
		}
	}

	f.recordV2(V2Call{
		Token:    token,
		RemoteIP: params.RemoteIP,
		Passed:   err == nil,
		Codes:    recaptcha.Codes(err),
	})
	return resp, err
}

// VerifyV3 checks token and opts using the same local validation and
// expectation checks as [*recaptcha.V3Verifier], records the call, and returns
// the configured fake outcome.
func (f *Fake) VerifyV3(ctx context.Context, token string, opts ...recaptcha.V3VerifyOption) (recaptcha.V3Result, error) {
	if ctx == nil {
		return recaptcha.V3Result{}, recaptcha.NewVerifyError(recaptcha.ErrInvalidOption, recaptcha.InternalError)
	}
	if err := ctx.Err(); err != nil {
		return recaptcha.V3Result{}, err
	}

	params, prepErr := recaptcha.PrepareV3(token, opts...)
	if prepErr != nil {
		codes := recaptcha.Codes(prepErr)
		f.recordV3(V3Call{Token: token, Passed: false, Codes: codes})
		return recaptcha.V3Result{}, prepErr
	}

	f.mu.Lock()
	mode := f.v3Mode
	score := f.v3Score
	if !f.v3HasScore {
		score = 0.9
	}
	action := f.v3Action
	hasAction := f.v3HasAction
	hostname := f.v3Hostname
	codes := slices.Clone(f.v3Codes)
	scriptedResp := f.v3Resp
	scriptedErr := f.v3Err
	f.mu.Unlock()

	expect := recaptcha.V3Expectations{
		Action:      params.Action,
		HasAction:   params.HasAction,
		MinScore:    params.MinScore,
		HasMinScore: params.HasMinScore,
		Hostnames:   params.Hostnames,
	}

	var (
		res recaptcha.V3Result
		err error
	)
	switch mode {
	case modeFail:
		if len(codes) == 0 {
			codes = []recaptcha.ErrorCode{recaptcha.InvalidInputResponse}
		}
		err = recaptcha.NewVerifyError(recaptcha.ErrRejected, codes...)
	case modeRespond:
		if scriptedErr != nil {
			err = scriptedErr
		} else {
			res, err = recaptcha.CheckV3Expectations(scriptedResp, expect)
		}
	default:
		resp := recaptcha.SuccessResponse().WithScore(score)
		if hasAction {
			resp = resp.WithAction(action)
		} else if params.HasAction {
			resp = resp.WithAction(params.Action)
		}
		if hostname != "" {
			resp = resp.WithHostname(hostname)
		} else if len(params.Hostnames) > 0 {
			resp = resp.WithHostname(params.Hostnames[0])
		}
		res, err = recaptcha.CheckV3Expectations(resp, expect)
	}

	callScore := 0.0
	if err == nil {
		callScore = res.Score()
	}
	f.recordV3(V3Call{
		Token:          token,
		RemoteIP:       params.RemoteIP,
		ExpectedAction: params.Action,
		HasAction:      params.HasAction,
		MinScore:       params.MinScore,
		HasMinScore:    params.HasMinScore,
		Score:          callScore,
		Passed:         err == nil,
		Codes:          recaptcha.Codes(err),
	})
	return res, err
}

func (f *Fake) recordV2(call V2Call) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v2Calls = append(f.v2Calls, call)
}

func (f *Fake) recordV3(call V3Call) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v3Calls = append(f.v3Calls, call)
}

// V2Calls returns a defensive copy of every recorded v2 call in order.
func (f *Fake) V2Calls() []V2Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]V2Call, len(f.v2Calls))
	for i, c := range f.v2Calls {
		c.Codes = slices.Clone(c.Codes)
		out[i] = c
	}
	return out
}

// V3Calls returns a defensive copy of every recorded v3 call in order.
func (f *Fake) V3Calls() []V3Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]V3Call, len(f.v3Calls))
	for i, c := range f.v3Calls {
		c.Codes = slices.Clone(c.Codes)
		out[i] = c
	}
	return out
}

// V2CallCount returns how many v2 verification attempts f recorded.
func (f *Fake) V2CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.v2Calls)
}

// V3CallCount returns how many v3 verification attempts f recorded.
func (f *Fake) V3CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.v3Calls)
}

// Reset clears recorded v2 and v3 calls without changing the configured outcomes.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.v2Calls = nil
	f.v3Calls = nil
}

// V2Fake adapts [*Fake] to the v2 verifier interface (Verify).
type V2Fake struct {
	fake *Fake
}

// Verify delegates to [Fake.VerifyV2].
func (v *V2Fake) Verify(ctx context.Context, token string, opts ...recaptcha.V2VerifyOption) (recaptcha.Response, error) {
	if v == nil || v.fake == nil {
		return recaptcha.FailureResponse(recaptcha.InternalError), recaptcha.NewVerifyError(recaptcha.ErrUnavailable, recaptcha.InternalError)
	}
	return v.fake.VerifyV2(ctx, token, opts...)
}

// IsRecaptchaTestFake marks V2Fake as a test-only verifier.
func (*V2Fake) IsRecaptchaTestFake() bool {
	return true
}

// V3Fake adapts [*Fake] to the v3 verifier interface (Verify).
type V3Fake struct {
	fake *Fake
}

// Verify delegates to [Fake.VerifyV3].
func (v *V3Fake) Verify(ctx context.Context, token string, opts ...recaptcha.V3VerifyOption) (recaptcha.V3Result, error) {
	if v == nil || v.fake == nil {
		return recaptcha.V3Result{}, recaptcha.NewVerifyError(recaptcha.ErrUnavailable, recaptcha.InternalError)
	}
	return v.fake.VerifyV3(ctx, token, opts...)
}

// IsRecaptchaTestFake marks V3Fake as a test-only verifier.
func (*V3Fake) IsRecaptchaTestFake() bool {
	return true
}
