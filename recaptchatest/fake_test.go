package recaptchatest_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/bowerbird-si/laravel-go-recaptcha"
	"github.com/bowerbird-si/laravel-go-recaptcha/recaptchatest"
)

func TestFakeV2AndV3Behavior(t *testing.T) {
	t.Parallel()

	f := recaptchatest.New()
	if !f.IsRecaptchaTestFake() || !f.V2().IsRecaptchaTestFake() || !f.V3().IsRecaptchaTestFake() {
		t.Fatal("fake must report IsRecaptchaTestFake() == true")
	}

	// Default pass for v2 and v3.
	resp, err := f.V2().Verify(context.Background(), "tok-v2", recaptcha.RemoteIP("198.51.100.1"))
	if err != nil || !resp.Success() {
		t.Fatalf("default v2 pass failed: resp=%v err=%v", resp, err)
	}
	res, err := f.V3().Verify(context.Background(), "tok-v3", recaptcha.ExpectAction("register"), recaptcha.MinScore(0.5))
	if err != nil || res.Score() != 0.9 || res.Action() != "register" {
		t.Fatalf("default v3 pass failed: res=%v err=%v", res, err)
	}

	// Token validation still runs locally on fake.
	if _, err := f.V2().Verify(context.Background(), ""); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("empty v2 token expected ErrInvalidToken, got %v", err)
	}
	if _, err := f.V3().Verify(context.Background(), "bad token"); !errors.Is(err, recaptcha.ErrInvalidToken) {
		t.Fatalf("whitespace v3 token expected ErrInvalidToken, got %v", err)
	}

	// FailV2 & FailV3.
	f.FailV2(recaptcha.TimeoutOrDuplicate)
	if _, err := f.V2().Verify(context.Background(), "tok-exp"); !errors.Is(err, recaptcha.ErrRejected) {
		t.Fatalf("FailV2 expected ErrRejected, got %v", err)
	}
	f.PassV3(0.3, "login")
	if _, err := f.V3().Verify(context.Background(), "tok-low", recaptcha.ExpectAction("login"), recaptcha.MinScore(0.5)); !errors.Is(err, recaptcha.ErrScoreTooLow) {
		t.Fatalf("low score expected ErrScoreTooLow, got %v", err)
	}
	if _, err := f.V3().Verify(context.Background(), "tok-act", recaptcha.ExpectAction("register"), recaptcha.MinScore(0.1)); !errors.Is(err, recaptcha.ErrActionMismatch) {
		t.Fatalf("wrong action expected ErrActionMismatch, got %v", err)
	}

	if f.V2CallCount() != 3 || f.V3CallCount() != 4 {
		t.Fatalf("call counts = (%d, %d), want (3, 4)", f.V2CallCount(), f.V3CallCount())
	}
	f.Reset()
	if f.V2CallCount() != 0 || f.V3CallCount() != 0 {
		t.Fatal("Reset did not clear recorded calls")
	}
}

func TestFakeConcurrency(t *testing.T) {
	t.Parallel()

	f := recaptchatest.New()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = f.V2().Verify(context.Background(), "tok-v2")
			_, _ = f.V3().Verify(context.Background(), "tok-v3", recaptcha.ExpectAction("act"), recaptcha.MinScore(0.5))
		}()
	}
	wg.Wait()
	if f.V2CallCount() != 16 || f.V3CallCount() != 16 {
		t.Fatalf("concurrent counts = (%d, %d), want (16, 16)", f.V2CallCount(), f.V3CallCount())
	}
}
