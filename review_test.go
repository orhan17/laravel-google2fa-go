package google2fa_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/rate"
	"go.laravel.com/web"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

func TestWrongCodesAreThrottledPerUser(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))
	wrong := otp(codeAt(t, client, 5))

	// Every route behind the middleware takes codes, so they all count.
	for range 3 {
		client.Post("/orders", wrong).AssertUnprocessable()
	}
	for range 2 {
		client.Post("/2fa", wrong).AssertUnprocessable()
	}
	events.AssertDispatchedTimes[google2fa.LoginFailed](5)

	// Even the right code waits now, so guessing can't go on.
	client.Post("/orders", otp(codeAt(t, client, 0))).
		AssertTooManyRequests().
		AssertHeaderPresent("Retry-After").
		AssertSee("Too many wrong codes. Try again in 12 seconds.").
		AssertDontSee("order placed")
	events.AssertDispatchedTimes[google2fa.LoginFailed](5)

	// A bucket of 5 a minute gives an attempt back every 12 seconds.
	client.Travel(12 * time.Second)
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK().AssertSee("order placed")

	// A right code clears the count.
	client.Post("/2fa/forget", nil).AssertOK()
	for range 5 {
		client.Post("/orders", wrong).AssertUnprocessable()
	}
	client.Post("/orders", wrong).AssertTooManyRequests()
}

func TestTheThrottleIsPerUser(t *testing.T) {
	client := newApp(t)
	createUser(t, client, "Taylor", secret)
	createUser(t, client, "Abigail", secret)
	taylor := client.WithHeader("X-User", "1").WithHeader("Accept", "application/json")
	abigail := client.WithHeader("X-User", "2").WithHeader("Accept", "application/json")

	for range 5 {
		taylor.PostJSON("/api/orders", map[string]any{"one_time_password": codeAt(t, client, 5)}).AssertUnprocessable()
	}
	taylor.PostJSON("/api/orders", map[string]any{"one_time_password": codeAt(t, client, 0)}).
		AssertTooManyRequests().
		AssertJSON(map[string]any{"message": "Too many wrong codes. Try again in 12 seconds."})

	abigail.PostJSON("/api/orders", map[string]any{"one_time_password": codeAt(t, client, 0)}).AssertOK()
}

func TestTheThrottleIsASetting(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.Throttle = rate.PerMinute(2) })
	signIn(client, createUser(t, client, "Taylor", secret))
	for range 2 {
		client.Post("/orders", otp(codeAt(t, client, 5))).AssertUnprocessable()
	}
	client.Post("/orders", otp(codeAt(t, client, 5))).AssertTooManyRequests()

	off := newApp(t, func(cfg *google2fa.Config) { cfg.Throttle = rate.Limit{} })
	signIn(off, createUser(t, off, "Taylor", secret))
	for range 20 {
		off.Post("/orders", otp(codeAt(t, off, 5))).AssertUnprocessable()
	}
	off.Post("/orders", otp(codeAt(t, off, 0))).AssertOK()
}

func TestTheEnvironmentSetsTheThrottle(t *testing.T) {
	g := google2fa.New()
	newAppWith(t, g, google2fa.Middleware[User]{}, laraveltest.Env(map[string]string{"OTP_MAX_ATTEMPTS": "3"}))
	if got, want := g.Config().Throttle, rate.PerMinute(3); got != want {
		t.Errorf("Throttle = %v, want %v", got, want)
	}

	off := google2fa.New()
	newAppWith(t, off, google2fa.Middleware[User]{}, laraveltest.Env(map[string]string{"OTP_MAX_ATTEMPTS": "0"}))
	if got := off.Config().Throttle; got != (rate.Limit{}) {
		t.Errorf("Throttle = %v, want none", got)
	}

	if got, want := google2fa.New().Config().Throttle, rate.PerMinute(5); got != want {
		t.Errorf("default Throttle = %v, want %v", got, want)
	}
}

func TestSkipLetsARequestThroughWithoutACode(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) {
		cfg.Skip = func(r *web.Request) bool { return r.Header.Get("X-Impersonating") == "yes" }
	})
	signIn(client, createUser(t, client, "Taylor", secret))

	client.WithHeader("X-Impersonating", "yes").Get("/dashboard").AssertOK().AssertSee("dashboard of Taylor")
	client.Get("/dashboard").AssertSee("Type the code").AssertDontSee("dashboard of")
}

func TestAJSONCodeMayBeANumber(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", secret))
	// Find a time whose code starts with a zero, which a number drops.
	for range 1000 {
		if strings.HasPrefix(codeAt(t, client, 0), "0") {
			break
		}
		client.Travel(30 * time.Second)
	}
	code := codeAt(t, client, 0)
	if !strings.HasPrefix(code, "0") {
		t.Fatal("found no code that starts with a zero")
	}
	number, err := strconv.Atoi(code)
	if err != nil {
		t.Fatal(err)
	}

	client.PostJSON("/orders", map[string]any{"one_time_password": float64(number) + 0.5}).AssertUnprocessable()
	client.PostJSON("/orders", map[string]any{"one_time_password": number}).AssertOK().AssertSee("order placed")
}

func TestAJSONCodeOfAnotherTypeIsWrongRatherThanEmpty(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))
	json := client.WithHeader("Accept", "application/json")

	for _, code := range []any{true, map[string]any{"code": 1}, 12.5, -1} {
		json.PostJSON("/orders", map[string]any{"one_time_password": code}).
			AssertUnprocessable().
			AssertJSON(map[string]any{"message": "The 'One Time Password' typed was wrong."})
	}
	events.AssertNotDispatched[google2fa.EmptyOneTimePasswordReceived]()
}

func TestABrokenSecretIsReportedAndExplained(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", "ABC"))

	client.Get("/dashboard").
		AssertForbidden().
		AssertSee("Two-factor authentication isn&#39;t set up right for your account. Contact support.").
		AssertDontSee("dashboard of")
	client.AssertReported(google2fa.ErrSecretTooShort)
	client.WithHeader("Accept", "application/json").Get("/dashboard").
		AssertForbidden().
		AssertJSON(map[string]any{"message": "Two-factor authentication isn't set up right for your account. Contact support."})
}

func TestAMissingRouteIsReported(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.Route = "missing" })
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Get("/dashboard").AssertOK().AssertSee("Type the code")
	client.AssertReported(google2fa.ErrNoRoute)

	withRoute := newApp(t)
	signIn(withRoute, createUser(t, withRoute, "Taylor", secret))
	withRoute.Get("/dashboard").AssertOK().AssertSee("Type the code")
	withRoute.AssertNothingReported()
}

func TestARespondHookNeedsNoRoute(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) {
		cfg.Route = "missing"
		cfg.Respond = func(r *web.Request, prompt google2fa.Prompt) *web.Response { return web.Redirect("/2fa-page") }
	})
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Get("/dashboard").AssertRedirect("/2fa-page")
	client.AssertNothingReported()
}
