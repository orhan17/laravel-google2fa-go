package google2fa_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/web"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

func TestUsersWithoutASecretPass(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", ""))

	client.Get("/dashboard").AssertOK().AssertSee("dashboard of Taylor")
}

func TestGuestsPass(t *testing.T) {
	client := newApp(t)

	client.Get("/welcome").AssertOK().AssertSee("welcome")
}

func TestTheMiddlewareAsksForACodeWithTheView(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	user := createUser(t, client, "Taylor", secret)
	signIn(client, user)

	client.Get("/dashboard").
		AssertOK().
		AssertSee("Type the code that your authenticator app shows.").
		AssertSee(`name="one_time_password"`).
		AssertSee(`action="http://example.com/2fa"`).
		AssertDontSee("dashboard of")
	events.AssertDispatched(func(e google2fa.OneTimePasswordRequested) bool { return e.UserID == "1" })
	events.AssertNotDispatched[google2fa.EmptyOneTimePasswordReceived]()
}

func TestARightCodePassesAndTheSessionRemembersIt(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))
	client.Get("/dashboard").AssertSee("Type the code")

	client.Post("/2fa", otp(codeAt(t, client, 0))).
		AssertRedirect("/dashboard").
		AssertSessionHas("google2fa.auth_passed", true).
		AssertSee("dashboard of Taylor")
	events.AssertDispatchedTimes[google2fa.LoginSucceeded](1)

	client.Get("/dashboard").AssertOK().AssertSee("dashboard of Taylor")
	client.Get("/passed").AssertSee("passed=true")
}

func TestAWrongCodeIsRefused(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Post("/2fa", otp(codeAt(t, client, 5))).
		AssertUnprocessable().
		AssertSee("The &#39;One Time Password&#39; typed was wrong.").
		AssertSessionMissing("google2fa.auth_passed")
	events.AssertDispatchedTimes[google2fa.LoginFailed](1)
	events.AssertNotDispatched[google2fa.LoginSucceeded]()

	client.Get("/dashboard").AssertSee("Type the code").AssertDontSee("dashboard of")
}

func TestAFormWithoutACodeIsABadRequest(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Post("/orders", otp("")).
		AssertBadRequest().
		AssertSee("One Time Password cannot be empty.").
		AssertDontSee("order placed")
	events.AssertDispatchedTimes[google2fa.EmptyOneTimePasswordReceived](1)
	events.AssertNotDispatched[google2fa.LoginFailed]()
}

func TestTheWindowsEdges(t *testing.T) {
	client := newApp(t)
	user := createUser(t, client, "Taylor", secret)

	for periods, status := range map[int64]int{-2: http.StatusUnprocessableEntity, -1: http.StatusOK, 1: http.StatusOK, 2: http.StatusUnprocessableEntity} {
		browser := client.NewBrowser()
		signIn(browser, user)
		browser.Post("/orders", otp(codeAt(t, client, periods))).AssertStatus(status)
	}
}

func TestAWindowOfZeroTakesOnlyTheCurrentCode(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.TOTP.Window = 0 })
	user := createUser(t, client, "Taylor", secret)
	signIn(client, user)

	client.Post("/orders", otp(codeAt(t, client, -1))).AssertUnprocessable()
	client.Post("/orders", otp(codeAt(t, client, 1))).AssertUnprocessable()
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK()
}

func TestACodeExpiresAsTimeMovesOn(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", secret))
	code := codeAt(t, client, 0)

	// The current code, then the next period's previous one, pass.
	client.Travel(30 * time.Second)
	browser := client.NewBrowser()
	signIn(browser, createUser(t, client, "Abigail", secret))
	browser.Post("/orders", otp(code)).AssertOK()

	client.Travel(30 * time.Second)
	client.Post("/orders", otp(code)).AssertUnprocessable()
}

func TestJSONClientsGetErrors(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", secret))
	json := client.WithHeader("Accept", "application/json")

	json.Get("/dashboard").AssertForbidden().AssertJSON(map[string]any{"message": "One Time Password is required."})
	json.PostJSON("/orders", map[string]any{}).AssertBadRequest().AssertJSON(map[string]any{"message": "One Time Password cannot be empty."})
	json.PostJSON("/orders", map[string]any{"one_time_password": codeAt(t, client, 5)}).
		AssertUnprocessable().
		AssertJSON(map[string]any{"message": "The 'One Time Password' typed was wrong."})
	json.PostJSON("/orders", map[string]any{"one_time_password": codeAt(t, client, 0)}).AssertOK().AssertSee("order placed")
	json.Get("/dashboard").AssertOK().AssertSee("dashboard of Taylor")
}

func TestRoutesWithoutASessionNeedACodeEachTime(t *testing.T) {
	client := newApp(t)
	createUser(t, client, "Taylor", secret)
	api := client.WithHeader("X-User", "1").WithHeader("Accept", "application/json")

	api.PostJSON("/api/orders", map[string]any{}).AssertBadRequest()
	api.PostJSON("/api/orders", map[string]any{"one_time_password": codeAt(t, client, 0)}).AssertOK()
	api.PostJSON("/api/orders", map[string]any{}).AssertBadRequest()

	// Users without a secret don't need one.
	createUser(t, client, "Abigail", "")
	client.WithHeader("X-User", "2").PostJSON("/api/orders", map[string]any{}).AssertOK()
}

func TestALifetimeEndsAPassedCheck(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) {
		cfg.Lifetime = 10 * time.Minute
		cfg.KeepAlive = false
	})
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK()

	client.Travel(9 * time.Minute)
	client.Get("/dashboard").AssertSee("dashboard of Taylor")
	client.Travel(time.Minute)
	client.Get("/dashboard").AssertSee("dashboard of Taylor")
	events.AssertNotDispatched[google2fa.OneTimePasswordExpired]()

	client.Travel(time.Second)
	client.Get("/passed").AssertSee("passed=false")
	client.Get("/dashboard").AssertSee("Type the code").AssertSessionMissing("google2fa.auth_passed")
	events.AssertDispatchedTimes[google2fa.OneTimePasswordExpired](1)
	events.AssertDispatchedTimes[google2fa.LoggedOut](1)
}

func TestKeepAliveRestartsTheLifetime(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.Lifetime = 10 * time.Minute })
	signIn(client, createUser(t, client, "Taylor", secret))
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK()

	for range 3 {
		client.Travel(9 * time.Minute)
		client.Get("/dashboard").AssertSee("dashboard of Taylor")
	}

	client.Travel(11 * time.Minute)
	client.Get("/dashboard").AssertSee("Type the code")
}

func TestWithoutALifetimeTheCheckLastsTheSession(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", secret))
	// Spaces around the code don't count, as TrimStrings trims them.
	client.Post("/orders", otp(" "+codeAt(t, client, 0)+" ")).AssertOK()

	for range 5 {
		client.Travel(100 * time.Minute)
		client.Get("/dashboard").AssertSee("dashboard of Taylor")
	}
}

func TestLogoutForgetsTheCheck(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	signIn(client, createUser(t, client, "Taylor", secret))
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK()

	client.Post("/2fa/forget", nil).AssertOK().AssertSessionMissing("google2fa.auth_passed")
	events.AssertDispatched(func(e google2fa.LoggedOut) bool { return e.UserID == "1" })
	client.Get("/dashboard").AssertSee("Type the code")
}

func TestLoggingOutForgetsTheCheck(t *testing.T) {
	client := newApp(t)
	user := createUser(t, client, "Taylor", secret)
	signIn(client, user)
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK()

	client.Post("/logout", nil).AssertOK()
	signIn(client, user)
	client.Get("/dashboard").AssertSee("Type the code")
}

func TestAnotherUserInTheSameSessionIsAsked(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", secret))
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertOK()

	signIn(client, createUser(t, client, "Abigail", secret))
	client.Get("/dashboard").AssertSee("Type the code").AssertDontSee("dashboard of")
}

func TestForbidOldPasswordsRefusesACodeUsedBefore(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.ForbidOldPasswords = true })
	events := eventtest.New(client)
	user := createUser(t, client, "Taylor", secret)
	signIn(client, user)
	code := codeAt(t, client, 0)
	client.Post("/orders", otp(code)).AssertOK()

	// Someone who saw the code can't use it on another device.
	phone := client.NewBrowser()
	signIn(phone, user)
	phone.Post("/orders", otp(code)).AssertUnprocessable()
	events.AssertDispatchedTimes[google2fa.LoginFailed](1)

	// Nor can they use an older code of the window.
	phone.Post("/orders", otp(codeAt(t, client, -1))).AssertUnprocessable()

	// The next code works.
	phone.Post("/orders", otp(codeAt(t, client, 1))).AssertOK()
	tablet := client.NewBrowser()
	signIn(tablet, user)
	tablet.Post("/orders", otp(codeAt(t, client, 1))).AssertUnprocessable()

	// Other users have their own last code.
	other := client.NewBrowser()
	signIn(other, createUser(t, client, "Abigail", secret))
	other.Post("/orders", otp(code)).AssertOK()
}

func TestForbidOldPasswordsRemembersTheLastCodeUntilTheWindowPassedIt(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.ForbidOldPasswords = true })
	user := createUser(t, client, "Taylor", secret)
	signIn(client, user)
	next := codeAt(t, client, 1)
	client.Post("/orders", otp(next)).AssertOK()

	// Two periods later, the code is the window's first.
	client.Travel(time.Minute)
	phone := client.NewBrowser()
	signIn(phone, user)
	phone.Post("/orders", otp(next)).AssertUnprocessable()
}

func TestForbidOldPasswordsWorksWithoutASession(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.ForbidOldPasswords = true })
	createUser(t, client, "Taylor", secret)
	api := client.WithHeader("X-User", "1").WithHeader("Accept", "application/json")
	code := map[string]any{"one_time_password": codeAt(t, client, 0)}

	api.PostJSON("/api/orders", code).AssertOK()
	api.PostJSON("/api/orders", code).AssertUnprocessable()
	client.Travel(30 * time.Second)
	api.PostJSON("/api/orders", map[string]any{"one_time_password": codeAt(t, client, 0)}).AssertOK()
}

func TestWithoutForbidOldPasswordsACodeWorksTwice(t *testing.T) {
	client := newApp(t)
	user := createUser(t, client, "Taylor", secret)
	code := codeAt(t, client, 0)
	for range 2 {
		browser := client.NewBrowser()
		signIn(browser, user)
		browser.Post("/orders", otp(code)).AssertOK()
	}
}

func TestADisabledPackageLetsEveryonePass(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) { cfg.Enabled = false })
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Get("/dashboard").AssertOK().AssertSee("dashboard of Taylor")
}

func TestRespondReplacesTheView(t *testing.T) {
	var prompts []google2fa.Prompt
	client := newApp(t, func(cfg *google2fa.Config) {
		cfg.Respond = func(r *web.Request, prompt google2fa.Prompt) *web.Response {
			prompts = append(prompts, prompt)

			return web.Redirect("/welcome").WithError(prompt.Input, prompt.Error)
		}
	})
	signIn(client, createUser(t, client, "Taylor", secret))

	client.WithoutRedirects().Get("/dashboard").AssertRedirect("/welcome")
	client.WithoutRedirects().Post("/orders", otp("000000")).AssertRedirect("/welcome").AssertInvalid("one_time_password")

	want := []google2fa.Prompt{
		{Status: http.StatusOK, Input: "one_time_password", Action: "http://example.com/2fa"},
		{Status: http.StatusUnprocessableEntity, Error: "The 'One Time Password' typed was wrong.", Input: "one_time_password", Action: "http://example.com/2fa"},
	}
	if len(prompts) != len(want) || prompts[0] != want[0] || prompts[1] != want[1] {
		t.Errorf("prompts = %+v, want %+v", prompts, want)
	}
}

func TestTheInputAndTheSessionVarAreSettings(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) {
		cfg.Input = "code"
		cfg.SessionVar = "two_factor"
		cfg.Route = "none"
	})
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Get("/dashboard").AssertSee(`name="code"`).AssertDontSee("action=")
	client.Post("/orders", otp(codeAt(t, client, 0))).AssertBadRequest()
	client.Post("/orders", url.Values{"code": {codeAt(t, client, 0)}}).
		AssertOK().
		AssertSessionHas("two_factor.auth_passed", true).
		AssertSessionMissing("google2fa")
}

func TestSecretReadsTheSecretAnotherWay(t *testing.T) {
	client := newAppWith(t, google2fa.New(), google2fa.Middleware[User]{
		Secret: func(user *User) string {
			if user.Name == "Taylor" {
				return secret
			}

			return ""
		},
	})
	signIn(client, createUser(t, client, "Taylor", ""))
	client.Get("/dashboard").AssertSee("Type the code")

	browser := client.NewBrowser()
	signIn(browser, createUser(t, client, "Abigail", secret))
	browser.Get("/dashboard").AssertSee("dashboard of Abigail")
}

func TestTheSecretIsStoredEncrypted(t *testing.T) {
	client := newApp(t)
	createUser(t, client, "Taylor", secret)

	client.AssertDatabaseMissing("users", db.Values{"google2fa_secret": secret})
	client.AssertDatabaseHas("users", db.Values{"name": "Taylor"})
}
