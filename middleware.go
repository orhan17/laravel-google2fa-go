package google2fa

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Middleware asks the logged-in user for a code when they turned on
// two-factor authentication, that is, when their secret column isn't empty.
// Add it after the route's authentication, with your user model as the type
// parameter:
//
//	route.Middleware(auth.Authenticate{}, google2fa.Middleware[models.User]{}).Group(func(route *routing.Router) {
//		route.Get("/dashboard", dashboard.Show)
//		route.Post("/2fa", func(r *web.Request) *web.Response { return web.Back() }).Name("google2fa")
//	})
//
// A request passes when it carries the right code in the Config.Input field,
// and on a route with a session, the middleware remembers that for the rest
// of the session or for Config.Lifetime. Without a session, such as on API
// routes, every request must carry a code. Guests and users without a secret
// pass, so keep auth.Authenticate in front of it.
type Middleware[U any] struct {
	// Secret, when set, returns a user's secret, in place of reading the
	// field whose column is Config.SecretColumn.
	Secret func(user *U) string
}

// Outcomes of checking the code a request carries.
const (
	otpEmpty = iota
	otpValid
	otpInvalid
	// otpThrottled is a code sent while the Throttle makes the user wait.
	otpThrottled
	// otpMisconfigured is a user whose secret can't be used.
	otpMisconfigured
)

// Handle lets the request through when the user doesn't need to type a code
// or typed the right one, and asks for one otherwise.
func (m Middleware[U]) Handle(r *web.Request, next web.Next) *web.Response {
	g := From(r)
	userID := auth.ID(r)
	if !g.cfg.Enabled || userID == "" || (g.cfg.Skip != nil && g.cfg.Skip(r)) {
		return next(r)
	}
	secret, err := m.secret(g, r)
	if err != nil {
		return web.Fail(err)
	}
	if secret == "" {
		return next(r)
	}
	if _, err := DecodeSecret(secret); err != nil {
		// Each request would fail the same way, so the user gets an
		// answer they can act on, and the application the error.
		laravel.Report(r, fmt.Errorf("google2fa: the secret of user %s can't be used: %w", userID, err))

		return g.ask(r, userID, otpMisconfigured, nil)
	}

	stateful := r.HasSession()
	if stateful {
		still, err := g.stillValid(r, userID)
		if err != nil {
			return web.Fail(err)
		}
		if still {
			return next(r)
		}
	}

	outcome, wait, err := g.check(r, userID, secret)
	if err != nil {
		return web.Fail(err)
	}
	if outcome == otpValid {
		if stateful {
			Login(r)
		}
		if err := event.Dispatch(r, LoginSucceeded{UserID: userID}); err != nil {
			return web.Fail(err)
		}

		return next(r)
	}

	return g.ask(r, userID, outcome, wait)
}

// secret returns the logged-in user's secret.
func (m Middleware[U]) secret(g *Google2FA, r *web.Request) (string, error) {
	user := r.User[U]()
	if m.Secret != nil {
		return m.Secret(user), nil
	}

	return secretOf(user, g.cfg.SecretColumn)
}

// stillValid reports whether the session holds a passed check of the user
// that the Lifetime didn't end. It forgets an expired check, and with
// KeepAlive it restarts the Lifetime.
func (g *Google2FA) stillValid(r *web.Request, userID string) (bool, error) {
	passed, at := g.passed(r)
	if !passed {
		return false, nil
	}
	if g.expired(r, at) {
		if err := event.Dispatch(r, OneTimePasswordExpired{UserID: userID}); err != nil {
			return false, err
		}

		return false, Logout(r)
	}
	if g.cfg.KeepAlive {
		r.Session().Put(g.key("auth_time"), date.Now(r))
	}

	return true, nil
}

// check checks the code the request carries. While the Throttle makes the
// user wait, it doesn't check the code, and returns the wait.
func (g *Google2FA) check(r *web.Request, userID, secret string) (int, *rate.TooManyAttemptsError, error) {
	code, ok := g.input(r)
	if ok && code == "" {
		return otpEmpty, nil, nil
	}

	throttled := g.cfg.Throttle != rate.Limit{}
	key := g.cfg.SessionVar + ".attempts." + userID
	if throttled {
		_, err := rate.Check(r, key, g.cfg.Throttle)
		if wait, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return otpThrottled, wait, nil
		}
		if err != nil {
			return 0, nil, err
		}
	}

	valid := false
	if ok {
		var err error
		if valid, err = g.verify(r, userID, secret, code); err != nil {
			return 0, nil, err
		}
	}
	if !valid {
		if throttled {
			if err := rate.Hit(r, key, g.cfg.Throttle); err != nil {
				return 0, nil, err
			}
		}

		return otpInvalid, nil, event.Dispatch(r, LoginFailed{UserID: userID})
	}
	if throttled {
		if err := rate.Clear(r, key); err != nil {
			return 0, nil, err
		}
	}

	return otpValid, nil, nil
}

// input returns the code in the request's body, or "" when there's none. It
// reports false for a value that can't be a code, such as a JSON object.
func (g *Google2FA) input(r *web.Request) (string, bool) {
	// The field's name is a setting, so the struct to bind is made at run
	// time. A JSON client may send the code as a number, so it binds any
	// value.
	form := reflect.New(reflect.StructOf([]reflect.StructField{{
		Name: "Code",
		Type: reflect.TypeFor[any](),
		Tag:  reflect.StructTag(`json:"` + g.cfg.Input + `"`),
	}}))
	if err := r.BindInto(form.Interface()); err != nil {
		return "", false
	}

	switch code := form.Elem().Field(0).Interface().(type) {
	case nil:
		return "", true
	case string:
		// The web group's TrimStrings middleware already trimmed the code.
		return code, true
	case float64:
		// A number drops the code's leading zeros, which the digits give
		// back. A negative or too long number makes a code that never
		// matches.
		if code != math.Trunc(code) {
			return "", false
		}

		return fmt.Sprintf("%0*d", g.cfg.TOTP.digits(), int64(code)), true
	}

	return "", false
}

// verify checks code against secret, and with ForbidOldPasswords, also that
// it's newer than the user's last code, which it then remembers.
func (g *Google2FA) verify(ctx context.Context, userID, secret, code string) (bool, error) {
	totp, now := g.cfg.TOTP, date.Now(ctx)
	if !g.cfg.ForbidOldPasswords {
		return totp.Verify(secret, code, now)
	}

	key := g.cfg.SessionVar + ".otp_timestamp." + userID
	last, found, err := cache.Get[int64](ctx, key)
	if err != nil {
		return false, err
	}
	counter, ok, err := totp.VerifyNewer(secret, code, last, now)
	if err != nil || !ok {
		return false, err
	}

	// Once the window moved past counter, no code it holds can pass, so the
	// cache may forget it then.
	ttl := time.Duration(2*max(totp.Window, 0)+2) * totp.period()
	if !found {
		return cache.Add(ctx, key, counter, ttl)
	}

	// A swap from the value read above refuses the same code sent twice at
	// once.
	return cache.CompareAndSwap(ctx, key, last, counter, ttl)
}

// ask responds with a request for a code. wait is the Throttle's refusal of
// a throttled code.
func (g *Google2FA) ask(r *web.Request, userID string, outcome int, wait *rate.TooManyAttemptsError) *web.Response {
	if err := event.Dispatch(r, OneTimePasswordRequested{UserID: userID}); err != nil {
		return web.Fail(err)
	}

	prompt := Prompt{Status: http.StatusOK, Input: g.cfg.Input}
	switch {
	case outcome == otpMisconfigured:
		prompt.Status, prompt.Error = http.StatusForbidden, g.cfg.Messages.Misconfigured
	case outcome == otpThrottled:
		seconds := int64(math.Ceil(wait.RetryAfter.Seconds()))
		prompt.Status, prompt.RetryAfter = http.StatusTooManyRequests, wait.RetryAfter
		prompt.Error = strings.ReplaceAll(g.cfg.Messages.TooManyAttempts, ":seconds", strconv.FormatInt(max(seconds, 1), 10))
	case outcome == otpInvalid:
		prompt.Status, prompt.Error = http.StatusUnprocessableEntity, g.cfg.Messages.WrongOTP
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		if err := event.Dispatch(r, EmptyOneTimePasswordReceived{UserID: userID}); err != nil {
			return web.Fail(err)
		}
		prompt.Status, prompt.Error = http.StatusBadRequest, g.cfg.Messages.CannotBeEmpty
	case r.ExpectsJSON():
		prompt.Status, prompt.Error = http.StatusForbidden, g.cfg.Messages.Required
	}
	if urls.Has(r, g.cfg.Route) {
		action, err := urls.Route(r, g.cfg.Route)
		if err != nil {
			return web.Fail(err)
		}
		prompt.Action = action
	}

	res := g.respond(r, prompt)
	if wait != nil {
		for key, values := range wait.Header() {
			res.Header[key] = values
		}
	}

	return res
}

// respond makes the response that asks for a code.
func (g *Google2FA) respond(r *web.Request, prompt Prompt) *web.Response {
	if g.cfg.Respond != nil {
		return g.cfg.Respond(r, prompt)
	}
	if r.ExpectsJSON() {
		return web.JSON(map[string]string{"message": prompt.Error}).WithStatus(prompt.Status)
	}

	if prompt.Action == "" {
		g.noRoute.Do(func() { laravel.Report(r, fmt.Errorf("%w (%q)", ErrNoRoute, g.cfg.Route)) })
	}
	res := web.View(g.cfg.View, prompt).WithStatus(prompt.Status)
	if prompt.Error != "" {
		res.WithError(g.cfg.Input, prompt.Error)
	}

	return res
}

var _ web.Middleware = Middleware[struct{}]{}
