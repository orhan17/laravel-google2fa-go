// Package google2fa adds two-factor authentication with one-time passwords
// (TOTP, RFC 6238) to Laravel Go applications, the codes that Google
// Authenticator and similar apps show. It is a port of
// pragmarx/google2fa-laravel and of pragmarx/google2fa, on which it is built:
// it generates secrets, provisioning URLs and QR codes, checks codes, and has
// a middleware that asks users who turned on two-factor authentication for a
// code once per session.
package google2fa

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/rate"
	"go.laravel.com/web"
)

// Config is the package's settings. Register fills it from the environment,
// then applies the functions passed to [New].
type Config struct {
	// Enabled turns the middleware on. OTP_ENABLED sets it, and it is true
	// unless set.
	Enabled bool
	// Lifetime is how long a passed check lasts before the middleware asks
	// for a code again, or 0 to ask once per session. OTP_LIFETIME sets it
	// in minutes.
	Lifetime time.Duration
	// KeepAlive makes each request restart the Lifetime, so only an idle
	// user is asked again. OTP_KEEP_ALIVE sets it, and it is true unless
	// set.
	KeepAlive bool
	// SessionVar is the session key under which the middleware remembers a
	// passed check. It defaults to "google2fa".
	SessionVar string
	// Input is the form or JSON field that holds the code. It defaults to
	// "one_time_password".
	Input string
	// SecretColumn is the column of the users table that holds each user's
	// secret, empty for users who didn't turn on two-factor authentication.
	// It defaults to "google2fa_secret".
	SecretColumn string
	// ForbidOldPasswords refuses a code older than, or the same as, the
	// last code the user typed, so a code someone saw can't be used again.
	// It needs the application's cache.
	ForbidOldPasswords bool
	// SecretLength is the length of the secrets GenerateSecretKey returns,
	// in base32 characters. It defaults to 32 (160 bits).
	SecretLength int
	// TOTP are the code's settings. The Window defaults to 1: the codes
	// just before and after the current one pass too.
	TOTP TOTP
	// Throttle is how many wrong codes a user may type, on any route
	// behind the middleware, before each code waits, the right one too. A
	// waiting code gets a 429 response. It defaults to 5 a minute, and
	// OTP_MAX_ATTEMPTS sets how many a minute, where 0 turns it off, as
	// does a zero rate.Limit. The counts live in the application's cache.
	Throttle rate.Limit
	// Skip, when set, lets a request through without a code when it
	// returns true, such as while an administrator impersonates the user,
	// who can't know the user's code.
	Skip func(r *web.Request) bool
	// Route is the name of the POST route that the View's form posts the
	// code to. It defaults to "google2fa", and the application must add it
	// behind the middleware: without it, the form posts back to the page
	// that asked for the code, which usually takes only GET. The package
	// reports [ErrNoRoute] when the View asks for a code and the route is
	// missing.
	Route string
	// View is the view that asks a browser for the code. It defaults to the
	// package's own, "google2fa::index", which an application overrides in
	// resources/views/vendor/google2fa/index.html. The view receives a
	// [Prompt].
	View string
	// Messages are the errors the middleware shows.
	Messages Messages
	// Respond, when set, makes the response that asks for a code, in place
	// of the View or the JSON error, such as a redirect to a page of your
	// own.
	Respond func(r *web.Request, prompt Prompt) *web.Response
}

// Messages are the errors the middleware shows.
type Messages struct {
	// WrongOTP is the error for a code that isn't right.
	WrongOTP string
	// CannotBeEmpty is the error for a form sent without a code.
	CannotBeEmpty string
	// Required is the error a JSON client gets before it sends a code.
	Required string
	// TooManyAttempts is the error for a code sent while the Throttle
	// makes the user wait. ":seconds" in it is the wait in seconds.
	TooManyAttempts string
	// Misconfigured is the error for a user whose stored secret can't be
	// used, such as one cut short. The package reports the secret's error.
	Misconfigured string
}

// ErrNoRoute is the error the package reports when the View asks for a
// code but no route has the name Config.Route.
var ErrNoRoute = errors.New("google2fa: no route has the name Config.Route, so the view's form posts back to the page that asked for the code; add a POST route with that name behind the middleware")

// Prompt is what the middleware asks for when it needs a code. The View
// receives it as its data.
type Prompt struct {
	// Status is the response's status: 200 when the user has yet to send a
	// code, 400 for a request without one, 422 for a wrong one, 429 for a
	// code sent while the Throttle makes the user wait, and 403 for a user
	// whose secret can't be used. A JSON client gets 403 in place of 200.
	Status int
	// RetryAfter is how long the user must wait before the next code, when
	// Status is 429.
	RetryAfter time.Duration
	// Error is the message for the user, empty when Status is 200.
	Error string
	// Input is the name of the field for the code.
	Input string
	// Action is the URL of the route named Config.Route, or empty when
	// the application has none.
	Action string
}

// Google2FA is the package. Install it with laravel.Options.Packages.
type Google2FA struct {
	configure []func(cfg *Config)
	cfg       Config
	// noRoute reports ErrNoRoute once.
	noRoute sync.Once
}

// New returns the package. Each configure function changes the settings that
// Register read from the environment.
func New(configure ...func(cfg *Config)) *Google2FA {
	return &Google2FA{configure: configure, cfg: defaults(nil)}
}

// defaults returns the settings env gives, or the defaults without env.
func defaults(app *laravel.Registrar) Config {
	cfg := Config{
		Enabled:      true,
		KeepAlive:    true,
		SessionVar:   "google2fa",
		Input:        "one_time_password",
		SecretColumn: "google2fa_secret",
		SecretLength: 32,
		TOTP:         TOTP{Algorithm: SHA1, Digits: 6, Period: 30 * time.Second, Window: 1},
		Throttle:     rate.PerMinute(5),
		Route:        "google2fa",
		View:         "google2fa::index",
		Messages: Messages{
			WrongOTP:        "The 'One Time Password' typed was wrong.",
			CannotBeEmpty:   "One Time Password cannot be empty.",
			Required:        "One Time Password is required.",
			TooManyAttempts: "Too many wrong codes. Try again in :seconds seconds.",
			Misconfigured:   "Two-factor authentication isn't set up right for your account. Contact support.",
		},
	}
	if app != nil {
		env := app.Env()
		cfg.Enabled = env.Bool("OTP_ENABLED", cfg.Enabled)
		cfg.Lifetime = time.Duration(env.Int("OTP_LIFETIME", 0)) * time.Minute
		cfg.KeepAlive = env.Bool("OTP_KEEP_ALIVE", cfg.KeepAlive)
		cfg.Throttle = rate.Limit{}
		if attempts := env.Int("OTP_MAX_ATTEMPTS", 5); attempts > 0 {
			cfg.Throttle = rate.PerMinute(attempts)
		}
	}

	return cfg
}

//go:embed views
var views embed.FS

// Register reads the settings and installs the package's services and view.
func (g *Google2FA) Register(app *laravel.Registrar) error {
	cfg := defaults(app)
	for _, change := range g.configure {
		change(&cfg)
	}
	g.cfg = cfg

	files, err := fs.Sub(views, "views")
	if err != nil {
		return err
	}
	app.Views("google2fa", files)
	app.Services(g)

	return nil
}

// Config returns the settings the package started with.
func (g *Google2FA) Config() Config {
	return g.cfg
}

// From returns the package that ctx's application installed. It panics if
// the application didn't list the package.
func From(ctx context.Context) *Google2FA {
	return laravel.ServicesOf[*Google2FA](ctx)
}

// GenerateSecretKey returns a new random secret of Config.SecretLength
// characters, to store for a user who turns on two-factor authentication.
func (g *Google2FA) GenerateSecretKey() (string, error) {
	return GenerateSecretKey(g.cfg.SecretLength)
}

// CurrentOTP returns the code of secret that is current now, by the
// application's clock.
func (g *Google2FA) CurrentOTP(ctx context.Context, secret string) (string, error) {
	return g.cfg.TOTP.Current(secret, date.Now(ctx))
}

// Verify reports whether code is secret's current code, within the Window.
// Use it to check the first code of a user who is turning on two-factor
// authentication, before you store their secret.
func (g *Google2FA) Verify(ctx context.Context, secret, code string) (bool, error) {
	return g.cfg.TOTP.Verify(secret, code, date.Now(ctx))
}

// QRCodeURL returns the otpauth:// URL for an authenticator app. The issuer
// is your company or application, and the holder is the user, such as their
// email address.
func (g *Google2FA) QRCodeURL(issuer, holder, secret string) string {
	return g.cfg.TOTP.URL(issuer, holder, secret)
}

// QRCodeSVG returns an SVG QR code, size pixels wide, of [Google2FA.QRCodeURL].
func (g *Google2FA) QRCodeSVG(issuer, holder, secret string, size int) (template.HTML, error) {
	return QRCodeSVG(g.QRCodeURL(issuer, holder, secret), size)
}

// QRCodeInline returns a PNG QR code, about size pixels wide, of
// [Google2FA.QRCodeURL] as a data: URL for an <img> tag's src.
func (g *Google2FA) QRCodeInline(issuer, holder, secret string, size int) (template.URL, error) {
	return QRCodeInline(g.QRCodeURL(issuer, holder, secret), size)
}

// key returns the session key of one of the package's values.
func (g *Google2FA) key(name string) string {
	return g.cfg.SessionVar + "." + name
}

// Login records in r's session that the logged-in user passed the check, as
// the middleware does after a right code. Call it when the user proved who
// they are another way, such as right after they turned on two-factor
// authentication with a code you checked with Verify.
func Login(r *web.Request) {
	g := From(r)
	s := r.Session()
	s.Put(g.key("auth_passed"), true)
	s.Put(g.key("user"), auth.ID(r))
	s.Put(g.key("auth_time"), date.Now(r))
}

// Logout forgets that the user passed the check, so the middleware asks for
// a code again. Logging the user out with auth.Logout forgets it too.
func Logout(r *web.Request) error {
	From(r).forget(r)

	return event.Dispatch(r, LoggedOut{UserID: auth.ID(r)})
}

func (g *Google2FA) forget(r *web.Request) {
	r.Session().Forget(g.cfg.SessionVar)
}

// Passed reports whether the logged-in user passed the check in r's
// session, and the Lifetime hasn't run out since. It doesn't restart the
// Lifetime.
func Passed(r *web.Request) bool {
	if !r.HasSession() {
		return false
	}
	g := From(r)
	passed, at := g.passed(r)

	return passed && !g.expired(r, at)
}

// passed reports whether r's session holds a passed check of the logged-in
// user, and when it last counted.
func (g *Google2FA) passed(r *web.Request) (bool, time.Time) {
	s := r.Session()
	passed, _ := s.Value[bool](g.key("auth_passed"))
	user, _ := s.Value[string](g.key("user"))
	at, _ := s.Value[time.Time](g.key("auth_time"))

	return passed && user == auth.ID(r), at
}

// expired reports whether the Lifetime ran out since at.
func (g *Google2FA) expired(r *web.Request, at time.Time) bool {
	return g.cfg.Lifetime > 0 && date.Now(r).Sub(at) > g.cfg.Lifetime
}

var _ laravel.Package = (*Google2FA)(nil)
