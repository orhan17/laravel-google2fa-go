# Google2FA for Laravel Go

A port of [pragmarx/google2fa-laravel](https://github.com/antonioribeiro/google2fa-laravel), and of [pragmarx/google2fa](https://github.com/antonioribeiro/google2fa) under it, to [Laravel Go](https://laravel.com/go): two-factor authentication with the one-time passwords that Google Authenticator, 1Password, Authy and similar apps show.

- Secrets, `otpauth://` URLs and QR codes (SVG or PNG) for the apps to scan
- TOTP codes (RFC 6238) on the standard library, checked against the RFC's test vectors, with SHA1, SHA256 or SHA512, any number of digits and period, and a window for clocks that drift
- A middleware that asks users who turned on two-factor authentication for a code, remembers it for the session or for a lifetime, and answers JSON clients with errors
- Optional refusal of a code that was already used, per user, so a code someone saw can't be typed again
- Secrets stored encrypted with your `APP_KEY` through `crypt.Encrypted`

> **Status:** early release (`v0.x`). The API may change before `v1.0.0`; breaking changes will be listed in the release notes.

## Installation

```shell
go get github.com/orhan17/laravel-google2fa-go
```

List the package in `bootstrap/app.go`:

```go
import google2fa "github.com/orhan17/laravel-google2fa-go"

Packages: []laravel.Package{google2fa.New()},
```

Add a nullable `text` column for each user's secret in a migration, and a field for it on your user model. A `crypt.Encrypted` field keeps the secret encrypted in the database and plain in your code:

```go
table.Text("google2fa_secret").Nullable()
```

```go
// models/user.go
type User struct {
	ID              int64                    `json:"id"`
	Email           string                   `json:"email"`
	Password        string                   `json:"-"`
	Google2FASecret *crypt.Encrypted[string] `json:"-" db:"google2fa_secret"`
	// ...
}
```

The package also reads a `string` or `*string` field, which stores the secret as it is.

## Turning on two-factor authentication

Generate a secret, show it as a QR code, and store it once the user typed a code their app shows, so you know the app has it:

```go
func Setup(r *web.Request) *web.Response {
	g := google2fa.From(r)
	secret, err := g.GenerateSecretKey()
	if err != nil {
		return web.Fail(err)
	}
	r.Session().Put("google2fa_setup", secret)

	qr, err := g.QRCodeSVG("Acme", r.User[models.User]().Email, secret, 200)
	if err != nil {
		return web.Fail(err)
	}

	return web.View("settings.two-factor", map[string]any{"QR": qr, "Secret": secret})
}

func Enable(r *web.Request) *web.Response {
	form, err := r.Validate[EnableTwoFactor]()
	if err != nil {
		return web.Fail(err)
	}
	secret, _ := r.Session().Value[string]("google2fa_setup")
	if ok, err := google2fa.From(r).Verify(r, secret, form.Code); err != nil || !ok {
		return web.Back().WithError("code", "That code isn't right. Try the next one.")
	}

	user := r.User[models.User]()
	if err := model.Update(r, user, db.Values{"google2fa_secret": secret}); err != nil {
		return web.Fail(err)
	}
	r.Session().Forget("google2fa_setup")
	google2fa.Login(r) // The user just typed a code.

	return web.Redirect("/settings")
}
```

`QRCodeSVG` returns a `template.HTML` to print in a view as `{{.QR}}`. `QRCodeInline` returns a PNG `data:` URL for `<img src="{{.QR}}">`, and `QRCodeURL` the `otpauth://` URL itself. To turn two-factor authentication off, set the column to `nil`.

## Asking for codes

Put `google2fa.Middleware` with your user model after the authentication of the routes it protects. Add a `POST` route named `google2fa` behind it for the form to post the code to. It's required: without it the form posts back to the page that asked for the code, which usually takes only `GET`, so the package reports `google2fa.ErrNoRoute` the first time its view asks for a code:

```go
route.Middleware(auth.Authenticate{}, google2fa.Middleware[models.User]{}).Group(func(route *routing.Router) {
	route.Get("/dashboard", dashboard.Show)
	route.Post("/2fa", func(r *web.Request) *web.Response { return web.Back() }).Name("google2fa")
})
```

When a logged-in user with a secret opens `/dashboard`, the middleware shows the package's view, a form that posts the `one_time_password` field to `/2fa`. A right code lets the request through, and the redirect back opens the dashboard. The session remembers it, so the user isn't asked again until they log out, or until the `OTP_LIFETIME` runs out. Guests and users without a secret pass.

The middleware answers:

| Request | Browser | JSON client |
| --- | --- | --- |
| No code yet (`GET`) | `200` with the view | `403` with `{"message": "One Time Password is required."}` |
| A form without a code | `400` with the view and the error | `400` with the error |
| A wrong code | `422` with the view and the error | `422` with the error |
| Too many wrong codes (see [Throttling](#throttling)) | `429` with the view and the error | `429` with the error |
| A stored secret that can't be used | `403` with the view and the error | `403` with the error |

A JSON client may send the code as a string or as a number: a number gets its leading zeros back. The package reports a secret that can't be used, such as one cut short, so you see it in your logs, and the user is told to contact support rather than shown a `500` on every page.

To use a view of your own, copy it to `resources/views/vendor/google2fa/index.html` with `laravel vendor:publish google2fa index`. It receives a `google2fa.Prompt` with `Input`, the field's name, `Action`, the form's URL, `Status` and `Error`. To answer another way, such as with a redirect to a page of your own, set `Respond`:

```go
google2fa.New(func(cfg *google2fa.Config) {
	cfg.Respond = func(r *web.Request, prompt google2fa.Prompt) *web.Response {
		return web.Redirect("/2fa").WithError(prompt.Input, prompt.Error)
	}
})
```

With Inertia, `Respond` can render a page of your application. [examples/inertia](examples/inertia) has the Go function and a React page to copy.

On routes without a session, such as API routes, there's nothing to remember a code in, so every request must carry one. With `ForbidOldPasswords` on, each code works once, so such a client can make one request per code, about one each 30 seconds.

### Throttling

Every route behind the middleware takes a code, not only the `google2fa` route, so a rate limit on that route alone doesn't stop someone who has a user's password from guessing codes. The middleware therefore counts each user's wrong codes on all its routes: after 5 in a minute, every code waits, the right one too, and the user gets `429` with a `Retry-After` header and "Too many wrong codes. Try again in 12 seconds." A bucket of 5 a minute gives one attempt back every 12 seconds, and a right code clears the count. Set how many a minute with `OTP_MAX_ATTEMPTS`, or another span with `Throttle`:

```go
google2fa.New(func(cfg *google2fa.Config) { cfg.Throttle = rate.PerHour(20) })
```

`OTP_MAX_ATTEMPTS=0` or a zero `rate.Limit{}` turns it off. The counts live in your application's cache, so with several servers, use a cache they share.

### Skipping the check

`Skip` lets a request through without a code when it returns `true`. With [laravel-impersonate-go](https://github.com/orhan17/laravel-impersonate-go), the middleware would ask an administrator who impersonates a user for that user's code, which they can't know, so skip the check while impersonating:

```go
google2fa.New(func(cfg *google2fa.Config) { cfg.Skip = impersonate.IsImpersonating })
```

Keep the impersonation's take route behind the middleware, so only an administrator who passed their own check can start one.

### Logging out

`auth.Logout` forgets the passed check with the rest of the session. To ask for a code again without logging the user out, call `google2fa.Logout(r)`. `google2fa.Passed(r)` tells whether the user passed the check in this session.

### Used codes

A code works for its 30 seconds and, with the default window of 1, for 30 seconds on either side. To refuse a code the user already typed, and any older one, turn on `ForbidOldPasswords`:

```go
google2fa.New(func(cfg *google2fa.Config) { cfg.ForbidOldPasswords = true })
```

The package then keeps each user's last code in your application's cache until the window has moved past it, so with several servers, use a cache they share.

### Events

The middleware dispatches `OneTimePasswordRequested`, `LoginSucceeded`, `LoginFailed`, `EmptyOneTimePasswordReceived`, `OneTimePasswordExpired` and `LoggedOut`. Each has the user's `UserID`. Listen to them with `laravel.Listen`, for example to tell a user about wrong codes typed on their account.

## TOTP without the middleware

`google2fa.TOTP` works without an application:

```go
totp := google2fa.TOTP{Window: 1}
code, err := totp.Current(secret, time.Now())
ok, err := totp.Verify(secret, "123456", time.Now())
counter, ok, err := totp.VerifyNewer(secret, "123456", lastCounter, time.Now())
url := totp.URL("Acme", "taylor@example.com", secret)
```

## Testing

The package reads time through `date.Now`, so in tests you can compute the current code and move time:

```go
client.Freeze()
code, _ := google2fa.TOTP{}.Current(secret, client.Now())

client.Post("/2fa", url.Values{"one_time_password": {code}}).AssertRedirect("/dashboard")

client.Travel(31 * time.Minute) // past an OTP_LIFETIME of 30
client.Get("/dashboard").AssertSee("Two-factor authentication")
```

Run the package's own tests with `go test ./...`.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `OTP_ENABLED` | `true` | Turns the middleware on |
| `OTP_LIFETIME` | `0` | Minutes before the middleware asks for a code again, `0` for once per session |
| `OTP_KEEP_ALIVE` | `true` | Each request restarts the lifetime |
| `OTP_MAX_ATTEMPTS` | `5` | Wrong codes a user may type a minute, `0` to turn the throttle off |

`google2fa.New` takes functions that change the `google2fa.Config` read from these variables:

| Field | Default | Description |
| --- | --- | --- |
| `SecretColumn` | `google2fa_secret` | The users' column with the secret |
| `Input` | `one_time_password` | The form or JSON field with the code |
| `SessionVar` | `google2fa` | The session key of a passed check |
| `ForbidOldPasswords` | `false` | Refuse used and older codes |
| `SecretLength` | `32` | Characters of a new secret (160 bits), at least 16 |
| `TOTP` | SHA1, 6 digits, 30 seconds, window 1 | The codes' settings |
| `Throttle` | 5 a minute | Wrong codes a user may type before each code waits |
| `Skip` | | Lets a request through without a code when it returns `true` |
| `Route` | `google2fa` | The `POST` route the view's form posts to, required for the view |
| `View` | `google2fa::index` | The view that asks for the code |
| `Messages` | the PHP package's | The errors |
| `Respond` | | A response of your own in place of the view and JSON |

To read the secret some other way, give the middleware a function: `google2fa.Middleware[models.User]{Secret: func(u *models.User) string { ... }}`.

## Differences from the Laravel package

- **Used codes:** with `ForbidOldPasswords`, the last code is kept per user in the cache rather than per session, so it can't be typed again on another device either. It's kept from the first code on; the PHP package stores `true` for the first one, so that code could be typed again once.
- **Passed checks:** the session remembers which user passed, so another user who logs in on the same session is asked for their own code.
- **JSON before a code:** a `GET` from a JSON client gets `403` and "One Time Password is required."; the PHP package answers `200` with "An unknown error has occurred".
- **Stateless use:** there is no separate `MiddlewareStateless`. The middleware works without a session on routes that have none.
- **Throttling** of wrong codes is built in and on by default; the PHP package leaves it to the application.
- **A JSON number** is taken as a code, as the PHP package casts the input to a string.
- **A secret that can't be used** gets `403` and a message, and is reported, where the PHP package throws.
- **Events** carry the user's ID, not the user.
- **Lifetime** is compared exactly, not in whole minutes.
- **The code** is read from the request's body (a form or JSON), not from the query string, which ends up in logs.
- **Not ported:** the `LoginViaRemember` listener, as Laravel Go doesn't tell whether a login came from the remember cookie, so a user logged in by it is asked for a code; the `auth` and `guard` settings, as the middleware reads the user of the route's own authentication; `throw_exceptions`, as Go has none, and the middleware answers `400` instead; the EPS and Imagick QR code backends (SVG and PNG are built in, with [rsc.io/qr](https://pkg.go.dev/rsc.io/qr)); the secret prefix of `generateSecretKey`, and the check that a secret's length is a power of 2 for old Google Authenticator versions.
- **Secrets** may be lowercase or padded, and of any length from 16 characters that base32 allows.

## Contributing

Contributions are welcome, from bug reports to the features of the Laravel package that aren't ported yet. If you use the package and miss something, open an issue or send a pull request. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to run the checks.

## License

MIT. See [LICENSE.md](LICENSE.md).
