# The code page with Inertia

Shows an Inertia page where the middleware would show the package's own view. The files are laid out as in a new Laravel Go application with React and Tailwind:

- [`bootstrap/twofactor.go`](bootstrap/twofactor.go) answers with the `Auth/TwoFactor` page.
- [`resources/js/pages/Auth/TwoFactor.tsx`](resources/js/pages/Auth/TwoFactor.tsx) is the page: six boxes for the code, the error and a link back to the login page.

Copy both, then set `Respond` in `bootstrap/app.go`:

```go
Packages: []laravel.Package{google2fa.New(func(cfg *google2fa.Config) {
	cfg.Respond = askForCode
})},
```

The routes stay as in [Asking for codes](../../README.md#asking-for-codes). They need `inertia.Middleware`, which a new application has in its `web` group. The link posts to `/logout`, because the user is already logged in when the page asks for the code: add that route outside `google2fa.Middleware`, with a handler that calls `auth.Logout` and redirects to your login page.

If you change the package's `Input` setting, rename the page's `one_time_password` field too.
