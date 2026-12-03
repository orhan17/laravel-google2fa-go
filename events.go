package google2fa

// The middleware dispatches these events, as the PHP package does. Each
// names the user by their ID, as auth.ID returns it, and listeners may load
// the user. Listen to them with laravel.Listen in laravel.Options.Listeners.

// OneTimePasswordRequested is dispatched when the middleware asks a user for
// a code.
type OneTimePasswordRequested struct {
	UserID string
}

// LoginSucceeded is dispatched when a user typed the right code.
type LoginSucceeded struct {
	UserID string
}

// LoginFailed is dispatched when a user typed a wrong code, or one they used
// before while Config.ForbidOldPasswords is on.
type LoginFailed struct {
	UserID string
}

// EmptyOneTimePasswordReceived is dispatched when a form or JSON request
// that needs a code came without one.
type EmptyOneTimePasswordReceived struct {
	UserID string
}

// OneTimePasswordExpired is dispatched when a passed check outlived
// Config.Lifetime, before the middleware asks for a code again.
type OneTimePasswordExpired struct {
	UserID string
}

// LoggedOut is dispatched when the package forgets a passed check, because
// it expired or because the application called Logout.
type LoggedOut struct {
	UserID string
}
