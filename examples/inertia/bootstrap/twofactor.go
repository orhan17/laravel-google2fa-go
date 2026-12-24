package bootstrap

import (
	"net/http"

	"go.laravel.com/inertia"
	"go.laravel.com/web"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

// askForCode shows the Auth/TwoFactor page in place of the package's view.
func askForCode(r *web.Request, prompt google2fa.Prompt) *web.Response {
	if r.ExpectsJSON() {
		return web.JSON(map[string]string{"message": prompt.Error}).WithStatus(prompt.Status)
	}
	// After a wrong code, go back, and the page gets the message in errors.
	if prompt.Error != "" && r.Method != http.MethodGet {
		return web.Back().WithError(prompt.Input, prompt.Error)
	}

	return inertia.Render("Auth/TwoFactor", inertia.Props{
		"action": prompt.Action,
		"error":  prompt.Error,
	})
}
