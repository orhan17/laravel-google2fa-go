package bootstrap

import (
	"context"
	"net/url"
	"strconv"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/inertia"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

type User struct {
	ID              int64
	Google2FASecret *crypt.Encrypted[string] `db:"google2fa_secret"`
}

func (u User) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string      { return "" }
func (u User) AuthRememberToken() string { return "" }

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.Text("google2fa_secret").Nullable()
	})
}

func login(r *web.Request) *web.Response {
	user, err := model.Query[User]().First(r)
	if err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, &user, false); err != nil {
		return web.Fail(err)
	}

	return web.Text("signed in")
}

func TestThePageAsksForTheCode(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: []db.Migration{{Name: "create_users_table", Run: createUsersTable}},
		Views:      fstest.MapFS{"app.html": {Data: []byte("{{.Head}}{{.Body}}")}},
		Packages: []laravel.Package{google2fa.New(func(cfg *google2fa.Config) {
			cfg.Respond = askForCode
		})},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{}, inertia.Middleware{})
		},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Post("/login", login)
			route.Middleware(auth.Authenticate{}, google2fa.Middleware[User]{}).Group(func(route *routing.Router) {
				route.Get("/dashboard", func(*web.Request) *web.Response { return web.Text("dashboard") })
				route.Post("/2fa", func(*web.Request) *web.Response { return web.Back() }).Name("google2fa")
			})
		}},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}), laraveltest.RefreshDatabase)
	client.Freeze()

	if err := model.Create(client.Context(), &User{Google2FASecret: new(crypt.NewEncrypted(secret))}); err != nil {
		t.Fatal(err)
	}
	client.Post("/login", nil).AssertOK()

	client.Get("/dashboard").AssertOK().AssertSee("Auth/TwoFactor")

	form := client.WithHeader("X-Inertia", "true").
		WithHeader("X-Requested-With", "XMLHttpRequest").
		WithHeader("Accept", "text/html, application/xhtml+xml").
		From("/dashboard").WithoutRedirects()
	form.Post("/2fa", url.Values{"one_time_password": {"000000"}}).AssertRedirect("/dashboard")
	form.Get("/dashboard").AssertOK().AssertSee("typed was wrong")

	totp := google2fa.TOTP{}
	code, err := totp.At(secret, totp.Counter(client.Now()))
	if err != nil {
		t.Fatal(err)
	}
	form.Post("/2fa", url.Values{"one_time_password": {code}}).AssertRedirect("/dashboard")
	client.Get("/dashboard").AssertOK().AssertSee("dashboard")

}
