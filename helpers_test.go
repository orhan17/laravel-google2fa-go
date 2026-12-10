package google2fa_test

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

// secret is the secret of the users who turned on two-factor
// authentication.
const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// User is the application's user. auth.Login needs the Password field, and
// auth.Logout the RememberToken one.
type User struct {
	ID              int64                    `json:"id"`
	Name            string                   `json:"name"`
	Password        string                   `json:"-"`
	RememberToken   *string                  `json:"-"`
	Google2FASecret *crypt.Encrypted[string] `json:"-" db:"google2fa_secret"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
}

// AuthIdentifier, AuthPassword and AuthRememberToken implement auth.Authenticatable.
func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string   { return u.Password }
func (u User) AuthRememberToken() string {
	return func() string {
		if u.RememberToken == nil {
			return ""
		}
		return *u.RememberToken
	}()
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("password").Default("")
		table.String("remember_token").Nullable()
		table.Text("google2fa_secret").Nullable()
		table.Timestamps()
	})
}

// login signs in the user whose ID the form sends.
func login(r *web.Request) *web.Response {
	form, err := r.Bind[struct {
		ID int64 `json:"id"`
	}]()
	if err != nil {
		return web.Fail(err)
	}
	user, err := model.Query[User]().Where("id", "=", form.ID).First(r)
	if err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, &user, false); err != nil {
		return web.Fail(err)
	}

	return web.Text("signed in")
}

func logout(r *web.Request) *web.Response {
	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}

	return web.Text("signed out")
}

func forget2FA(r *web.Request) *web.Response {
	if err := google2fa.Logout(r); err != nil {
		return web.Fail(err)
	}

	return web.Text("forgot")
}

func dashboard(r *web.Request) *web.Response {
	return web.Text("dashboard of " + r.User[User]().Name)
}

func placeOrder(r *web.Request) *web.Response {
	return web.Text("order placed")
}

func passed(r *web.Request) *web.Response {
	return web.Text(fmt.Sprintf("passed=%v", google2fa.Passed(r)))
}

// byHeader authenticates API requests by the user ID in X-User.
func byHeader(r *web.Request) (*User, error) {
	id := r.Header.Get("X-User")
	if id == "" {
		return nil, nil
	}
	user, err := model.Query[User]().Where("id", "=", id).First(r)
	if err != nil {
		return nil, err
	}

	return &user, nil
}

// newApp builds an application with the package, web routes behind the
// session, and API routes without one.
func newApp(t testing.TB, configure ...func(cfg *google2fa.Config)) *laraveltest.Client {
	t.Helper()

	return newAppWith(t, google2fa.New(configure...), google2fa.Middleware[User]{})
}

func newAppWith(t testing.TB, pkg *google2fa.Google2FA, middleware google2fa.Middleware[User], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
		laraveltest.RefreshDatabase,
	}, with...)

	client := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{pkg},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Middleware(auth.Session[User]{}).Group(func(route *routing.Router) {
					route.Post("/login", login)
					route.Post("/logout", logout)
					route.Post("/2fa/forget", forget2FA)
					route.Get("/passed", passed)
					route.Middleware(middleware).Get("/welcome", func(r *web.Request) *web.Response { return web.Text("welcome") })
					route.Middleware(auth.Authenticate{}, middleware).Group(func(route *routing.Router) {
						route.Get("/dashboard", dashboard)
						route.Post("/orders", placeOrder)
						route.Post("/2fa", func(r *web.Request) *web.Response { return web.Back() }).Name("google2fa")
					})
				})
			},
			API: func(route *routing.Router, _ *config.Config) {
				route.Middleware(auth.Via(byHeader), middleware).Post("/orders", placeOrder)
			},
		},
	}, with...)
	client.Freeze()

	return client
}

// createUser stores a user with secret, or without one when it's empty.
func createUser(t testing.TB, client *laraveltest.Client, name, secret string) User {
	t.Helper()

	user := User{Name: name}
	if secret != "" {
		user.Google2FASecret = new(crypt.NewEncrypted(secret))
	}
	if err := model.Create(client.Context(), &user); err != nil {
		t.Fatal(err)
	}

	return user
}

// signIn logs user in on client's browser.
func signIn(client *laraveltest.Client, user User) {
	client.Post("/login", url.Values{"id": {strconv.FormatInt(user.ID, 10)}}).AssertOK()
}

// codeAt returns secret's code periods away from the current one.
func codeAt(t testing.TB, client *laraveltest.Client, periods int64) string {
	t.Helper()

	totp := google2fa.TOTP{}
	code, err := totp.At(secret, totp.Counter(client.Now())+periods)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

// otp is the form that sends code.
func otp(code string) url.Values {
	return url.Values{"one_time_password": {code}}
}
