package google2fa_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/rate"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

func TestTheDefaultsAreThePHPPackages(t *testing.T) {
	client := newApp(t)
	cfg := google2fa.From(client.Context()).Config()

	want := google2fa.Config{
		Enabled:      true,
		KeepAlive:    true,
		SessionVar:   "google2fa",
		Input:        "one_time_password",
		SecretColumn: "google2fa_secret",
		SecretLength: 32,
		TOTP:         google2fa.TOTP{Algorithm: google2fa.SHA1, Digits: 6, Period: 30 * time.Second, Window: 1},
		// Throttling is the port's own: the PHP package has none.
		Throttle: rate.PerMinute(5),
		Route:    "google2fa",
		View:     "google2fa::index",
		Messages: google2fa.Messages{
			WrongOTP:        "The 'One Time Password' typed was wrong.",
			CannotBeEmpty:   "One Time Password cannot be empty.",
			Required:        "One Time Password is required.",
			TooManyAttempts: "Too many wrong codes. Try again in :seconds seconds.",
			Misconfigured:   "Two-factor authentication isn't set up right for your account. Contact support.",
		},
	}
	// DeepEqual holds two funcs equal only when both are nil.
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Config() =\n%+v\nwant\n%+v", cfg, want)
	}
}

func TestTheEnvironmentConfiguresThePackage(t *testing.T) {
	client := newAppWith(t, google2fa.New(func(cfg *google2fa.Config) { cfg.Input = "code" }), google2fa.Middleware[User]{},
		laraveltest.Env(map[string]string{"OTP_ENABLED": "false", "OTP_LIFETIME": "15", "OTP_KEEP_ALIVE": "false"}))
	cfg := google2fa.From(client.Context()).Config()

	if cfg.Enabled || cfg.KeepAlive || cfg.Lifetime != 15*time.Minute || cfg.Input != "code" {
		t.Errorf("Config() = %+v", cfg)
	}

	signIn(client, createUser(t, client, "Taylor", secret))
	client.Get("/dashboard").AssertSee("dashboard of Taylor")
}

func TestTheConfigureFunctionsRunAfterTheEnvironment(t *testing.T) {
	client := newAppWith(t, google2fa.New(func(cfg *google2fa.Config) { cfg.Enabled = true }), google2fa.Middleware[User]{},
		laraveltest.Env(map[string]string{"OTP_ENABLED": "false"}))

	if !google2fa.From(client.Context()).Config().Enabled {
		t.Error("the environment overrode the configure function")
	}
}

func TestThePackagesHelpersUseItsSettingsAndClock(t *testing.T) {
	client := newApp(t, func(cfg *google2fa.Config) {
		cfg.SecretLength = 16
		cfg.TOTP = google2fa.TOTP{Digits: 8, Window: 0}
	})
	g := google2fa.From(client.Context())

	key, err := g.GenerateSecretKey()
	if err != nil || len(key) != 16 {
		t.Errorf("GenerateSecretKey() = %q, %v, want 16 characters", key, err)
	}

	client.TravelTo(time.Unix(1111111109, 0))
	rfc := seed("12345678901234567890")
	code, err := g.CurrentOTP(client.Context(), rfc)
	if err != nil || code != "07081804" {
		t.Errorf("CurrentOTP = %q, %v, want the RFC's 07081804", code, err)
	}
	if ok, err := g.Verify(client.Context(), rfc, "07081804"); !ok || err != nil {
		t.Errorf("Verify(current code) = %v, %v", ok, err)
	}
	client.Travel(30 * time.Second)
	if ok, _ := g.Verify(client.Context(), rfc, "07081804"); ok {
		t.Error("Verify accepted the previous code with a window of 0")
	}

	if url := g.QRCodeURL("Acme", "taylor", secret); !strings.HasSuffix(url, "&digits=8&period=30") {
		t.Errorf("QRCodeURL = %s", url)
	}
	svg, err := g.QRCodeSVG("Acme", "taylor", secret, 150)
	want, _ := google2fa.QRCodeSVG(g.QRCodeURL("Acme", "taylor", secret), 150)
	if err != nil || svg != want {
		t.Errorf("QRCodeSVG = %.80s, %v", svg, err)
	}
	inline, err := g.QRCodeInline("Acme", "taylor", secret, 150)
	wantInline, _ := google2fa.QRCodeInline(g.QRCodeURL("Acme", "taylor", secret), 150)
	if err != nil || inline != wantInline {
		t.Errorf("QRCodeInline = %.80s, %v", inline, err)
	}
}

func TestPassedIsFalseWithoutACheck(t *testing.T) {
	client := newApp(t)
	signIn(client, createUser(t, client, "Taylor", secret))

	client.Get("/passed").AssertSee("passed=false")
}

func TestNewWorksBeforeRegister(t *testing.T) {
	g := google2fa.New()

	if key, err := g.GenerateSecretKey(); len(key) != 32 || err != nil {
		t.Errorf("GenerateSecretKey() = %q, %v", key, err)
	}
	if !strings.Contains(g.QRCodeURL("Acme", "taylor", secret), "&digits=6&period=30") {
		t.Error("New's TOTP isn't the default one")
	}
}
