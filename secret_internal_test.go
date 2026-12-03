package google2fa

import (
	"strings"
	"testing"

	"go.laravel.com/crypt"
)

func TestSecretOfReadsEachKindOfField(t *testing.T) {
	type plain struct {
		ID     int64
		Secret string `db:"google2fa_secret"`
	}
	type pointer struct {
		ID              int64
		Google2faSecret *string
	}
	type encrypted struct {
		ID     int64
		Secret crypt.Encrypted[string] `db:"google2fa_secret"`
	}
	type encryptedPointer struct {
		ID     int64
		Secret *crypt.Encrypted[string] `db:"google2fa_secret"`
	}

	check := func(name, got string, err error, want string) {
		t.Helper()
		if got != want || err != nil {
			t.Errorf("%s: secretOf = %q, %v, want %q", name, got, err, want)
		}
	}

	got, err := secretOf(&plain{Secret: "ABC"}, "google2fa_secret")
	check("string", got, err, "ABC")
	got, err = secretOf(&pointer{Google2faSecret: new("ABC")}, "google2fa_secret")
	check("*string", got, err, "ABC")
	got, err = secretOf(&pointer{}, "google2fa_secret")
	check("nil *string", got, err, "")
	got, err = secretOf(&encrypted{Secret: crypt.NewEncrypted("ABC")}, "google2fa_secret")
	check("Encrypted", got, err, "ABC")
	got, err = secretOf(&encryptedPointer{Secret: new(crypt.NewEncrypted("ABC"))}, "google2fa_secret")
	check("*Encrypted", got, err, "ABC")
	got, err = secretOf(&encryptedPointer{}, "google2fa_secret")
	check("nil *Encrypted", got, err, "")
	got, err = secretOf(&plain{Secret: "ABC"}, "secret")
	if err == nil || !strings.Contains(err.Error(), "has no field for the secret column") {
		t.Errorf("a missing column: %q, %v", got, err)
	}
}

func TestSecretOfRefusesOtherTypes(t *testing.T) {
	type number struct {
		ID     int64
		Secret int `db:"google2fa_secret"`
	}

	_, err := secretOf(&number{Secret: 1}, "google2fa_secret")
	if err == nil || !strings.Contains(err.Error(), "must be a string or a crypt.Encrypted[string]") {
		t.Errorf("an int column: %v", err)
	}
}
