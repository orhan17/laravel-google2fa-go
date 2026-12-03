package google2fa_test

import (
	"encoding/base32"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

// seed encodes an RFC test seed as a base32 secret.
func seed(ascii string) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(ascii))
}

// The test vectors of RFC 6238, Appendix B.
func TestTheRFC6238Vectors(t *testing.T) {
	secrets := map[google2fa.Algorithm]string{
		google2fa.SHA1:   seed("12345678901234567890"),
		google2fa.SHA256: seed("12345678901234567890123456789012"),
		google2fa.SHA512: seed("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	vectors := []struct {
		unix                 int64
		sha1, sha256, sha512 string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}

	for _, v := range vectors {
		for algorithm, want := range map[google2fa.Algorithm]string{google2fa.SHA1: v.sha1, google2fa.SHA256: v.sha256, google2fa.SHA512: v.sha512} {
			totp := google2fa.TOTP{Algorithm: algorithm, Digits: 8}
			now := time.Unix(v.unix, 0)

			code, err := totp.Current(secrets[algorithm], now)
			if err != nil || code != want {
				t.Errorf("%s at %d = %q, %v, want %q", algorithm, v.unix, code, err, want)
			}
			if ok, err := totp.Verify(secrets[algorithm], want, now); !ok || err != nil {
				t.Errorf("Verify(%s at %d) = %v, %v, want true", algorithm, v.unix, ok, err)
			}
		}
	}
}

// The HOTP test vectors of RFC 4226, Appendix D.
func TestTheRFC4226Vectors(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	secret := seed("12345678901234567890")

	for counter, want := range want {
		code, err := google2fa.TOTP{}.At(secret, int64(counter))
		if err != nil || code != want {
			t.Errorf("At(%d) = %q, %v, want %q", counter, code, err, want)
		}
	}
}

func TestTheZeroTOTPUsesTheAppsDefaults(t *testing.T) {
	totp := google2fa.TOTP{}
	explicit := google2fa.TOTP{Algorithm: google2fa.SHA1, Digits: 6, Period: 30 * time.Second}
	now := time.Unix(1111111111, 0)

	if got := totp.Counter(now); got != 1111111111/30 {
		t.Errorf("Counter = %d, want %d", got, 1111111111/30)
	}
	zero, _ := totp.Current(secret, now)
	set, _ := explicit.Current(secret, now)
	if zero != set || len(zero) != 6 {
		t.Errorf("zero TOTP's code = %q, explicit = %q", zero, set)
	}
}

func TestAPeriodChangesTheCounter(t *testing.T) {
	totp := google2fa.TOTP{Period: time.Minute}

	if got := totp.Counter(time.Unix(119, 0)); got != 1 {
		t.Errorf("Counter(119s) = %d, want 1", got)
	}
	if got := totp.Counter(time.Unix(120, 0)); got != 2 {
		t.Errorf("Counter(120s) = %d, want 2", got)
	}
}

func TestDigitsPadsWithZeros(t *testing.T) {
	// The RFC 6238 SHA1 code at 1111111109 starts with a zero.
	totp := google2fa.TOTP{Digits: 8}
	code, _ := totp.Current(seed("12345678901234567890"), time.Unix(1111111109, 0))
	if code != "07081804" {
		t.Errorf("code = %q, want 07081804", code)
	}

	// Nine digits are the number's last nine, and ten keep the whole
	// 31-bit number.
	totp = google2fa.TOTP{Digits: 9}
	code, _ = totp.Current(seed("12345678901234567890"), time.Unix(59, 0))
	if code != "094287082" {
		t.Errorf("nine digits = %q, want 094287082", code)
	}

	totp = google2fa.TOTP{Digits: 10}
	code, _ = totp.Current(seed("12345678901234567890"), time.Unix(59, 0))
	if code != "1094287082" {
		t.Errorf("ten digits = %q, want 1094287082", code)
	}
}

func TestVerifyChecksTheWindow(t *testing.T) {
	now := time.Unix(1700000000, 0)
	totp := google2fa.TOTP{Window: 2}
	counter := totp.Counter(now)

	for offset, want := range map[int64]bool{-3: false, -2: true, -1: true, 0: true, 1: true, 2: true, 3: false} {
		code, _ := totp.At(secret, counter+offset)
		if ok, err := totp.Verify(secret, code, now); ok != want || err != nil {
			t.Errorf("Verify(code %+d) = %v, %v, want %v", offset, ok, err, want)
		}
	}

	// A negative window is no window.
	totp.Window = -1
	code, _ := totp.At(secret, counter-1)
	if ok, _ := totp.Verify(secret, code, now); ok {
		t.Error("a window of -1 accepted the previous code")
	}
}

func TestVerifyRefusesOtherCodes(t *testing.T) {
	now := time.Unix(1700000000, 0)
	totp := google2fa.TOTP{Window: 1}
	code, _ := totp.Current(secret, now)

	for _, wrong := range []string{"", code[:5], code + "0", " " + code, "abcdef"} {
		if ok, err := totp.Verify(secret, wrong, now); ok || err != nil {
			t.Errorf("Verify(%q) = %v, %v, want false", wrong, ok, err)
		}
	}
	other, _ := totp.Current("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", now)
	if ok, _ := totp.Verify(secret, other, now); ok && other != code {
		t.Error("another secret's code passed")
	}
}

func TestVerifyNewerReturnsTheCounterAndRefusesOlderCodes(t *testing.T) {
	now := time.Unix(1700000000, 0)
	totp := google2fa.TOTP{Window: 1}
	counter := totp.Counter(now)
	previous, _ := totp.At(secret, counter-1)
	current, _ := totp.At(secret, counter)

	got, ok, err := totp.VerifyNewer(secret, current, 0, now)
	if got != counter || !ok || err != nil {
		t.Fatalf("first code = %d, %v, %v, want %d, true", got, ok, err, counter)
	}
	if _, ok, _ := totp.VerifyNewer(secret, current, got, now); ok {
		t.Error("the same code passed twice")
	}
	if _, ok, _ := totp.VerifyNewer(secret, previous, got, now); ok {
		t.Error("an older code passed after a newer one")
	}

	// A code at the start of the window can't pass twice either.
	first, ok, _ := totp.VerifyNewer(secret, previous, 0, now)
	if first != counter-1 || !ok {
		t.Fatalf("the window's first code = %d, %v, want %d, true", first, ok, counter-1)
	}
	if _, ok, _ := totp.VerifyNewer(secret, previous, first, now); ok {
		t.Error("the window's first code passed twice")
	}

	got, ok, _ = totp.VerifyNewer(secret, current, counter-1, now)
	if got != counter || !ok {
		t.Errorf("a code newer than the last = %d, %v, want %d, true", got, ok, counter)
	}
}

func TestSecretsMustBeBase32AndLongEnough(t *testing.T) {
	totp := google2fa.TOTP{}
	for secret, want := range map[string]error{
		"JBSWY3DPEHPK3PX":                          google2fa.ErrSecretTooShort,
		"JBSWY3DPEHPK3PX1":                         google2fa.ErrInvalidCharacters,
		"JBSWY3DP EHPK3PXP":                        google2fa.ErrInvalidCharacters,
		"JBSWY3DPEHPK3PXPJ":                        google2fa.ErrInvalidLength,
		"JBSWY3DPEHPK3PXPJBS":                      google2fa.ErrInvalidLength,
		"JBSWY3DPEHPK3PXPJBSWY3":                   google2fa.ErrInvalidLength,
		"JBSWY3DPEHPK3PXPJB":                       nil,
		"jbswy3dpehpk3pxp":                         nil,
		"JBSWY3DPEHPK3PXPJB======":                 nil,
		"JBSWY3DPEHPK3PXP":                         nil,
		"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBV": nil,
	} {
		if _, err := totp.At(secret, 1); !errors.Is(err, want) {
			t.Errorf("At(%q) = %v, want %v", secret, err, want)
		}
		if _, err := totp.Verify(secret, "123456", time.Now()); !errors.Is(err, want) {
			t.Errorf("Verify(%q) = %v, want %v", secret, err, want)
		}
	}

	lower, _ := totp.At("jbswy3dpehpk3pxp", 1)
	upper, _ := totp.At("JBSWY3DPEHPK3PXP", 1)
	if lower != upper {
		t.Errorf("lowercase secret = %q, uppercase = %q", lower, upper)
	}
}

func TestAnUnknownAlgorithmFails(t *testing.T) {
	totp := google2fa.TOTP{Algorithm: "MD5"}

	if _, err := totp.At(secret, 1); !errors.Is(err, google2fa.ErrInvalidAlgorithm) {
		t.Errorf("At = %v, want ErrInvalidAlgorithm", err)
	}
	if _, err := totp.Verify(secret, "123456", time.Now()); !errors.Is(err, google2fa.ErrInvalidAlgorithm) {
		t.Errorf("Verify = %v, want ErrInvalidAlgorithm", err)
	}
}

func TestGenerateSecretKey(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		key, err := google2fa.GenerateSecretKey(32)
		if err != nil {
			t.Fatal(err)
		}
		if len(key) != 32 || strings.Trim(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			t.Fatalf("key %q isn't 32 base32 characters", key)
		}
		if _, err := google2fa.DecodeSecret(key); err != nil {
			t.Fatalf("DecodeSecret(%q) = %v", key, err)
		}
		seen[key] = true
	}
	if len(seen) != 50 {
		t.Errorf("50 keys have %d different ones", len(seen))
	}
	// 1600 characters miss one of the 32 with a chance of about e^-50.
	all := strings.Join(slices.Collect(maps.Keys(seen)), "")
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" {
		if !strings.ContainsRune(all, c) {
			t.Errorf("no key has %c", c)
		}
	}

	if key, err := google2fa.GenerateSecretKey(16); len(key) != 16 || err != nil {
		t.Errorf("GenerateSecretKey(16) = %q, %v", key, err)
	}
	if _, err := google2fa.GenerateSecretKey(15); !errors.Is(err, google2fa.ErrSecretTooShort) {
		t.Errorf("GenerateSecretKey(15) = %v, want ErrSecretTooShort", err)
	}
}

func TestURLIsThePHPPackages(t *testing.T) {
	totp := google2fa.TOTP{}
	got := totp.URL("Acme & Co", "taylor+2fa@example.com", secret)
	want := "otpauth://totp/Acme%20%26%20Co:taylor%2B2fa%40example.com?secret=" + secret +
		"&issuer=Acme%20%26%20Co&algorithm=SHA1&digits=6&period=30"
	if got != want {
		t.Errorf("URL =\n%s\nwant\n%s", got, want)
	}

	totp = google2fa.TOTP{Algorithm: google2fa.SHA512, Digits: 8, Period: time.Minute}
	if got := totp.URL("Acme", "taylor", secret); !strings.HasSuffix(got, "&algorithm=SHA512&digits=8&period=60") {
		t.Errorf("URL = %s", got)
	}
}
