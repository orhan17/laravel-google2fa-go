package google2fa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Algorithm is the HMAC hash function of the one-time passwords.
type Algorithm string

// The algorithms that RFC 6238 names. Google Authenticator and most other
// apps support only SHA1, the default.
const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
	SHA512 Algorithm = "SHA512"
)

// MinSecretLength is the shortest secret, in base32 characters, that the
// package accepts: 16 characters hold 80 bits, and the PHP package refuses
// fewer.
const MinSecretLength = 16

// alphabet is the base32 alphabet of RFC 4648.
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

var (
	// ErrSecretTooShort means a secret has fewer than MinSecretLength
	// characters.
	ErrSecretTooShort = errors.New("google2fa: the secret key is too short, it must have at least 16 base32 characters")
	// ErrInvalidCharacters means a secret isn't base32.
	ErrInvalidCharacters = errors.New("google2fa: the secret key has characters that aren't base32 (A-Z and 2-7)")
	// ErrInvalidLength means a secret's length isn't one that base32 text
	// can have: 1, 3 or 6 characters past a multiple of 8 don't make whole
	// bytes.
	ErrInvalidLength = errors.New("google2fa: the secret key's length isn't one that base32 text can have")
	// ErrInvalidAlgorithm means a TOTP's Algorithm isn't SHA1, SHA256 or
	// SHA512.
	ErrInvalidAlgorithm = errors.New("google2fa: the algorithm must be SHA1, SHA256 or SHA512")
)

// TOTP generates and checks time-based one-time passwords (RFC 6238), the
// codes that Google Authenticator and similar apps show. The zero value uses
// the apps' defaults: SHA1, 6 digits, a new code every 30 seconds, and no
// window.
type TOTP struct {
	// Algorithm is the HMAC hash function. It defaults to SHA1.
	Algorithm Algorithm
	// Digits is the length of a code. It defaults to 6.
	Digits int
	// Period is how long each code lasts. It defaults to 30 seconds.
	Period time.Duration
	// Window is how many codes before and after the current one Verify
	// also accepts, for clocks that drift and users who type slowly.
	Window int
}

func (t TOTP) digits() int {
	if t.Digits <= 0 {
		return 6
	}

	return t.Digits
}

func (t TOTP) period() time.Duration {
	if t.Period < time.Second {
		return 30 * time.Second
	}

	return t.Period
}

func (t TOTP) algorithm() Algorithm {
	if t.Algorithm == "" {
		return SHA1
	}

	return t.Algorithm
}

func (t TOTP) hash() (func() hash.Hash, error) {
	switch t.algorithm() {
	case SHA1:
		return sha1.New, nil
	case SHA256:
		return sha256.New, nil
	case SHA512:
		return sha512.New, nil
	}

	return nil, ErrInvalidAlgorithm
}

// Counter returns the number of periods from the Unix epoch to now: the
// counter of the code that is current at now.
func (t TOTP) Counter(now time.Time) int64 {
	return now.Unix() / int64(t.period()/time.Second)
}

// At returns the code of secret, a base32 string, for counter (RFC 4226).
func (t TOTP) At(secret string, counter int64) (string, error) {
	key, err := DecodeSecret(secret)
	if err != nil {
		return "", err
	}
	newHash, err := t.hash()
	if err != nil {
		return "", err
	}

	return t.at(newHash, key, counter), nil
}

// at returns the code of key for counter.
func (t TOTP) at(newHash func() hash.Hash, key []byte, counter int64) string {
	mac := hmac.New(newHash, key)
	_ = binary.Write(mac, binary.BigEndian, counter)
	sum := mac.Sum(nil)

	// Dynamic truncation: the low four bits of the last byte pick four
	// bytes, and the top bit of those is dropped.
	offset := sum[len(sum)-1] & 0xf
	value := int64(binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff)

	digits := t.digits()
	if digits < 10 {
		value %= pow10(digits)
	}

	return fmt.Sprintf("%0*d", digits, value)
}

func pow10(n int) int64 {
	p := int64(1)
	for range n {
		p *= 10
	}

	return p
}

// Current returns the code of secret that is current at now.
func (t TOTP) Current(secret string, now time.Time) (string, error) {
	return t.At(secret, t.Counter(now))
}

// Verify reports whether code is secret's code at now, or one of the Window
// codes before or after it.
func (t TOTP) Verify(secret, code string, now time.Time) (bool, error) {
	_, ok, err := t.find(secret, code, now, nil)

	return ok, err
}

// VerifyNewer is Verify for a code that must be newer than the code a user
// typed last time, whose counter is last, so the same code can't be used
// twice. It returns the counter of the code to remember for next time. Pass
// a last of 0 for a user's first code.
func (t TOTP) VerifyNewer(secret, code string, last int64, now time.Time) (counter int64, ok bool, err error) {
	return t.find(secret, code, now, &last)
}

// find looks for code among the window's codes, and only among those after
// last when last isn't nil.
func (t TOTP) find(secret, code string, now time.Time, last *int64) (int64, bool, error) {
	key, err := DecodeSecret(secret)
	if err != nil {
		return 0, false, err
	}
	newHash, err := t.hash()
	if err != nil {
		return 0, false, err
	}

	window := int64(max(t.Window, 0))
	current := t.Counter(now)
	from := current - window
	if last != nil && *last+1 > from {
		from = *last + 1
	}
	for counter := from; counter <= current+window; counter++ {
		if subtle.ConstantTimeCompare([]byte(t.at(newHash, key, counter)), []byte(code)) == 1 {
			return counter, true, nil
		}
	}

	return 0, false, nil
}

// URL returns the otpauth:// URL that authenticator apps read from a QR
// code: the issuer (your company or application), the account holder (like
// the user's email), and the secret, with the TOTP's algorithm, digits and
// period.
func (t TOTP) URL(issuer, holder, secret string) string {
	query := strings.Join([]string{
		"secret=" + secret,
		"issuer=" + rawURLEncode(issuer),
		"algorithm=" + string(t.algorithm()),
		"digits=" + strconv.Itoa(t.digits()),
		"period=" + strconv.Itoa(int(t.period()/time.Second)),
	}, "&")

	return "otpauth://totp/" + rawURLEncode(issuer) + ":" + rawURLEncode(holder) + "?" + query
}

// rawURLEncode escapes text as PHP's rawurlencode does: everything but
// letters, digits and -_.~, with spaces as %20.
func rawURLEncode(text string) string {
	return strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
}

// GenerateSecretKey returns a random base32 secret of length characters, to
// store for a user who turns on two-factor authentication. Each character
// holds 5 bits, so the PHP package's default of 32 characters holds 160 bits,
// the size RFC 4226 recommends.
func GenerateSecretKey(length int) (string, error) {
	if length < MinSecretLength {
		return "", ErrSecretTooShort
	}

	random := make([]byte, length)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	secret := make([]byte, length)
	for i, b := range random {
		// 256 is a multiple of 32, so every character is equally likely.
		secret[i] = alphabet[b%32]
	}

	return string(secret), nil
}

// DecodeSecret returns the bytes of a base32 secret, in either case, with or
// without padding.
func DecodeSecret(secret string) ([]byte, error) {
	secret = strings.TrimRight(strings.ToUpper(secret), "=")
	if strings.ContainsFunc(secret, func(r rune) bool { return !strings.ContainsRune(alphabet, r) }) {
		return nil, ErrInvalidCharacters
	}
	if len(secret) < MinSecretLength {
		return nil, ErrSecretTooShort
	}

	switch len(secret) % 8 {
	case 1, 3, 6:
		// Go's decoder drops such a tail, so two secrets would give the
		// same key.
		return nil, ErrInvalidLength
	}

	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
}
