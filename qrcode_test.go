package google2fa_test

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"regexp"
	"strconv"
	"strings"
	"testing"

	google2fa "github.com/orhan17/laravel-google2fa-go"
)

const provisioning = "otpauth://totp/Acme:taylor%40example.com?secret=" + secret + "&issuer=Acme&algorithm=SHA1&digits=6&period=30"

func TestQRCodePNGHasAQuietZoneAndFinderPatterns(t *testing.T) {
	raw, err := google2fa.QRCodePNG(provisioning, 200)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	width := img.Bounds().Dx()
	if width > 200 || width < 100 || width != img.Bounds().Dy() {
		t.Fatalf("image is %v, want a square of about 200 pixels", img.Bounds())
	}
	black := func(x, y int) bool {
		r, _, _, _ := img.At(x, y).RGBA()
		return r < 0x8000
	}
	// The QR code's version decides its modules, with 4 white ones of
	// quiet zone on each side, and a black finder pattern in three corners.
	n := modules(t)
	scale := width / n
	if width%n != 0 {
		t.Fatalf("width %d isn't a multiple of %d modules", width, n)
	}
	if black(0, 0) || black(3*scale, 3*scale) || black((n-1)*scale, (n-1)*scale) {
		t.Error("the quiet zone isn't white")
	}
	for _, corner := range [][2]int{{4, 4}, {n - 5, 4}, {4, n - 5}} {
		// A finder pattern is a black ring, a white ring and a black
		// center: its outer corner and its center are black.
		if !black(corner[0]*scale, corner[1]*scale) {
			t.Errorf("no finder pattern at module %v", corner)
		}
	}
	if !black(7*scale, 7*scale) || black(5*scale, 5*scale) {
		t.Error("the top left finder pattern isn't ring-shaped")
	}
}

// modules returns how many modules wide the test's QR code is, with its
// quiet zone, as the SVG's viewBox says.
func modules(t *testing.T) int {
	t.Helper()

	svg, err := google2fa.QRCodeSVG(provisioning, 200)
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`viewBox="0 0 (\d+) (\d+)"`).FindStringSubmatch(string(svg))
	if match == nil || match[1] != match[2] {
		t.Fatalf("SVG has no square viewBox: %.200s", svg)
	}
	n, _ := strconv.Atoi(match[1])
	if (n-8-17)%4 != 0 {
		t.Fatalf("%d modules with the quiet zone isn't a QR code's size", n)
	}

	return n
}

func TestQRCodePNGIsAtLeastOnePixelPerModule(t *testing.T) {
	raw, err := google2fa.QRCodePNG(provisioning, 1)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if n := modules(t); img.Bounds().Dx() != n {
		t.Errorf("width = %d, want %d", img.Bounds().Dx(), n)
	}
}

func TestQRCodeSVGDrawsTheSameModules(t *testing.T) {
	svg, err := google2fa.QRCodeSVG(provisioning, 200)
	if err != nil {
		t.Fatal(err)
	}
	s := string(svg)
	for _, want := range []string{`width="200"`, `height="200"`, `<rect width="100%" height="100%" fill="#fff"/>`} {
		if !strings.Contains(s, want) {
			t.Errorf("SVG lacks %s: %.200s", want, s)
		}
	}

	n := modules(t)
	raw, _ := google2fa.QRCodePNG(provisioning, 1)
	img, _ := png.Decode(bytes.NewReader(raw))
	black := 0
	for y := range n {
		for x := range n {
			if r, _, _, _ := img.At(x, y).RGBA(); r < 0x8000 {
				black++
				if !strings.Contains(s, "M"+strconv.Itoa(x)+" "+strconv.Itoa(y)+"h1v1h-1z") {
					t.Fatalf("SVG lacks the black module at %d, %d", x, y)
				}
			}
		}
	}
	if got := strings.Count(s, "h1v1h-1z"); got != black || black == 0 {
		t.Errorf("SVG has %d black modules, the PNG %d", got, black)
	}
}

func TestQRCodeInlineIsADataURLOfThePNG(t *testing.T) {
	inline, err := google2fa.QRCodeInline(provisioning, 200)
	if err != nil {
		t.Fatal(err)
	}
	encoded, ok := strings.CutPrefix(string(inline), "data:image/png;base64,")
	if !ok {
		t.Fatalf("inline = %.40s", inline)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := google2fa.QRCodePNG(provisioning, 200)
	if !bytes.Equal(raw, want) {
		t.Error("the data URL doesn't hold QRCodePNG's image")
	}
}

func TestQRCodesRefuseTextThatDoesntFit(t *testing.T) {
	long := strings.Repeat("x", 5000)
	if _, err := google2fa.QRCodePNG(long, 200); err == nil {
		t.Error("QRCodePNG encoded 5000 bytes")
	}
	if _, err := google2fa.QRCodeSVG(long, 200); err == nil {
		t.Error("QRCodeSVG encoded 5000 bytes")
	}
	if _, err := google2fa.QRCodeInline(long, 200); err == nil {
		t.Error("QRCodeInline encoded 5000 bytes")
	}
}
