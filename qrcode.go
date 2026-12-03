package google2fa

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"html/template"
	"image"
	"image/color"
	"image/png"
	"strings"

	"rsc.io/qr"
)

// quietZone is the white border around a QR code, in modules, that
// scanners need to find it.
const quietZone = 4

// QRCodeSVG returns an SVG image, size pixels wide, of a QR code that holds
// text, such as a [TOTP.URL]. It's markup that a view prints as it is, so it's
// a template.HTML: the package writes every byte of it, none from text.
func QRCodeSVG(text string, size int) (template.HTML, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}

	modules := code.Size + 2*quietZone
	var path strings.Builder
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quietZone, y+quietZone)
			}
		}
	}

	return template.HTML(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#fff"/><path fill="#000" d="%s"/></svg>`,
		size, size, modules, modules, path.String())), nil
}

// QRCodePNG returns a PNG image of a QR code that holds text, about size
// pixels wide: each module takes a whole number of pixels, at least one.
func QRCodePNG(text string, size int) ([]byte, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}

	// rsc.io/qr has a PNG encoder of its own, but it fails at one pixel per
	// module, so the image is drawn here and encoded by image/png.
	modules := code.Size + 2*quietZone
	scale := max(size/modules, 1)
	img := image.NewPaletted(image.Rect(0, 0, modules*scale, modules*scale), color.Palette{color.White, color.Black})
	for y := range code.Size {
		for x := range code.Size {
			if !code.Black(x, y) {
				continue
			}
			for dy := range scale {
				for dx := range scale {
					img.SetColorIndex((x+quietZone)*scale+dx, (y+quietZone)*scale+dy, 1)
				}
			}
		}
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

// QRCodeInline returns a data: URL of [QRCodePNG], for an <img> tag's src. It's
// a template.URL, since html/template replaces other data: URLs with
// "#ZgotmplZ".
func QRCodeInline(text string, size int) (template.URL, error) {
	png, err := QRCodePNG(text, size)
	if err != nil {
		return "", err
	}

	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), nil
}
