// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"fmt"
	"image/color"
	"image/png"
	"math"
	"strings"
)

// logoPNG is docs/kangal.png scaled down to 160 x 184 pixels.
//
//go:embed logo.png
var logoPNG []byte

// logoRows is the logo height in terminal rows. It is a little taller than
// the five header lines, so the logo anchors the header.
const logoRows = 7

// Size of the embedded PNG in pixels.
const (
	logoPixelsW = 160
	logoPixelsH = 184
)

// logoCols returns the logo width in cells that keeps the shape of the PNG.
// aspect is the cell height divided by the cell width; 0 means 2, the usual
// cell shape.
func logoCols(aspect float64) int {
	if aspect <= 0 {
		aspect = 2
	}
	return max(int(math.Round(logoRows*aspect*logoPixelsW/logoPixelsH)), 1)
}

// kittyLogo draws the PNG with the Kitty graphics protocol in logoRows rows.
// It gives no width, so the terminal keeps the shape of the image. C=1 keeps
// the cursor where it was, so the caller can write the details next to it.
func kittyLogo() string {
	data := base64.StdEncoding.EncodeToString(logoPNG)
	var b strings.Builder
	const chunk = 4096
	for i := 0; i < len(data); i += chunk {
		end := min(i+chunk, len(data))
		more := 0
		if end < len(data) {
			more = 1
		}
		if i == 0 {
			fmt.Fprintf(&b, "\x1b_Ga=T,f=100,r=%d,C=1,q=2,m=%d;%s\x1b\\", logoRows, more, data[i:end])
		} else {
			fmt.Fprintf(&b, "\x1b_Gm=%d;%s\x1b\\", more, data[i:end])
		}
	}
	return b.String()
}

// iterm2Logo draws the PNG with the iTerm2 inline image protocol in a box of
// cols x logoRows cells, keeping its shape. The cursor moves below the image.
func iterm2Logo(cols int) string {
	return fmt.Sprintf("\x1b]1337;File=inline=1;width=%d;height=%d;preserveAspectRatio=1;size=%d:%s\a",
		cols, logoRows, len(logoPNG), base64.StdEncoding.EncodeToString(logoPNG))
}

// halfBlockLogo draws the logo in logoRows lines of cols cells. Each
// cell is "▀": the upper pixel is the text colour and the lower pixel is the
// background colour. A transparent pixel keeps the terminal background.
func halfBlockLogo(cols int, trueColor bool) ([]string, error) {
	img, err := png.Decode(bytes.NewReader(logoPNG))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	// Each cell holds two pixels, one above the other. cols comes from
	// logoCols, so the grid keeps the shape of the PNG.
	pixelsW, pixelsH := cols, logoRows*2
	sample := func(px, py int) (color.NRGBA, bool) {
		x0, x1 := b.Min.X+px*b.Dx()/pixelsW, b.Min.X+(px+1)*b.Dx()/pixelsW
		y0, y1 := b.Min.Y+py*b.Dy()/pixelsH, b.Min.Y+(py+1)*b.Dy()/pixelsH
		var r, g, bl, a, n uint64
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				c := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
				r += uint64(c.R) * uint64(c.A)
				g += uint64(c.G) * uint64(c.A)
				bl += uint64(c.B) * uint64(c.A)
				a += uint64(c.A)
				n++
			}
		}
		if n == 0 || a/n < 96 { // mostly transparent
			return color.NRGBA{}, false
		}
		return color.NRGBA{R: uint8(r / a), G: uint8(g / a), B: uint8(bl / a), A: 255}, true
	}
	lines := make([]string, 0, logoRows)
	for row := 0; row < logoRows; row++ {
		var line strings.Builder
		for col := 0; col < cols; col++ {
			top, topOK := sample(col, row*2)
			bottom, bottomOK := sample(col, row*2+1)
			switch {
			case topOK && bottomOK:
				line.WriteString(fg(top, trueColor) + bg(bottom, trueColor) + "▀")
			case topOK:
				line.WriteString(fg(top, trueColor) + "▀")
			case bottomOK:
				line.WriteString(fg(bottom, trueColor) + "▄")
			default:
				line.WriteString(" ")
			}
			line.WriteString(reset)
		}
		lines = append(lines, line.String())
	}
	return lines, nil
}

func fg(c color.NRGBA, trueColor bool) string {
	if trueColor {
		return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", c.R, c.G, c.B)
	}
	return fmt.Sprintf("\x1b[38;5;%dm", ansi256(c))
}

func bg(c color.NRGBA, trueColor bool) string {
	if trueColor {
		return fmt.Sprintf("\x1b[48;2;%d;%d;%dm", c.R, c.G, c.B)
	}
	return fmt.Sprintf("\x1b[48;5;%dm", ansi256(c))
}

// ansi256 maps c to the nearest colour of the 6 x 6 x 6 cube of the 256
// colour palette.
func ansi256(c color.NRGBA) int {
	q := func(v uint8) int { return (int(v)*5 + 127) / 255 }
	return 16 + 36*q(c.R) + 6*q(c.G) + q(c.B)
}
