// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"math"
	"strings"
)

// logoPNG is docs/kangal.png scaled down to 160 x 184 pixels.
//
//go:embed logo.png
var logoPNG []byte

// logoRows is the logo height in terminal rows. It is a little taller than
// the five header lines of a short path, so the logo anchors the header.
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
// With cols 0 it gives no width, so the terminal keeps the shape of the
// image; otherwise the image takes cols columns. C=1 keeps the cursor where
// it was, so the caller can write the details next to it.
func kittyLogo(cols int) string {
	width := ""
	if cols > 0 {
		width = fmt.Sprintf("c=%d,", cols)
	}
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
			fmt.Fprintf(&b, "\x1b_Ga=T,f=100,%sr=%d,C=1,q=2,m=%d;%s\x1b\\", width, logoRows, more, data[i:end])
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

// textLogo is the Kangal name in the "ANSI Shadow" font. The header shows it
// when the terminal cannot draw images. Each row is textLogoWidth cells wide:
// the short rows end in spaces. The art assumes that each box-drawing
// character takes one terminal cell.
const textLogo = "" +
	"██╗  ██╗ █████╗ ███╗   ██╗ ██████╗  █████╗ ██╗     \n" +
	"██║ ██╔╝██╔══██╗████╗  ██║██╔════╝ ██╔══██╗██║     \n" +
	"█████╔╝ ███████║██╔██╗ ██║██║  ███╗███████║██║     \n" +
	"██╔═██╗ ██╔══██║██║╚██╗██║██║   ██║██╔══██║██║     \n" +
	"██║  ██╗██║  ██║██║ ╚████║╚██████╔╝██║  ██║███████╗\n" +
	"╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝"

// Size of textLogo in terminal cells.
const (
	textLogoWidth  = 51
	textLogoHeight = 6
)
