// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	"bytes"
	"strings"
	"time"
)

// ImageProtocol is the way a terminal can draw the PNG logo.
type ImageProtocol int

const (
	// ImageNone means the terminal cannot draw images: the header shows the
	// text logo when the terminal is wide enough, and only the details when
	// it is not.
	ImageNone ImageProtocol = iota
	// ImageKitty is the Kitty graphics protocol (kitty, Ghostty, WezTerm).
	ImageKitty
	// ImageITerm2 is the iTerm2 inline image protocol.
	ImageITerm2
)

// Terminal describes what the display can use on stderr.
type Terminal struct {
	// Width and Height are the terminal size in cells. When the size is not
	// known, they are the 80 x 24 fallback from Size.
	Width, Height int
	// WidthKnown is true when the terminal gave its width. When it is false,
	// the live frame uses the fallback width, but the header has no text
	// logo.
	WidthKnown bool
	// CellAspect is the cell height divided by the cell width. 0 means not
	// known; the display then uses 2.
	CellAspect float64
	TrueColor  bool
	NoColor    bool
	Image      ImageProtocol
}

// TrueColorEnv reports whether COLORTERM says that the terminal has 24-bit
// colour.
func TrueColorEnv(getenv func(string) string) bool {
	colorTerm := strings.ToLower(getenv("COLORTERM"))
	return colorTerm == "truecolor" || colorTerm == "24bit"
}

// Tan gives the escape sequence of the Kangal title colour: 24-bit when
// trueColor is true, else colour 180 of the 256-colour palette. The progress
// display, kangal list and the help use it.
func Tan(trueColor bool) string {
	if trueColor {
		return "\x1b[38;2;201;164;108m"
	}
	return "\x1b[38;5;180m"
}

func imageFromEnv(getenv func(string) string) ImageProtocol {
	term := getenv("TERM")
	program := getenv("TERM_PROGRAM")
	switch {
	case getenv("KITTY_WINDOW_ID") != "", term == "xterm-kitty", term == "xterm-ghostty",
		strings.EqualFold(program, "ghostty"), strings.EqualFold(program, "WezTerm"):
		return ImageKitty
	case program == "iTerm.app", getenv("LC_TERMINAL") == "iTerm2":
		return ImageITerm2
	}
	return ImageNone
}

// imageQuery asks the terminal for two answers. XTVERSION (CSI > q) gives
// the terminal name and version. The primary device attributes (CSI c) tell
// the reader when to stop, because almost all terminals answer them. If no
// device attributes come, the read stops after answerTimeout. A terminal
// ignores a CSI query that it does not know. The query has no Kitty graphics
// query: that is an APC sequence, and Terminal.app prints the payload of an
// APC sequence.
const imageQuery = "\x1b[>q\x1b[c"

// answerTimeout bounds the wait for the terminal's answer to imageQuery.
// The reader waits for the device attributes answer, which most terminals
// send at once. Each read can wait 0.1 s more, so the wait is at most about
// 1.1 s. An answer that comes later, on a very slow link, can still reach
// the shell.
const answerTimeout = time.Second

// readAnswer reads the answer to imageQuery with read. It stops when the
// device attributes answer is complete or when timeout passes. read returns
// 0 bytes when no byte came in its wait (VTIME) or when a signal interrupted
// it.
func readAnswer(read func([]byte) (int, error), now func() time.Time, timeout time.Duration) []byte {
	var answer []byte
	buf := make([]byte, 256)
	deadline := now().Add(timeout)
	for now().Before(deadline) {
		n, err := read(buf)
		if n > 0 {
			answer = append(answer, buf[:n]...)
		}
		if err != nil || daComplete(answer) {
			break
		}
	}
	return answer
}

// daComplete reports whether answer holds a complete device attributes
// answer after its last ESC [ ?: digits and semicolons, then c.
func daComplete(answer []byte) bool {
	i := bytes.LastIndex(answer, []byte("\x1b[?"))
	if i < 0 {
		return false
	}
	for _, c := range answer[i+3:] {
		switch {
		case c >= '0' && c <= '9', c == ';':
		case c == 'c':
			return true
		default:
			return false
		}
	}
	return false
}

// xtversionPrefix starts the XTVERSION answer: DCS > | name ST.
const xtversionPrefix = "\x1bP>|"

// imageFromAnswer reads the terminal name from the XTVERSION answer in
// answer. kitty, Ghostty and WezTerm give Kitty graphics. iTerm2 gives iTerm2
// inline images. A different name, or no XTVERSION answer, gives no image.
func imageFromAnswer(answer []byte) ImageProtocol {
	i := bytes.Index(answer, []byte(xtversionPrefix))
	if i < 0 {
		return ImageNone
	}
	name := strings.ToLower(string(answer[i+len(xtversionPrefix):]))
	switch {
	case strings.HasPrefix(name, "kitty"), strings.HasPrefix(name, "ghostty"), strings.HasPrefix(name, "wezterm"):
		return ImageKitty
	case strings.HasPrefix(name, "iterm2"):
		return ImageITerm2
	}
	return ImageNone
}
