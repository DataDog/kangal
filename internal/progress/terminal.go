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
	// ImageNone means the terminal cannot draw images: the header is text only.
	ImageNone ImageProtocol = iota
	// ImageKitty is the Kitty graphics protocol (kitty, Ghostty, WezTerm).
	ImageKitty
	// ImageITerm2 is the iTerm2 inline image protocol.
	ImageITerm2
)

// Terminal describes what the display can use on stderr.
type Terminal struct {
	Width, Height int
	// CellAspect is the cell height divided by the cell width. 0 means not
	// known; the display then uses 2.
	CellAspect float64
	TrueColor  bool
	NoColor    bool
	Image      ImageProtocol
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

// imageQuery asks the terminal three things. They are a Kitty graphics query
// for a 1 x 1 image, the terminal name and version (XTVERSION), and the
// primary device attributes. Almost all terminals answer the last one, so the
// reader knows when to stop. Otherwise the read stops after answerTimeout. A
// terminal that does not know a query does not answer it.
const imageQuery = "\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\\x1b[>q\x1b[c"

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

// imageFromAnswer reads the terminal's answer to imageQuery. A Kitty "OK"
// gives Kitty graphics; an XTVERSION answer that names iTerm2 gives iTerm2
// inline images.
func imageFromAnswer(answer []byte) ImageProtocol {
	switch {
	case bytes.Contains(answer, []byte("\x1b_Gi=31;OK")):
		return ImageKitty
	case bytes.Contains(answer, []byte("\x1bP>|iTerm2")):
		return ImageITerm2
	}
	return ImageNone
}
