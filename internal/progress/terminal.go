// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ImageProtocol is the way a terminal can draw the PNG logo.
type ImageProtocol int

const (
	// ImageNone means the terminal draws the half-block logo.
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

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}

// Size returns the width and height of the terminal f, in cells, or 80 x 24
// when the size is not known.
func Size(f *os.File) (width, height int) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

// cellAspect returns the cell height divided by the cell width of the
// terminal f, from the pixel size that the terminal reports, or 0.
func cellAspect(f *os.File) float64 {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 || ws.Row == 0 || ws.Xpixel == 0 || ws.Ypixel == 0 {
		return 0
	}
	return (float64(ws.Ypixel) / float64(ws.Row)) / (float64(ws.Xpixel) / float64(ws.Col))
}

// Detect describes the terminal on f. getenv gives the environment, and
// query, when not nil, asks the terminal on /dev/tty for Kitty graphics
// support. The environment is only a hint: sudo removes most of it.
func Detect(f *os.File, getenv func(string) string, query func() bool) Terminal {
	width, height := Size(f)
	t := Terminal{Width: width, Height: height, CellAspect: cellAspect(f)}
	t.NoColor = getenv("NO_COLOR") != ""
	if t.NoColor {
		return t // no colour: no logo image and no coloured blocks
	}
	t.Image = imageFromEnv(getenv)
	if t.Image == ImageNone && query != nil && query() {
		t.Image = ImageKitty
	}
	colorTerm := strings.ToLower(getenv("COLORTERM"))
	t.TrueColor = colorTerm == "truecolor" || colorTerm == "24bit" || t.Image != ImageNone
	return t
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

// flushInput is FREAD from <sys/fcntl.h>: TIOCFLUSH with it drops the
// pending input.
const flushInput = 0x1

// kittyQuery is a Kitty graphics query for a 1 x 1 image, followed by a
// primary device attributes request. Every terminal answers the second one,
// so the reader knows when to stop.
const kittyQuery = "\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\\x1b[c"

// QueryKitty asks the terminal on /dev/tty whether it supports Kitty
// graphics. It waits about timeout for the answer. It asks only when this
// process is in the terminal's foreground process group: a background job
// that changes the terminal mode would be stopped.
func QueryKitty(timeout time.Duration) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	fd := int(tty.Fd())
	if pgrp, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP); err != nil || pgrp != unix.Getpgrp() {
		return false
	}
	saved, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return false
	}
	raw := *saved
	raw.Lflag &^= unix.ICANON | unix.ECHO
	raw.Cc[unix.VMIN] = 0
	raw.Cc[unix.VTIME] = 1 // wait at most 0.1 s for each read
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &raw); err != nil {
		return false
	}
	defer func() {
		// Drop an answer that came too late, so it does not reach the shell.
		_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, flushInput)
		_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, saved)
	}()
	if _, err := tty.WriteString(kittyQuery); err != nil {
		return false
	}
	var answer []byte
	buf := make([]byte, 256)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		n, err := tty.Read(buf)
		answer = append(answer, buf[:n]...)
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
		if bytes.Contains(answer, []byte("\x1b[?")) && bytes.HasSuffix(bytes.TrimRight(answer, "\x00"), []byte("c")) {
			break
		}
	}
	return bytes.Contains(answer, []byte("\x1b_Gi=31;OK"))
}
