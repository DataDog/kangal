// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package progress

import (
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}

// Size returns the width and height of the terminal f, in cells, or 80 x 24
// when the size is not known.
func Size(f *os.File) (width, height int) {
	width, height, _ = sizeKnown(f)
	return width, height
}

// sizeKnown returns the size as Size does, and also whether the terminal
// gave the size. When known is false, the size is the 80 x 24 fallback.
func sizeKnown(f *os.File) (width, height int, known bool) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 || ws.Row == 0 {
		return 80, 24, false
	}
	return int(ws.Col), int(ws.Row), true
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
// query, when not nil, asks the terminal on /dev/tty which image protocol it
// has. The environment is only a hint: sudo removes most of it.
func Detect(f *os.File, getenv func(string) string, query func() ImageProtocol) Terminal {
	width, height, known := sizeKnown(f)
	t := Terminal{Width: width, Height: height, WidthKnown: known, CellAspect: cellAspect(f)}
	t.NoColor = getenv("NO_COLOR") != ""
	if t.NoColor {
		return t // no colour: no logo image
	}
	t.Image = imageFromEnv(getenv)
	if t.Image == ImageNone && query != nil {
		t.Image = query()
	}
	colorTerm := strings.ToLower(getenv("COLORTERM"))
	t.TrueColor = colorTerm == "truecolor" || colorTerm == "24bit" || t.Image != ImageNone
	return t
}

// flushInput is FREAD from <sys/fcntl.h>: TIOCFLUSH with it drops the
// pending input.
const flushInput = 0x1

// QueryImage asks the terminal on /dev/tty which image protocol it has. It
// works also under sudo, which removes the environment. It asks only when
// this process is in the terminal's foreground process group, because a
// background job that changes the terminal mode is stopped.
func QueryImage() ImageProtocol {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return ImageNone
	}
	defer tty.Close()
	fd := int(tty.Fd())
	// Use blocking mode, so that VTIME bounds each read. tty.Fd() also sets
	// it, but this code must not depend on that side effect.
	if err := unix.SetNonblock(fd, false); err != nil {
		return ImageNone
	}
	if pgrp, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP); err != nil || pgrp != unix.Getpgrp() {
		return ImageNone
	}
	saved, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return ImageNone
	}
	raw := *saved
	raw.Lflag &^= unix.ICANON | unix.ECHO
	raw.Cc[unix.VMIN] = 0
	raw.Cc[unix.VTIME] = 1 // each read waits at most 0.1 s
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &raw); err != nil {
		return ImageNone
	}
	defer func() {
		// The reader waits for the whole answer. The flush drops what is
		// left, and also the keys that the user typed in this short time.
		// An answer that comes after the wait can still reach the shell.
		_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, flushInput)
		_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, saved)
	}()
	if _, err := tty.WriteString(imageQuery); err != nil {
		return ImageNone
	}
	// unix.Read on the descriptor, not tty.Read: VTIME then bounds each
	// read, with no help from the Go poller. An interrupted read returns 0
	// bytes, and readAnswer checks its deadline before the next read.
	read := func(buf []byte) (int, error) {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) {
			return 0, nil
		}
		return max(n, 0), err
	}
	return imageFromAnswer(readAnswer(read, time.Now, answerTimeout))
}
