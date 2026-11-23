// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"io"
	"os"
	"regexp"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/progress"
)

const (
	escReset = "\x1b[0m"
	escBold  = "\x1b[1m"
	escRed   = "\x1b[31m"
)

// escapePattern matches an ANSI SGR sequence, such as a colour.
var escapePattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// style adds colour to the text of kangal list and of the help. The zero
// style adds no colour.
type style struct {
	on        bool
	trueColor bool
}

// isTerminal reports whether f is a terminal. Tests replace it.
var isTerminal = progress.IsTerminal

// newStyle gives the style for output w. It adds colour only when w is a
// terminal, NO_COLOR is not set and TERM is not "dumb".
func newStyle(w io.Writer, getenv func(string) string) style {
	f, ok := w.(*os.File)
	if !ok || !isTerminal(f) || getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return style{}
	}
	return style{on: true, trueColor: progress.TrueColorEnv(getenv)}
}

func (s style) paint(code, text string) string {
	if !s.on || text == "" {
		return text
	}
	return code + text + escReset
}

// title is for a section title, such as "Groups:" or "Usage:": bold, in the
// Kangal title colour.
func (s style) title(text string) string {
	return s.paint(escBold+progress.Tan(s.trueColor), text)
}

// name is for a group, category, command or flag name: bold.
func (s style) name(text string) string { return s.paint(escBold, text) }

// warn is for the large-output marker: bold red.
func (s style) warn(text string) string { return s.paint(escBold+escRed, text) }

// stripEscapes removes the ANSI SGR sequences from s.
func stripEscapes(s string) string { return escapePattern.ReplaceAllString(s, "") }

// visibleWidth counts the runes of s without its ANSI SGR sequences.
func visibleWidth(s string) int { return utf8.RuneCountInString(stripEscapes(s)) }
