// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package progress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// When the terminal size is not known, Detect keeps the 80 x 24 fallback for
// the live frame, but the header has the details only: no text logo.
func TestDetectUnknownWidthGivesDetailsOnlyHeader(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "not-a-terminal"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	term := Detect(f, func(string) string { return "" }, nil)
	if term.Width != 80 || term.Height != 24 {
		t.Errorf("size = %d x %d, want the 80 x 24 fallback", term.Width, term.Height)
	}
	d, _ := newTestDisplay(t, term, false)
	header := d.renderHeader()
	if strings.ContainsAny(header, "█╗╚") {
		t.Errorf("header has the text logo, want the details only:\n%s", header)
	}
	got := visible(header)
	for _, want := range []string{"  Kangal abc123\n", "  macOS Forensics\n", "  host       host1\n", "  collection run-1\n", "  output     x.tar\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("header has no %q:\n%s", want, got)
		}
	}
}
