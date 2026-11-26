// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestBaseDirName(t *testing.T) {
	// A non-UTC zone proves that the name uses UTC.
	start := time.Date(2026, 11, 16, 8, 38, 23, 0, time.FixedZone("CET", 3600))
	if got, want := baseDirName(start, "Analyst-MBP.local"), "20261116-073823-analyst-mbp-kangal"; got != want {
		t.Errorf("baseDirName() = %q, want %q", got, want)
	}
	if got, want := baseDirName(start, ""), "20261116-073823-kangal"; got != want {
		t.Errorf("baseDirName(empty host) = %q, want %q", got, want)
	}
}

func TestHostLabel(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{name: "local suffix removed", host: "Analyst-MBP.local", want: "analyst-mbp"},
		{name: "upper case local suffix removed", host: "HOST.LOCAL", want: "host"},
		{name: "trailing root dot", host: "host.local.", want: "host"},
		{name: "surrounding white space", host: " Host.local\n", want: "host"},
		{name: "fqdn kept", host: "host1.corp.example.com", want: "host1.corp.example.com"},
		{name: "spaces and symbols", host: "Analyst's MacBook Pro", want: "analyst-s-macbook-pro"},
		{name: "path separators", host: "../evil/host", want: "evil-host"},
		{name: "control bytes", host: "a\x00b\x1fc", want: "a-b-c"},
		{name: "leading dash", host: "-host", want: "host"},
		{name: "unicode letter", host: "café", want: "caf"},
		{name: "kelvin sign does not become k", host: "Kelvin", want: "elvin"},
		{name: "empty", host: "", want: ""},
		{name: "only symbols", host: "...", want: ""},
		{name: "only local", host: ".local", want: ""},
		{name: "63 bytes kept", host: strings.Repeat("a", 63), want: strings.Repeat("a", 63)},
		{name: "64 bytes cut", host: strings.Repeat("a", 64), want: strings.Repeat("a", 63)},
		{name: "cut does not end in dash", host: strings.Repeat("a", 62) + "-" + strings.Repeat("b", 10), want: strings.Repeat("a", 62)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hostLabel(test.host); got != test.want {
				t.Errorf("hostLabel(%q) = %q, want %q", test.host, got, test.want)
			}
		})
	}
}

func TestNewWriterNamesDirectoryWithHostAndStartTime(t *testing.T) {
	t.Chdir(t.TempDir())
	start := time.Date(2026, 11, 16, 8, 38, 23, 0, time.UTC)
	w, err := NewWriter(Config{Hostname: "Build-Host.local", StartedAt: start, NoArchive: true})
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	mw, ok := w.(*multiWriter)
	if !ok {
		t.Fatalf("NewWriter() = %T, want *multiWriter", w)
	}
	if want := "20261116-083823-build-host-kangal"; mw.baseDir != want {
		t.Errorf("baseDir = %q, want %q", mw.baseDir, want)
	}
	if info, err := os.Stat(mw.baseDir); err != nil || !info.IsDir() {
		t.Errorf("base directory not created: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
}
