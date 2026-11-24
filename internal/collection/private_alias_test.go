// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import "testing"

func TestPrivateAliasPath(t *testing.T) {
	for path, want := range map[string]string{
		"/etc":                     "/private/etc",
		"/etc/pam.d/sudo":          "/private/etc/pam.d/sudo",
		"/tmp":                     "/private/tmp",
		"/tmp/.x/pam_evil.so":      "/private/tmp/.x/pam_evil.so",
		"/var":                     "/private/var",
		"/var/tmp/.x/pam_evil.so":  "/private/var/tmp/.x/pam_evil.so",
		"/private/var/db":          "/private/var/db",
		"/variable/x":              "/variable/x",
		"/etcetera":                "/etcetera",
		"/tmpfile":                 "/tmpfile",
		"/usr/lib/pam/pam_tid.so":  "/usr/lib/pam/pam_tid.so",
		"/Users/alice/var/tmp/etc": "/Users/alice/var/tmp/etc",
		"var/tmp":                  "var/tmp",
		"":                         "",
	} {
		if got := PrivateAliasPath(path); got != want {
			t.Errorf("PrivateAliasPath(%q) = %q, want %q", path, got, want)
		}
	}
}
