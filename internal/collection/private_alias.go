// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import "strings"

// PrivateAliasPath maps /etc, /tmp and /var, and the paths under them, to
// the /private form. On macOS these three are system symlinks to
// /private/etc, /private/tmp and /private/var, and the file services do not
// follow a symlink in a path. Other paths are returned as they are. The
// caller cleans the path first.
func PrivateAliasPath(path string) string {
	for _, alias := range []string{"/etc", "/tmp", "/var"} {
		if path == alias || strings.HasPrefix(path, alias+"/") {
			return "/private" + path
		}
	}
	return path
}
