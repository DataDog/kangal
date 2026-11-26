// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"strings"
	"time"
)

// maxHostLabelBytes is the maximum length of the host part of a base
// directory name.
const maxHostLabelBytes = 63

// baseDirName returns the name of one run's base directory:
// YYYYMMDD-HHMMSS-<host>-kangal, with startedAt in UTC. The timestamp comes
// first, so names sort by start time. The host part is a file-safe form of
// host (see hostLabel). It helps to find the source host, but it is not
// unique: different hostnames can give the same label. Records keep the exact
// hostname in their hostname field. When no permitted character remains, the
// name is YYYYMMDD-HHMMSS-kangal.
func baseDirName(startedAt time.Time, host string) string {
	name := startedAt.UTC().Format("20060102-150405")
	if label := hostLabel(host); label != "" {
		name += "-" + label
	}
	return name + "-kangal"
}

// hostLabel makes a hostname safe for a file name and an S3 object key, in
// these steps:
//
//  1. Remove surrounding white space and trailing dots.
//  2. Remove a ".local" suffix (any letter case).
//  3. Change A-Z to a-z. Change each other character that is not a-z, 0-9,
//     '.' or '-' to '-'.
//  4. Remove leading and trailing '.' and '-'.
//  5. Cut the result to maxHostLabelBytes.
//
// Only ASCII letters change case, so a non-ASCII letter cannot become an
// ASCII letter.
func hostLabel(host string) string {
	host = strings.TrimRight(strings.TrimSpace(host), ".")
	if len(host) >= len(".local") && strings.EqualFold(host[len(host)-len(".local"):], ".local") {
		host = host[:len(host)-len(".local")]
	}
	label := strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		default:
			return '-'
		}
	}, host)
	label = strings.Trim(label, ".-")
	if len(label) > maxHostLabelBytes {
		label = strings.TrimRight(label[:maxHostLabelBytes], ".-")
	}
	return label
}
