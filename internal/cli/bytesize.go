// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// byteSizeUnits maps accepted suffixes to their multipliers. All units are
// binary (1024-based): "M" and "MiB" both mean 1,048,576 bytes.
var byteSizeUnits = map[string]int64{
	"":    1,
	"b":   1,
	"k":   1 << 10,
	"kib": 1 << 10,
	"m":   1 << 20,
	"mib": 1 << 20,
	"g":   1 << 30,
	"gib": 1 << 30,
	"t":   1 << 40,
	"tib": 1 << 40,
}

// parseByteSize parses a positive whole number of bytes with an optional
// binary unit suffix, for example "1048576", "500M", "2G", or "1GiB".
func parseByteSize(s string) (int64, error) {
	trimmed := strings.TrimSpace(s)
	split := strings.IndexFunc(trimmed, func(r rune) bool { return r < '0' || r > '9' })
	if split == -1 {
		split = len(trimmed)
	}
	digits, unit := trimmed[:split], strings.ToLower(strings.TrimSpace(trimmed[split:]))
	if digits == "" {
		return 0, fmt.Errorf("invalid size %q: want a whole number of bytes with an optional K, M, G, or T suffix", s)
	}
	if strings.HasPrefix(unit, ".") || strings.HasPrefix(unit, ",") {
		return 0, fmt.Errorf("invalid size %q: must be a whole number; use a smaller unit, e.g. 1536M instead of 1.5G", s)
	}
	multiplier, ok := byteSizeUnits[unit]
	if !ok {
		return 0, fmt.Errorf("invalid size %q: unknown unit %q; use K, M, G, or T (binary units)", s, unit)
	}
	value, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: %w", s, err)
	}
	if value == 0 {
		return 0, fmt.Errorf("invalid size %q: must be greater than 0", s)
	}
	if value > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("invalid size %q: too large", s)
	}
	return value * multiplier, nil
}
