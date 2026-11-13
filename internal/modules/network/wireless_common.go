// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

// newWirelessRecord builds a fully-populated network-category wireless record.
func newWirelessRecord(module, tool string, collectedAt, eventTime time.Time, eventDesc, sourcePath, hostname, username string, data map[string]any) types.Record {
	return types.Record{
		Module:        module,
		Category:      netCategory,
		Hostname:      hostname,
		Username:      username,
		Collected:     collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDesc,
		SourcePath:    sourcePath,
		Tool:          tool,
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// encodeValue recursively converts a decoded plist value into a JSON-safe form,
// base64-encoding any []byte (plist <data>). Everything else passes through
// verbatim to preserve forensic completeness.
func encodeValue(v any) any {
	switch t := v.(type) {
	case []byte:
		return base64.StdEncoding.EncodeToString(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = encodeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = encodeValue(val)
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = encodeValue(val)
		}
		return out
	default:
		return v
	}
}

// hexEncode returns the lowercase hex form of a plist <data> value, or "".
func hexEncode(v any) string {
	b, ok := v.([]byte)
	if !ok {
		return ""
	}
	return hex.EncodeToString(b)
}

// asSlice normalises a decoded plist array ([]any or []map[string]any) to []any.
func asSlice(v any) ([]any, bool) {
	switch t := v.(type) {
	case []any:
		return t, true
	case []map[string]any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out, true
	default:
		return nil, false
	}
}

// parsePlistTime returns v as UTC time when it is a plist <date> (howett decodes
// these to time.Time) or an RFC3339 string; otherwise the zero time.
//
// Numeric timestamps are intentionally NOT interpreted here: a bare number could
// be Unix or Cocoa/CFAbsoluteTime seconds, and guessing wrong would fabricate a
// misleading event_time — worse than "unknown" for a forensic tool. When a
// timestamp field is numeric, callers fall back to a labeled collection-time
// event_time and the raw numeric is preserved verbatim in the record's
// network_fields/bss_fields. (cf. kernel_extensions, which emits BOTH epoch
// interpretations rather than pick one.)
func parsePlistTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t.UTC()
	case string:
		if parsed, err := time.Parse(time.RFC3339, t); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

// parseIPv4NetworkSignature extracts the router IP and router hardware (MAC)
// address from macOS's network-signature string, e.g.
// "IPv4.Router=192.0.2.1;IPv4.RouterHardwareAddress=02:00:5e:00:53:02".
func parseIPv4NetworkSignature(sig string) (routerIP, routerMAC string) {
	for _, part := range strings.Split(sig, ";") {
		k, v, found := strings.Cut(part, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(k) {
		case "IPv4.Router":
			routerIP = strings.TrimSpace(v)
		case "IPv4.RouterHardwareAddress":
			routerMAC = strings.TrimSpace(v)
		}
	}
	return routerIP, routerMAC
}
