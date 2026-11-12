# Plist Files

Template for [`kangal-implement-module`](../SKILL.md) step 9.
Load it only for a module that reads this source format.

Acquire the bytes with
[ACQ-2](../../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths)
(reference: `openPathUsing` in
[plugin_bundles.go](../../../../internal/modules/system/plugin_bundles.go)), then decode per
[ACQ-4](../../../references/kangal-module-conventions.md#acq-4-plist-and-json);
`decodePluginPlist` in
[plugin_bundles.go](../../../../internal/modules/system/plugin_bundles.go) is the
reference for the retry, and its `normalizeXMLHeader` is the retry step: it
repairs only the header, through `normalizeRelaxedAppleXMLPlist` in
[system/plist.go](../../../../internal/modules/system/plist.go). Outside the
`system` package, copy both unchanged, names included. When `normalized` is true, the caller
sets `plist_normalized: true` and keeps the raw bytes per OUT-6. Uses
`howett.net/plist`.

```go
// decodeExamplePlist decodes a plist root of any type (ACQ-4), retrying once
// through the relaxed-XML normalizer; normalized reports a successful retry.
// A decoder panic is returned as an error.
func decodeExamplePlist(data []byte) (parsed any, normalized bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			parsed, normalized = nil, false
			err = fmt.Errorf("decode plist: decoder panic: %v", recovered)
		}
	}()
	_, decodeErr := plist.Unmarshal(data, &parsed)
	if decodeErr == nil {
		return parsed, false, nil
	}
	relaxed, changed := normalizeXMLHeader(data)
	if !changed {
		return nil, false, fmt.Errorf("decode plist: %w", decodeErr)
	}
	parsed = nil
	if _, retryErr := plist.Unmarshal(relaxed, &parsed); retryErr != nil {
		return nil, false, fmt.Errorf("decode plist: original decoder: %w; relaxed XML normalization decoder: %w", decodeErr, retryErr)
	}
	return parsed, true, nil
}
```
