// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"howett.net/plist"
)

func decodePlist(path string) (map[string]any, []byte, error) {
	parsed, raw, _, err := decodePlistOpened(path)
	return parsed, raw, err
}

// decodePlistOpened is decodePlist that also returns the fstat of the file
// that it read (nil when the open or the fstat fails).
func decodePlistOpened(path string) (map[string]any, []byte, os.FileInfo, error) {
	raw, opened, err := readRegularFileInfo(path)
	if err != nil {
		return nil, nil, opened, err
	}

	parsed, err := decodePlistMap(raw)
	if err == nil {
		return parsed, raw, opened, nil
	}
	if normalized, ok := normalizeRelaxedAppleXMLPlist(raw); ok {
		parsed, normalizedErr := decodePlistMap(normalized)
		if normalizedErr == nil {
			return parsed, raw, opened, nil
		}
		return nil, raw, opened, fmt.Errorf("original decoder: %w; relaxed XML normalization decoder: %w", err, normalizedErr)
	}
	return nil, raw, opened, err
}

func decodePlistMap(raw []byte) (map[string]any, error) {
	var parsed map[string]any
	if err := plist.NewDecoder(bytes.NewReader(raw)).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

// normalizeRelaxedAppleXMLPlist quotes plist header attributes emitted by some
// Apple tooling without XML-required quotes so howett.net/plist can decode them.
func normalizeRelaxedAppleXMLPlist(raw []byte) ([]byte, bool) {
	replacements := [][2][]byte{
		{
			[]byte(`<?xml version=1.0 encoding=UTF-8?>`),
			[]byte(`<?xml version="1.0" encoding="UTF-8"?>`),
		},
		{
			[]byte(`<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>`),
			[]byte(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`),
		},
		{
			[]byte(`<plist version=1.0>`),
			[]byte(`<plist version="1.0">`),
		},
	}

	normalized := raw
	changed := false
	for _, replacement := range replacements {
		next := bytes.ReplaceAll(normalized, replacement[0], replacement[1])
		if !bytes.Equal(next, normalized) {
			changed = true
		}
		normalized = next
	}
	return normalized, changed
}

// addPlistReadEvidence keeps failed reads separate from full-file hashes.
// evidence_partial is true only when bytes are lost: a read that failed
// after some bytes, or a failure that kept no bytes. A plist that does not
// decode but whose bytes the record keeps whole is not partial (OUT-7).
func addPlistReadEvidence(data map[string]any, field string, raw []byte, readErr error) {
	var partial *partialFileReadError
	if errors.As(readErr, &partial) {
		data[field+"_base64"] = base64.StdEncoding.EncodeToString(partial.raw)
		data[field+"_prefix_sha1"] = sha1Sum(partial.raw)
		data[field+"_original_length"] = partial.originalLength
		data[field+"_truncated"] = true
		data["evidence_partial"] = true
		return
	}
	if len(raw) > 0 {
		data[field+"_sha1"] = sha1Sum(raw)
		data[field+"_original_length"] = len(raw)
		if readErr != nil {
			data[field+"_base64"] = base64.StdEncoding.EncodeToString(raw)
		}
		return
	}
	if readErr != nil {
		data["evidence_partial"] = true
	}
}
