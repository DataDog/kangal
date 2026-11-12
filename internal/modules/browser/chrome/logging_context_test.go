// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestReadProfileMetadataLogsReadErrorContext(t *testing.T) {
	var output bytes.Buffer
	previous := log.Logger
	previousLevel := zerolog.GlobalLevel()
	log.Logger = zerolog.New(&output)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = previous; zerolog.SetGlobalLevel(previousLevel) })
	profile := t.TempDir()
	path := filepath.Join(profile, "Preferences")
	_, wantErr := os.ReadFile(path)
	readProfileMetadata(profile)
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event["path"] != path || event["error"] != wantErr.Error() || event["level"] != "debug" {
		t.Fatalf("read context = %v", event)
	}
}

func TestReadProfileMetadataKeepsParserValuesOutOfLogs(t *testing.T) {
	var output bytes.Buffer
	previous := log.Logger
	previousLevel := zerolog.GlobalLevel()
	log.Logger = zerolog.New(&output)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = previous; zerolog.SetGlobalLevel(previousLevel) })
	profile := t.TempDir()
	path := filepath.Join(profile, "Preferences")
	if err := os.WriteFile(path, []byte(`private-artifact-value`), 0600); err != nil {
		t.Fatal(err)
	}
	readProfileMetadata(profile)
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event["path"] != path {
		t.Fatalf("path = %v", event["path"])
	}
	if _, exists := event["error"]; exists {
		t.Fatalf("parser error in log: %v", event)
	}
	if bytes.Contains(output.Bytes(), []byte("private-artifact-value")) {
		t.Fatal("artifact value in log")
	}
}
