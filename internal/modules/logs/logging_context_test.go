// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package logs

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestEmitRawLineKeepsErrorEvidenceAndLogsByteCount(t *testing.T) {
	var output bytes.Buffer
	previous := log.Logger
	previousLevel := zerolog.GlobalLevel()
	log.Logger = zerolog.New(&output)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = previous; zerolog.SetGlobalLevel(previousLevel) })
	raw := []byte("private-artifact-value")
	detail := "invalid value: private-artifact-value"
	var record types.Record
	stats := &streamStats{}
	st := collection.NewStatus(collection.StatusEnvelope{Module: moduleName, Category: category}, func(r types.Record) error { record = r; return nil })
	err := emitRawLine(raw, time.Now(), stats, st, detail, collection.UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	if record.Data["parse_error"] != detail || record.Data["raw_line"] != string(raw) {
		t.Fatalf("evidence = %v", record.Data)
	}
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event["bytes"] != float64(len(raw)) {
		t.Fatalf("byte count = %v", event["bytes"])
	}
	if bytes.Contains(output.Bytes(), raw) {
		t.Fatal("artifact value in log")
	}
}
