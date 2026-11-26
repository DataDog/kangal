// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package types

import (
	"bytes"
	"encoding/json"
	"os"
	"os/user"
	"time"
)

var (
	// Version is the kangal tool version: the first 6 characters of the git commit
	// hash, set at build time. It is "dev" when the build does not set it.
	Version = "dev"
)

// Record represents one collected artifact row. Record.JSONLine copies the
// field list, order and json tags in recordEncoder.record; change both.
type Record struct {
	Module        string    `json:"module"`
	Category      string    `json:"category"`
	CollectionID  string    `json:"collection_id"`
	Hostname      string    `json:"hostname"`
	Username      string    `json:"username"`
	Collected     time.Time `json:"collected"`
	EventTime     time.Time `json:"event_time"`
	EventTimeDesc string    `json:"event_time_desc"`
	SourcePath    string    `json:"source_path,omitempty"`
	Tool          string    `json:"tool"`
	ToolVersion   string    `json:"tool_version"`
	// LogLevel and LogMessage are the level and message of a log line. Only
	// the collect debug log sets them, on kangal_debug records, so that log
	// tools find the level and message at the top level. Every other record
	// leaves them empty, and JSON omits them.
	LogLevel   string         `json:"level,omitempty"`
	LogMessage string         `json:"message,omitempty"`
	Data       map[string]any `json:"data"`
}

// NewRecord initializes a Record with module and fields enriched with host/user and collected time.
func NewRecord(module string, data map[string]any) Record {
	hostname, _ := os.Hostname()
	u, _ := user.Current()
	username := ""
	if u != nil {
		username = u.Username
	}
	return Record{
		Module:      module,
		Hostname:    hostname,
		Username:    username,
		Collected:   time.Now().UTC(),
		Tool:        "kangal",
		ToolVersion: Version,
		Data:        data,
	}
}

// StdJSONLine returns r as one compact JSON line from encoding/json, without
// HTML escaping. It is the reference for Record.JSONLine, which gives the
// same bytes faster, and the fallback that JSONLine uses for values it does
// not encode itself.
func StdJSONLine(r Record) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	// Trim the newline that Encode() adds
	b := bytes.TrimRight(buf.Bytes(), "\n")
	return b, nil
}
