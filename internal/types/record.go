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

// Record represents one collected artifact row.
type Record struct {
	Module        string         `json:"module"`
	Category      string         `json:"category"`
	CollectionID  string         `json:"collection_id"`
	Hostname      string         `json:"hostname"`
	Username      string         `json:"username"`
	Collected     time.Time      `json:"collected"`
	EventTime     time.Time      `json:"event_time"`
	EventTimeDesc string         `json:"event_time_desc"`
	SourcePath    string         `json:"source_path,omitempty"`
	Tool          string         `json:"tool"`
	ToolVersion   string         `json:"tool_version"`
	Data          map[string]any `json:"data"`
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

// JSONLine returns a compact JSON-encoded single line.
func (r Record) JSONLine() ([]byte, error) {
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
