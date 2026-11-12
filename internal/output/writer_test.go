// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package output

import (
	"fmt"
	"path/filepath"
	"testing"
)

// The destination is derived from the two output settings alone: there is no
// format selector, so every combination must land on exactly one writer.
func TestNewWriterSelectsDestination(t *testing.T) {
	tests := []struct {
		name     string
		outPath  string
		tcpAddr  string
		plain    bool
		wantType string
	}{
		{
			name:     "no settings uses the timestamped multi-file directory",
			wantType: "*output.multiWriter",
		},
		{
			name:     "out path uses a single JSONL file",
			outPath:  "records.json",
			wantType: "*output.jsonWriter",
		},
		{
			name:     "no compression uses a single JSONL file",
			outPath:  "records.json",
			plain:    true,
			wantType: "*output.jsonWriter",
		},
		{
			name:     "tcp address streams",
			tcpAddr:  "127.0.0.1:9000",
			wantType: "*output.tcpWriter",
		},
		{
			name:     "tcp address wins over out path",
			outPath:  "records.json",
			tcpAddr:  "127.0.0.1:9000",
			wantType: "*output.tcpWriter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The multi-file writer creates its directory relative to the
			// working directory, so keep every case inside a scratch directory.
			dir := t.TempDir()
			t.Chdir(dir)

			outPath := tt.outPath
			if outPath != "" {
				outPath = filepath.Join(dir, outPath)
			}

			config := Config{
				OutPath:       outPath,
				TCPAddr:       tt.tcpAddr,
				NoCompression: tt.plain,
			}
			w, err := NewWriter(config)
			if err != nil {
				t.Fatalf("NewWriter(%+v) error = %v", config, err)
			}
			t.Cleanup(func() {
				if err := w.Close(); err != nil {
					t.Errorf("close writer: %v", err)
				}
			})

			if got := fmt.Sprintf("%T", w); got != tt.wantType {
				t.Fatalf("NewWriter(%+v) = %s, want %s", config, got, tt.wantType)
			}
		})
	}
}
