// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

// Without a terminal on stderr (as in go test), --progress shows nothing and
// collect runs as without it.
func TestStartProgressNeedsATerminal(t *testing.T) {
	if p := startProgress(Opts{Progress: true}, nil, collection.Snapshot{}, "", nil, nil); p != nil {
		t.Fatal("startProgress started a display without a terminal")
	}
	var p *progressRun
	p.onRecord(types.Record{Module: "x"}) // a nil display does nothing
	p.finish(nil)
}

func TestDescribeOutputAndDebugLog(t *testing.T) {
	tests := []struct {
		opts       Opts
		wantOutput string
		wantDebug  string
	}{
		{opts: Opts{TCPAddr: "127.0.0.1:9000"}, wantOutput: "TCP 127.0.0.1:9000", wantDebug: "kangal_debug records over TCP"},
		{opts: Opts{OutPath: "r.json.gz", S3Upload: true}, wantOutput: "r.json.gz, then S3 upload", wantDebug: "kangal_debug records in r.json.gz"},
		{opts: Opts{}, wantOutput: "timestamped directory.tar", wantDebug: "collection_meta/kangal-debug.json.gz in the .tar"},
		{opts: Opts{NoArchive: true, NoCompression: true}, wantOutput: "timestamped directory", wantDebug: "collection_meta/kangal-debug.json in the output directory"},
	}
	for _, test := range tests {
		if got := describeOutput(test.opts, nil); got != test.wantOutput {
			t.Errorf("describeOutput(%+v) = %q, want %q", test.opts, got, test.wantOutput)
		}
		if got := describeDebugLog(test.opts); got != test.wantDebug {
			t.Errorf("describeDebugLog(%+v) = %q, want %q", test.opts, got, test.wantDebug)
		}
	}
}

func TestDescribeModulesCutsLongNames(t *testing.T) {
	got := describeModules(make([]string, 90), []string{strings.Repeat("m", 60)})
	if !strings.HasPrefix(got, "90 (") || !strings.HasSuffix(got, "…)") {
		t.Errorf("describeModules = %q", got)
	}
}

// The display's console lines have no time and no repeated fields.
func TestNewLoggerCompactConsoleForDisplay(t *testing.T) {
	isolateLogging(t)
	console := &compactBuffer{}
	logger := newLogger(console, true, nil)
	logger.Debug().Str("collection_id", "c").Str("path", "/etc").Msg("cron_jobs: read")
	line := console.String()
	if strings.Contains(line, "collection_id") || strings.Contains(line, "tool_version") || strings.Contains(line, "\x1b[") {
		t.Errorf("compact console line = %q", line)
	}
	if !strings.Contains(line, "DBG cron_jobs: read path=/etc") {
		t.Errorf("compact console line = %q, want the level, message and path", line)
	}
}

type compactBuffer struct{ bytes.Buffer }

func (*compactBuffer) CompactLog() bool { return true }
