// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

func TestParseShellHistoryBashFormats(t *testing.T) {
	t.Parallel()

	const epoch = int64(1700000000)
	tests := []struct {
		name        string
		data        []byte
		want        []string
		timestamp   bool
		multiline   bool
		wantRaw     []byte
		wantAnomaly string
	}{
		{
			name:    "plain",
			data:    []byte("ls -la\nwhoami\n"),
			want:    []string{"ls -la", "whoami"},
			wantRaw: []byte("ls -la"),
		},
		{
			name:      "timestamped",
			data:      []byte("#1700000000\ngit status\n#1700000005\nmake test\n"),
			want:      []string{"git status", "make test"},
			timestamp: true,
			wantRaw:   []byte("git status"),
		},
		{
			name:      "timestamp delimits multiline entry",
			data:      []byte("#1700000000\nfor x in a b; do\n  echo \"$x\"\ndone\n#1700000005\npwd\n"),
			want:      []string{"for x in a b; do\n  echo \"$x\"\ndone", "pwd"},
			timestamp: true,
			multiline: true,
			wantRaw:   []byte("for x in a b; do\n  echo \"$x\"\ndone"),
		},
		{
			name:    "malformed timestamp remains evidence",
			data:    []byte("#not-an-epoch\n"),
			want:    []string{"#not-an-epoch"},
			wantRaw: []byte("#not-an-epoch"),
		},
		{
			name: "empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := parseShellHistoryBash(tt.data)
			if len(got.entries) != len(tt.want) {
				t.Fatalf("entry count = %d, want %d: %#v", len(got.entries), len(tt.want), got.entries)
			}
			for i, want := range tt.want {
				if got.entries[i].command != want {
					t.Errorf("entry %d command = %q, want %q", i, got.entries[i].command, want)
				}
			}
			if len(tt.want) == 0 {
				return
			}
			first := got.entries[0]
			if first.hasTimestamp != tt.timestamp {
				t.Errorf("hasTimestamp = %v, want %v", first.hasTimestamp, tt.timestamp)
			}
			if tt.timestamp && !first.timestamp.Equal(time.Unix(epoch, 0).UTC()) {
				t.Errorf("timestamp = %v, want epoch %d", first.timestamp, epoch)
			}
			if first.multiline != tt.multiline {
				t.Errorf("multiline = %v, want %v", first.multiline, tt.multiline)
			}
			if !bytes.Equal(first.rawSource, tt.wantRaw) {
				t.Errorf("rawSource = %v, want %v", first.rawSource, tt.wantRaw)
			}
		})
	}
}

func TestParseShellHistoryBashConsecutiveAndTrailingTimestamps(t *testing.T) {
	t.Parallel()

	got := parseShellHistoryBash([]byte("#1700000000\n#1700000005\nls\n#1700000010\n"))
	if len(got.entries) != 2 {
		t.Fatalf("entry count = %d, want 2", len(got.entries))
	}
	first := got.entries[0]
	if first.command != "ls" || !first.timestamp.Equal(time.Unix(1700000005, 0).UTC()) {
		t.Errorf("first entry = %#v, want ls at last consecutive timestamp", first)
	}
	if first.anomaly != shellHistoryAnomalyAmbiguousTimestamp {
		t.Errorf("first anomaly = %q, want %q", first.anomaly, shellHistoryAnomalyAmbiguousTimestamp)
	}
	if len(first.droppedTimestampsRaw) != 1 || first.droppedTimestampsRaw[0] != "#1700000000" {
		t.Errorf("dropped timestamps = %v, want [#1700000000]", first.droppedTimestampsRaw)
	}
	last := got.entries[1]
	if last.command != "" || last.anomaly != shellHistoryAnomalyTrailingTimestamp {
		t.Errorf("trailing entry = %#v, want timestamp-only anomaly", last)
	}
	if !bytes.Equal(last.rawSource, []byte("#1700000010")) {
		t.Errorf("trailing rawSource = %v, want exact timestamp bytes", last.rawSource)
	}
}

func TestParseShellHistoryBashPreservesInvalidUTF8(t *testing.T) {
	t.Parallel()

	data := []byte{'#', '1', '7', '0', '0', '0', '0', '0', '0', '0', '\n', 'e', 'c', 'h', 'o', ' ', 0xff, '\n'}
	got := parseShellHistoryBash(data)
	if len(got.entries) != 1 {
		t.Fatalf("entry count = %d, want 1", len(got.entries))
	}
	entry := got.entries[0]
	if !entry.nonUTF8 {
		t.Fatal("nonUTF8 = false, want true")
	}
	if !bytes.Equal(entry.rawSource, []byte{'e', 'c', 'h', 'o', ' ', 0xff}) {
		t.Errorf("rawSource = %v, want exact invalid UTF-8 bytes", entry.rawSource)
	}
}

func TestParseShellHistoryZshFormats(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		data     []byte
		want     []string
		extended bool
		anomaly  string
	}{
		{
			name: "plain",
			data: []byte("ls -la\nwhoami\n"),
			want: []string{"ls -la", "whoami"},
		},
		{
			name:     "extended",
			data:     []byte(": 1700000000:5;git status\n: 1700000005:0;make test\n"),
			want:     []string{"git status", "make test"},
			extended: true,
		},
		{
			name:    "malformed extended remains evidence",
			data:    []byte(": bad:header;echo hi\n"),
			want:    []string{": bad:header;echo hi"},
			anomaly: shellHistoryAnomalyMalformedExtended,
		},
		{
			name: "empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := parseShellHistoryZsh(tt.data)
			if got.extendedDetected != tt.extended {
				t.Errorf("extendedDetected = %v, want %v", got.extendedDetected, tt.extended)
			}
			if len(got.entries) != len(tt.want) {
				t.Fatalf("entry count = %d, want %d: %#v", len(got.entries), len(tt.want), got.entries)
			}
			for i, want := range tt.want {
				if got.entries[i].command != want {
					t.Errorf("entry %d command = %q, want %q", i, got.entries[i].command, want)
				}
			}
			if len(tt.want) > 0 && got.entries[0].anomaly != tt.anomaly {
				t.Errorf("anomaly = %q, want %q", got.entries[0].anomaly, tt.anomaly)
			}
		})
	}
}

func TestParseShellHistoryZshContinuesAnyTrailingBackslashCount(t *testing.T) {
	t.Parallel()

	for count := 1; count <= 3; count++ {
		count := count
		t.Run(strings.Repeat("backslash", count), func(t *testing.T) {
			t.Parallel()
			suffix := strings.Repeat("\\", count)
			data := []byte(": 1700000000:0;echo " + suffix + "\nnext\n")
			got := parseShellHistoryZsh(data)
			if len(got.entries) != 1 {
				t.Fatalf("entry count = %d, want 1", len(got.entries))
			}
			entry := got.entries[0]
			want := "echo " + strings.Repeat("\\", count-1) + "\nnext"
			if entry.command != want {
				t.Errorf("command = %q, want %q", entry.command, want)
			}
			if !entry.multiline {
				t.Error("multiline = false, want true")
			}
			if !bytes.Equal(entry.rawSource, data[:len(data)-1]) {
				t.Errorf("rawSource = %v, want exact source %v", entry.rawSource, data[:len(data)-1])
			}
		})
	}
}

func TestParseShellHistoryZshPreservesMetafiedSource(t *testing.T) {
	t.Parallel()

	data := append([]byte(": 1700000000:0;echo "), shellHistoryZshMeta, 0x61, '\n') // 0x61^0x20 = 'A'
	got := parseShellHistoryZsh(data)
	if len(got.entries) != 1 {
		t.Fatalf("entry count = %d, want 1", len(got.entries))
	}
	entry := got.entries[0]
	if entry.command != "echo A" {
		t.Errorf("command = %q, want echo A", entry.command)
	}
	if !entry.nonUTF8 {
		t.Fatal("nonUTF8 = false, want true because original source is non-UTF-8")
	}
	if !bytes.Equal(entry.rawSource, data[:len(data)-1]) {
		t.Errorf("rawSource = %v, want exact metafied bytes", entry.rawSource)
	}
}

func TestParseShellHistoryZshDanglingMetaAndLiteralEOFBackslash(t *testing.T) {
	t.Parallel()

	meta := parseShellHistoryZsh([]byte{'e', 'c', 'h', 'o', ' ', shellHistoryZshMeta})
	if len(meta.entries) != 1 || meta.entries[0].anomaly != shellHistoryAnomalyDanglingMeta {
		t.Fatalf("dangling Meta result = %#v, want one flagged entry", meta)
	}
	if !bytes.Equal(meta.entries[0].rawSource, []byte{'e', 'c', 'h', 'o', ' ', shellHistoryZshMeta}) {
		t.Errorf("dangling Meta rawSource = %v, want exact bytes", meta.entries[0].rawSource)
	}

	atEOF := parseShellHistoryZsh([]byte("echo one\\"))
	if len(atEOF.entries) != 1 || atEOF.entries[0].anomaly != "" {
		t.Fatalf("EOF backslash result = %#v, want one unflagged entry", atEOF)
	}
	if atEOF.entries[0].command != "echo one\\" {
		t.Errorf("EOF backslash command = %q, want literal final backslash", atEOF.entries[0].command)
	}

	dangling := parseShellHistoryZsh([]byte("echo two\\\n"))
	if len(dangling.entries) != 1 || dangling.entries[0].anomaly != shellHistoryAnomalyDanglingContinuation {
		t.Fatalf("newline-terminated continuation result = %#v, want one flagged entry", dangling)
	}
	if dangling.entries[0].command != "echo two\n" {
		t.Errorf("newline-terminated continuation command = %q, want final backslash replaced by newline", dangling.entries[0].command)
	}
}

func TestParseShellHistoryZshDoesNotContinueMetafiedBackslash(t *testing.T) {
	t.Parallel()

	data := []byte{'e', 'c', 'h', 'o', ' ', shellHistoryZshMeta, '\\' ^ 0x20, '\n', 'n', 'e', 'x', 't', '\n'}
	got := parseShellHistoryZsh(data)
	if len(got.entries) != 2 {
		t.Fatalf("entry count = %d, want 2: %#v", len(got.entries), got.entries)
	}
	if got.entries[0].command != "echo \\" || got.entries[1].command != "next" {
		t.Errorf("commands = %q, %q; want metafied backslash then next", got.entries[0].command, got.entries[1].command)
	}
}

func writeShellHistoryFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
}

func shellHistoryFixtureModule(homes ...shellHistoryHome) shellHistoryModule {
	return shellHistoryModule{
		resolveHomes: func(context.Context) ([]shellHistoryHome, string, error) {
			return homes, "test", nil
		},
	}
}

func collectShellHistory(t *testing.T, module shellHistoryModule) []types.Record {
	t.Helper()
	records, err := collectTestModule(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return records
}

func shellHistoryRecordsByKind(records []types.Record, kind string) []types.Record {
	var matching []types.Record
	for _, record := range records {
		if record.Data["record_kind"] == kind {
			matching = append(matching, record)
		}
	}
	return matching
}

func shellHistoryRecordByPath(records []types.Record, path string) (types.Record, bool) {
	for _, record := range shellHistoryRecordsByKind(records, shellHistoryKindFile) {
		if record.Data["path"] == path {
			return record, true
		}
	}
	return types.Record{}, false
}

func TestShellHistoryOutOfRangeTimestampsRemainSerializable(t *testing.T) {
	home := t.TempDir()
	writeShellHistoryFixture(t, filepath.Join(home, ".bash_history"), []byte("#9223372036854775807\necho bash\n"))
	writeShellHistoryFixture(t, filepath.Join(home, ".zsh_history"), []byte(": 9223372036854775807:0;echo zsh\n"))

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	for _, record := range records {
		if _, err := record.JSONLine(); err != nil {
			t.Errorf("JSONLine for %v: %v", record.Data["record_kind"], err)
		}
	}

	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	wantCommands := map[string]bool{
		"#9223372036854775807":             false,
		"echo bash":                        false,
		": 9223372036854775807:0;echo zsh": false,
	}
	for _, record := range commands {
		command, _ := record.Data["command"].(string)
		if _, ok := wantCommands[command]; ok {
			wantCommands[command] = true
		}
	}
	for command, found := range wantCommands {
		if !found {
			t.Errorf("missing preserved command %q", command)
		}
	}
}

func TestShellHistoryCollectsFixedSourcesEndToEnd(t *testing.T) {
	home := t.TempDir()
	writeShellHistoryFixture(t, filepath.Join(home, ".bash_history"), []byte("#1700000000\nfor x in a b; do\n  echo $x\ndone\n#1700000005\npwd\n"))
	writeShellHistoryFixture(t, filepath.Join(home, ".zsh_history"), []byte(": 1700000010:2;git status\n"))
	writeShellHistoryFixture(t, filepath.Join(home, ".bash_sessions", "B.history"), []byte("#1700000020\nwhoami\n"))
	writeShellHistoryFixture(t, filepath.Join(home, ".zsh_sessions", "Z.history"), []byte(": 1700000030:0;make test\n"))
	writeShellHistoryFixture(t, filepath.Join(home, ".zsh_sessions", "Z.historynew"), []byte(": 1700000040:0;uname -a\n"))
	writeShellHistoryFixture(t, filepath.Join(home, ".zsh_sessions", "ignored.session"), []byte("secret ignored command\n"))

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	for _, record := range records {
		switch record.Data["record_kind"] {
		case shellHistoryKindCommand, shellHistoryKindFile, shellHistoryKindStatus:
		default:
			t.Errorf("unexpected record_kind %v", record.Data["record_kind"])
		}
		if record.Module != shellHistoryModuleName || record.Category != shellHistoryCategory {
			t.Errorf("record envelope module/category = %q/%q, want %q/%q", record.Module, record.Category, shellHistoryModuleName, shellHistoryCategory)
		}
	}

	wantCommands := map[string]bool{
		"for x in a b; do\n  echo $x\ndone": false,
		"pwd":                               false,
		"git status":                        false,
		"whoami":                            false,
		"make test":                         false,
		"uname -a":                          false,
	}
	for _, record := range shellHistoryRecordsByKind(records, shellHistoryKindCommand) {
		command, _ := record.Data["command"].(string)
		if _, ok := wantCommands[command]; ok {
			wantCommands[command] = true
		}
		if command == "secret ignored command" {
			t.Error("non-history session file was collected")
		}
	}
	for command, found := range wantCommands {
		if !found {
			t.Errorf("missing command %q", command)
		}
	}

	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 {
		t.Fatalf("status record count = %d, want 1", len(status))
	}
	if status[0].Data["termination"] != collection.TerminationCompleted || status[0].Data["homes_scanned_count"] != 1 || status[0].Data["commands_emitted"] != 6 {
		t.Errorf("status = %#v, want complete with one home and six commands", status[0].Data)
	}
}

func TestShellHistoryCollectsEverySessionFile(t *testing.T) {
	home := t.TempDir()
	sessionPath := filepath.Join(home, ".zsh_sessions")
	writeShellHistoryFixture(t, filepath.Join(sessionPath, "C.history"), []byte("third\n"))
	writeShellHistoryFixture(t, filepath.Join(sessionPath, "A.history"), []byte("first\n"))
	writeShellHistoryFixture(t, filepath.Join(sessionPath, "B.history"), []byte("second\n"))

	module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home})
	records := collectShellHistory(t, module)
	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	if len(commands) != 3 || commands[0].Data["command"] != "first" || commands[1].Data["command"] != "second" || commands[2].Data["command"] != "third" {
		t.Fatalf("commands = %#v, want every session command [first second third]", commands)
	}
	if _, ok := shellHistoryRecordByPath(records, sessionPath); ok {
		t.Error("successfully scanned session directory has an unexpected diagnostic anchor")
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 {
		t.Fatalf("status records = %d, want 1", len(status))
	}
}

func TestShellHistoryEmptyAndCompleteFilesStayAnchored(t *testing.T) {
	home := t.TempDir()
	emptyPath := filepath.Join(home, ".zsh_history")
	writeShellHistoryFixture(t, emptyPath, nil)
	writeShellHistoryFixture(t, filepath.Join(home, ".bash_history"), []byte("123456789"))

	module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home})
	records := collectShellHistory(t, module)

	empty, ok := shellHistoryRecordByPath(records, emptyPath)
	if !ok {
		t.Fatal("empty history file has no anchor record")
	}
	if empty.Data["sha1"] != "da39a3ee5e6b4b0d3255bfef95601890afd80709" || empty.Data["command_count"] != 0 {
		t.Errorf("empty file anchor = %#v, want empty SHA-1 and zero commands", empty.Data)
	}

	completePath := filepath.Join(home, ".bash_history")
	complete, ok := shellHistoryRecordByPath(records, completePath)
	if !ok {
		t.Fatal("complete history file has no anchor record")
	}
	if complete.Data["sha1"] != "f7c3bc1d808e04732adf679965ccc34ca7ae3441" || complete.Data["command_count"] != 1 {
		t.Errorf("complete file anchor = %#v, want SHA-1 and command count for every source byte", complete.Data)
	}
}

func TestShellHistoryParsesEveryEntry(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".bash_history")
	writeShellHistoryFixture(t, path, []byte("one\ntwo\nthree\n"))

	module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home})
	records := collectShellHistory(t, module)

	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	if len(commands) != 3 || commands[0].Data["command"] != "one" || commands[1].Data["command"] != "two" || commands[2].Data["command"] != "three" {
		t.Fatalf("commands = %#v, want every entry [one two three]", commands)
	}
	anchor, ok := shellHistoryRecordByPath(records, path)
	if !ok {
		t.Fatal("history file has no anchor record")
	}
	if anchor.Data["command_count"] != 3 {
		t.Errorf("file anchor = %#v, want all three parsed entries", anchor.Data)
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["commands_emitted"] != 3 {
		t.Fatalf("status = %#v, want three emitted commands", status)
	}
}

func TestShellHistoryDroppedTimestampDetailsAreBounded(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".bash_history")
	droppedCount := shellHistoryMaxDroppedTimestampDetail + 2
	data := strings.Repeat("#1700000000\n", droppedCount+1) + "whoami\n"
	writeShellHistoryFixture(t, path, []byte(data))

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	if len(commands) != 1 {
		t.Fatalf("commands = %d, want 1", len(commands))
	}
	command := commands[0].Data
	if command["dropped_timestamp_count"] != droppedCount || command["dropped_timestamps_omitted"] != 2 {
		t.Fatalf("dropped timestamp counters = %#v, want total %d and omitted 2", command, droppedCount)
	}
	if details, ok := command["dropped_timestamps"].([]string); !ok || len(details) != shellHistoryMaxDroppedTimestampDetail {
		t.Fatalf("dropped timestamp details = %#v, want %d retained values", command["dropped_timestamps"], shellHistoryMaxDroppedTimestampDetail)
	}
	if raw, ok := command["dropped_timestamps_raw"].([]string); !ok || len(raw) != shellHistoryMaxDroppedTimestampDetail {
		t.Fatalf("raw dropped timestamp details = %#v, want %d retained values", command["dropped_timestamps_raw"], shellHistoryMaxDroppedTimestampDetail)
	}
}

func TestShellHistoryCommandPreservesOriginalBytesAsBase64(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".zsh_history")
	rawEntry := append([]byte(": 1700000000:0;echo "), shellHistoryZshMeta, 0x61)
	writeShellHistoryFixture(t, path, append(append([]byte(nil), rawEntry...), '\n'))

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	if len(commands) != 1 {
		t.Fatalf("command record count = %d, want 1", len(commands))
	}
	encoded, ok := commands[0].Data["raw_entry_base64"].(string)
	if !ok {
		t.Fatal("raw_entry_base64 missing from metafied command")
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	if !bytes.Equal(decoded, rawEntry) {
		t.Errorf("decoded raw_entry_base64 = %v, want exact source %v", decoded, rawEntry)
	}
}

func TestShellHistoryOversizedCommandUsesBoundedExactChunks(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".bash_history")
	raw := bytes.Repeat([]byte{0x01}, 2*shellHistoryRawChunkBytes+17)
	writeShellHistoryFixture(t, path, raw)
	mtime := time.Unix(1_700_000_123, 0).UTC()
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatalf("Chtimes(%q): %v", path, err)
	}

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	if len(commands) != 1 {
		t.Fatalf("commands = %d, want 1", len(commands))
	}
	command := commands[0]
	if !command.EventTime.Equal(mtime) || command.EventTimeDesc != "history file modification time" || command.Data["timestamp_present"] != false {
		t.Fatalf("untimed command timeline = (%s, %q, %#v), want file mtime, concise description, and timestamp_present=false", command.EventTime, command.EventTimeDesc, command.Data["timestamp_present"])
	}
	if command.Data["content_chunked"] != true || command.Data["command_truncated"] != true || command.Data["raw_entry_truncated"] != true {
		t.Fatalf("bounded command metadata = %#v, want chunked and truncated previews", command.Data)
	}
	chunks := shellHistoryRecordsByKind(records, shellHistoryKindCommandRawChunk)
	if len(chunks) != 3 || command.Data["raw_chunk_count"] != len(chunks) {
		t.Fatalf("chunks = %d, command metadata = %#v; want three linked chunks", len(chunks), command.Data)
	}
	var reassembled []byte
	for index, chunk := range chunks {
		if chunk.Data["raw_chunk_index"] != index || chunk.Data["entry_index"] != 0 || chunk.Data["raw_source_sha1"] != command.Data["raw_source_sha1"] {
			t.Errorf("chunk %d metadata = %#v, want ordered link to entry zero", index, chunk.Data)
		}
		if !chunk.EventTime.Equal(mtime) || chunk.EventTimeDesc != "history file modification time" {
			t.Errorf("chunk %d timeline = (%s, %q), want file mtime fallback", index, chunk.EventTime, chunk.EventTimeDesc)
		}
		decoded, err := base64.StdEncoding.DecodeString(chunk.Data["raw_chunk_base64"].(string))
		if err != nil {
			t.Fatalf("decode chunk %d: %v", index, err)
		}
		reassembled = append(reassembled, decoded...)
	}
	if !bytes.Equal(reassembled, raw) {
		t.Fatal("reassembled raw chunks differ from source command bytes")
	}
	for _, record := range append(commands, chunks...) {
		encoded, err := record.JSONLine()
		if err != nil {
			t.Fatalf("encode %v record: %v", record.Data["record_kind"], err)
		}
		if len(encoded) > shellHistoryMaxRecordEncodedBytes {
			t.Errorf("%v record = %d bytes, above %d-byte cap", record.Data["record_kind"], len(encoded), shellHistoryMaxRecordEncodedBytes)
		}
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["commands_emitted"] != 1 || status[0].Data["command_chunks_emitted"] != 3 {
		t.Fatalf("status = %#v, want one command and three chunks", status)
	}
}

func TestShellHistoryDoesNotFollowSymlinksOrReadNonRegularFiles(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, "target")
	writeShellHistoryFixture(t, target, []byte(": 1700000000:0;symlink secret\n"))
	zshPath := filepath.Join(home, ".zsh_history")
	if err := os.Symlink("target", zshPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	bashPath := filepath.Join(home, ".bash_history")
	if err := syscall.Mkfifo(bashPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	realSessions := filepath.Join(home, "real-sessions")
	writeShellHistoryFixture(t, filepath.Join(realSessions, "S.history"), []byte(": 1700000000:0;session secret\n"))
	sessionsPath := filepath.Join(home, ".zsh_sessions")
	if err := os.Symlink("real-sessions", sessionsPath); err != nil {
		t.Fatalf("Symlink sessions: %v", err)
	}

	type result struct {
		records []types.Record
		err     error
	}
	done := make(chan result, 1)
	go func() {
		module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home})
		records, err := collectTestModule(t.Context(), module)
		done <- result{records: records, err: err}
	}()

	var got result
	select {
	case got = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("collection blocked on a FIFO or followed a symlink")
	}
	if got.err != nil {
		t.Fatalf("Stream: %v", got.err)
	}
	for _, path := range []string{zshPath, bashPath, sessionsPath} {
		record, ok := shellHistoryRecordByPath(got.records, path)
		if !ok {
			t.Errorf("metadata-only anchor missing for %q", path)
			continue
		}
		if record.Data["content_not_read"] != true {
			t.Errorf("%q content_not_read = %v, want true", path, record.Data["content_not_read"])
		}
	}
	if record, _ := shellHistoryRecordByPath(got.records, zshPath); record.Data["skip_reason"] != "symlink" {
		t.Errorf("zsh symlink skip_reason = %v, want symlink", record.Data["skip_reason"])
	}
	if record, _ := shellHistoryRecordByPath(got.records, bashPath); record.Data["skip_reason"] != "non_regular" {
		t.Errorf("bash FIFO skip_reason = %v, want non_regular", record.Data["skip_reason"])
	}
	if verr := statustest.Validate(got.records); verr != nil {
		t.Errorf("Validate: %v", verr)
	}
	excluded := map[string]string{}
	for _, record := range shellHistoryRecordsByKind(got.records, collection.ExcludedRecordKind) {
		excluded[record.Data["path"].(string)] = record.Data["reason"].(string)
	}
	for _, path := range []string{zshPath, bashPath, sessionsPath} {
		if excluded[path] == "" {
			t.Errorf("excluded_entry for %q missing, got %v", path, excluded)
		}
	}
	status := shellHistoryRecordsByKind(got.records, shellHistoryKindStatus)[0]
	if status.Data["symlinks_excluded"] != 2 || status.Data["non_regular_excluded"] != 1 || status.Data["partial"] != false {
		t.Errorf("status = %#v, want symlinks_excluded 2, non_regular_excluded 1 and partial false", status.Data)
	}
	for _, command := range shellHistoryRecordsByKind(got.records, shellHistoryKindCommand) {
		if strings.Contains(command.Data["command"].(string), "secret") {
			t.Errorf("collected command through untrusted path: %#v", command.Data)
		}
	}
}

func TestShellHistoryMissingHomeIsExcluded(t *testing.T) {
	homePath := filepath.Join(t.TempDir(), "absent")
	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"svc"}, path: homePath}))
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	excluded := shellHistoryRecordsByKind(records, collection.ExcludedRecordKind)
	if len(excluded) != 1 || excluded[0].Data["path"] != homePath {
		t.Fatalf("excluded_entry records = %#v, want one for %q", excluded, homePath)
	}
	if excluded[0].Username != "svc" {
		t.Errorf("excluded_entry Username = %q, want svc", excluded[0].Username)
	}
	if _, ok := excluded[0].Data["username"]; ok {
		t.Errorf("excluded_entry data.username = %#v, want no key", excluded[0].Data["username"])
	}
	if names, ok := excluded[0].Data["account_names"].([]string); !ok || !slices.Equal(names, []string{"svc"}) {
		t.Errorf("excluded_entry account_names = %#v, want [svc]", excluded[0].Data["account_names"])
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)[0]
	if status.Data["homes_excluded"] != 1 || status.Data["partial"] != false || status.Data["read_errors"] != 0 {
		t.Fatalf("status = %#v, want homes_excluded 1, read_errors 0 and partial false", status.Data)
	}
}

func TestShellHistoryMissingHomeParentKeepsSharedAccounts(t *testing.T) {
	homePath := filepath.Join(t.TempDir(), "absent-parent", "home")
	home := shellHistoryHome{path: homePath}
	home.addAccountName("svc")
	home.addAccountName("admin")
	records := collectShellHistory(t, shellHistoryFixtureModule(home))
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	excluded := shellHistoryRecordsByKind(records, collection.ExcludedRecordKind)
	if len(excluded) != 1 || excluded[0].Data["path"] != homePath {
		t.Fatalf("excluded_entry records = %#v, want one for %q", excluded, homePath)
	}
	if _, ok := excluded[0].Data["username"]; ok || excluded[0].Username != "" {
		t.Errorf("excluded_entry Username = %q, data.username = %#v, want neither for a shared home", excluded[0].Username, excluded[0].Data["username"])
	}
	if names, ok := excluded[0].Data["account_names"].([]string); !ok || !slices.Equal(names, []string{"admin", "svc"}) {
		t.Errorf("excluded_entry account_names = %#v, want [admin svc]", excluded[0].Data["account_names"])
	}
}

func TestShellHistoryUnreadableHistoryFileIsPartialItem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files without read permission")
	}
	home := t.TempDir()
	path := filepath.Join(home, ".bash_history")
	writeShellHistoryFixture(t, path, []byte("whoami\n"))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home}))
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	record, ok := shellHistoryRecordByPath(records, path)
	if !ok || record.Data["evidence_partial"] != true || record.Data["skip_reason"] != "open_error" {
		t.Fatalf("history_file = %#v, want open_error with evidence_partial", record.Data)
	}
	if got := len(shellHistoryRecordsByKind(records, collection.ErrorRecordKind)); got != 0 {
		t.Errorf("collection_error records = %d, want 0 for one failed item", got)
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)[0]
	issues, _ := status.Data["source_issues"].([]map[string]any)
	if status.Data["partial"] != true || status.Data["read_errors"] != 1 || status.Data["evidence_partial_emitted"] != 1 ||
		len(issues) != 1 || issues[0]["path"] != path {
		t.Fatalf("status = %#v, want partial, read_errors 1, evidence_partial_emitted 1 and one issue", status.Data)
	}
}

func TestShellHistoryDoesNotFollowSymlinkedHome(t *testing.T) {
	targetHome := t.TempDir()
	writeShellHistoryFixture(t, filepath.Join(targetHome, ".bash_history"), []byte("symlinked home secret\n"))
	linkParent := t.TempDir()
	homePath := filepath.Join(linkParent, "alice")
	if err := os.Symlink(targetHome, homePath); err != nil {
		t.Fatalf("Symlink home: %v", err)
	}

	home := shellHistoryHome{accountNames: []string{"alice"}, path: homePath}
	records := collectShellHistory(t, shellHistoryFixtureModule(home))
	if commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand); len(commands) != 0 {
		t.Fatalf("commands through symlinked home = %#v, want none", commands)
	}
	anchor, ok := shellHistoryRecordByPath(records, homePath)
	if !ok {
		t.Fatal("symlinked home has no metadata-only anchor")
	}
	if anchor.Data["skip_reason"] != "symlink" || anchor.Data["content_not_read"] != true {
		t.Errorf("symlinked home anchor = %#v, want symlink/content_not_read", anchor.Data)
	}
	file, _ := anchor.Data["file"].(map[string]any)
	if file["object_type"] != "symlink" || file["symlink_target"] != targetHome {
		t.Errorf("symlinked home metadata = %#v, want literal target %q", file, targetHome)
	}
}

func TestShellHistoryDoesNotFollowSymlinkedHomeParent(t *testing.T) {
	targetParent := t.TempDir()
	targetHome := filepath.Join(targetParent, "alice")
	if err := os.Mkdir(targetHome, 0o700); err != nil {
		t.Fatalf("create target home: %v", err)
	}
	writeShellHistoryFixture(t, filepath.Join(targetHome, ".bash_history"), []byte("symlinked parent secret\n"))
	linkRoot := t.TempDir()
	linkedParent := filepath.Join(linkRoot, "homes")
	if err := os.Symlink(targetParent, linkedParent); err != nil {
		t.Fatalf("symlink home parent: %v", err)
	}
	homePath := filepath.Join(linkedParent, "alice")

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: homePath}))
	if commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand); len(commands) != 0 {
		t.Fatalf("commands through symlinked home parent = %#v, want none", commands)
	}
	anchor, ok := shellHistoryRecordByPath(records, homePath)
	if !ok || anchor.Data["skip_reason"] != "open_error" || anchor.Data["content_not_read"] != true {
		t.Fatalf("symlinked parent anchor = %#v, want open_error/content_not_read", anchor.Data)
	}
}

func TestShellHistoryDoesNotFollowIntermediateHomeParentSymlink(t *testing.T) {
	targetRoot := t.TempDir()
	targetHome := filepath.Join(targetRoot, "nested", "alice")
	if err := os.MkdirAll(targetHome, 0o700); err != nil {
		t.Fatalf("create target home: %v", err)
	}
	writeShellHistoryFixture(t, filepath.Join(targetHome, ".bash_history"), []byte("intermediate symlink secret\n"))
	discoveredRoot := t.TempDir()
	linkedComponent := filepath.Join(discoveredRoot, "redirect")
	if err := os.Symlink(targetRoot, linkedComponent); err != nil {
		t.Fatalf("symlink intermediate home component: %v", err)
	}
	homePath := filepath.Join(linkedComponent, "nested", "alice")

	records := collectShellHistory(t, shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: homePath}))
	if commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand); len(commands) != 0 {
		t.Fatalf("commands through intermediate home symlink = %#v, want none", commands)
	}
	anchor, ok := shellHistoryRecordByPath(records, homePath)
	if !ok || anchor.Data["skip_reason"] != "open_error" || anchor.Data["content_not_read"] != true {
		t.Fatalf("intermediate-symlink anchor = %#v, want open_error/content_not_read", anchor.Data)
	}
}

func TestStatShellHistoryAtRejectsNonChildNames(t *testing.T) {
	directory, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open temporary directory: %v", err)
	}
	t.Cleanup(func() { _ = directory.Close() })

	for _, name := range []string{"", ".", "..", "../history", "nested/history", "/", "/tmp/history"} {
		t.Run(name, func(t *testing.T) {
			if _, err := statShellHistoryAt(t.Context(), directory, name); err == nil {
				t.Fatalf("statShellHistoryAt(%q) succeeded, want non-child name rejection", name)
			}
		})
	}
}

func TestOpenVerifiedShellHistoryDirectoryDetectsReplacement(t *testing.T) {
	parentPath := t.TempDir()
	originalPath := filepath.Join(parentPath, ".zsh_sessions")
	replacementPath := filepath.Join(parentPath, "replacement")
	if err := os.Mkdir(originalPath, 0o700); err != nil {
		t.Fatalf("create original directory: %v", err)
	}
	if err := os.Mkdir(replacementPath, 0o700); err != nil {
		t.Fatalf("create replacement directory: %v", err)
	}
	parent, err := os.Open(parentPath)
	if err != nil {
		t.Fatalf("open parent: %v", err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	before, err := statShellHistoryAt(t.Context(), parent, ".zsh_sessions")
	if err != nil {
		t.Fatalf("stat original directory: %v", err)
	}

	fd, issues, err := openVerifiedShellHistoryDirectory(t.Context(), before, func() (int, error) {
		if err := os.Rename(originalPath, filepath.Join(parentPath, "original-away")); err != nil {
			return -1, err
		}
		if err := os.Rename(replacementPath, originalPath); err != nil {
			return -1, err
		}
		return unix.Openat(int(parent.Fd()), ".zsh_sessions", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	})
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if err == nil || len(issues) == 0 || !slices.Contains(issues, "opened_file_inode_changed") {
		t.Fatalf("replacement result fd=%d issues=%v err=%v, want closed descriptor and inode mismatch", fd, issues, err)
	}
}

func TestShellHistoryRejectsRelativeHomePath(t *testing.T) {
	module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: "relative-home"})
	records := collectShellHistory(t, module)
	files := shellHistoryRecordsByKind(records, shellHistoryKindFile)
	if len(files) != 1 || files[0].Data["skip_reason"] != "invalid_path" || files[0].Data["content_not_read"] != true {
		t.Fatalf("relative home records = %#v, want one durable invalid_path record", files)
	}
}

type shellHistoryPartialReader struct {
	read bool
}

func (reader *shellHistoryPartialReader) Read(buffer []byte) (int, error) {
	if reader.read {
		return 0, io.ErrUnexpectedEOF
	}
	reader.read = true
	return copy(buffer, "abc"), io.ErrUnexpectedEOF
}

type shellHistoryCancellingReader struct {
	cancel context.CancelFunc
	read   bool
}

func (reader *shellHistoryCancellingReader) Read(buffer []byte) (int, error) {
	if reader.read {
		return 0, io.EOF
	}
	reader.read = true
	count := copy(buffer, "abc")
	reader.cancel()
	return count, nil
}

type shellHistoryCancelOnSecondErrContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (ctx *shellHistoryCancelOnSecondErrContext) Err() error {
	ctx.checks++
	if ctx.checks == 2 {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

func TestReadShellHistoryPreservesCompleteAndPartialBytes(t *testing.T) {
	partial := readShellHistory(&shellHistoryPartialReader{})
	if !bytes.Equal(partial.data, []byte("abc")) || !errors.Is(partial.err, io.ErrUnexpectedEOF) {
		t.Errorf("partial read = %#v, want abc + unexpected EOF", partial)
	}

	complete := readShellHistory(strings.NewReader("abcdef"))
	if !bytes.Equal(complete.data, []byte("abcdef")) || complete.err != nil {
		t.Errorf("complete read = %#v, want every byte without error", complete)
	}
}

func TestReadShellHistoryStopsAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	result := readShellHistoryContext(ctx, &shellHistoryCancellingReader{cancel: cancel})
	if !bytes.Equal(result.data, []byte("abc")) || !errors.Is(result.err, context.Canceled) {
		t.Errorf("cancelled read = %#v, want abc + context.Canceled", result)
	}
}

func TestShellHistoryParsersStopAfterCancellation(t *testing.T) {
	tests := []struct {
		name  string
		parse func(context.Context, []byte, shellHistoryEntryVisitor) (shellHistoryParseResult, error)
	}{
		{name: "bash", parse: parseShellHistoryBashContext},
		{name: "zsh", parse: parseShellHistoryZshContext},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			visits := 0
			result, err := test.parse(ctx, []byte("one\ntwo\nthree\n"), func(shellHistoryEntry) error {
				visits++
				cancel()
				return nil
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("parse error = %v, want context.Canceled", err)
			}
			if visits != 1 || result.stats.total != 1 {
				t.Fatalf("visits = %d, parsed entries = %d; want one entry before cancellation", visits, result.stats.total)
			}
		})
	}
}

func TestShellHistoryBashTimestampChainStopsAfterCancellation(t *testing.T) {
	base, cancel := context.WithCancel(t.Context())
	ctx := &shellHistoryCancelOnSecondErrContext{Context: base, cancel: cancel}
	data := []byte(strings.Repeat("#1700000000\n", 2048) + "whoami\n")
	visits := 0
	result, err := parseShellHistoryBashContext(ctx, data, func(shellHistoryEntry) error {
		visits++
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("parse error = %v, want context.Canceled", err)
	}
	if visits != 0 || result.stats.total != 0 {
		t.Fatalf("visits = %d, parsed entries = %d; want cancellation inside timestamp chain before emission", visits, result.stats.total)
	}
}

func TestShellHistoryStatusOnEmptyAndCancelledRuns(t *testing.T) {
	home := t.TempDir()
	module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home})
	empty := collectShellHistory(t, module)
	status := shellHistoryRecordsByKind(empty, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["termination"] != collection.TerminationCompleted || status[0].Data["commands_emitted"] != 0 {
		t.Fatalf("empty status = %#v, want one complete zero-command status", status)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var cancelledRecords []types.Record
	err := module.Stream(ctx, newTestCollectionRun(module), func(record types.Record) error {
		cancelledRecords = append(cancelledRecords, record)
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Stream error = %v, want context.Canceled", err)
	}
	cancelledStatus := shellHistoryRecordsByKind(cancelledRecords, shellHistoryKindStatus)
	if len(cancelledStatus) != 1 || cancelledStatus[0].Data["termination"] != collection.TerminationCancelled {
		t.Fatalf("cancelled status = %#v, want one cancelled status", cancelledStatus)
	}
}

func TestShellHistoryStopsOnCallbackError(t *testing.T) {
	home := t.TempDir()
	writeShellHistoryFixture(t, filepath.Join(home, ".zsh_history"), []byte(": 1700000000:0;ls\n"))
	wantErr := errors.New("sink failed")
	calls := 0
	module := shellHistoryFixtureModule(shellHistoryHome{accountNames: []string{"alice"}, path: home})
	err := module.Stream(t.Context(), newTestCollectionRun(module), func(types.Record) error {
		calls++
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream error = %v, want sink error", err)
	}
	if calls != 1 {
		t.Errorf("callback calls = %d, want 1", calls)
	}
}

func TestParseShellHistoryDSCLHomes(t *testing.T) {
	output := []byte("alice /Users/alice\ndaemon /var/root\nroot /var/root /private/var/root\nsvc /var/empty\nbob /Users/Bob Home\nnull /dev/null\n")
	homes := parseShellHistoryDSCLHomes(output)
	if len(homes) != 3 {
		t.Fatalf("home count = %d, want 3: %#v", len(homes), homes)
	}
	want := map[string][]string{
		"/Users/alice":    {"alice"},
		"/var/root":       {"daemon", "root"},
		"/Users/Bob Home": {"bob"},
	}
	for _, home := range homes {

		if !slices.Equal(home.accountNames, want[home.path]) {
			t.Errorf("home = %#v, want account names %v", home, want[home.path])
		}
		if len(home.accountNames) > 1 && home.recordUsername() != "" {
			t.Errorf("shared home recordUsername = %q, want empty ambiguous envelope", home.recordUsername())
		}
	}
}

func TestResolveShellHistoryHomesPreservesFallbackFailures(t *testing.T) {
	queryErr := errors.New("dscl unavailable")
	fallbackErr := errors.New("users directory unreadable")
	wantHomes := []shellHistoryHome{{accountNames: []string{"root"}, path: "/var/root"}}
	homes, source, err := resolveShellHistoryHomesWith(
		t.Context(),
		func(ctx context.Context) ([]byte, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("Directory Services query context has no deadline")
			}
			return nil, queryErr
		},
		func() ([]shellHistoryHome, error) { return wantHomes, fallbackErr },
	)
	if !slices.EqualFunc(homes, wantHomes, func(left, right shellHistoryHome) bool {
		return left.path == right.path && slices.Equal(left.accountNames, right.accountNames)
	}) {
		t.Errorf("homes = %#v, want %#v", homes, wantHomes)
	}
	if source != "filesystem_fallback" {
		t.Errorf("source = %q, want filesystem_fallback", source)
	}
	if !errors.Is(err, queryErr) || !errors.Is(err, fallbackErr) {
		t.Fatalf("error = %v, want joined query and fallback failures", err)
	}
}

func TestFallbackShellHistoryUserHomesIncludesSymlinks(t *testing.T) {
	usersRoot := t.TempDir()
	target := t.TempDir()
	linkPath := filepath.Join(usersRoot, "linked")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("Symlink fallback home: %v", err)
	}

	homes, err := fallbackShellHistoryUserHomes(usersRoot)
	if err != nil {
		t.Fatalf("fallbackShellHistoryUserHomes: %v", err)
	}
	if len(homes) != 1 || homes[0].path != linkPath || !slices.Equal(homes[0].accountNames, []string{"linked"}) {
		t.Fatalf("fallback homes = %#v, want linked symlink candidate", homes)
	}
}

func TestShellHistoryDiscoveryFailureWithFallbackCompletesPartial(t *testing.T) {
	homePath := t.TempDir()
	writeShellHistoryFixture(t, filepath.Join(homePath, ".bash_history"), []byte("whoami\n"))
	wantErr := errors.New("account discovery failed")
	module := shellHistoryModule{
		resolveHomes: func(context.Context) ([]shellHistoryHome, string, error) {
			return []shellHistoryHome{{accountNames: []string{"alice"}, path: homePath}}, "filesystem_fallback", wantErr
		},
	}
	records, err := collectTestModule(t.Context(), module)
	if err != nil {
		t.Fatalf("Stream error = %v, want nil: the fallback found a home", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	if commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand); len(commands) != 1 {
		t.Fatalf("commands = %#v, want the fallback home evidence", commands)
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["termination"] != collection.TerminationCompleted || status[0].Data["partial"] != true {
		t.Fatalf("status = %#v, want a completed partial status", status)
	}
	wantText := "discover: " + wantErr.Error()
	if errs, _ := status[0].Data["source_errors"].(map[string]string); errs[shellHistoryStageDiscovery] != wantText {
		t.Fatalf("source_errors = %v, want %q under %s", errs, wantText, shellHistoryStageDiscovery)
	}
	errorRecords := shellHistoryRecordsByKind(records, collection.ErrorRecordKind)
	if len(errorRecords) != 1 || errorRecords[0].Data["source"] != shellHistoryStageDiscovery || errorRecords[0].Data["error"] != wantText {
		t.Fatalf("collection_error records = %#v, want one discovery error record", errorRecords)
	}
}

func TestShellHistoryDiscoveryFailureWithoutHomeFails(t *testing.T) {
	wantErr := errors.New("account discovery failed")
	module := shellHistoryModule{
		resolveHomes: func(context.Context) ([]shellHistoryHome, string, error) {
			return nil, "filesystem_fallback", wantErr
		},
	}
	records, err := collectTestModule(t.Context(), module)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Stream error = %v, want the discovery failure", err)
	}
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["termination"] != collection.TerminationFailed {
		t.Fatalf("status = %#v, want a failed status", status)
	}
	if got := len(shellHistoryRecordsByKind(records, collection.ErrorRecordKind)); got != 1 {
		t.Fatalf("collection_error records = %d, want 1", got)
	}
}

func TestShellHistorySharedHomeRecordsAllAccountNames(t *testing.T) {
	homePath := t.TempDir()
	writeShellHistoryFixture(t, filepath.Join(homePath, ".bash_history"), []byte("whoami\n"))
	home := shellHistoryHome{accountNames: []string{"daemon", "root"}, path: homePath}
	records := collectShellHistory(t, shellHistoryFixtureModule(home))
	commands := shellHistoryRecordsByKind(records, shellHistoryKindCommand)
	if len(commands) != 1 {
		t.Fatalf("command count = %d, want 1", len(commands))
	}
	if commands[0].Username != "" {
		t.Errorf("ambiguous envelope username = %q, want empty", commands[0].Username)
	}
	accountNames, ok := commands[0].Data["account_names"].([]string)
	if !ok || !slices.Equal(accountNames, []string{"daemon", "root"}) {
		t.Errorf("account_names = %#v, want [daemon root]", commands[0].Data["account_names"])
	}
}

func TestShellHistoryRegistrationAndGroups(t *testing.T) {
	module, ok := registry.Get(shellHistoryModuleName)
	if !ok {
		t.Fatal("shell_history is not registered")
	}
	if module.Category() != shellHistoryCategory {
		t.Errorf("Category = %q, want %q", module.Category(), shellHistoryCategory)
	}
	executionGroup, ok := registry.GroupMembers(shellHistoryCategory)
	if !ok || !slices.Contains(executionGroup, shellHistoryModuleName) {
		t.Errorf("execution group = %v, %v; want shell_history member", executionGroup, ok)
	}
	triage, ok := registry.GroupMembers("triage")
	if !ok || !slices.Contains(triage, shellHistoryModuleName) {
		t.Errorf("triage group = %v, %v; want shell_history member", triage, ok)
	}
	persistence, ok := registry.GroupMembers("forensic/persistence")
	if !ok {
		t.Fatal("forensic/persistence group is not registered")
	}
	if slices.Contains(persistence, shellHistoryModuleName) {
		t.Errorf("forensic/persistence group unexpectedly contains shell_history: %v", persistence)
	}
}

func TestStatusContractShellHistory(t *testing.T) {
	m := shellHistoryFixtureModule()
	rec := statustest.Completed(t, "shell_history", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false for a run without homes", rec.Data["partial"])
	}
}

func TestStatusContractShellHistorySinkFailure(t *testing.T) {
	m := shellHistoryFixtureModule()
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}

// shellHistoryEPERMModule returns a module whose home open fails with
// EPERM. The home has the file flags flags (flagsErr when not nil), and the
// process runs as root with Full Disk Access when rootFDA is true.
func shellHistoryEPERMModule(rootFDA bool, flags uint32, flagsErr error, homes ...shellHistoryHome) shellHistoryModule {
	module := shellHistoryFixtureModule(homes...)
	module.access = shellHistoryAccess{
		openHomeAt: func(context.Context, int, string, int, uint32) (int, error) {
			return -1, unix.EPERM
		},
		entryFlags: func(_ context.Context, path string) (uint32, error) {
			if len(homes) != 1 || path != homes[0].path {
				return 0, errors.New("unexpected flags lookup for " + path)
			}
			return flags, flagsErr
		},
		rootWithFullDiskAccess: func() bool { return rootFDA },
	}
	return module
}

// shellHistoryOnlyExcluded checks that the run has one excluded_entry for
// path, with the reason and counter of a data vault (dataVault true) or of
// a path that macOS protects without the flag.
func shellHistoryOnlyExcluded(t *testing.T, records []types.Record, path, username string, dataVault bool) {
	t.Helper()
	if verr := statustest.Validate(records); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	counter, reason, other := collection.ProtectedByMacOSCounter, collection.ProtectedByMacOSReason, collection.DataVaultCounter
	if dataVault {
		counter, reason, other = collection.DataVaultCounter, collection.DataVaultReason, collection.ProtectedByMacOSCounter
	}
	excluded := shellHistoryRecordsByKind(records, collection.ExcludedRecordKind)
	if len(excluded) != 1 || excluded[0].Data["path"] != path || excluded[0].Data["reason"] != reason ||
		excluded[0].Data["uf_datavault"] != dataVault || excluded[0].Data["read_error"] == nil || excluded[0].Username != username {
		t.Fatalf("excluded_entry records = %#v, want one record for %s with reason %q", excluded, path, reason)
	}
	// The record keeps the fstatat of the home and the failed step.
	file, _ := excluded[0].Data["file"].(map[string]any)
	if file == nil || file["path"] != path || file["source"] != collection.FileSourceFstatat || excluded[0].Data["skip_reason"] != "open_error" {
		t.Errorf("excluded_entry file, skip_reason = %#v, %#v; want the fstatat object of %s and open_error", file, excluded[0].Data["skip_reason"], path)
	}
	if anchors := shellHistoryRecordsByKind(records, shellHistoryKindFile); len(anchors) != 0 {
		t.Errorf("history_file records = %#v, want none", anchors)
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["partial"] != false || status[0].Data[counter] != 1 || status[0].Data[other] != 0 || status[0].Data["read_errors"] != 0 {
		t.Fatalf("status = %#v, want not partial with %s 1", status, counter)
	}
}

func shellHistoryStatusPartial(t *testing.T, records []types.Record) {
	t.Helper()
	if excluded := shellHistoryRecordsByKind(records, collection.ExcludedRecordKind); len(excluded) != 0 {
		t.Errorf("excluded_entry records = %#v, want none", excluded)
	}
	status := shellHistoryRecordsByKind(records, shellHistoryKindStatus)
	if len(status) != 1 || status[0].Data["partial"] != true || status[0].Data["read_errors"] != 1 {
		t.Fatalf("status = %#v, want partial with read_errors 1", status)
	}
}

// A home with the UF_DATAVAULT flag is a data vault, also without root or
// Full Disk Access.
func TestShellHistoryDataVaultHomeEPERMIsExcluded(t *testing.T) {
	homePath := t.TempDir()
	module := shellHistoryEPERMModule(false, collection.UFDataVault, nil, shellHistoryHome{accountNames: []string{"_kangaltestsvc"}, path: homePath})
	shellHistoryOnlyExcluded(t, collectShellHistory(t, module), homePath, "_kangaltestsvc", true)
}

// EPERM for root with Full Disk Access on a home with no UF_DATAVAULT flag
// (for example /private/var/db/lockdown) is protected_by_macos.
func TestShellHistoryHomeEPERMAsRootWithFullDiskAccessIsProtected(t *testing.T) {
	homePath := t.TempDir()
	module := shellHistoryEPERMModule(true, 0, nil, shellHistoryHome{accountNames: []string{"_kangaltestsvc"}, path: homePath})
	shellHistoryOnlyExcluded(t, collectShellHistory(t, module), homePath, "_kangaltestsvc", false)
}

// Without root or Full Disk Access, EPERM on a home with no UF_DATAVAULT
// flag is a privacy denial: a failure that sets partial.
func TestShellHistoryHomeEPERMWithoutRootFullDiskAccessIsPartial(t *testing.T) {
	homePath := t.TempDir()
	module := shellHistoryEPERMModule(false, 0, nil, shellHistoryHome{accountNames: []string{"_kangaltestsvc"}, path: homePath})
	shellHistoryStatusPartial(t, collectShellHistory(t, module))
}

// When Kangal cannot read the flags of the home and does not run as root
// with Full Disk Access, the failure keeps the flags error.
func TestShellHistoryHomeEPERMFlagsErrorIsKeptOnTheFailure(t *testing.T) {
	homePath := t.TempDir()
	module := shellHistoryEPERMModule(false, 0, errors.New("no listing"), shellHistoryHome{accountNames: []string{"_kangaltestsvc"}, path: homePath})
	records := collectShellHistory(t, module)
	shellHistoryStatusPartial(t, records)
	anchors := shellHistoryRecordsByKind(records, shellHistoryKindFile)
	if len(anchors) != 1 || anchors[0].Data["uf_datavault_error"] != "no listing" {
		t.Fatalf("history_file records = %#v, want one with uf_datavault_error", anchors)
	}
}

// After a read that failed partway, data.sha1 is the SHA-1 of the recovered
// prefix and data.file has no sha1: the object hash is only of a whole file.
func TestShellHistoryFileRecordPartialReadHasNoFileSHA1(t *testing.T) {
	metadata := shellHistoryFileMetadata{
		path: "/Users/alice/.zsh_history", source: collection.FileSourceFstat,
		identity: collection.FileIdentity{Device: 1, Inode: 2, Mode: 0o100600, Size: 10},
	}
	state := &shellHistoryRunState{hostname: "host"}
	home := shellHistoryHome{path: "/Users/alice"}
	const prefix = "a9993e364706816aba3e25717850c26c9cd0d89d"

	partial := newShellHistoryFileRecord(home, shellHistoryShellZsh, "zsh_history", metadata.path, metadata, prefix,
		shellHistoryParseResult{}, shellHistoryReadResult{data: []byte("abc"), err: io.ErrUnexpectedEOF}, nil, state)
	if partial.Data["sha1"] != prefix || partial.Data["content_partial"] != true {
		t.Errorf("partial record sha1, content_partial = %#v, %#v; want the prefix SHA-1 and true", partial.Data["sha1"], partial.Data["content_partial"])
	}
	if file := partial.Data["file"].(map[string]any); file["sha1"] != nil {
		t.Errorf("partial record file.sha1 = %#v, want no sha1 for a prefix hash", file["sha1"])
	}

	complete := newShellHistoryFileRecord(home, shellHistoryShellZsh, "zsh_history", metadata.path, metadata, prefix,
		shellHistoryParseResult{}, shellHistoryReadResult{data: []byte("abc")}, nil, state)
	if file := complete.Data["file"].(map[string]any); file["sha1"] != prefix {
		t.Errorf("complete record file.sha1 = %#v, want %s", file["sha1"], prefix)
	}
}
