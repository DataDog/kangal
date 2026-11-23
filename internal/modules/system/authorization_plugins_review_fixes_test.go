// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

func TestAuthPlugins_SigningMetadataExplicitlyUnverified(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Metadata")
	plugin := pluginByName(t, collectAuthPlugins(t), "Metadata.bundle")
	verified, ok := plugin.Data["signing_verified"].(bool)
	if !ok || verified {
		t.Errorf("signing_verified = %v, want explicit false (metadata inspection is not signature verification)", plugin.Data["signing_verified"])
	}
	if plugin.Data["signing_source"] != "codesign --display --verbose=4" {
		t.Errorf("signing_source = %v, want actual metadata command provenance", plugin.Data["signing_source"])
	}
}

func TestAuthPlugins_AnomaliesDoNotCountAsInstalled(t *testing.T) {
	for _, withBundle := range []bool{false, true} {
		t.Run(fmt.Sprintf("with_bundle_%t", withBundle), func(t *testing.T) {
			thirdParty, _ := useFixtureDirs(t)
			if err := os.WriteFile(filepath.Join(thirdParty, "stray"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(thirdParty, "ordinary"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("missing-target", filepath.Join(thirdParty, "Linked.bundle")); err != nil {
				t.Fatal(err)
			}
			wantBundles, wantEntries := 0, 3
			if withBundle {
				writeBundle(t, thirdParty, "Real")
				wantBundles, wantEntries = 1, 4
			}
			records := collectAuthPlugins(t)
			status := statusRecord(t, records)
			if status.Data["plugins_count"] != wantBundles || status.Data["plugins_present"] != withBundle {
				t.Errorf("plugins_count = %v, plugins_present = %v, want %d/%t", status.Data["plugins_count"], status.Data["plugins_present"], wantBundles, withBundle)
			}
			if status.Data["entries_emitted"] != wantEntries || len(pluginRecords(records)) != wantEntries {
				t.Errorf("entries_emitted = %v, evidence records = %d, want %d (anomalies remain evidence)", status.Data["entries_emitted"], len(pluginRecords(records)), wantEntries)
			}
			for _, entry := range pluginRecords(records) {
				if entry.Data["entry_type"] != "bundle" && (entry.Data["join_state"] != nil || entry.Data["mechanism_refs"] != nil) {
					t.Errorf("anomalous entry must not gain installed-plugin correlation: %v", entry.Data)
				}
			}
		})
	}
}

func TestAuthPlugins_UnreadableEntriesMakeAbsenceUnknown(t *testing.T) {
	var records []types.Record
	w := &authPluginsWalk{
		collectedAt: time.Now().UTC(),
		coverage:    coverageStandard,
		stats:       &authPluginsStats{dirsScanned: len(authPluginsDirs)},
	}
	useAuthTestStatus(w, &records)
	dir := authPluginsDirs[0]
	entry := authPluginEntry{path: filepath.Join(dir.path, "Unreadable.bundle"), err: os.ErrPermission}
	if err := w.processEntry(t.Context(), dir, entry); err != nil {
		t.Fatal(err)
	}
	finishAuthTestStatus(t, w)
	status := statusRecord(t, records)
	if status.Data["plugins_count"] != 0 || status.Data["entries_emitted"] != 1 || status.Data["entry_read_errors"] != 1 {
		t.Errorf("counts = %v, want zero proven bundles and one unreadable evidence entry", status.Data)
	}
	if present, ok := status.Data["plugins_present"]; !ok || present != nil {
		t.Errorf("plugins_present = %v, want explicit null (unknown), not a false absence claim", present)
	}
	plugins := pluginRecords(records)
	if len(plugins) != 1 || plugins[0].Data["read_error"] == nil {
		t.Error("unreadable entry must remain durable evidence")
	}
	if plugins[0].Data["evidence_partial"] != true || status.Data["evidence_partial_emitted"] != 1 {
		t.Errorf("evidence_partial/evidence_partial_emitted = %v/%v, want true/1", plugins[0].Data["evidence_partial"], status.Data["evidence_partial_emitted"])
	}
	if issues, _ := status.Data["source_issues"].([]map[string]any); len(issues) != 1 || issues[0]["kind"] != "entry_read" {
		t.Errorf("source_issues = %v, want one entry_read issue", status.Data["source_issues"])
	}
}

func TestAuthPlugins_AbsenceRequiresCompleteEnumeration(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats authPluginsStats
		want  any
	}{
		{name: "empty readable", stats: authPluginsStats{dirsScanned: len(authPluginsDirs)}, want: false},
		{name: "all absent", stats: authPluginsStats{dirsAbsent: len(authPluginsDirs)}, want: false},
		{name: "incomplete enumeration", stats: authPluginsStats{dirsScanned: 1}, want: nil},
		{name: "uncertain lookup", stats: authPluginsStats{dirsScanned: len(authPluginsDirs), lookupErrors: 1}, want: nil},
		{name: "known bundle despite uncertainty", stats: authPluginsStats{plugins: 1, unreadable: 1}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var records []types.Record
			w := &authPluginsWalk{stats: &tc.stats}
			useAuthTestStatus(w, &records)
			finishAuthTestStatus(t, w)
			record := statusRecord(t, records)
			if present, ok := record.Data["plugins_present"]; !ok || present != tc.want {
				t.Errorf("plugins_present = %v, want %v", present, tc.want)
			}
		})
	}
}

func TestAuthPlugins_CLIFailureRetainsBoundedRawOutput(t *testing.T) {
	cases := []struct {
		name        string
		out         []byte
		failCommand bool
	}{
		{name: "empty"},
		{name: "truncated plist", out: []byte("<plist><dict><key>mechanisms</key><array><string>EvilAuth:login")},
		{name: "command failed with evidence", out: []byte("recoverable command output"), failCommand: true},
		{name: "invalid UTF8 and NUL", out: []byte{'x', 0xff, 0, 'y'}},
		{name: "exact limit", out: bytes.Repeat([]byte("x"), 64*1024)},
		{name: "over limit", out: bytes.Repeat([]byte("x"), 64*1024+17)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useFixtureDirs(t)
			usePolicyPlist(t, `<plist version="1.0"><dict><key>rights</key><dict><key>broken.right</key><dict><key>class</key><string>evaluate-mechanisms</string></dict></dict></dict></plist>`)
			path := filepath.Join(t.TempDir(), "raw-output")
			if err := os.WriteFile(path, tc.out, 0o600); err != nil {
				t.Fatal(err)
			}
			old := securityCommand
			securityCommand = func(ctx context.Context, _ ...string) *exec.Cmd {
				if tc.failCommand {
					return exec.CommandContext(ctx, "/bin/sh", "-c", `/bin/cat "$1"; exit 7`, "kangal-test", path)
				}
				return exec.CommandContext(ctx, "/bin/cat", path)
			}
			t.Cleanup(func() { securityCommand = old })
			records := collectAuthPlugins(t)
			status := statusRecord(t, records)
			failures := recordsOfKind(records, authUnreadableRightKind)
			if len(failures) != 1 || failures[0].Data["right"] != "broken.right" || failures[0].Data["read_error"] == nil || failures[0].Data["evidence_partial"] != true {
				t.Fatalf("unreadable_right records = %v, want one failed right with read_error and evidence_partial", failures)
			}
			issues, _ := status.Data["source_issues"].([]map[string]any)
			if len(issues) != 1 || issues[0]["kind"] != "right_read" || issues[0]["path"] != "broken.right" {
				t.Errorf("source_issues = %v, want one right_read issue", status.Data["source_issues"])
			}
			raw, ok := failures[0].Data["raw_output"].(map[string]any)
			if !ok {
				t.Fatalf("raw_output = %v, want bounded lossless bytes", failures[0].Data["raw_output"])
			}
			encoded, ok := raw["base64"].(string)
			if !ok {
				t.Fatalf("raw_output.base64 = %v, want string", raw["base64"])
			}
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			wantCaptured := min(len(tc.out), 64*1024)
			if !bytes.Equal(decoded, tc.out[:wantCaptured]) || raw["length"] != len(tc.out) || raw["captured_length"] != wantCaptured || raw["truncated"] != (len(tc.out) > wantCaptured) {
				t.Errorf("raw output metadata/prefix mismatch: length=%v captured=%v truncated=%v", raw["length"], raw["captured_length"], raw["truncated"])
			}
			if _, err := json.Marshal(failures[0]); err != nil {
				t.Errorf("unreadable_right with arbitrary raw bytes must encode as JSON: %v", err)
			}
		})
	}
}

func TestAuthPlugins_CorrelationUsesFilesystemCaseSemantics(t *testing.T) {
	for _, insensitive := range []bool{false, true} {
		t.Run(fmt.Sprintf("case_insensitive_%t", insensitive), func(t *testing.T) {
			thirdParty, firstParty := useFixtureDirs(t)
			path := writeBundle(t, thirdParty, "eViLaUtH")
			writeBundle(t, firstParty, "CryptoTokenKit")
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			old := authBundleLstat
			authBundleLstat = func(candidate string) (os.FileInfo, error) {
				if candidate == filepath.Join(thirdParty, "EvilAuth.bundle") {
					if insensitive {
						return fi, nil
					}
					return nil, os.ErrNotExist
				}
				return os.Lstat(candidate)
			}
			t.Cleanup(func() { authBundleLstat = old })
			stubEUID(t, 0)
			useAuthDB(t, writeDBFixture(t))
			records := collectAuthPlugins(t)
			plugin := pluginByName(t, records, "eViLaUtH.bundle")
			wantState, wantOrphans := joinDormant, 2
			if insensitive {
				wantState, wantOrphans = joinReferenced, 1
			}
			if plugin.Data["join_state"] != wantState || len(orphanRecords(records)) != wantOrphans {
				t.Errorf("join_state=%v orphans=%d, want %s/%d under actual lookup semantics", plugin.Data["join_state"], len(orphanRecords(records)), wantState, wantOrphans)
			}
			if insensitive {
				refs, ok := plugin.Data["mechanism_refs"].([]map[string]any)
				if !ok || len(refs) != 1 || refs[0]["plugin"] != "EvilAuth" {
					t.Errorf("mechanism_refs = %v, want original registered spelling preserved", plugin.Data["mechanism_refs"])
				}
			}
		})
	}
}

func TestAuthPlugins_LookupUncertaintySuppressesNegativeConclusions(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Dormant")
	old := authBundleLstat
	authBundleLstat = func(candidate string) (os.FileInfo, error) {
		if filepath.Base(candidate) == "EvilAuth.bundle" {
			return nil, os.ErrPermission
		}
		return os.Lstat(candidate)
	}
	t.Cleanup(func() { authBundleLstat = old })
	stubEUID(t, 0)
	useAuthDB(t, writeDBFixture(t))
	records := collectAuthPlugins(t)
	if len(orphanRecords(records)) != 0 {
		t.Error("uncertain lookups must not become missing-bundle assertions")
	}
	plugin := pluginByName(t, records, "Dormant.bundle")
	if _, ok := plugin.Data["join_state"]; ok {
		t.Errorf("join_state = %v, want absent when negative correlation is uncertain", plugin.Data["join_state"])
	}
	status := statusRecord(t, records)
	if n, _ := status.Data["correlation_lookup_errors"].(int); n == 0 || len(recordsOfKind(records, authPluginLookupKind)) == 0 {
		t.Error("lookup uncertainty must be durable in status counters and diagnostics")
	}
}

func TestAuthPlugins_InvalidTimestampFieldsAreJSONSafe(t *testing.T) {
	maxValue := float64(time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC).Unix() - 978307200)
	minValue := float64(time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC).Unix() - 978307200)
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1e300, -1e300, maxValue, math.Nextafter(minValue, math.Inf(-1))} {
		t.Run(fmt.Sprintf("%g", v), func(t *testing.T) {
			field := cfaTimeField(v)
			if field["parse_error"] == nil {
				t.Error("invalid timestamp must retain a parse error")
			}
			if _, ok := field["formatted"]; ok {
				t.Error("invalid timestamp must not advertise a formatted time")
			}
			if _, err := json.Marshal(field); err != nil {
				t.Errorf("invalid timestamp must remain JSON-encodable: %v", err)
			}
		})
	}
}

func TestAuthPlugins_InvalidAuthDBTimestampsPreserveRecords(t *testing.T) {
	for _, sqlValue := range []string{"1e999", "-1e999", "1e300"} {
		t.Run(sqlValue, func(t *testing.T) {
			thirdParty, firstParty := useFixtureDirs(t)
			writeBundle(t, thirdParty, "EvilAuth")
			writeBundle(t, firstParty, "CryptoTokenKit")
			path := writeDBFixture(t)
			db, err := sql.Open("sqlite", "file:"+path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if _, err := db.ExecContext(t.Context(), "UPDATE rules SET created="+sqlValue+", modified="+sqlValue+" WHERE id=2"); err != nil {
				t.Fatal(err)
			}
			stubEUID(t, 0)
			useAuthDB(t, path)
			records := collectAuthPlugins(t)
			for _, record := range records {
				if _, err := json.Marshal(record); err != nil {
					t.Errorf("complete %v record must encode without dropping evidence: %v", record.Data["record_kind"], err)
				}
			}
			evil := pluginByName(t, records, "EvilAuth.bundle")
			refs, ok := evil.Data["mechanism_refs"].([]map[string]any)
			if !ok || len(refs) != 1 {
				t.Errorf("EvilAuth mechanism_refs = %v, want one reference", evil.Data["mechanism_refs"])
			} else {
				created, ok := refs[0]["right_created"].(map[string]any)
				if !ok || created["parse_error"] == nil {
					t.Errorf("right_created = %v, want timestamp map with parse_error", refs[0]["right_created"])
				}
			}
			orphans := orphanRecords(records)
			if len(orphans) != 1 {
				t.Fatalf("orphan records = %d, want recovered Missing mechanism", len(orphans))
			}
			if !orphans[0].EventTime.Equal(orphans[0].Collected) || !strings.Contains(orphans[0].EventTimeDesc, "invalid") {
				t.Errorf("invalid modified time must use collection-time fallback: %s (%s)", orphans[0].EventTime, orphans[0].EventTimeDesc)
			}
			statusRecord(t, records) // collection continues through the terminal status
		})
	}
}

func TestAuthPlugins_ValidTimestampBoundsAndNegativeFraction(t *testing.T) {
	for _, tm := range []time.Time{
		time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC),
		time.Date(2000, time.December, 31, 23, 59, 59, 500000000, time.UTC),
	} {
		v := float64(tm.Unix()-978307200) + float64(tm.Nanosecond())/float64(time.Second)
		field := cfaTimeField(v)
		if field["formatted"] != tm.Format(time.RFC3339Nano) || field["parse_error"] != nil {
			t.Errorf("timestamp field = %v, want %s", field, tm.Format(time.RFC3339Nano))
		}
	}
}
