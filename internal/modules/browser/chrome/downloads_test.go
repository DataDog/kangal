// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/collection/statustest"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/modules/browser/browsertest"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
	"golang.org/x/sys/unix"
)

func downloadsFixture(t *testing.T, schema string) (downloadsModule, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "History")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(schema); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	return downloadsModule{homes: []string{home}}, p
}

func TestChromeDownloadsStoredStateLabels(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,state);
INSERT INTO downloads VALUES(1,0),(2,1),(3,2),(4,3),(5,4),(6,99),(7,NULL),(8,'1'),(9,1.5),(10,-1);
CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER);
CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);`)
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	wantRaw := []any{int64(0), int64(1), int64(2), int64(3), int64(4), int64(99), nil, "1", float64(1.5), int64(-1)}
	wantLabels := []any{"in_progress", "complete", "cancelled", "legacy_bug_140687", "interrupted", nil, nil, nil, nil, nil}
	seen := 0
	for _, record := range records {
		if record.Data["record_kind"] != "download" {
			continue
		}
		seen++
		row := record.Data["download"].(map[string]any)
		index := row["id"].(int64) - 1
		label, present := record.Data["state_name"]
		if !present || label != wantLabels[index] || row["state"] != wantRaw[index] {
			t.Fatalf("download %d: raw state=%#v, label=%#v; want raw=%#v, label=%#v", index+1, row["state"], label, wantRaw[index], wantLabels[index])
		}
	}
	if seen != len(wantRaw) {
		t.Fatalf("got %d downloads, want %d", seen, len(wantRaw))
	}
	if label := downloadsStateName(nil); label != nil {
		t.Fatalf("missing state has label %#v", label)
	}
}

func TestChromeDownloadsDeclaredTimesKeepRawStorage(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,future_date DATE,future_datetime DATETIME,future_timestamp TIMESTAMP);
INSERT INTO downloads VALUES(1,'2026-10-02','2026-10-02 03:04:05.006+02:30','2026-10-02T03:04:05.006+00:00'),(2,7,1.25,x'00ff'),(3,NULL,'not-a-time',-99);
CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,future_date DATE);
INSERT INTO downloads_url_chains VALUES(1,0,'2026-10-02'),(999,0,'2026-10-02');
CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER,future_datetime DATETIME);
INSERT INTO downloads_slices VALUES(1,0,'2026-10-02 03:04:05.006+02:30'),(999,0,'2026-10-02 03:04:05.006+02:30');`)
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	primaries, orphans := 0, 0
	for _, record := range records {
		switch record.Data["record_kind"] {
		case "download":
			primaries++
			row := record.Data["download"].(map[string]any)
			switch row["id"] {
			case int64(1):
				if row["future_date"] != "2026-10-02" || row["future_datetime"] != "2026-10-02 03:04:05.006+02:30" || row["future_timestamp"] != "2026-10-02T03:04:05.006+00:00" {
					t.Fatalf("declared time text changed: %#v", row)
				}
				if record.Data["url_chains"].([]map[string]any)[0]["future_date"] != "2026-10-02" || record.Data["slices"].([]map[string]any)[0]["future_datetime"] != "2026-10-02 03:04:05.006+02:30" {
					t.Fatal("companion time text changed")
				}
			case int64(2):
				if row["future_date"] != int64(7) || row["future_datetime"] != float64(1.25) || row["future_timestamp"].(map[string]any)["hex"] != "00FF" {
					t.Fatal("runtime integer/real/blob class changed")
				}
			case int64(3):
				if row["future_date"] != nil || row["future_datetime"] != "not-a-time" || row["future_timestamp"] != int64(-99) {
					t.Fatal("runtime null/text/integer class changed")
				}
			}
		case "orphan_chain":
			orphans++
			if record.Data["row"].(map[string]any)["future_date"] != "2026-10-02" {
				t.Fatal("orphan date text changed")
			}
		case "orphan_slice":
			orphans++
			if record.Data["row"].(map[string]any)["future_datetime"] != "2026-10-02 03:04:05.006+02:30" {
				t.Fatal("orphan datetime text changed")
			}
		}
	}
	if primaries != 3 || orphans != 2 {
		t.Fatal("raw rows lost")
	}
}

func TestChromeDownloadsNonFiniteRealsKeepJSONStream(t *testing.T) {
	for _, associated := range []bool{true, false} {
		t.Run(map[bool]string{true: "associated and orphan", false: "unassociated"}[associated], func(t *testing.T) {
			chainKey, sliceKey := "id", "download_id"
			if !associated {
				chainKey, sliceKey = "future_id", "future_id"
			}
			m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,future REAL);
INSERT INTO downloads VALUES(1,1e999),(2,-1e999),(3,1.25);
CREATE TABLE downloads_url_chains(`+chainKey+` INTEGER,chain_index INTEGER,future REAL);
INSERT INTO downloads_url_chains VALUES(1,0,1e999),(999,0,-1e999);
CREATE TABLE downloads_slices(`+sliceKey+` INTEGER,offset INTEGER,future REAL);
INSERT INTO downloads_slices VALUES(1,0,-1e999),(999,0,1e999);`)
			var records []types.Record
			err := m.Stream(t.Context(), newTestCollectionRun(t, m), func(record types.Record) error {
				line, err := record.JSONLine()
				if err != nil {
					return err
				}
				if !json.Valid(line) {
					t.Fatal("invalid JSON record")
				}
				records = append(records, record)
				return nil
			})
			if err != nil {
				t.Fatalf("non-finite evidence aborted JSON stream: %v", err)
			}
			primaries, companions := 0, 0
			check := func(value any, sign string) {
				v, ok := value.(map[string]any)
				bits := "7ff0000000000000"
				if sign == "-Inf" {
					bits = "fff0000000000000"
				}
				if !ok || v["type"] != "sqlite_real" || v["value"] != sign || v["ieee754_binary64"] != bits {
					t.Fatalf("non-finite semantic value lost: %#v", value)
				}
			}
			for _, record := range records {
				if record.Data["record_kind"] == "download" {
					primaries++
					row := record.Data["download"].(map[string]any)
					switch row["id"] {
					case int64(1):
						check(row["future"], "+Inf")
						if associated {
							check(record.Data["url_chains"].([]map[string]any)[0]["future"], "+Inf")
							check(record.Data["slices"].([]map[string]any)[0]["future"], "-Inf")
						}
					case int64(2):
						check(row["future"], "-Inf")
					case int64(3):
						if row["future"] != float64(1.25) {
							t.Fatal("finite trailing row changed")
						}
					}
				} else if row, ok := record.Data["row"].(map[string]any); ok {
					companions++
					id := row[chainKey]
					sign := "+Inf"
					if record.Data["record_kind"] == "orphan_chain" || (record.Data["record_kind"] == "unassociated_chain" && id == int64(999)) || (record.Data["record_kind"] == "unassociated_slice" && row[sliceKey] == int64(1)) {
						sign = "-Inf"
					}
					check(row["future"], sign)
				}
			}
			wantCompanions := 2
			if !associated {
				wantCompanions = 4
			}
			if primaries != 3 || companions != wantCompanions || records[len(records)-1].Data["record_kind"] != "collection_status" {
				t.Fatal("later evidence or terminal status lost")
			}
		})
	}
}

func TestChromeDownloadsProfileLinkStaysInEnumeratedRoot(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
	root := filepath.Dir(filepath.Dir(path))
	link := filepath.Join(root, "Linked")
	if err := os.Symlink("original-not-read", link); err != nil {
		t.Fatal(err)
	}
	var before unix.Stat_t
	if err := unix.Lstat(link, &before); err != nil {
		t.Fatal(err)
	}
	m.readProfiles = func(dir *os.File) ([]os.DirEntry, error) {
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return entries, err
		}
		if err := os.Rename(root, root+"-original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("replacement-not-read", link); err != nil {
			t.Fatal(err)
		}
		return entries, nil
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, record := range records {
		if record.Data["record_kind"] == "symlink_not_followed" {
			seen = true
			file := browsertest.RequireFileObject(t, record.Data["file"], link, collection.FileSourceFstatat, "symlink")
			browsertest.RequireNoKeys(t, record.Data, "identity", "identity_after", "symlink_target")
			if file["symlink_target"] != "original-not-read" || !sameDownloadFile(file, before) || record.Data["target_followed"] != false {
				t.Fatalf("profile target came from replacement namespace: %v", record.Data)
			}
		}
	}
	if !seen {
		t.Fatal("profile link diagnostic missing")
	}
}

func TestChromeDownloadsProfileLinkFailuresRetainObservations(t *testing.T) {
	for _, scenario := range []string{"stable", "replacement", "read failure", "before stat failure", "after stat failure"} {
		t.Run(scenario, func(t *testing.T) {
			m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
			root := filepath.Dir(filepath.Dir(path))
			link := filepath.Join(root, "Linked")
			if err := os.Symlink("original-not-read", link); err != nil {
				t.Fatal(err)
			}
			var initial unix.Stat_t
			if err := unix.Lstat(link, &initial); err != nil {
				t.Fatal(err)
			}
			var opened *os.File
			m.readProfiles = func(dir *os.File) ([]os.DirEntry, error) {
				opened = dir
				entries, err := dir.ReadDir(-1)
				if scenario == "before stat failure" {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
				}
				return entries, err
			}
			readCalled := false
			m.readProfileLink = func(fd int, name string) (string, error) {
				readCalled = true
				if name != "Linked" {
					t.Fatal("wrong relative profile name")
				}
				if scenario == "read failure" {
					return "", errors.New("fixture profile link read failure")
				}
				if scenario == "replacement" {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("replacement-not-read", link); err != nil {
						t.Fatal(err)
					}
				}
				target, err := downloadsReadlink(fd, name)
				if scenario == "after stat failure" {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
				}
				return target, err
			}
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("browser root descriptor leaked")
			}
			seen := false
			for _, record := range records {
				if record.Data["record_kind"] != "symlink_not_followed" {
					continue
				}
				seen = true
				d := record.Data
				if d["target_followed"] != false || d["target_association_unknown"] != (scenario != "stable") {
					t.Fatalf("profile link uncertainty wrong: %v", d)
				}
				if scenario == "before stat failure" {
					if file, _ := d["file"].(map[string]any); readCalled || file["source"] != collection.FileSourceNotObserved || d["post_readlink_file"] != nil {
						t.Fatal("failed before-stat invented observations")
					}
				} else if !readCalled || !sameDownloadFile(d["file"], initial) {
					t.Fatal("initial observed identity lost")
				}
				if scenario != "stable" && d["symlink_observation_error"] == nil {
					t.Fatal("failed link observation hidden")
				}
				dFile, _ := d["file"].(map[string]any)
				target, _ := dFile["symlink_target"].(string)
				if scenario == "stable" && (!sameDownloadFile(d["post_readlink_file"], initial) || target != "original-not-read") {
					t.Fatal("stable link evidence lost")
				}
				if scenario == "replacement" && (sameDownloadFile(d["post_readlink_file"], initial) || target != "replacement-not-read") {
					t.Fatal("replacement observations conflated")
				}
				if scenario == "after stat failure" && (d["post_readlink_file"] != nil || target != "original-not-read") {
					t.Fatal("read prefix lost on failed after-stat")
				}
			}
			if !seen {
				t.Fatal("profile link failure evidence missing")
			}
		})
	}
}

func TestChromeDownloadsProfileRootClosesOnStop(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(map[bool]string{false: "sink failure", true: "cancellation"}[cancelled], func(t *testing.T) {
			m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
			if err := os.Symlink("not-read", filepath.Join(filepath.Dir(filepath.Dir(path)), "Linked")); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			var opened *os.File
			m.readProfiles = func(dir *os.File) ([]os.DirEntry, error) {
				opened = dir
				entries, err := dir.ReadDir(-1)
				if cancelled {
					cancel()
				}
				return entries, err
			}
			sentinel := errors.New("fixture sink failure")
			err := m.Stream(ctx, newTestCollectionRun(t, m), func(types.Record) error { return sentinel })
			want := sentinel
			if cancelled {
				want = context.Canceled
			}
			if !errors.Is(err, want) {
				t.Fatalf("wrong stop error: %v", err)
			}
			if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("browser root leaked on stop")
			}
		})
	}
}

func TestChromeDownloadsNaNTagPreservesBits(t *testing.T) {
	value := math.Float64frombits(0x7ff8000000000042)
	got, ok := downloadsRawValue(value).(map[string]any)
	if !ok || got["type"] != "sqlite_real" || got["value"] != "NaN" || got["ieee754_binary64"] != "7ff8000000000042" {
		t.Fatalf("NaN payload lost: got=%#v want=sqlite_real/NaN/7ff8000000000042", got)
	}
	if _, err := json.Marshal(got); err != nil {
		t.Fatal(err)
	}
}

func TestChromeDownloadsErrorOnlySourcesKeepAcquisition(t *testing.T) {
	for _, tc := range []struct {
		name, schema, stage string
	}{
		{"missing tables", `CREATE TABLE unrelated(value TEXT);`, "schema"},
		{"missing association columns", `CREATE TABLE downloads(value TEXT); CREATE TABLE downloads_url_chains(value TEXT); CREATE TABLE downloads_slices(value TEXT);`, "schema"},
		{"primary query failure", `CREATE VIEW downloads AS SELECT 1 AS id,abs(-9223372036854775808) AS future; CREATE TABLE downloads_url_chains(id INTEGER); CREATE TABLE downloads_slices(download_id INTEGER);`, "downloads_query"},
		{"orphan query failure", `CREATE TABLE downloads(id INTEGER); CREATE VIEW downloads_url_chains AS SELECT 99 AS id,abs(-9223372036854775808) AS future; CREATE TABLE downloads_slices(download_id INTEGER);`, "companion_query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, path := downloadsFixture(t, tc.schema)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var stat unix.Stat_t
			if err := unix.Lstat(path, &stat); err != nil {
				t.Fatal(err)
			}
			digest := sha1.Sum(raw)
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			seen := 0
			for _, record := range records {
				switch record.Data["record_kind"] {
				case "download", "orphan_chain", "orphan_slice":
					t.Fatal("fixture unexpectedly produced usable rows")
				case "collection_error":
					t.Fatalf("a source with usable parts wrote a collection_error record: %v", record.Data)
				case "source_evidence":
					acquired, ok := record.Data["acquisition"].(map[string]any)
					if !ok {
						t.Fatalf("diagnostic lacks acquisition: %v", record.Data)
					}
					files := acquired["files"].(map[string]any)
					main := files["History"].(map[string]any)
					browsertest.RequireFileObject(t, main["file"], filepath.Join(filepath.Dir(path), "History"), collection.FileSourceFstatat, "regular")
					if !sameDownloadFile(main["file"], stat) || main["sha1"] != hex.EncodeToString(digest[:]) || main["copied_bytes"] != int64(len(raw)) || main["present"] != true || acquired["method"] != "no_follow_byte_copy" {
						t.Fatalf("acquired bytes lost: %v", acquired)
					}
					for _, suffix := range []string{"-wal", "-shm", "-journal"} {
						if files["History"+suffix].(map[string]any)["present"] != false {
							t.Fatal("absent sidecar evidence lost")
						}
					}
					if record.Data["failed_stage"] == tc.stage {
						seen++
						if record.Data["table"] == nil {
							t.Fatal("table diagnostic lacks table context")
						}
					}
				}
			}
			if seen == 0 || records[len(records)-1].Data["partial"] != true {
				t.Fatalf("missing expected %s diagnostic or partial status", tc.stage)
			}
		})
	}
}

func TestChromeDownloadsFailedPrimaryScanRecoversAllCompanions(t *testing.T) {
	for _, tc := range []struct {
		name, failure string
		primaries     int
	}{
		{"no primary rows", "1", 0},
		{"readable primary prefix", "id=2", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, path := downloadsFixture(t, `CREATE TABLE stored_downloads(id INTEGER);INSERT INTO stored_downloads VALUES(1),(2);
CREATE VIEW downloads AS SELECT id,CASE WHEN `+tc.failure+` THEN abs(-9223372036854775808) ELSE 'readable' END AS future FROM stored_downloads;
CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT,future BLOB);
INSERT INTO downloads_url_chains VALUES(1,0,'prefix',x'00ff'),(2,0,'unread-primary',x'01'),(999,0,'unmatched',x'02');
CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER,future TEXT);
INSERT INTO downloads_slices VALUES(1,10,'prefix'),(2,20,'unread-primary'),(999,30,'unmatched');`)
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			chains, slices := map[int64]map[string]any{}, map[int64]map[string]any{}
			primaries := 0
			for _, record := range records {
				kind := record.Data["record_kind"]
				if kind == "download" {
					primaries++
					if record.Data["download"].(map[string]any)["id"] != int64(1) || len(record.Data["url_chains"].([]map[string]any)) != 1 || len(record.Data["slices"].([]map[string]any)) != 1 {
						t.Fatal("readable primary prefix or attachments lost")
					}
				}
				if kind == "orphan_chain" || kind == "orphan_slice" {
					t.Fatal("uncertain association classified as an orphan")
				}
				if kind != "recovery_chain" && kind != "recovery_slice" {
					continue
				}
				if record.SourcePath != path || record.Data["association_uncertain"] != true || record.Data["primary_scan_error"] == nil || record.Data["evidence_partial"] != true || record.Data["acquisition"] == nil {
					t.Fatalf("recovery lacks provenance or uncertainty: %v", record)
				}
				row := record.Data["row"].(map[string]any)
				if kind == "recovery_chain" {
					chains[row["id"].(int64)] = row
				} else {
					slices[row["download_id"].(int64)] = row
				}
			}
			if primaries != tc.primaries || len(chains) != 3 || len(slices) != 3 {
				t.Fatalf("lost evidence: primary=%d chains=%d slices=%d", primaries, len(chains), len(slices))
			}
			for _, id := range []int64{1, 2, 999} {
				if chains[id] == nil || slices[id] == nil {
					t.Fatalf("companion ID %d lost", id)
				}
			}
			if chains[1]["future"].(map[string]any)["hex"] != "00FF" || slices[2]["future"] != "unread-primary" {
				t.Fatal("complete companion columns lost")
			}
			status := records[len(records)-1].Data
			if status["downloads_emitted"] != tc.primaries || status["orphans_emitted"] != 0 || status["recoveries_emitted"] != 6 || status["url_chain_rows_count"] != 3 || status["slice_rows_count"] != 3 || status["partial"] != true {
				t.Fatalf("recovery counters wrong: %v", status)
			}
		})
	}
}

func TestChromeDownloadsMissingKeysRemainUnassociated(t *testing.T) {
	for _, tc := range []struct {
		name, primary, chainKey, sliceKey, reason string
	}{
		{"missing companion keys", `CREATE TABLE downloads(id INTEGER); INSERT INTO downloads VALUES(1);`, "future_id", "future_id", "missing_companion_association_column"},
		{"missing primary key", `CREATE TABLE downloads(future_id INTEGER); INSERT INTO downloads VALUES(1);`, "id", "download_id", "primary_association_column_unavailable"},
		{"missing primary table", `CREATE TABLE unrelated(value TEXT);`, "id", "download_id", "primary_association_column_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, path := downloadsFixture(t, tc.primary+`CREATE TABLE downloads_url_chains(`+tc.chainKey+` INTEGER,chain_index INTEGER,url TEXT,future BLOB);
INSERT INTO downloads_url_chains VALUES(1,0,'retained',x'00ff');
CREATE TABLE downloads_slices(`+tc.sliceKey+` INTEGER,offset INTEGER,future TEXT);
INSERT INTO downloads_slices VALUES(1,10,NULL);`)
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, record := range records {
				kind := record.Data["record_kind"]
				if kind == "orphan_chain" || kind == "orphan_slice" || kind == "recovery_chain" || kind == "recovery_slice" {
					t.Fatal("missing keys classified as proven unmatched or scan recovery")
				}
				if kind != "unassociated_chain" && kind != "unassociated_slice" {
					continue
				}
				seen[kind.(string)] = true
				table, column := "downloads", "id"
				if tc.reason == "missing_companion_association_column" {
					table = "downloads_url_chains"
					if kind == "unassociated_slice" {
						table, column = "downloads_slices", "download_id"
					}
				}
				if record.SourcePath != path || record.Data["association_uncertain"] != true || record.Data["association_reason"] != tc.reason || record.Data["association_table"] != table || record.Data["association_column"] != column || record.Data["evidence_partial"] != true || record.Data["acquisition"] == nil {
					t.Fatalf("association uncertainty lost: %v", record)
				}
				row := record.Data["row"].(map[string]any)
				if kind == "unassociated_chain" {
					if row[tc.chainKey] != int64(1) || row["url"] != "retained" || row["future"].(map[string]any)["hex"] != "00FF" {
						t.Fatal("complete unassociated chain lost")
					}
				} else if row[tc.sliceKey] != int64(1) || row["offset"] != int64(10) || row["future"] != nil {
					t.Fatal("complete unassociated slice lost")
				}
			}
			status := records[len(records)-1].Data
			if len(seen) != 2 || status["orphans_emitted"] != 0 || status["recoveries_emitted"] != 0 || status["unassociated_emitted"] != 2 || status["url_chain_rows_count"] != 1 || status["slice_rows_count"] != 1 || status["partial"] != true {
				t.Fatalf("unassociated counts wrong: %v", status)
			}
		})
	}
}

func TestChromeDownloadsSymlinkTargetIdentityBinding(t *testing.T) {
	for _, suffix := range []string{"", "-wal"} {
		for _, changed := range []bool{false, true} {
			t.Run(suffix+map[bool]string{false: "stable", true: "replaced"}[changed], func(t *testing.T) {
				_, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
				link := path + suffix
				if suffix == "" {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink("original-not-read", link); err != nil {
					t.Fatal(err)
				}
				var before unix.Stat_t
				if err := unix.Lstat(link, &before); err != nil {
					t.Fatal(err)
				}
				called := false
				_, acquired, cleanup, err := stageDownloadsWithReadlink(t.Context(), path, nil, func(fd int, name string) (string, error) {
					called = true
					if name != "History"+suffix {
						t.Fatal("wrong descriptor-relative link name")
					}
					if changed {
						if err := os.Remove(link); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink("replacement-not-read", link); err != nil {
							t.Fatal(err)
						}
					}
					return downloadsReadlink(fd, name)
				})
				defer cleanup()
				if !called {
					t.Fatal("source symlink was not observed")
				}
				entry := acquired["files"].(map[string]any)["History"+suffix].(map[string]any)
				switch {
				case changed && (err == nil || errors.Is(err, errDownloadsHistoryLink) || entry["excluded_reason"] != nil):
					// A link that changed during the observation is not
					// excluded by design: the acquisition fails.
					t.Fatalf("changed link: err = %v, entry = %v, want an acquisition failure", err, entry)
				case !changed && suffix == "" && !errors.Is(err, errDownloadsHistoryLink):
					t.Fatalf("stable History link: err = %v, want errDownloadsHistoryLink", err)
				case !changed && suffix != "" && err != nil:
					t.Fatalf("stable sidecar link: err = %v, want the database staged without the sidecar", err)
				case !changed && entry["excluded_reason"] != browser.SymlinkExcludedReason:
					t.Fatalf("stable link entry = %v, want excluded_reason", entry)
				}
				var after unix.Stat_t
				if err := unix.Lstat(link, &after); err != nil {
					t.Fatal(err)
				}
				file := browsertest.RequireFileObject(t, entry["file"], link, collection.FileSourceFstatat, "symlink")
				browsertest.RequireNoKeys(t, entry, "identity", "identity_after", "symlink_target")
				if !sameDownloadFile(file, before) || !sameDownloadFile(entry["post_readlink_file"], after) || entry["target_followed"] != false || entry["target_association_unknown"] != changed {
					t.Fatalf("link observations conflated: %v", entry)
				}
				want := "original-not-read"
				if changed {
					want = "replacement-not-read"
					if entry["symlink_observation_error"] == nil {
						t.Fatal("changed link lacks diagnostic")
					}
				}
				if file["symlink_target"] != want {
					t.Fatal("observed target lost")
				}
			})
		}
	}
}

func TestChromeDownloadsFailedAssociationSummaryKeepsReadableRows(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER,payload TEXT);
CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT);
CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);
WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<100)
INSERT INTO downloads SELECT n,13344473600000000,printf('%2000s','x') FROM seq;`)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var rootPage, pageSize int
	if err = db.QueryRowContext(t.Context(), "SELECT rootpage FROM sqlite_master WHERE name='downloads'").Scan(&rootPage); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err = db.QueryRowContext(t.Context(), "PRAGMA page_size").Scan(&pageSize); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// SQLite's table interior-page header stores the rightmost child at byte 8.
	// Damage only that final leaf: earlier primary rows remain recoverable, while
	// an unindexed duplicate-count query must visit the damaged page.
	rootOffset := (rootPage - 1) * pageSize
	if rootOffset < 0 || rootOffset+pageSize > len(raw) || raw[rootOffset] != 0x05 {
		t.Fatal("fixture downloads root is not a table interior page")
	}
	lastPage := int(binary.BigEndian.Uint32(raw[rootOffset+8 : rootOffset+12]))
	lastOffset := (lastPage - 1) * pageSize
	if lastOffset < 0 || lastOffset+pageSize > len(raw) || raw[lastOffset] != 0x0d {
		t.Fatal("fixture rightmost child is not a table leaf page")
	}
	clear(raw[lastOffset : lastOffset+pageSize])
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	var first *types.Record
	statuses := 0
	for i := range records {
		r := &records[i]
		if r.Data["record_kind"] == "collection_status" {
			statuses++
		}
		if r.Data["record_kind"] == "download" && r.Data["download"].(map[string]any)["id"] == int64(1) {
			first = r
		}
	}
	if first == nil || first.Data["evidence_partial"] != true || first.Data["association_summary_error"] == nil || statuses != 1 {
		t.Fatalf("readable first row lost or summary failure hidden: first=%v statuses=%d", first, statuses)
	}
	for _, field := range []string{"url_chains", "slices"} {
		if _, ok := first.Data[field].([]map[string]any); !ok {
			t.Fatalf("readable row companion field %q lost", field)
		}
	}
}
func TestChromeDownloadsCompleteContract(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER PRIMARY KEY,start_time INTEGER,end_time INTEGER,last_access_time INTEGER,hash BLOB,"new field" TEXT,empty TEXT,future REAL);
 CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT,"future chain" BLOB);
 CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER,received_bytes INTEGER,finished INTEGER,future TEXT);
 INSERT INTO downloads VALUES(4,13344473600123456,0,NULL,X'00ff','kept',NULL,1.5);
 INSERT INTO downloads_url_chains VALUES(4,1,'https://final.test',X'ff'),(4,0,'https://initial.test',NULL),(99,0,'orphan',X'01');
 INSERT INTO downloads_slices VALUES(4,100,50,1,'kept'),(99,0,1,0,'orphan');`)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4 {
		t.Fatalf("records=%d, want 4", len(records))
	}
	d := records[0]
	if d.Module != downloadsModuleName || d.Category != "browser" || d.Hostname != "snapshot-host" || d.CollectionID != "test-collection" {
		t.Fatalf("bad record metadata: %+v", d)
	}
	if d.EventTime.Format(time.RFC3339Nano) != "2023-11-14T22:13:20.123456Z" {
		t.Fatalf("timestamp %s", d.EventTime)
	}
	row := d.Data["download"].(map[string]any)
	if len(row) != 8 || row["new field"] != "kept" || row["empty"] != nil || row["future"] != 1.5 {
		t.Fatalf("source fields=%v", row)
	}
	blob := row["hash"].(map[string]any)
	if blob["hex"] != "00FF" || blob["base64"] != "AP8=" {
		t.Fatalf("blob=%v", blob)
	}
	chains := d.Data["url_chains"].([]map[string]any)
	if len(chains) != 2 || chains[0]["url"] != "https://initial.test" || chains[1]["future chain"].(map[string]any)["hex"] != "FF" {
		t.Fatalf("chains=%v", chains)
	}
	if slices := d.Data["slices"].([]map[string]any); len(slices) != 1 || slices[0]["future"] != "kept" {
		t.Fatalf("slices=%v", slices)
	}
	if records[1].Data["record_kind"] != "orphan_chain" || records[2].Data["record_kind"] != "orphan_slice" {
		t.Fatal("orphan evidence lost")
	}
	status := records[3].Data
	if status["downloads_emitted"] != 1 || status["url_chain_rows_count"] != 3 || status["slice_rows_count"] != 2 || status["download_errors"] != 0 || status["source_issue_count"] != 0 || status["partial"] != false || status["companion_counts_complete"] != true {
		t.Fatalf("status=%v", status)
	}
	acq := d.Data["acquisition"].(map[string]any)
	main := acq["files"].(map[string]any)["History"].(map[string]any)
	if len(main["sha1"].(string)) != 40 || acq["acquisition_is_atomic"] != false {
		t.Fatalf("acquisition=%v", acq)
	}
	if file := main["file"].(map[string]any); file["sha1"] != main["sha1"] {
		t.Errorf("files.History.file.sha1 = %v, want the copy SHA-1 %v", file["sha1"], main["sha1"])
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("source changed")
	}
	if _, err = os.Lstat(path + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source sidecar created")
	}
}
func TestChromeDownloadsMissingCompanionsAndTimes(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time);INSERT INTO downloads VALUES(1,0),(2,'bad'),(3,-1);`)
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, r := range records {
		if r.Data["record_kind"] == "download" {
			count++
			if !r.EventTime.Equal(time.Unix(0, 0)) || r.EventTimeDesc != "collection start time; download start time unavailable" {
				t.Fatalf("bad fallback: %v", r)
			}
		}
	}
	// downloads_url_chains and downloads_slices are absent: two schema issues.
	if status := records[len(records)-1].Data; count != 3 || status["source_issue_count"] != 2 || status["partial"] != true {
		t.Fatalf("records=%v", records)
	}
}
func TestChromeDownloadsMalformedIDsAndCompanionSchema(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id,start_time); INSERT INTO downloads VALUES('text',13344473600000000),(1,13344473600000000);
 CREATE TABLE downloads_url_chains(id,chain_index,url); INSERT INTO downloads_url_chains VALUES('text',0,'text-id'),(1,2,'gap'),(1,2,'duplicate'),(NULL,0,'null-id');
 CREATE TABLE downloads_slices(offset INTEGER,extra BLOB);INSERT INTO downloads_slices VALUES(1,X'00');`)
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	var chains, slices int
	var anomaly bool
	for _, r := range records {
		switch r.Data["record_kind"] {
		case "download":
			chains += len(r.Data["url_chains"].([]map[string]any))
			anomaly = anomaly || r.Data["url_chain_anomaly"] == true
		case "orphan_chain":
			chains++
		case "unassociated_slice":
			slices++
		}
	}
	if chains != 4 || slices != 1 || !anomaly {
		t.Fatalf("lost companion evidence: chains=%d slices=%d anomaly=%v", chains, slices, anomaly)
	}
}
func TestChromeDownloadsEmptyAndRegistered(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := downloadsModule{homes: []string{home}}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Data["record_kind"] != "collection_status" || records[0].Data["profiles_count"] != 0 {
		t.Fatalf("records=%v", records)
	}
	if !reflect.DeepEqual(m.Plan(), collection.ModulePlan{}) {
		t.Fatal("plan is not empty")
	}
	resolved := registry.ResolveModules([]string{"browser/chrome"})
	found := false
	for _, name := range resolved {
		if name == downloadsModuleName {
			found = true
		}
	}
	if !found {
		t.Fatal("automatic group registration missing")
	}
}
func TestChromeDownloadsCallbackAndCancellation(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,1);`)
	sentinel := errors.New("sink failed")
	calls := 0
	err := m.Stream(t.Context(), newTestCollectionRun(t, m), func(types.Record) error { calls++; return sentinel })
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("callback error=%v calls=%d", err, calls)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls = 0
	var status types.Record
	err = m.Stream(ctx, newTestCollectionRun(t, m), func(r types.Record) error { calls++; status = r; return nil })
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("cancel error=%v calls=%d", err, calls)
	}
	if status.Data["record_kind"] != "collection_status" || status.Data["termination"] != "cancelled" {
		t.Fatalf("cancel status=%v", status.Data)
	}
}
func TestChromeDownloadsUnsafeSources(t *testing.T) {
	for _, kind := range []string{"history_symlink", "profile_symlink", "sidecar_symlink", "fifo", "corrupt"} {
		t.Run(kind, func(t *testing.T) {
			m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("private bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "history_symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "profile_symlink":
				dir := filepath.Dir(path)
				if err := os.Rename(dir, dir+"-real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dir+"-real", dir); err != nil {
					t.Fatal(err)
				}
			case "sidecar_symlink":
				if err := os.Symlink(target, path+"-wal"); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "corrupt":
				if err := os.WriteFile(path, []byte("not SQLite"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			var failures, excluded int
			for _, r := range records {
				if r.Data["record_kind"] == "download" {
					t.Fatal("unsafe artifact parsed")
				}
				if r.Data["record_kind"] == "collection_error" {
					failures++
				}
				if r.Data["record_kind"] == "excluded_entry" {
					excluded++
				}
			}
			status := records[len(records)-1].Data
			if kind == "profile_symlink" {
				// A symlinked profile is out of scope by design (R6).
				if excluded != 1 || failures != 0 || status["profiles_excluded"] != 1 {
					t.Fatalf("missing excluded profile evidence: %v", records)
				}
				return
			}
			if kind == "history_symlink" || kind == "sidecar_symlink" {
				// A symbolic link at History or at a sidecar is excluded
				// by design (R6, R18). The link target is not read.
				link := path
				if kind == "sidecar_symlink" {
					link += "-wal"
				}
				requireExcludedLink(t, records, link, target)
				if failures != 0 || status["symlinks_excluded"] != 1 || strings.Contains(recordsJSON(t, records), "private bytes") {
					t.Fatalf("missing excluded link evidence: %v", records)
				}
				if kind == "history_symlink" && (status["partial"] != false || status["companion_counts_complete"] != true) {
					t.Fatalf("status = %v, want not partial", status)
				}
				return
			}
			if failures == 0 || status["partial"] != true || status["companion_counts_complete"] != false {
				t.Fatalf("missing failure evidence: %v", records)
			}
		})
	}
}

func TestChromeDownloadsAcquisitionChanges(t *testing.T) {
	for _, change := range []string{"content", "new_sidecar", "replace_parent"} {
		t.Run(change, func(t *testing.T) {
			_, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
			hook := func() {
				switch change {
				case "content":
					f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, err = f.Write([]byte("changed"))
					_ = f.Close()
					if err != nil {
						t.Fatal(err)
					}
				case "new_sidecar":
					if err := os.WriteFile(path+"-wal", []byte("changed"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "replace_parent":
					dir := filepath.Dir(path)
					if err := os.Rename(dir, dir+"-old"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
			staged, evidence, cleanup, err := stageDownloads(t.Context(), path, hook)
			defer cleanup()
			if err == nil || staged != "" || evidence == nil {
				t.Fatalf("change accepted: %s %v", staged, err)
			}
		})
	}
}
func TestChromeDownloadsWALAndGeneratedColumns(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER,a INTEGER,b INTEGER GENERATED ALWAYS AS (a+1) STORED);CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT);CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);`)
	writer, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err = writer.Exec(`PRAGMA journal_mode=WAL; INSERT INTO downloads(id,start_time,a) VALUES(1,13344473600000000,8);INSERT INTO downloads_url_chains VALUES(1,0,'wal-only');`); err != nil {
		t.Fatal(err)
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	for _, r := range records {
		if r.Data["record_kind"] == "download" {
			data = r.Data
		}
	}
	if data == nil || data["download"].(map[string]any)["b"] != int64(9) || len(data["url_chains"].([]map[string]any)) != 1 {
		t.Fatalf("WAL/generated evidence lost: %v", data)
	}
	if data["acquisition"].(map[string]any)["files"].(map[string]any)["History-wal"].(map[string]any)["present"] != true {
		t.Fatal("WAL acquisition evidence missing")
	}
}
func TestChromeDownloadsDuplicateIDs(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,13344473600000000),(1,13344473600000000);CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT);INSERT INTO downloads_url_chains VALUES(1,0,'shared');CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);`)
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if r.Data["record_kind"] == "download" && r.Data["association_ambiguous"] != true {
			t.Fatal("duplicate association unmarked")
		}
	}
	if status := records[len(records)-1].Data; status["downloads_emitted"] != 2 || status["url_chain_rows_count"] != 1 {
		t.Fatalf("source counts wrong: %v", status)
	}
}

func TestChromeDownloadsDuplicateIDsWithoutUsableChains(t *testing.T) {
	for _, chains := range []string{"absent", "missing association column"} {
		t.Run(chains, func(t *testing.T) {
			schema := `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,13344473600000000),(1,13344473600000000);CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);INSERT INTO downloads_slices VALUES(1,64);`
			if chains == "missing association column" {
				schema += `CREATE TABLE downloads_url_chains(chain_index INTEGER,url TEXT);INSERT INTO downloads_url_chains VALUES(0,'unassociated');`
			}
			m, _ := downloadsFixture(t, schema)
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, r := range records {
				if r.Data["record_kind"] != "download" {
					continue
				}
				count++
				if r.Data["association_ambiguous"] != true || r.Data["matching_download_rows"] != 2 || len(r.Data["slices"].([]map[string]any)) != 1 {
					t.Fatalf("duplicate primary association lost: %v", r.Data)
				}
			}
			if count != 2 {
				t.Fatalf("download rows = %d, want 2", count)
			}
		})
	}
}

func TestChromeDownloadsCompanionFailuresKeepPrimary(t *testing.T) {
	for _, kind := range []string{"column_failure", "count_failure"} {
		t.Run(kind, func(t *testing.T) {
			view := `CREATE VIEW downloads_url_chains AS SELECT id,0 AS chain_index,'url' AS url,abs(-9223372036854775808) AS future FROM downloads;`
			if kind == "count_failure" {
				view = `CREATE VIEW downloads_url_chains AS SELECT id,0 AS chain_index,'url' AS url FROM downloads WHERE abs(-9223372036854775808)=1;`
			}
			m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,13344473600000000),(2,13344473600000000);CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);`+view)
			records, err := collectTestRecords(t, t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			downloads := 0
			errorsSeen := 0
			for _, r := range records {
				if r.Data["record_kind"] == "download" {
					downloads++
					if r.Data["evidence_partial"] != true || r.Data["companion_errors"] == nil {
						t.Fatal("primary row lacks companion diagnostic")
					}
				}
				if r.Data["record_kind"] == "collection_error" {
					t.Fatalf("a source with usable parts wrote a collection_error record: %v", r.Data)
				}
				if r.Data["record_kind"] == "source_evidence" {
					errorsSeen++
				}
			}
			status := records[len(records)-1].Data
			if kind == "column_failure" {
				// Each download is one failed item (R2).
				errorsSeen = status["download_errors"].(int)
			}
			if downloads != 2 || errorsSeen == 0 || status["record_kind"] != "collection_status" || status["partial"] != true {
				t.Fatalf("primary rows lost: downloads=%d errors=%d", downloads, errorsSeen)
			}
			if kind == "count_failure" && records[len(records)-1].Data["companion_counts_complete"] != false {
				t.Fatal("unavailable companion count claimed complete")
			}
		})
	}
}
func TestChromeDownloadsReadDirPrefixSurvivesError(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,13344473600000000);CREATE TABLE downloads_url_chains(id INTEGER,chain_index INTEGER,url TEXT);CREATE TABLE downloads_slices(download_id INTEGER,offset INTEGER);`)
	m.readProfiles = func(dir *os.File) ([]os.DirEntry, error) {
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return entries, err
		}
		return entries, errors.New("fixture enumeration error after prefix")
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	var downloads, failures int
	for _, r := range records {
		if r.Data["record_kind"] == "download" {
			downloads++
		}
		if r.Data["record_kind"] == "collection_error" {
			failures++
		}
	}
	status := records[len(records)-1].Data
	root := filepath.Join(m.homes[0], "Library", "Application Support", "Google", "Chrome")
	errs, _ := status["source_errors"].(map[string]string)
	// The read gave a prefix: a source error without a collection_error record (R2).
	if downloads != 1 || failures != 0 || !strings.HasPrefix(errs[root], "profile_discovery: ") || status["partial"] != true || status["companion_counts_complete"] != false {
		t.Fatalf("prefix lost: downloads=%d failures=%d status=%v", downloads, failures, status)
	}
}

// A profile directory that becomes a symlink after enumeration fails at
// acquisition. The collection_error record keeps the refused component, the
// account and the chrome_profile (R10).
func TestChromeDownloadsAcquisitionFailureKeepsRefusedComponent(t *testing.T) {
	m, _ := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
	profile := filepath.Join(m.homes[0], "Library", "Application Support", "Google", "Chrome", "Default")
	m.readProfiles = func(dir *os.File) ([]os.DirEntry, error) {
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return entries, err
		}
		if err := os.Rename(profile, profile+"-target"); err != nil {
			return nil, err
		}
		if err := os.Symlink(profile+"-target", profile); err != nil {
			return nil, err
		}
		return entries, nil
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range records {
		if r.Data["record_kind"] != "collection_error" {
			continue
		}
		if !strings.HasPrefix(r.Data["error"].(string), "acquisition: ") {
			t.Fatalf("unexpected collection_error %v", r.Data)
		}
		found = true
		link, ok := r.Data["refused_component"].(map[string]any)
		if !ok || link["path"] != profile || link["target_followed"] != false {
			t.Fatalf("refused component lost: %v", r.Data)
		}
		file := browsertest.RequireFileObject(t, link["file"], profile, collection.FileSourceFstatat, "symlink")
		browsertest.RequireNoKeys(t, link, "identity", "target")
		if file["symlink_target"] != profile+"-target" || file["inode"] == uint64(0) {
			t.Fatalf("missing link file: %v", file)
		}
		if r.Username != filepath.Base(m.homes[0]) {
			t.Fatalf("username = %q", r.Username)
		}
		if cp, _ := r.Data["chrome_profile"].(map[string]any); cp["directory"] != "Default" || cp["browser"] != "Chrome" {
			t.Fatalf("chrome_profile = %v", r.Data["chrome_profile"])
		}
	}
	if !found {
		t.Fatal("no acquisition collection_error record")
	}
}

func TestChromeDownloadsAncestorSymlinkEvidence(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
	library := filepath.Join(m.homes[0], "Library")
	if err := os.Rename(library, library+"-target"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(library+"-target", library); err != nil {
		t.Fatal(err)
	}
	records, err := collectTestRecords(t, t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	failures, evidence := 0, 0
	for _, r := range records {
		if r.Data["record_kind"] == "download" {
			t.Fatal("link target parsed")
		}
		if r.Data["record_kind"] == "collection_error" {
			failures++
		}
		if r.Data["record_kind"] == "source_evidence" {
			evidence++
			link := r.Data["refused_component"].(map[string]any)
			if link["path"] != library || link["target_followed"] != false {
				t.Fatalf("bad link evidence %v", link)
			}
			file := browsertest.RequireFileObject(t, link["file"], library, collection.FileSourceFstatat, "symlink")
			if file["symlink_target"] != library+"-target" || file["inode"] == uint64(0) {
				t.Fatalf("missing link file: %v", file)
			}
		}
	}
	if records[len(records)-1].Data["companion_counts_complete"] != false {
		t.Fatal("refused ancestor counts claimed complete")
	}
	if failures != 4 || evidence != 4 {
		t.Fatalf("failures=%d evidence=%d, want four browser-root observations for refused ancestor of %s", failures, evidence, filepath.Base(path))
	}
}

func TestChromeDownloadsStatusContract(t *testing.T) {
	// t.TempDir is below the /var symlink; the module does not follow it.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := downloadsModule{homes: []string{home}}
	rec := statustest.Completed(t, "chrome_downloads", m, newTestCollectionRun(t, m))
	if rec.Data["partial"] != false || rec.Data["records_emitted"] != 0 {
		t.Errorf("status = %v, want an empty run that is not partial", rec.Data)
	}
	statustest.SinkFailure(t, m, newTestCollectionRun(t, m), 1)
}

func TestChromeDownloadsStatusSourceErrors(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER,start_time INTEGER);INSERT INTO downloads VALUES(1,1);`)
	status := collectStatus(t, m)
	// The two companion tables are absent: two schema issues, no source error.
	if status["partial"] != true || status["source_issue_count"] != 2 || status["source_errors"] != nil || status["downloads_emitted"] != 1 {
		t.Errorf("status = %v, want partial, source_issue_count 2 and no source_errors", status)
	}
	issues, _ := status["source_issues"].([]map[string]any)
	if len(issues) != 2 || issues[0]["kind"] != "unsupported_schema" || issues[0]["path"] != path {
		t.Errorf("source_issues = %v, want two unsupported_schema issues for %s", issues, path)
	}
}

func TestChromeDownloadsStatusSourceFailure(t *testing.T) {
	m, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
	writeFile(t, path, "not a database")
	failures := errorRecords(t, m)
	if len(failures) != 1 || failures[0].Data["source"] != path || !strings.HasPrefix(failures[0].Data["error"].(string), "sqlite_integrity: ") {
		t.Fatalf("collection_error records = %v, want one sqlite_integrity failure for %s", failures, path)
	}
	status := collectStatus(t, m)
	if status["partial"] != true || sourceErrorFor(status, path) == "" {
		t.Errorf("status = %v, want partial with a source_errors entry for %s", status, path)
	}
}

// TestChromeDownloadsSidecarLinkChangedAfterCopyIsNotExcluded checks that a
// sidecar link that changes after the copy fails the acquisition, and that
// its acquisition entry then has no excluded_reason (R1, R6).
func TestChromeDownloadsSidecarLinkChangedAfterCopyIsNotExcluded(t *testing.T) {
	_, path := downloadsFixture(t, `CREATE TABLE downloads(id INTEGER);`)
	link := path + "-wal"
	if err := os.Symlink("original-not-read", link); err != nil {
		t.Fatal(err)
	}
	_, acquired, cleanup, err := stageDownloads(t.Context(), path, func() {
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(link, []byte("swapped-in wal"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	defer cleanup()
	if err == nil || !strings.Contains(err.Error(), "History-wal: the symbolic link changed during acquisition") {
		t.Fatalf("stageDownloads = %v, want a failure that names History-wal", err)
	}
	entry := acquired["files"].(map[string]any)["History-wal"].(map[string]any)
	if entry["excluded_reason"] != nil {
		t.Errorf("History-wal entry = %v, want no excluded_reason for a changed link", entry)
	}
}

// sameDownloadFile reports whether value is a file object with the
// identity that the acquisition compares (device, inode, size, mode, uid,
// gid, mtime and ctime) of st.
func sameDownloadFile(value any, st unix.Stat_t) bool {
	file, ok := value.(map[string]any)
	if !ok {
		return false
	}
	raw := func(ts unix.Timespec) string { return fmt.Sprintf("%d.%09d", ts.Sec, ts.Nsec) }
	return file["device"] == uint64(st.Dev) && file["inode"] == st.Ino && file["logical_size"] == st.Size &&
		file["mode"] == uint32(st.Mode) && file["uid"] == st.Uid && file["gid"] == st.Gid &&
		file["modified_time_raw"] == raw(st.Mtim) && file["changed_time_raw"] == raw(st.Ctim)
}
