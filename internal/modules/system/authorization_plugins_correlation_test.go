// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthPlugins_FilesystemAliasesPreserveEveryRegistration(t *testing.T) {
	thirdParty, firstParty := useFixtureDirs(t)
	bundle := writeBundle(t, thirdParty, "EvilAuth")
	writeBundle(t, firstParty, "CryptoTokenKit")
	fi, err := os.Lstat(bundle)
	if err != nil {
		t.Fatal(err)
	}
	path := writeDBFixture(t)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(t.Context(), `INSERT INTO mechanisms VALUES (5, 'evilAUTH', 'extra', 1); INSERT INTO mechanisms_map VALUES (2, 5, 2)`); err != nil {
		t.Fatal(err)
	}
	old := authBundleLstat
	authBundleLstat = func(candidate string) (os.FileInfo, error) {
		if candidate == filepath.Join(thirdParty, "evilAUTH.bundle") {
			return fi, nil
		}
		return os.Lstat(candidate)
	}
	t.Cleanup(func() { authBundleLstat = old })
	stubEUID(t, 0)
	useAuthDB(t, path)
	records := collectAuthPlugins(t)
	plugin := pluginByName(t, records, "EvilAuth.bundle")
	refs, ok := plugin.Data["mechanism_refs"].([]map[string]any)
	if !ok || len(refs) != 2 {
		t.Fatalf("mechanism_refs = %v, want both registrations resolving to one bundle", plugin.Data["mechanism_refs"])
	}
	if refs[0]["plugin"] != "EvilAuth" || refs[0]["ord"] != 0 || refs[1]["plugin"] != "evilAUTH" || refs[1]["ord"] != 2 {
		t.Errorf("alias spelling/order was lost: %v", refs)
	}
	rights := plugin.Data["referenced_by_rights"].([]string)
	if len(rights) != 1 || len(orphanRecords(records)) != 1 {
		t.Errorf("rights=%v orphans=%d, want one deduplicated right and only Missing orphan", rights, len(orphanRecords(records)))
	}
}

func TestAuthPlugins_SymlinkAliasIsNotAnInstalledBundle(t *testing.T) {
	thirdParty, firstParty := useFixtureDirs(t)
	real := writeBundle(t, thirdParty, "Real")
	writeBundle(t, firstParty, "CryptoTokenKit")
	if err := os.Symlink(real, filepath.Join(thirdParty, "EvilAuth.bundle")); err != nil {
		t.Fatal(err)
	}
	stubEUID(t, 0)
	useAuthDB(t, writeDBFixture(t))
	handles := defaultAuthHandles()
	records := collectWithHandles(t, handles)
	link := pluginByName(t, records, "EvilAuth.bundle")
	if link.Data["entry_type"] != "symlink" || link.Data["join_state"] != nil || link.Data["signing_status"] != nil {
		t.Errorf("symlink gained installed-plugin properties: %v", link.Data)
	}
	if len(handles.CodeSign.BundleCalls) != 2 || statusRecord(t, records).Data["plugins"] != 2 {
		t.Error("only Real and CryptoTokenKit are bundles eligible for signing/counting")
	}
	if len(orphanRecords(records)) != 2 {
		t.Error("a symlink alias must not suppress the EvilAuth missing-real-bundle reference")
	}
}

func TestAuthPlugins_UnenumeratedLookupIdentityIsUncertain(t *testing.T) {
	thirdParty, _ := useFixtureDirs(t)
	writeBundle(t, thirdParty, "Dormant")
	outside := writeBundle(t, t.TempDir(), "Outside")
	fi, err := os.Lstat(outside)
	if err != nil {
		t.Fatal(err)
	}
	old := authBundleLstat
	authBundleLstat = func(candidate string) (os.FileInfo, error) {
		if filepath.Base(candidate) == "EvilAuth.bundle" {
			return fi, nil
		}
		return os.Lstat(candidate)
	}
	t.Cleanup(func() { authBundleLstat = old })
	stubEUID(t, 0)
	useAuthDB(t, writeDBFixture(t))
	records := collectAuthPlugins(t)
	if len(orphanRecords(records)) != 0 || pluginByName(t, records, "Dormant.bundle").Data["join_state"] != nil {
		t.Error("an unenumerated/replaced identity must not generate unsupported negative conclusions")
	}
	status := statusRecord(t, records)
	if !strings.Contains(status.Data["correlation_note"].(string), "orphan evaluation skipped") {
		t.Error("uncertain lookup must have a durable explanation")
	}
}

func TestAuthPlugins_InvalidLabelsNeverEscapeLookupRoot(t *testing.T) {
	for _, label := range []string{"../escape", "/absolute", ".", "..", "bad\x00name"} {
		t.Run(strings.ReplaceAll(label, "\x00", "NUL"), func(t *testing.T) {
			thirdParty, firstParty := useFixtureDirs(t)
			writeBundle(t, firstParty, "CryptoTokenKit")
			path := writeDBFixture(t)
			db, err := sql.Open("sqlite", "file:"+path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if _, err := db.ExecContext(t.Context(), `UPDATE mechanisms SET plugin=? WHERE id=2`, label); err != nil {
				t.Fatal(err)
			}
			badPaths := map[string]bool{
				filepath.Join(thirdParty, label+".bundle"): true,
				filepath.Join(firstParty, label+".bundle"): true,
			}
			old := authBundleLstat
			authBundleLstat = func(candidate string) (os.FileInfo, error) {
				if badPaths[candidate] {
					t.Errorf("unsafe label reached filesystem lookup: %q", label)
				}
				return os.Lstat(candidate)
			}
			t.Cleanup(func() { authBundleLstat = old })
			stubEUID(t, 0)
			useAuthDB(t, path)
			found := false
			for _, orphan := range orphanRecords(collectAuthPlugins(t)) {
				if orphan.Data["plugin"] == label {
					found = true
					if !strings.Contains(orphan.Data["note"].(string), "safe bundle name") {
						t.Error("invalid label evidence must explain why it was not resolved")
					}
				}
			}
			if !found {
				t.Error("invalid registration label must remain durable evidence")
			}
		})
	}
}
