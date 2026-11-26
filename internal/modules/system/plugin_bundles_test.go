// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
	"howett.net/plist"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSharedPluginBundleAssessmentIntegrity(t *testing.T) {
	root := prefTestRoot(t)
	path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
	file, err := openPluginPath(t.Context(), path, true)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := pluginDescriptorIdentity(file)
	_ = file.Close() // Read-only fixture descriptor.
	if err != nil {
		t.Fatal(err)
	}
	invoked := false
	data, _ := inspectPluginBundle(t.Context(), "test_plugins", path, identity, &prefTestSHA{}, &prefTestSign{}, func(_ context.Context, _ string, data map[string]any) error {
		invoked = true
		data["fixture_assessment"] = "reported"
		return os.WriteFile(filepath.Join(path, "Contents", "Info.plist"), []byte("replaced during assessment"), 0600)
	})
	if !invoked || data["enrichment_integrity_valid"] != false || data["evidence_partial"] != true {
		t.Errorf("invoked = %v, want true; enrichment_integrity_valid = %v, want false; partial = %v, want true", invoked, data["enrichment_integrity_valid"], data["evidence_partial"])
	}
	if data["fixture_assessment"] != "reported" {
		t.Errorf("fixture_assessment = %v, want %q", data["fixture_assessment"], "reported")
	}
}

// A failed SHA-1 of the bundle executable is enrichment (R20): the record
// keeps the error text without evidence_partial, the later enrichment steps
// still run, and the status counts the bundle in enrichment_failed_count
// without partial.
func TestSharedPluginBundleExecutableHashFailureIsEnrichment(t *testing.T) {
	root := prefTestRoot(t)
	prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
	m := prefRoots(preferencePaneRoot{Path: root, Scope: "system"})
	sha := &prefTestSHA{digestErr: errors.New("fixture hash failure")}
	sign := &prefTestSign{}
	run := prefTestRun(t, m, sha, sign)
	var records []types.Record
	if err := m.Stream(t.Context(), run, func(record types.Record) error { records = append(records, record); return nil }); err != nil {
		t.Fatal(err)
	}
	data := prefTestData(records)
	if len(data) != 1 {
		t.Fatalf("bundle records = %d, want 1", len(data))
	}
	bundle := data[0].Data
	if bundle["evidence_partial"] != false || bundle["executable_sha1"] != nil {
		t.Errorf("evidence_partial = %v, want false; executable_sha1 = %v, want nil", bundle["evidence_partial"], bundle["executable_sha1"])
	}
	if errs, _ := bundle["errors"].([]string); !slices.Contains(errs, "fixture hash failure") {
		t.Errorf("errors = %v, want the hash error text", bundle["errors"])
	}
	if bundle["binary_file"] == nil || bundle["enrichment_skipped"] != nil || len(sign.calls) != 1 || bundle["enrichment_integrity_valid"] != true {
		t.Errorf("binary_file = %v, enrichment_skipped = %v, signing calls = %d, enrichment_integrity_valid = %v; want the executable observed and code signing run", bundle["binary_file"], bundle["enrichment_skipped"], len(sign.calls), bundle["enrichment_integrity_valid"])
	}
	executable, _ := bundle["binary_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "binary_file", executable)
	if executable["source"] != "fstat" || executable["object_type"] != "regular" || executable["path"] != filepath.Join(data[0].SourcePath, "Contents", "MacOS", "fixture") {
		t.Errorf("binary_file = %v, want an fstat regular object of the bundle executable", executable)
	}
	plistFile, _ := bundle["info_plist_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "info_plist_file", plistFile, "sha1")
	if plistFile["source"] != "fstat" || plistFile["object_type"] != "regular" || plistFile["path"] != filepath.Join(data[0].SourcePath, "Contents", "Info.plist") {
		t.Errorf("info_plist_file = %v, want an fstat regular object of the Info.plist", plistFile)
	}
	status := prefTestStatus(t, records)
	if status["partial"] != false || status["enrichment_failed_count"] != 1 || status["evidence_partial_emitted"] != 0 {
		t.Errorf("partial/enrichment_failed_count/evidence_partial_emitted = %v/%v/%v, want false/1/0", status["partial"], status["enrichment_failed_count"], status["evidence_partial_emitted"])
	}
}

func TestSharedPluginBundleExecutableSymlinkAndFIFO(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			root := prefTestRoot(t)
			path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
			executable := filepath.Join(path, "Contents", "MacOS", "fixture")
			if err := os.Remove(executable); err != nil {
				t.Fatal(err)
			}
			if kind == "symlink" {
				if err := os.Symlink("/not/read", executable); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := unix.Mkfifo(executable, 0600); err != nil {
					t.Fatal(err)
				}
			}
			records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			data := prefTestData(records)
			if len(data) != 1 {
				t.Fatalf("kind %s: bundle records = %d, want 1", kind, len(data))
			}
			if data[0].Data["evidence_partial"] != true || data[0].Data["executable_sha1"] != nil {
				t.Errorf("kind %s: partial = %v, want true; executable_sha1 = %v, want nil", kind, data[0].Data["evidence_partial"], data[0].Data["executable_sha1"])
			}
		})
	}
}

func TestSharedPluginExecutableLinkObservation(t *testing.T) {
	for _, position := range []string{"ancestor directory", "final executable"} {
		t.Run(position, func(t *testing.T) {
			root := prefTestRoot(t)
			path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
			macOS := filepath.Join(path, "Contents", "MacOS")
			executable := filepath.Join(macOS, "fixture")
			link, target := executable, "/not/read"
			if position == "ancestor directory" {
				target = filepath.Join(path, "Contents", "Elsewhere")
				if err := os.Rename(macOS, target); err != nil {
					t.Fatal(err)
				}
				link = macOS
			} else if err := os.Remove(executable); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			var linkStat unix.Stat_t
			if err := unix.Lstat(link, &linkStat); err != nil {
				t.Fatal(err)
			}
			records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			bundles := prefTestData(records)
			if len(bundles) != 1 {
				t.Fatalf("%s link: bundle records = %d, want 1", position, len(bundles))
			}
			data := bundles[0].Data
			if data["evidence_partial"] != true || data["executable_sha1"] != nil {
				t.Errorf("%s link: partial = %v, want true; executable_sha1 = %v, want nil", position, data["evidence_partial"], data["executable_sha1"])
			}
			file, isMap := data["binary_file"].(map[string]any)
			if !isMap {
				t.Fatalf("%s link: binary_file = %T, want a map", position, data["binary_file"])
			}
			observation, observed := data["executable_observation"].(map[string]any)
			if position == "final executable" {
				// The refused executable link is the observed reference itself.
				assertSystemFileObjectKeys(t, "final link binary_file", file, "symlink_target")
				if fmt.Sprint(file["inode"]) != fmt.Sprint(linkStat.Ino) || file["symlink_target"] != target || file["object_type"] != "symlink" || file["source"] != "fstatat" || file["path"] != executable {
					t.Errorf("final link: binary_file = %v; want the link's inode %d, target %q, object_type symlink, source fstatat and path %q", file, linkStat.Ino, target, executable)
				}
				if observed {
					t.Errorf("final link: executable_observation = %v, want none because binary_file holds the link", observation)
				}
				return
			}
			// The executable itself was never observed; the refused ancestor
			// link keeps its identity in a separate diagnostic observation.
			assertSystemFileObjectKeys(t, "ancestor link binary_file", file)
			if file["source"] != "not_observed" || file["path"] != executable {
				t.Errorf("ancestor link: binary_file source = %v, path = %v; want not_observed and %q", file["source"], file["path"], executable)
			}
			if !observed {
				t.Fatalf("ancestor link: executable_observation = %v, want the refused ancestor link", data["executable_observation"])
			}
			metadata, _ := observation["refused_component_file"].(map[string]any)
			assertSystemFileObjectKeys(t, "executable_observation.refused_component_file", metadata, "symlink_target")
			if observation["path"] != executable || metadata["path"] != macOS || metadata["symlink_target"] != target {
				t.Errorf("ancestor link: observation path = %v, refused_component_file path = %v, symlink_target = %v; want %q, %q, %q", observation["path"], metadata["path"], metadata["symlink_target"], executable, macOS, target)
			}
			for key, want := range map[string]any{"source": "fstatat", "object_type": "symlink", "inode": linkStat.Ino, "device": linkStat.Dev, "uid": linkStat.Uid, "mode": linkStat.Mode, "modified_time_raw": fmt.Sprintf("%d.%09d", linkStat.Mtim.Sec, linkStat.Mtim.Nsec)} {
				if fmt.Sprint(metadata[key]) != fmt.Sprint(want) {
					t.Errorf("ancestor link: refused_component_file %s = %v, want %v from lstat", key, metadata[key], want)
				}
			}
		})
	}
}

// TestSharedPluginBundleDecodesLargePlist checks that the plugin-bundle
// reader (directory_service_plugins, preference_panes, spotlight_importers
// and quicklook_plugins) reads and decodes the whole Info.plist, with no size
// cap: a 9 MiB valid plist is decoded and is not partial. The output writer
// splits the large record into linked chunks.
func TestSharedPluginBundleDecodesLargePlist(t *testing.T) {
	root := prefTestRoot(t)
	values := prefTestValues()
	padding := strings.Repeat("p", 9<<20)
	values["Padding"] = padding
	path := prefTestBundle(t, root, "fixture.prefPane", values, plist.XMLFormat)
	raw, err := os.ReadFile(filepath.Join(path, "Contents", "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	records, sha, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	parent := prefTestData(records)[0]
	if parent.Data["evidence_chunked"] != true {
		t.Errorf("parent evidence_chunked = %v, want true", parent.Data["evidence_chunked"])
	}
	data := pluginTestReconstructData(t, records, parent)
	if data["evidence_partial"] != false || data["info_plist_sha1"] != sha1Sum(raw) || data["info_plist_raw"] != nil {
		t.Errorf("evidence_partial = %v, want false; info_plist_sha1 = %v, want %v; info_plist_raw present = %v, want false", data["evidence_partial"], data["info_plist_sha1"], sha1Sum(raw), data["info_plist_raw"] != nil)
	}
	if _, present := data["info_plist_truncated"]; present {
		t.Errorf("info_plist_truncated = %v, want no value", data["info_plist_truncated"])
	}
	if errs, _ := data["errors"].([]any); len(errs) != 0 {
		t.Errorf("errors = %v, want none", errs)
	}
	info, _ := data["info_plist"].(map[string]any)
	if got, _ := info["Padding"].(string); got != padding {
		t.Errorf("info_plist.Padding has %d bytes, want %d", len(got), len(padding))
	}
	if len(sha.observed) != 1 {
		t.Errorf("executable SHA-1 requests = %d, want 1: a decoded plist leads to the executable", len(sha.observed))
	}
	if status := prefTestStatus(t, records); status["evidence_partial_emitted"] != 0 {
		t.Errorf("evidence_partial_emitted = %v, want 0", status["evidence_partial_emitted"])
	}
}

func TestSharedPluginBundleExecutableMutationAcrossCommands(t *testing.T) {
	for _, kind := range []string{"signing", "assessment"} {
		t.Run(kind, func(t *testing.T) {
			root := prefTestRoot(t)
			path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
			directory, err := openPluginPath(t.Context(), path, true)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := pluginDescriptorIdentity(directory)
			_ = directory.Close() // Read-only fixture descriptor.
			if err != nil {
				t.Fatal(err)
			}
			mutate := func() error {
				return os.WriteFile(filepath.Join(path, "Contents", "MacOS", "fixture"), []byte("changed executable generation"), 0600)
			}
			signer := &prefTestSign{}
			var assess func(context.Context, string, map[string]any) error
			if kind == "signing" {
				signer.inspect = func(string) (collection.CodeSignResult, error) { return collection.CodeSignResult{}, mutate() }
			} else {
				assess = func(context.Context, string, map[string]any) error { return mutate() }
			}
			data, _ := inspectPluginBundle(t.Context(), "test_plugins", path, identity, &prefTestSHA{}, signer, assess)
			if data["evidence_partial"] != true || data["enrichment_integrity_valid"] != false {
				t.Errorf("kind %s: partial = %v, want true; enrichment_integrity_valid = %v, want false", kind, data["evidence_partial"], data["enrichment_integrity_valid"])
			}
			if data["executable_sha1"] == nil || len(data["errors"].([]string)) == 0 {
				t.Errorf("kind %s: executable_sha1 = %v, want observed digest; errors = %v, want non-empty", kind, data["executable_sha1"], data["errors"])
			}
		})
	}
}
func TestSharedPluginBundleExecutableObserveDiagnostic(t *testing.T) {
	root := prefTestRoot(t)
	path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
	executable := filepath.Join(path, "Contents", "MacOS", "fixture")
	if err := os.Remove(executable); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/not/read", executable); err != nil {
		t.Fatal(err)
	}
	records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	data := prefTestData(records)[0].Data
	// The production service reports a refused final link as the reference
	// itself: its path, target, and lstat identity, with no original_path
	// because the discovered path is already canonical.
	reference := data["binary_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "binary_file", reference, "symlink_target")
	_, hasOriginal := data["executable_original_path"]
	if reference["path"] != executable || hasOriginal || reference["symlink_target"] != "/not/read" || reference["inode"] == nil {
		t.Errorf("binary_file: path = %v, want %v; executable_original_path present = %v, want false; symlink_target = %v, want /not/read; inode = %v, want non-nil", reference["path"], executable, hasOriginal, reference["symlink_target"], reference["inode"])
	}
	if _, ok := data["executable_integrity_issues"]; !ok {
		t.Error("executable_integrity_issues is missing")
	}
	if data["enrichment_integrity_valid"] != false {
		t.Errorf("enrichment_integrity_valid = %v, want false", data["enrichment_integrity_valid"])
	}
}

func TestSharedPluginPlistLinkRetainsIdentity(t *testing.T) {
	root := prefTestRoot(t)
	path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
	source := filepath.Join(path, "Contents", "Info.plist")
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/not/read", source); err != nil {
		t.Fatal(err)
	}
	records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	data := prefTestData(records)[0].Data
	reference := data["info_plist_observation"].(map[string]any)
	refused, _ := reference["refused_component_file"].(map[string]any)
	assertSystemFileObjectKeys(t, "info_plist_observation.refused_component_file", refused, "symlink_target")
	if reference["path"] != source || len(reference) != 2 || refused["path"] != source || refused["symlink_target"] != "/not/read" || refused["inode"] == nil || refused["source"] != "fstatat" {
		t.Errorf("info_plist_observation = %v; want path %v and a refused_component_file with path %v, target /not/read, an inode and source fstatat", reference, source, source)
	}
	if data["enrichment_integrity_valid"] != false || data["evidence_partial"] != true {
		t.Errorf("enrichment_integrity_valid = %v, want false; partial = %v, want true", data["enrichment_integrity_valid"], data["evidence_partial"])
	}
}

func TestSharedPluginLinkReadFailurePreservesOriginalIdentity(t *testing.T) {
	root := prefTestRoot(t)
	link := filepath.Join(root, "vanishing.prefPane")
	if err := os.Symlink("/not/read", link); err != nil {
		t.Fatal(err)
	}
	var original collection.FileIdentity
	var stat unix.Stat_t
	if err := unix.Lstat(link, &stat); err != nil {
		t.Fatal(err)
	}
	original = pluginIdentity(stat)
	sentinel := errors.New("fixture readlink failure")
	file, err := openPathUsing(t.Context(), link, true, func(_ int, _ string) (string, error) {
		if removeErr := os.Remove(link); removeErr != nil {
			t.Fatal(removeErr)
		}
		return "", sentinel
	})
	if file != nil {
		_ = file.Close() // Read-only fixture descriptor.
		t.Fatal("link target opened")
	}
	var refused *collection.FileSymlinkError
	if !errors.Is(err, sentinel) || !errors.As(err, &refused) || refused.Component != link || refused.Identity.Inode != original.Inode || refused.Identity.Device != original.Device {
		t.Fatalf("original failed observation lost: %v", err)
	}
	observed := pluginSourceObservation(t.Context(), link, err)
	entry, _ := observed["file"].(map[string]any)
	assertSystemFileObjectKeys(t, "source_entry.file", entry, "symlink_target", "symlink_target_error")
	if entry["object_type"] != "symlink" || entry["path"] != link || entry["inode"] != original.Inode || entry["symlink_target"] != nil || entry["symlink_target_error"] != sentinel.Error() || observed["observation_error"] == nil {
		t.Errorf("source_entry.file = %v, want a symlink object of %q with inode %v, symlink_target null and symlink_target_error %q; observation_error = %v, want non-nil", entry, link, original.Inode, sentinel.Error(), observed["observation_error"])
	}
	for _, old := range []string{"path", "entry_type", "symlink_target", "metadata"} {
		if _, ok := observed[old]; ok {
			t.Errorf("source_entry has the old key %q", old)
		}
	}
}

func TestSharedPluginNonFinitePlistJSON(t *testing.T) {
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		t.Run(plist.FormatNames[format], func(t *testing.T) {
			values := prefTestValues()
			values["CFBundleVersion"] = math.Inf(1)
			values["nested_reals"] = []any{map[string]any{"nan": math.Float64frombits(0x7ff8000000000042), "negative": math.Inf(-1)}, float64(1.25), false, []byte{0, 255}}
			root := prefTestRoot(t)
			if format == plist.BinaryFormat {
				// Independent golden bytes generated with Python plistlib, including a NaN payload.
				const golden = "YnBsaXN0MDDTAQIDBAUGXxASQ0ZCdW5kbGVFeGVjdXRhYmxlXxAPQ0ZCdW5kbGVWZXJzaW9uXG5lc3RlZF9yZWFsc1dmaXh0dXJlI3/wAAAAAAAApAcMDQ7SCAkKC1NuYW5YbmVnYXRpdmUjf/gAAAAAAEIj//AAAAAAAAAjP/QAAAAAAAAIQgD/CA8kNkNLVFleYmt0fYaHAAAAAAAAAQEAAAAAAAAADwAAAAAAAAAAAAAAAAAAAIo="
				raw, decodeErr := base64.StdEncoding.DecodeString(golden)
				if decodeErr != nil {
					t.Fatal(decodeErr)
				}
				path := prefTestBundle(t, root, "nonfinite.prefPane", prefTestValues(), plist.BinaryFormat)
				if writeErr := os.WriteFile(filepath.Join(path, "Contents", "Info.plist"), raw, 0600); writeErr != nil {
					t.Fatal(writeErr)
				}
			} else {
				prefTestBundle(t, root, "nonfinite.prefPane", values, format)
			}
			records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			bundles := prefTestData(records)
			if len(bundles) != 1 {
				t.Fatalf("bundles = %d, want 1", len(bundles))
			}
			line, err := bundles[0].JSONLine()
			if err != nil {
				t.Fatalf("non-finite plist record cannot be encoded: %v", err)
			}
			if !json.Valid(line) {
				t.Fatal("non-finite plist record is invalid JSON")
			}
			fields := bundles[0].Data["info_plist"].(map[string]any)
			positive := fields["CFBundleVersion"].(map[string]any)
			if positive["type"] != "plist_real" || positive["value"] != "+Inf" || positive["ieee754_binary64"] != "7ff0000000000000" {
				t.Fatalf("positive infinity changed: %v", positive)
			}
			nested := fields["nested_reals"].([]any)
			reals := nested[0].(map[string]any)
			nan := reals["nan"].(map[string]any)
			negative := reals["negative"].(map[string]any)
			if nan["value"] != "NaN" || negative["value"] != "-Inf" || negative["ieee754_binary64"] != "fff0000000000000" {
				t.Fatalf("nested real tags changed: %v", reals)
			}
			if format == plist.BinaryFormat && nan["ieee754_binary64"] != "7ff8000000000042" {
				t.Fatalf("NaN payload lost: %v", nan)
			}
			if nested[1] != float64(1.25) || nested[2] != false || !bytes.Equal(nested[3].([]byte), []byte{0, 255}) {
				t.Fatal("finite, boolean, or binary source fields changed")
			}
		})
	}
}

type pluginFailingReader struct{ err error }

func (r pluginFailingReader) Read([]byte) (int, error) { return 0, r.err }

// TestSharedPluginReadErrorKeepsReadBytes checks that a read failure after
// more than 8 MiB keeps every byte read before the failure, with no digest.
func TestSharedPluginReadErrorKeepsReadBytes(t *testing.T) {
	sentinel := errors.New("fixture tail read failed")
	const length = 8<<20 + 513
	source := io.MultiReader(strings.NewReader(strings.Repeat("x", length)), pluginFailingReader{err: sentinel})
	raw, digest, err := readPluginPlist(t.Context(), source)
	if !errors.Is(err, sentinel) || len(raw) != length || digest != "" {
		t.Fatalf("failed read evidence: length=%d, want %d; digest=%q, want none; error=%v", len(raw), length, digest, err)
	}
	if raw[0] != 'x' || raw[len(raw)-1] != 'x' {
		t.Fatal("read bytes changed")
	}
}

func TestSharedPluginFloat32Tag(t *testing.T) {
	value := math.Float32frombits(0x7fc00042)
	tagged := normalizePluginPlist(value).(map[string]any)
	if tagged["type"] != "plist_real" || tagged["value"] != "NaN" || tagged["ieee754_binary32"] != "7fc00042" {
		t.Fatalf("float32 tag = %v", tagged)
	}
}

func TestSharedPluginDecoderPanicContained(t *testing.T) {
	// Independent malformed binary plist assembled by hand: a data object
	// (tag 0x4f) declares an extended length of 0xffffffffffffffff bytes, which
	// the pinned plist decoder cannot slice and panics on. The panic must
	// surface as a decode error so the entry is retained as partial evidence
	// instead of terminating the collector.
	const malformed = "YnBsaXN0MDBPA///////////CAAAAAAAAAEBAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAS"
	raw, decodeErr := base64.StdEncoding.DecodeString(malformed)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	object, decodeMode, err := decodeRawPlist(raw)
	if err == nil || object != nil || decodeMode != "" {
		t.Fatalf("decoder panic not contained: object=%v decode_mode=%q err=%v", object, decodeMode, err)
	}
	if !strings.Contains(err.Error(), "plist decoder panic") {
		t.Fatalf("containment error = %q, want a plist decoder panic", err.Error())
	}

	// The module keeps the failed entry as partial evidence with the raw
	// bytes retained instead of crashing the collection run.
	root := prefTestRoot(t)
	path := prefTestBundle(t, root, "panicking.prefPane", prefTestValues(), plist.XMLFormat)
	if writeErr := os.WriteFile(filepath.Join(path, "Contents", "Info.plist"), raw, 0600); writeErr != nil {
		t.Fatal(writeErr)
	}
	records, _, collectErr := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
	if collectErr != nil {
		t.Fatal(collectErr)
	}
	bundles := prefTestData(records)
	if len(bundles) != 1 {
		t.Fatalf("bundles = %d, want 1", len(bundles))
	}
	line, lineErr := bundles[0].JSONLine()
	if lineErr != nil {
		t.Fatalf("panic-evidence record cannot be encoded: %v", lineErr)
	}
	if !json.Valid(line) {
		t.Fatal("panic-evidence record is invalid JSON")
	}
	data := bundles[0].Data
	if data["evidence_partial"] != true {
		t.Fatalf("partial = %v, want true", data["evidence_partial"])
	}
	joined := strings.Join(data["errors"].([]string), ";")
	if !strings.Contains(joined, "plist decoder panic") {
		t.Fatalf("errors = %q, want a contained decoder panic", joined)
	}
	retained, isMap := data["info_plist_raw"].(map[string]any)
	if !isMap {
		t.Fatalf("info_plist_raw = %T, want a retained raw map", data["info_plist_raw"])
	}
	decoded, decodeErr := base64.StdEncoding.DecodeString(retained["base64"].(string))
	if decodeErr != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("retained raw bytes differ: err=%v len(got)=%d len(want)=%d", decodeErr, len(decoded), len(raw))
	}
}

func TestSharedPluginOutOfRangePlistDate(t *testing.T) {
	// Independent hand-assembled binary plist: a dictionary {"future": <date
	// 10000-01-01>} whose date is beyond the RFC 3339 year range JSON encoding
	// supports. The value must survive as a tagged map instead of failing
	// record emission and skipping the remaining entries.
	const golden = "YnBsaXN0MDDRAQJWZnV0dXJlM0JNYtI8gAAACAsSAAAAAAAAAQEAAAAAAAAAAwAAAAAAAAAAAAAAAAAAABs="
	raw, decodeErr := base64.StdEncoding.DecodeString(golden)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	root := prefTestRoot(t)
	path := prefTestBundle(t, root, "farfuture.prefPane", prefTestValues(), plist.XMLFormat)
	if writeErr := os.WriteFile(filepath.Join(path, "Contents", "Info.plist"), raw, 0600); writeErr != nil {
		t.Fatal(writeErr)
	}
	records, _, collectErr := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
	if collectErr != nil {
		t.Fatal(collectErr)
	}
	bundles := prefTestData(records)
	if len(bundles) != 1 {
		t.Fatalf("bundles = %d, want 1", len(bundles))
	}
	line, lineErr := bundles[0].JSONLine()
	if lineErr != nil {
		t.Fatalf("out-of-range-date record cannot be encoded: %v", lineErr)
	}
	if !json.Valid(line) {
		t.Fatal("out-of-range-date record is invalid JSON")
	}
	fields, isMap := bundles[0].Data["info_plist"].(map[string]any)
	if !isMap {
		t.Fatalf("info_plist = %T, want a dictionary map", bundles[0].Data["info_plist"])
	}
	future, isMap := fields["future"].(map[string]any)
	if !isMap || future["type"] != "plist_date" || future["value"] != "10000-01-01T00:00:00Z" {
		t.Fatalf("future date = %v, want plist_date tag with value 10000-01-01T00:00:00Z", fields["future"])
	}
}

func TestSharedPluginBundleRelaxedAppleXML(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		name := "complete"
		if malformed {
			name = "malformed"
		}
		t.Run(name, func(t *testing.T) {
			root := prefTestRoot(t)
			path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
			raw := []byte(`<?xml version=1.0 encoding=UTF-8?>
<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>
<plist version=1.0><dict><key>CFBundleExecutable</key><string>fixture</string><key>FutureKey</key><dict><key>NestedKey</key><array><string>retained</string><integer>17</integer></array></dict><key>LiteralHeaderText</key><string><![CDATA[<plist version=1.0>]]></string></dict></plist>`)
			if malformed {
				raw = bytes.Replace(raw, []byte("</array>"), []byte("</broken>"), 1)
			}
			if err := os.WriteFile(filepath.Join(path, "Contents", "Info.plist"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			file, err := openPluginPath(t.Context(), path, true)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := pluginDescriptorIdentity(file)
			_ = file.Close() // Read-only fixture descriptor.
			if err != nil {
				t.Fatal(err)
			}
			signing := &prefTestSign{}
			assessed := false
			data, _ := inspectPluginBundle(t.Context(), "test_plugins", path, identity, &prefTestSHA{}, signing, func(context.Context, string, map[string]any) error { assessed = true; return nil })
			if data["info_plist_sha1"] != sha1Sum(raw) {
				t.Fatal("digest must identify original bytes")
			}
			if malformed {
				if data["info_plist"] != nil || data["evidence_partial"] != true || assessed || len(signing.calls) != 0 {
					t.Errorf("info_plist = %v, want nil; partial = %v, want true; assessed = %v, want false; signing calls = %d, want 0", data["info_plist"], data["evidence_partial"], assessed, len(signing.calls))
				}
				encoded := data["info_plist_raw"].(map[string]any)["base64"].(string)
				if encoded != base64.StdEncoding.EncodeToString(raw) {
					t.Errorf("info_plist_raw.base64 = %d bytes, want the %d-byte fixture", len(encoded), len(raw))
				}
				errors := strings.Join(data["errors"].([]string), " ")
				if !strings.Contains(errors, "original plist decoder:") || !strings.Contains(errors, "relaxed Apple XML decoder:") {
					t.Fatalf("decoder diagnostics lost: %s", errors)
				}
				return
			}
			if data["info_plist_decode_mode"] != "relaxed_apple_xml" || data["enrichment_integrity_valid"] != true || !assessed || len(signing.calls) != 1 {
				t.Errorf("info_plist_decode_mode = %v, want relaxed_apple_xml; enrichment_integrity_valid = %v, want true; assessed = %v, want true; signing calls = %d, want 1", data["info_plist_decode_mode"], data["enrichment_integrity_valid"], assessed, len(signing.calls))
			}
			nested := data["info_plist"].(map[string]any)["FutureKey"].(map[string]any)["NestedKey"].([]any)
			if len(nested) != 2 || nested[0] != "retained" || nested[1] != uint64(17) {
				t.Errorf("FutureKey.NestedKey = %#v, want [retained 17]", nested)
			}
			if data["info_plist"].(map[string]any)["LiteralHeaderText"] != "<plist version=1.0>" {
				t.Fatal("header recovery changed a literal source value")
			}
		})
	}
}

func TestPluginRawEvidenceRoundTrip(t *testing.T) {
	raw := []byte{0, 255, '<', '&', 0, 128}
	data := pluginRawData(raw)
	retained, err := base64.StdEncoding.DecodeString(data["base64"].(string))
	if err != nil || !bytes.Equal(retained, raw) || data["length"] != len(raw) || data["sha1"] != sha1Sum(raw) {
		t.Errorf("pluginRawData: length = %v, want %d; sha1 = %v, want %v; bytes retained = %v; decode err = %v", data["length"], len(raw), data["sha1"], sha1Sum(raw), bytes.Equal(retained, raw), err)
	}
	if _, exists := data["hex"]; exists {
		t.Fatal("duplicate raw byte encoding")
	}
}

func TestPluginEvidenceErrorsKeepDistinctDiagnostics(t *testing.T) {
	var logged bytes.Buffer
	origLogger := log.Logger
	log.Logger = zerolog.New(&logged)
	t.Cleanup(func() { log.Logger = origLogger })
	data := map[string]any{"errors": []string{}, "evidence_partial": false}
	for _, message := range []string{"read failed", "read failed", "integrity failed"} {
		pluginEvidenceError("test_plugins", data, errors.New(message))
	}
	if data["evidence_partial"] != true || strings.Join(data["errors"].([]string), ";") != "read failed;integrity failed" {
		t.Errorf("partial = %v, want true; errors = %q, want %q", data["evidence_partial"], strings.Join(data["errors"].([]string), ";"), "read failed;integrity failed")
	}
	// Error text can quote artifact content, so it stays in the record only.
	if out := logged.String(); strings.Contains(out, "read failed") || strings.Contains(out, "integrity failed") || !strings.Contains(out, errPluginEvidenceLogged.Error()) {
		t.Errorf("debug log = %q, want the constant error and no error text", out)
	}
}

// searchOnlyFixture builds root/guard/inner where guard is search-only (0111):
// a read-open of guard fails for the owner, a search-open succeeds, as for the
// protected service homes under /var/db.
func searchOnlyFixture(t *testing.T) (guard, inner string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("permission denial is not reproducible as root")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	guard = filepath.Join(root, "guard")
	inner = filepath.Join(guard, "inner")
	if err := os.MkdirAll(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(guard, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(guard, 0o700) })
	return guard, inner
}

// Intermediate folders are search-opened, so a folder that refuses a read-open
// does not block the walk; the final folder keeps the read-open unless
// search-only is requested.
func TestOpenPathSearchOnlyIntermediate(t *testing.T) {
	guard, inner := searchOnlyFixture(t)
	file, err := openPluginPath(t.Context(), inner, true)
	if err != nil {
		t.Fatalf("openPluginPath(%q) beneath a search-only folder: %v", inner, err)
	}
	_ = file.Close() // Read-only fixture descriptor.
	if file, err = openPluginPath(t.Context(), guard, true); err == nil {
		_ = file.Close() // Read-only fixture descriptor.
		t.Errorf("openPluginPath(%q) read-opened a folder without read permission", guard)
	}
	file, err = openPathWalk(t.Context(), guard, true, true, pluginReadlinkAt)
	if err != nil {
		t.Fatalf("search-only final folder %q: %v", guard, err)
	}
	_ = file.Close() // Read-only fixture descriptor.
}

// The shared helper logs with the caller's module name as the message
// prefix (ACQ-9), so the debug log can be filtered by module.
func TestPluginEvidenceErrorLogsWithModulePrefix(t *testing.T) {
	var logs bytes.Buffer
	original := log.Logger
	log.Logger = zerolog.New(&logs).Level(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = original })

	data := map[string]any{"bundle_path": "/Library/X.bundle", "errors": []string{}}
	pluginEvidenceError("preference_panes", data, errors.New("read failed"))

	if !strings.Contains(logs.String(), `"message":"preference_panes: plugin evidence is partial"`) {
		t.Errorf("log = %s, want the module name prefix", logs.String())
	}
}

// A cancellation during an enrichment step is not a failed enrichment
// (R12, R20): the bundle is not counted in enrichment_failed_count, and the
// record is partial because the run stopped.
func TestSharedPluginBundleCancelledEnrichmentIsNotAFailure(t *testing.T) {
	for _, step := range []string{"signing", "assess", "hash"} {
		t.Run(step, func(t *testing.T) {
			root := prefTestRoot(t)
			path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
			file, err := openPluginPath(t.Context(), path, true)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := pluginDescriptorIdentity(file)
			_ = file.Close() // Read-only fixture descriptor.
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sha := &prefTestSHA{}
			signer := &prefTestSign{}
			var assess func(context.Context, string, map[string]any) error
			switch step {
			case "signing":
				signer.inspect = func(string) (collection.CodeSignResult, error) {
					cancel()
					return collection.CodeSignResult{}, fmt.Errorf("codesign: %w", context.Canceled)
				}
			case "assess":
				assess = func(context.Context, string, map[string]any) error {
					cancel()
					return fmt.Errorf("assess: %w", context.Canceled)
				}
			case "hash":
				// Cancel in the hash step, so the earlier steps run.
				sha.beforeDigest = cancel
				sha.digestErr = fmt.Errorf("digest: %w", context.Canceled)
			}
			data, enrichmentFailed := inspectPluginBundle(ctx, "test_plugins", path, identity, sha, signer, assess)
			if enrichmentFailed {
				t.Errorf("enrichmentFailed = true, want false for a cancellation")
			}
			if data["evidence_partial"] != true {
				t.Errorf("evidence_partial = %v, want true after a cancellation", data["evidence_partial"])
			}
			if step == "hash" {
				if len(sha.observed) != 1 {
					t.Errorf("observed = %q, want the executable once", sha.observed)
				}
				if errs, _ := data["errors"].([]string); !slices.Contains(errs, "digest: context canceled") {
					t.Errorf("errors = %q, want the digest error", errs)
				}
			}
		})
	}
}

// The errors of a joined error are kept as separate entries, also when
// another error wraps the joined error.
func TestPluginEnrichmentErrorSplitsWrappedJoinedError(t *testing.T) {
	data := map[string]any{"errors": []string{}}
	err := fmt.Errorf("signing: %w", errors.Join(errors.New("first"), errors.New("second")))
	if !pluginEnrichmentError("test_plugins", data, err) {
		t.Fatal("pluginEnrichmentError = false, want true")
	}
	if got := data["errors"].([]string); !slices.Equal(got, []string{"first", "second"}) {
		t.Errorf("errors = %q, want [first second]", got)
	}
}

// A record whose errors value is not a []string does not panic: the module
// keeps the old value and adds the new text.
func TestPluginErrorListToleratesAnotherType(t *testing.T) {
	data := map[string]any{"errors": "replaced by a callback"}
	pluginEnrichmentError("test_plugins", data, errors.New("enrichment"))
	pluginEvidenceError("test_plugins", data, errors.New("evidence"))
	got, ok := data["errors"].([]string)
	if !ok || !slices.Contains(got, "enrichment") || !slices.Contains(got, "evidence") || !slices.Contains(got, "replaced by a callback") {
		t.Errorf("errors = %#v, want the old value and both texts", data["errors"])
	}
}

// A bundle component that does not exist on disk is an observed fact, not lost
// evidence: the record keeps the error text and bundle_incomplete, and it is
// not partial. Many /System/Library/PreferencePanes bundles are stubs of this
// type on current macOS.
func TestSharedPluginBundleMissingComponentIsIncomplete(t *testing.T) {
	for _, missing := range []string{"Contents", "Contents/Info.plist", "Contents/MacOS", "Contents/MacOS/fixture"} {
		t.Run(missing, func(t *testing.T) {
			root := prefTestRoot(t)
			path := prefTestBundle(t, root, "stub.prefPane", prefTestValues(), plist.XMLFormat)
			if err := os.RemoveAll(filepath.Join(path, missing)); err != nil {
				t.Fatal(err)
			}
			records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
			if err != nil {
				t.Fatal(err)
			}
			data := prefTestData(records)
			if len(data) != 1 {
				t.Fatalf("bundle records = %d, want 1", len(data))
			}
			bundle := data[0].Data
			if bundle["evidence_partial"] != false || bundle["bundle_incomplete"] != true {
				t.Errorf("evidence_partial = %v, want false; bundle_incomplete = %v, want true", bundle["evidence_partial"], bundle["bundle_incomplete"])
			}
			if errs, _ := bundle["errors"].([]string); len(errs) == 0 || !strings.Contains(strings.Join(errs, ";"), "no such file or directory") {
				t.Errorf("errors = %v, want the missing-component error text", bundle["errors"])
			}
			if bundle["enrichment_skipped"] != "incomplete_primary_evidence" {
				t.Errorf("enrichment_skipped = %v, want incomplete_primary_evidence", bundle["enrichment_skipped"])
			}
			status := prefTestStatus(t, records)
			if status["partial"] != false || status["evidence_partial_emitted"] != 0 {
				t.Errorf("partial/evidence_partial_emitted = %v/%v, want false/0", status["partial"], status["evidence_partial_emitted"])
			}
		})
	}
}

// An Info.plist that exists but cannot be read is lost evidence: the record
// stays partial and is not marked bundle_incomplete.
func TestSharedPluginBundleUnreadablePlistIsPartial(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("permission denial is not reproducible as root")
	}
	root := prefTestRoot(t)
	path := prefTestBundle(t, root, "fixture.prefPane", prefTestValues(), plist.XMLFormat)
	plistPath := filepath.Join(path, "Contents", "Info.plist")
	if err := os.Chmod(plistPath, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(plistPath, 0o600) })
	records, _, err := prefTestRecords(t, prefRoots(preferencePaneRoot{Path: root, Scope: "system"}), &prefTestSign{})
	if err != nil {
		t.Fatal(err)
	}
	data := prefTestData(records)
	if len(data) != 1 {
		t.Fatalf("bundle records = %d, want 1", len(data))
	}
	bundle := data[0].Data
	if bundle["evidence_partial"] != true || bundle["bundle_incomplete"] != nil {
		t.Errorf("evidence_partial = %v, want true; bundle_incomplete = %v, want absent", bundle["evidence_partial"], bundle["bundle_incomplete"])
	}
	if status := prefTestStatus(t, records); status["partial"] != true {
		t.Errorf("partial = %v, want true", status["partial"])
	}
}

// pluginReferenceFile labels the identity with the stat that gave it. The
// SHA-1 service sets the fstat identity of the opened descriptor before its
// observation check, so a failed check keeps source fstat. A refusal before
// the open keeps the fstatat of the entry.
func TestPluginReferenceFileSource(t *testing.T) {
	identity := collection.FileIdentity{Device: 1, Inode: 2, Mode: 0o100644, Size: 3}
	reference := collection.FileReference{Path: "/p/exec", Identity: identity}
	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{name: "observed", err: nil, want: collection.FileSourceFstat},
		{name: "descriptor check", err: &collection.FileIntegrityError{Path: "/p/exec", Stage: "observation", Issues: []string{"inode_changed"}}, want: collection.FileSourceFstat},
		{name: "path check", err: errors.Join(&collection.FileIntegrityError{Path: "/p/exec", Stage: "observation-path", Issues: []string{"inode_changed"}}), want: collection.FileSourceFstat},
		{name: "symlink", err: &collection.FileSymlinkError{Path: "/p/exec", Component: "/p/exec"}, want: collection.FileSourceFstatat},
		{name: "not regular", err: &collection.FileIntegrityError{Path: "/p/exec", Stage: "pre-open", Issues: []string{"not_regular_file"}}, want: collection.FileSourceFstatat},
		{name: "open mismatch", err: &collection.FileIntegrityError{Path: "/p/exec", Stage: "open", Issues: []string{"inode_changed"}}, want: collection.FileSourceFstatat},
	} {
		if got := pluginReferenceFile("/p/exec", reference, test.err)["source"]; got != test.want {
			t.Errorf("%s: source = %v, want %s", test.name, got, test.want)
		}
	}
}

// A symlink whose readlink failed has no link text. Its file object has
// symlink_target null and symlink_target_error "not read" when no readlink
// error is known, for a refused component and for a SHA-1 reference. A
// readlink error, from the caller or in the FileSymlinkError, stays the error
// text.
func TestPluginFileObjectSymlinkTargetNotRead(t *testing.T) {
	link := collection.FileIdentity{Device: 1, Inode: 2, Mode: unix.S_IFLNK | 0o755}
	for _, test := range []struct {
		name      string
		object    map[string]any
		wantError string
	}{
		{name: "refused component", object: pluginRefusedFile(&collection.FileSymlinkError{Path: "/p/x", Component: "/p", Identity: link}), wantError: collection.SymlinkTargetNotRead},
		{name: "reference", object: pluginReferenceFile("/p/exec", collection.FileReference{Path: "/p/exec", Identity: link}, &collection.FileSymlinkError{Path: "/p/exec", Component: "/p/exec", Identity: link}), wantError: collection.SymlinkTargetNotRead},
		{name: "readlink error", object: pluginFileObject("/p", collection.FileSourceFstatat, link, "", errors.New("readlink failed")), wantError: "readlink failed"},
		{name: "refused component readlink error", object: pluginRefusedFile(&collection.FileSymlinkError{Path: "/p/x", Component: "/p", Identity: link, ReadlinkError: errors.New("readlink /p: permission denied")}), wantError: "readlink /p: permission denied"},
		{name: "reference readlink error", object: pluginReferenceFile("/p/exec", collection.FileReference{Path: "/p/exec", Identity: link},
			errors.Join(&collection.FileSymlinkError{Path: "/p/exec", Component: "/p/exec", Identity: link, ReadlinkError: errors.New("readlink /p/exec: input/output error")})), wantError: "readlink /p/exec: input/output error"},
	} {
		if test.object["object_type"] != "symlink" || test.object["symlink_target"] != nil || test.object["symlink_target_error"] != test.wantError {
			t.Errorf("%s: object_type = %v, symlink_target = %v, symlink_target_error = %v, want symlink, nil, %q", test.name, test.object["object_type"], test.object["symlink_target"], test.object["symlink_target_error"], test.wantError)
		}
	}
	withTarget := pluginRefusedFile(&collection.FileSymlinkError{Path: "/p/x", Component: "/p", Target: "../q", Identity: link})
	if withTarget["symlink_target"] != "../q" {
		t.Errorf("symlink_target = %v, want ../q", withTarget["symlink_target"])
	}
	if _, ok := withTarget["symlink_target_error"]; ok {
		t.Errorf("symlink_target_error = %v, want absent", withTarget["symlink_target_error"])
	}
}
