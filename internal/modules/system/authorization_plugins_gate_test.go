// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/types"
)

func TestAuthPlugins_OperationalJoinsFailSigning(t *testing.T) {
	verdict := errors.New("codesign: " + unsignedMarker)
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"plain verdict", verdict, true},
		{"wrapped verdict", fmt.Errorf("assessment: %w", verdict), true},
		{"output truncated", errors.Join(verdict, errors.New("output truncated")), false},
		{"descriptor close", errors.Join(verdict, errors.New("close directory: I/O error")), false},
		{"wrapped join", fmt.Errorf("assessment: %w", errors.Join(verdict, errors.New("output truncated"))), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyUnsigned("/fixture/Test.bundle", tc.err); got != tc.want {
				t.Errorf("classifyUnsigned = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestAuthPlugins_UncertaintyRetainsRegistrations(t *testing.T) {
	var records []types.Record
	w := &authPluginsWalk{
		stats:        &authPluginsStats{lookupErrors: 1},
		refsByPlugin: map[string][]authMechanismRef{},
		resolvedRefs: map[string][]authMechanismRef{},
		bundleNames:  map[string]struct{}{},
		fn:           func(r types.Record) error { records = append(records, r); return nil },
	}
	w.setRefs([]authMechanismRef{
		{right: "fixture.right", plugin: "Evil", mechanism: "login", privileged: true, ord: 2, rightCreated: 1.5, rightModified: 2.5, raw: "Evil:login,privileged,other"},
		{right: "fixture.right", plugin: "builtin", mechanism: "authenticate", ord: 0},
	}, nil, coverageFull)
	if err := w.emitStatus(); err != nil {
		t.Fatal(err)
	}
	status := statusRecord(t, records)
	if status.Data["non_bundle_provider_refs"] != 1 || status.Data["unresolved_mechanisms"] != 1 || status.Data["orphans"] != 0 {
		t.Fatalf("uncertainty erased accounting: %v", status.Data)
	}
	refs, ok := status.Data["unresolved_mechanism_refs"].([]map[string]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("unresolved refs = %v", status.Data["unresolved_mechanism_refs"])
	}
	if refs[0]["plugin"] != "Evil" || refs[0]["raw_entry"] != "Evil:login,privileged,other" || refs[0]["ord"] != 2 || refs[0]["privileged"] != true {
		t.Errorf("unresolved detail lost: %v", refs[0])
	}
	if refs[0]["right_created"] == nil || refs[0]["right_modified"] == nil {
		t.Error("unresolved timestamps lost")
	}
}

func TestAuthPlugins_CallbackFailureStopsStream(t *testing.T) {
	for _, kind := range []string{authPluginKind, authOrphanKind, authStatusKind} {
		t.Run(kind, func(t *testing.T) {
			thirdParty, firstParty := useFixtureDirs(t)
			writeBundle(t, thirdParty, "EvilAuth")
			writeBundle(t, firstParty, "CryptoTokenKit")
			stubEUID(t, 0)
			useAuthDB(t, writeDBFixture(t))
			sentinel := errors.New("fixture sink failure")
			failed, after := false, 0
			module := authPluginsModule{}
			err := module.Stream(t.Context(), newSystemTestRun(module, defaultAuthHandles()), func(r types.Record) error {
				if failed {
					after++
					return sentinel
				}
				if r.Data["record_kind"] == kind {
					failed = true
					return sentinel
				}
				return nil
			})
			if !failed || !errors.Is(err, sentinel) || after != 0 {
				t.Errorf("failed=%t returned=%v calls_after=%d", failed, err, after)
			}
		})
	}
}

func TestAuthPlugins_CaptureOverflowIsFailure(t *testing.T) {
	useFixtureDirs(t)
	usePolicyPlist(t, `<plist version="1.0"><dict><key>rights</key><dict><key>fixture.right</key><dict><key>class</key><string>evaluate-mechanisms</string></dict></dict></dict></plist>`)
	out := bytes.Repeat([]byte("x"), 3*1024*1024)
	path := filepath.Join(t.TempDir(), "output")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	old := securityCommand
	securityCommand = func(ctx context.Context, _ ...string) *exec.Cmd { return exec.CommandContext(ctx, "/bin/cat", path) }
	t.Cleanup(func() { securityCommand = old })
	_, _, failures, _ := refsFromCLI(t.Context())
	if len(failures) != 1 || !strings.Contains(failures[0].errMsg, "capture limit") {
		t.Fatalf("successful oversized command was not rejected by capture bound: %v", failures)
	}
	if failures[0].rawOutput["length"] != len(out) || failures[0].rawOutput["captured_length"] != 64*1024 || failures[0].rawOutput["truncated"] != true {
		t.Errorf("observed output lengths lost: %v", failures[0].rawOutput)
	}
}

func TestAuthPlugins_CaptureStorageBound(t *testing.T) {
	capture := &authCapture{}
	chunk := bytes.Repeat([]byte("x"), 3*1024*1024)
	for range 2 {
		n, err := capture.Write(chunk)
		if n != len(chunk) || err != nil {
			t.Fatalf("Write = %d/%v", n, err)
		}
	}
	out, total := capture.snapshot()
	if len(out) != authCaptureLimit || total != 2*len(chunk) {
		t.Errorf("prefix=%d total=%d", len(out), total)
	}
}
