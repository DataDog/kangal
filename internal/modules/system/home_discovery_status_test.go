// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

var homeDiscoveryStatusTime = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func newTestStatus(fn func(types.Record) error) *collection.Status {
	return collection.NewStatus(collection.StatusEnvelope{Module: "launch_items", Category: "system", CollectedAt: homeDiscoveryStatusTime}, fn)
}

func finishTestStatus(t *testing.T, st *collection.Status, recs *[]types.Record) map[string]any {
	t.Helper()
	if err := st.Finish(context.Background(), nil); err != nil {
		t.Fatalf("Finish = %v", err)
	}
	return (*recs)[len(*recs)-1].Data
}

func TestAddHomeDiscovery(t *testing.T) {
	var issues []dsclDiscoveryIssue
	for _, reason := range []string{
		"dscl_exec_failed",
		"missing_home", "var_empty_home", "relative_home", "home_absent",
		"users_shared", "users_entry_not_directory",
		"shared_home", "home_without_account",
		"unusable_uid", "users_dir_unreadable",
	} {
		issues = append(issues, dsclDiscoveryIssue{Home: "/h/" + reason, Reason: reason, ParseError: reason + " error"})
	}
	issues[7].Account = "bob"

	var recs []types.Record
	st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	addHomeDiscovery(st, issues)
	data := finishTestStatus(t, st, &recs)

	if data["accounts_excluded"] != 4 || data["homes_excluded"] != 2 {
		t.Errorf("accounts_excluded = %v, homes_excluded = %v, want 4 and 2", data["accounts_excluded"], data["homes_excluded"])
	}
	wantIssues := []map[string]any{
		{"kind": "shared_home", "path": "/h/shared_home", "error": "another account uses this home, so Kangal collects it once, for that account, and not again for shared_home error", "account": "bob"},
		{"kind": "home_without_account", "path": "/h/home_without_account", "error": "home_without_account error"},
		{"kind": "unusable_uid", "path": "/h/unusable_uid", "error": "unusable_uid error"},
	}
	if !reflect.DeepEqual(data["source_issues"], wantIssues) {
		t.Errorf("source_issues = %#v, want %#v", data["source_issues"], wantIssues)
	}
	// emitHomeDiscoveryFailures writes the failed sources, not addHomeDiscovery.
	if _, present := data["source_errors"]; present {
		t.Errorf("source_errors = %#v, want none", data["source_errors"])
	}
	if data["partial"] != true {
		t.Errorf("partial = %v, want true", data["partial"])
	}
}

func TestAddHomeDiscoveryKeptEvidenceIsNotPartial(t *testing.T) {
	var recs []types.Record
	st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	addHomeDiscovery(st, []dsclDiscoveryIssue{
		{Reason: "missing_home"}, {Reason: "users_shared"},
		{Home: "/Users/x", Reason: "shared_home", Account: "bob"}, {Home: "/Users/y", Reason: "home_without_account"},
	})
	data := finishTestStatus(t, st, &recs)
	if data["partial"] != false {
		t.Errorf("partial = %v, want false (data %#v)", data["partial"], data)
	}
}

func TestAddHomeDiscoveryNoIssuesWritesZeroCounters(t *testing.T) {
	var recs []types.Record
	st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	addHomeDiscovery(st, nil)
	data := finishTestStatus(t, st, &recs)
	if data["accounts_excluded"] != 0 || data["homes_excluded"] != 0 {
		t.Errorf("data = %#v, want both counters at 0", data)
	}
}

func TestEmitHomeDiscoveryFailuresThroughStatus(t *testing.T) {
	var recs []types.Record
	st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	issues := []dsclDiscoveryIssue{
		{Reason: "dscl_exec_failed", ParseError: "exit status 1"},
		{Home: "/Users", Reason: "users_dir_unreadable", ParseError: "permission denied"},
		{Home: "/Users/x", Reason: "shared_home"},
	}
	if err := emitHomeDiscoveryFailures(context.Background(), st, issues); err != nil {
		t.Fatalf("emitHomeDiscoveryFailures = %v", err)
	}
	data := finishTestStatus(t, st, &recs)
	if len(recs) != 3 {
		t.Fatalf("records = %d, want two collection_error records and the status", len(recs))
	}
	for _, rec := range recs[:2] {
		if rec.Data["record_kind"] != collection.ErrorRecordKind {
			t.Errorf("record_kind = %v, want collection_error", rec.Data["record_kind"])
		}
	}
	want := []map[string]any{
		{"record_kind": "collection_error", "source": "/Users", "path": "/Users", "error": "list: permission denied"},
		{"record_kind": "collection_error", "source": "dscl", "error": "exec: exit status 1"},
	}
	for i, rec := range recs[:2] {
		if !reflect.DeepEqual(rec.Data, want[i]) || rec.EventTimeDesc != collection.ErrorEventTimeDesc {
			t.Errorf("record %d = %v (%q), want %v (%q)", i, rec.Data, rec.EventTimeDesc, want[i], collection.ErrorEventTimeDesc)
		}
	}
	wantErrors := map[string]string{"/Users": "list: permission denied", "dscl": "exec: exit status 1"}
	if !reflect.DeepEqual(data["source_errors"], wantErrors) {
		t.Errorf("source_errors = %#v, want %#v", data["source_errors"], wantErrors)
	}
	if data["records_emitted"] != 2 {
		t.Errorf("records_emitted = %v, want 2", data["records_emitted"])
	}
}

// Each dscl failure reason gives its stage name in the error text.
func TestEmitHomeDiscoveryFailuresDsclStages(t *testing.T) {
	for reason, stage := range dsclFailureKinds {
		var recs []types.Record
		st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
		if err := emitHomeDiscoveryFailures(context.Background(), st, []dsclDiscoveryIssue{{Reason: reason, ParseError: "boom"}}); err != nil {
			t.Fatal(err)
		}
		if got := recs[0].Data["error"]; got != stage+": boom" {
			t.Errorf("%s error = %v, want %q", reason, got, stage+": boom")
		}
	}
}

func TestEmitHomeDiscoveryFailuresCancelledEmitsNothing(t *testing.T) {
	cause := errors.New("stop")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	calls := 0
	st := newTestStatus(func(types.Record) error { calls++; return nil })
	err := emitHomeDiscoveryFailures(ctx, st, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed", ParseError: "signal: killed"}})
	if !errors.Is(err, cause) || calls != 0 {
		t.Errorf("err = %v, calls = %d, want the cause and no call", err, calls)
	}
	// R12: the dscl failure that the cancellation caused is no source
	// failure. Another failure keeps its text in source_errors, and Finish
	// keeps the custom cause.
	var recs []types.Record
	st = newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	_ = emitHomeDiscoveryFailures(ctx, st, []dsclDiscoveryIssue{
		{Reason: "dscl_exec_failed", ParseError: "signal: killed"},
		{Home: "/Users", Reason: "users_dir_unreadable", ParseError: "permission denied"},
	})
	_ = st.Finish(ctx, nil)
	want := map[string]string{"/Users": "list: permission denied", "context": "stop"}
	if len(recs) != 1 || !reflect.DeepEqual(recs[0].Data["source_errors"], want) {
		t.Errorf("records = %v, want only the status with source_errors %v", recs, want)
	}
}

func TestEmitHomeDiscoveryFailuresSinkError(t *testing.T) {
	sentinel := errors.New("sink")
	st := newTestStatus(func(types.Record) error { return sentinel })
	err := emitHomeDiscoveryFailures(context.Background(), st, []dsclDiscoveryIssue{{Reason: "dscl_exec_failed"}, {Reason: "users_dir_unreadable"}})
	var sinkErr *collection.SinkError
	if !errors.As(err, &sinkErr) || !errors.Is(err, sentinel) {
		t.Errorf("err = %v, want *SinkError wrapping the sink error", err)
	}
}

func TestEmitPluginRecordThroughStatusCountsChunks(t *testing.T) {
	var recs []types.Record
	st := newTestStatus(func(r types.Record) error { recs = append(recs, r); return nil })
	small := types.Record{Module: "launch_items", Data: map[string]any{"record_kind": "bundle"}}
	if err := emitPluginRecord(context.Background(), st, small); err != nil {
		t.Fatal(err)
	}
	big := types.Record{Module: "launch_items", Data: map[string]any{"record_kind": "bundle", "blob": strings.Repeat("x", 2*pluginRecordLimit)}}
	if err := emitPluginRecord(context.Background(), st, big); err != nil {
		t.Fatal(err)
	}
	data := finishTestStatus(t, st, &recs)
	chunks := 0
	for _, rec := range recs {
		if rec.Data["record_kind"] == "evidence_chunk" {
			chunks++
		}
	}
	if chunks == 0 || data["chunks_emitted"] != chunks {
		t.Errorf("chunks_emitted = %v, want %d evidence_chunk records", data["chunks_emitted"], chunks)
	}
	if data["records_emitted"] != len(recs)-1 {
		t.Errorf("records_emitted = %v, want %d", data["records_emitted"], len(recs)-1)
	}
}

func TestEmitPluginRecordThroughStatusSinkError(t *testing.T) {
	sentinel := errors.New("sink")
	calls := 0
	st := newTestStatus(func(types.Record) error { calls++; return sentinel })
	big := types.Record{Data: map[string]any{"record_kind": "bundle", "blob": strings.Repeat("x", 2*pluginRecordLimit)}}
	err := emitPluginRecord(context.Background(), st, big)
	var sinkErr *collection.SinkError
	if !errors.As(err, &sinkErr) || calls != 1 {
		t.Errorf("err = %v, calls = %d, want *SinkError after one call", err, calls)
	}
}
