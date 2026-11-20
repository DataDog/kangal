// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"errors"
	"strings"
	"testing"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"
)

func recordsByKind(recs []types.Record, kind string) []types.Record {
	var out []types.Record
	for _, r := range recs {
		if r.Data["record_kind"] == kind {
			out = append(out, r)
		}
	}
	return out
}

func requireKindRecord(t *testing.T, recs []types.Record, kind string) types.Record {
	t.Helper()
	got := recordsByKind(recs, kind)
	if len(got) != 1 {
		t.Fatalf("%s records = %d, want 1", kind, len(got))
	}
	return got[0]
}

// requireStatus returns the last record, which must be the status record
// with the given termination.
func requireStatus(t *testing.T, recs []types.Record, termination string) types.Record {
	t.Helper()
	if len(recs) == 0 {
		t.Fatal("no records, want a collection_status record")
	}
	status := recs[len(recs)-1]
	if status.Data["record_kind"] != collection.StatusRecordKind {
		t.Fatalf("last record_kind = %v, want %s", status.Data["record_kind"], collection.StatusRecordKind)
	}
	if status.Data["termination"] != termination {
		t.Fatalf("termination = %v, want %s", status.Data["termination"], termination)
	}
	return status
}

// requireSourceError checks that source_errors[source] holds want.
func requireSourceError(t *testing.T, status types.Record, source, want string) {
	t.Helper()
	sourceErrors, _ := status.Data["source_errors"].(map[string]string)
	if !strings.Contains(sourceErrors[source], want) {
		t.Fatalf("source_errors[%q] = %q, want %q (all: %#v)", source, sourceErrors[source], want, status.Data["source_errors"])
	}
}

// statusIssues returns the source_issues entries of one kind.
func statusIssues(status types.Record, kind string) []map[string]any {
	issues, _ := status.Data["source_issues"].([]map[string]any)
	var out []map[string]any
	for _, issue := range issues {
		if issue["kind"] == kind {
			out = append(out, issue)
		}
	}
	return out
}

func requireAbsent(t *testing.T, data map[string]any, key string) {
	t.Helper()
	if v, ok := data[key]; ok {
		t.Fatalf("%s present = %#v, want absent", key, v)
	}
}

func TestWrapCommandErrorIncludesStderrAndCause(t *testing.T) {
	cause := errors.New("exit status 1")
	err := wrapCommandError("/usr/sbin/arp -a -n", cause, "arp: cannot open kernel memory")
	if !errors.Is(err, cause) {
		t.Fatalf("wrapped error = %v, want cause %v", err, cause)
	}
	if !strings.Contains(err.Error(), "stderr: arp: cannot open kernel memory") {
		t.Fatalf("wrapped error = %q, want stderr detail", err)
	}
}
