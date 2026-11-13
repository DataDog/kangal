// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"errors"
	"strings"
	"testing"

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
