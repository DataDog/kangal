// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package collection

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type testUnifiedLogHandle struct {
	query UnifiedLogQuery
}

func (h *testUnifiedLogHandle) Query() UnifiedLogQuery { return h.query }

func (*testUnifiedLogHandle) Consume(ctx context.Context, _ func(UnifiedLogItem) error) (UnifiedLogSummary, error) {
	return UnifiedLogSummary{}, ctx.Err()
}

func TestNewUnifiedLogItemValidation(t *testing.T) {
	validFields := map[string]any{"timestamp": "2026-08-27T12:00:00Z"}
	validRawInfo := UnifiedLogRawEvidence{
		Truncated:      true,
		OriginalLength: 128,
		OriginalSHA1:   strings.Repeat("a", 40),
	}

	tests := []struct {
		name       string
		kind       UnifiedLogItemKind
		fields     map[string]any
		raw        []byte
		parseError string
		rawInfo    UnifiedLogRawEvidence
		wantErr    string
	}{
		{
			name:    "invalid kind",
			kind:    UnifiedLogItemKind(255),
			wantErr: "invalid Unified Log item kind",
		},
		{
			name:    "entry without fields",
			kind:    UnifiedLogItemEntry,
			wantErr: "entry Unified Log item requires decoded fields",
		},
		{
			name:       "entry with parse error",
			kind:       UnifiedLogItemEntry,
			fields:     validFields,
			parseError: "unexpected token",
			wantErr:    "entry Unified Log item must not contain a parse error",
		},
		{
			name:    "trailer without fields",
			kind:    UnifiedLogItemTrailer,
			wantErr: "trailer Unified Log item requires decoded fields",
		},
		{
			name:    "malformed without parse error",
			kind:    UnifiedLogItemMalformed,
			raw:     []byte("bad"),
			wantErr: "malformed Unified Log item requires a parse error",
		},
		{
			name:       "malformed with fields",
			kind:       UnifiedLogItemMalformed,
			fields:     validFields,
			raw:        []byte("bad"),
			parseError: "unexpected token",
			wantErr:    "malformed Unified Log item must not contain decoded fields",
		},
		{
			name:       "truncated length not larger than retained data",
			kind:       UnifiedLogItemMalformed,
			raw:        []byte("prefix"),
			parseError: "line too large",
			rawInfo: UnifiedLogRawEvidence{
				Truncated:      true,
				OriginalLength: len("prefix"),
				OriginalSHA1:   strings.Repeat("a", 40),
			},
			wantErr: "must exceed retained length",
		},
		{
			name:       "truncated without SHA-1",
			kind:       UnifiedLogItemMalformed,
			raw:        []byte("prefix"),
			parseError: "line too large",
			rawInfo: UnifiedLogRawEvidence{
				Truncated:      true,
				OriginalLength: 128,
			},
			wantErr: "truncated Unified Log item requires original SHA-1",
		},
		{
			name:       "complete item with truncation metadata",
			kind:       UnifiedLogItemMalformed,
			raw:        []byte("bad"),
			parseError: "unexpected token",
			rawInfo: UnifiedLogRawEvidence{
				OriginalLength: 3,
			},
			wantErr: "complete Unified Log item must not contain truncation metadata",
		},
		{
			name:   "valid entry",
			kind:   UnifiedLogItemEntry,
			fields: validFields,
		},
		{
			name:   "valid trailer",
			kind:   UnifiedLogItemTrailer,
			fields: map[string]any{"finished": true},
		},
		{
			name:       "valid malformed item",
			kind:       UnifiedLogItemMalformed,
			raw:        []byte("bad"),
			parseError: "unexpected token",
		},
		{
			name:       "valid bounded malformed item",
			kind:       UnifiedLogItemMalformed,
			raw:        []byte("prefix"),
			parseError: "line too large",
			rawInfo:    validRawInfo,
		},
		{
			name:    "kind after gap",
			kind:    UnifiedLogItemGap + 1,
			wantErr: "invalid Unified Log item kind",
		},
		{
			name: "valid gap control",
			kind: UnifiedLogItemGap,
		},
		{
			name:    "gap with decoded fields",
			kind:    UnifiedLogItemGap,
			fields:  validFields,
			wantErr: "gap Unified Log item must not carry a payload",
		},
		{
			name:    "gap with empty decoded object",
			kind:    UnifiedLogItemGap,
			fields:  map[string]any{},
			wantErr: "gap Unified Log item must not carry a payload",
		},
		{
			name:    "gap with raw bytes",
			kind:    UnifiedLogItemGap,
			raw:     []byte("bad"),
			wantErr: "gap Unified Log item must not carry a payload",
		},
		{
			name:    "gap with empty raw slice",
			kind:    UnifiedLogItemGap,
			raw:     []byte{},
			wantErr: "gap Unified Log item must not carry a payload",
		},
		{
			name:       "gap with parse error",
			kind:       UnifiedLogItemGap,
			parseError: "unexpected token",
			wantErr:    "gap Unified Log item must not carry a payload",
		},
		{
			name:    "gap with truncation metadata",
			kind:    UnifiedLogItemGap,
			rawInfo: validRawInfo,
			wantErr: "gap Unified Log item must not carry a payload",
		},
		{
			name:    "gap with original length only",
			kind:    UnifiedLogItemGap,
			rawInfo: UnifiedLogRawEvidence{OriginalLength: 3},
			wantErr: "gap Unified Log item must not carry a payload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item, err := NewUnifiedLogItem(tt.kind, tt.fields, tt.raw, tt.parseError, tt.rawInfo)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("NewUnifiedLogItem() error = %v, want text %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewUnifiedLogItem() error = %v, want nil", err)
			}
			if item.Kind() != tt.kind {
				t.Errorf("Kind() = %s, want %s", item.Kind(), tt.kind)
			}
			if item.ParseError() != tt.parseError {
				t.Errorf("ParseError() = %q, want %q", item.ParseError(), tt.parseError)
			}
			if string(item.Raw()) != string(tt.raw) || (item.Fields() == nil) != (tt.fields == nil) {
				t.Errorf("Raw() = %q, Fields() = %v, want raw %q and fields %v", item.Raw(), item.Fields(), tt.raw, tt.fields)
			}
			if item.RawEvidence() != tt.rawInfo {
				t.Errorf("RawEvidence() = %+v, want %+v", item.RawEvidence(), tt.rawInfo)
			}
		})
	}
}

// Kind numbers are part of the shared item contract: the gap control is
// appended, so the existing kinds keep their values.
func TestUnifiedLogItemKindNumbersAndNames(t *testing.T) {
	for _, tc := range []struct {
		kind UnifiedLogItemKind
		num  uint8
		name string
	}{
		{UnifiedLogItemEntry, 1, "entry"},
		{UnifiedLogItemTrailer, 2, "trailer"},
		{UnifiedLogItemMalformed, 3, "malformed"},
		{UnifiedLogItemGap, 4, "gap"},
		{UnifiedLogItemKind(255), 255, "unified_log_item_kind(255)"},
	} {
		if uint8(tc.kind) != tc.num {
			t.Errorf("kind %s = %d, want %d", tc.kind, uint8(tc.kind), tc.num)
		}
		if got := tc.kind.String(); got != tc.name {
			t.Errorf("UnifiedLogItemKind(%d).String() = %q, want %q", tc.num, got, tc.name)
		}
	}
}

func TestUnifiedLogItemFieldsReturnsIndependentTopLevelMap(t *testing.T) {
	fields := map[string]any{
		"message": "original",
		"nested":  map[string]any{"shared": true},
	}
	item, err := NewUnifiedLogItem(UnifiedLogItemEntry, fields, []byte(`{"message":"original"}`), "", UnifiedLogRawEvidence{})
	if err != nil {
		t.Fatalf("NewUnifiedLogItem() error = %v, want nil", err)
	}

	first := item.Fields()
	first["message"] = "changed"
	first["new"] = true
	second := item.Fields()
	if got := second["message"]; got != "original" {
		t.Errorf("second Fields() message = %v, want original", got)
	}
	if _, ok := second["new"]; ok {
		t.Error("second Fields() contains caller-added top-level field")
	}
}

func TestWithUnifiedLogHandlesRejectsInvalidInput(t *testing.T) {
	var typedNil *testUnifiedLogHandle
	tests := []struct {
		name    string
		handles map[string]UnifiedLogHandle
		wantErr string
	}{
		{
			name:    "empty map",
			wantErr: "Unified Log handles must not be empty",
		},
		{
			name:    "empty module name",
			handles: map[string]UnifiedLogHandle{"": &testUnifiedLogHandle{}},
			wantErr: "Unified Log handle module name must not be empty",
		},
		{
			name:    "nil handle",
			handles: map[string]UnifiedLogHandle{"module": nil},
			wantErr: `Unified Log handle for module "module" must not be nil`,
		},
		{
			name:    "typed nil handle",
			handles: map[string]UnifiedLogHandle{"module": typedNil},
			wantErr: `Unified Log handle for module "module" must not be nil`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option, err := WithUnifiedLogHandles(tt.handles)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("WithUnifiedLogHandles() error = %v, want %q", err, tt.wantErr)
			}
			if option != nil {
				t.Errorf("WithUnifiedLogHandles() option = %#v, want nil", option)
			}
		})
	}
}

func TestRunUnifiedLogReturnsOnlyModuleBoundDeclaredHandle(t *testing.T) {
	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"first":  {UnifiedLog: []UnifiedLogInterest{UnifiedLogInterestAll}},
		"second": {UnifiedLog: []UnifiedLogInterest{UnifiedLogInterestConnectedDevices}},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	first := &testUnifiedLogHandle{query: UnifiedLogQuery{Scope: UnifiedLogInterestAll}}
	second := &testUnifiedLogHandle{query: UnifiedLogQuery{Scope: UnifiedLogInterestConnectedDevices}}
	handles := map[string]UnifiedLogHandle{"first": first, "second": second}
	handlesOption, err := WithUnifiedLogHandles(handles)
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles() error = %v, want nil", err)
	}

	// Mutating the caller's map after option construction must not change the run.
	handles["first"] = second
	delete(handles, "second")
	run := NewRun(Snapshot{}, plansOption, handlesOption)

	gotFirst, err := run.UnifiedLog("first")
	if err != nil {
		t.Fatalf("UnifiedLog(first) error = %v, want nil", err)
	}
	if gotFirst != first {
		t.Errorf("UnifiedLog(first) = %#v, want first module handle %#v", gotFirst, first)
	}
	gotSecond, err := run.UnifiedLog("second")
	if err != nil {
		t.Fatalf("UnifiedLog(second) error = %v, want nil", err)
	}
	if gotSecond != second {
		t.Errorf("UnifiedLog(second) = %#v, want second module handle %#v", gotSecond, second)
	}
}

func TestRunUnifiedLogRejectsInvalidAccess(t *testing.T) {
	plansOption, err := WithModulePlans(map[string]ModulePlan{
		"declared":   {UnifiedLog: []UnifiedLogInterest{UnifiedLogInterestAll}},
		"undeclared": {},
	})
	if err != nil {
		t.Fatalf("WithModulePlans() error = %v, want nil", err)
	}
	handlesOption, err := WithUnifiedLogHandles(map[string]UnifiedLogHandle{
		"declared":   &testUnifiedLogHandle{},
		"undeclared": &testUnifiedLogHandle{},
	})
	if err != nil {
		t.Fatalf("WithUnifiedLogHandles() error = %v, want nil", err)
	}

	tests := []struct {
		name       string
		run        *Run
		moduleName string
		wantErr    string
	}{
		{
			name:       "nil run",
			moduleName: "declared",
			wantErr:    "collection run is required",
		},
		{
			name:       "unknown module",
			run:        NewRun(Snapshot{}, plansOption, handlesOption),
			moduleName: "unknown",
			wantErr:    `module "unknown" is not selected for this run`,
		},
		{
			name:       "undeclared interest",
			run:        NewRun(Snapshot{}, plansOption, handlesOption),
			moduleName: "undeclared",
			wantErr:    `module "undeclared" did not declare a Unified Log interest`,
		},
		{
			name:       "missing handle",
			run:        NewRun(Snapshot{}, plansOption),
			moduleName: "declared",
			wantErr:    `shared Unified Log stream for module "declared" is unavailable`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handle, err := tt.run.UnifiedLog(tt.moduleName)
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("UnifiedLog(%q) error = %v, want %q", tt.moduleName, err, tt.wantErr)
			}
			if handle != nil {
				t.Errorf("UnifiedLog(%q) handle = %#v, want nil", tt.moduleName, handle)
			}
		})
	}
}

func TestUnifiedLogSourceError(t *testing.T) {
	cause := errors.New("process failed")
	err := &UnifiedLogSourceError{Phase: UnifiedLogErrorWait, Err: cause}
	if got, want := err.Error(), "Unified Log source wait failed: process failed"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Error("UnifiedLogSourceError does not unwrap its cause")
	}
	if got := (*UnifiedLogSourceError)(nil).Unwrap(); got != nil {
		t.Errorf("nil UnifiedLogSourceError.Unwrap() = %v, want nil", got)
	}
	if got := (*UnifiedLogSourceError)(nil).Error(); got != "Unified Log source failed" {
		t.Errorf("nil UnifiedLogSourceError.Error() = %q, want %q", got, "Unified Log source failed")
	}
}
