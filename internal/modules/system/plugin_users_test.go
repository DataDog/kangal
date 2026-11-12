// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"howett.net/plist"
)

func TestPluginAccountHomesPreservesUserScopeAndFailures(t *testing.T) {
	accounts := []map[string]any{
		{"dsAttrTypeStandard:UniqueID": []string{"501"}, "dsAttrTypeStandard:RecordName": []string{"analyst", "alias"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/Users/analyst with spaces", "/Volumes/Users/analyst"}},
		{"dsAttrTypeStandard:UniqueID": []string{"0"}, "dsAttrTypeStandard:RecordName": []string{"root"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/var/root"}},
		{"dsAttrTypeStandard:UniqueID": []string{"100"}, "dsAttrTypeStandard:RecordName": []string{"service"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/var/empty"}},
		{"dsAttrTypeStandard:UniqueID": []string{"-2"}, "dsAttrTypeStandard:RecordName": []string{"service-account"}, "dsAttrTypeStandard:NFSHomeDirectory": []string{"/var/empty"}},
		{"dsAttrTypeStandard:UniqueID": []string{"not a number"}},
		{"dsAttrTypeStandard:UniqueID": []string{"502"}, "dsAttrTypeStandard:RecordName": []string{"missing-home"}},
	}
	for _, format := range []int{plist.XMLFormat, plist.BinaryFormat} {
		raw, err := plist.Marshal(accounts, format)
		if err != nil {
			t.Fatal(err)
		}
		homes, issues := parseAccountHomes(raw)
		want := []pluginHome{{Path: "/Users/analyst with spaces", Username: "analyst"}, {Path: "/Volumes/Users/analyst", Username: "analyst"}, {Path: "/var/root", Username: "root"}}
		if !reflect.DeepEqual(homes, want) || len(issues) != 2 {
			t.Errorf("format %d: homes = %+v, want %+v; issues = %+v, want 2 entries", format, homes, want, issues)
		}
	}
}

func TestPluginAccountHomesMalformedEvidence(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte("not a plist"), []byte("<plist><dict/></plist>")} {
		homes, issues := parseAccountHomes(raw)
		if len(homes) != 0 || len(issues) != 1 || issues[0].Error == "" {
			t.Errorf("parseAccountHomes(%q): homes = %d, want 0; issues = %+v, want one non-empty issue", raw, len(homes), issues)
		}
	}
}

func TestPluginHomeDiscoveryOutputBound(t *testing.T) {
	buffer := &pluginHomeOutput{}
	if _, err := buffer.Write([]byte(strings.Repeat("x", 8<<20))); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Write([]byte("extra")); err == nil {
		t.Error("Write past the 8 MiB cap returned nil, want error")
	}
	if buffer.Len() != 8<<20 {
		t.Errorf("buffer.Len() = %d, want %d", buffer.Len(), 8<<20)
	}
}

func TestPluginAccountHomesMixedTypesRemainCoverageEvidence(t *testing.T) {
	accounts := []map[string]any{{"dsAttrTypeStandard:UniqueID": []any{"501"}, "dsAttrTypeStandard:RecordName": []any{"fixture", false}, "dsAttrTypeStandard:NFSHomeDirectory": []any{"/Users/fixture", uint64(7), "/Volumes/Users/fixture"}}}
	raw, err := plist.Marshal(accounts, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	homes, issues := parseAccountHomes(raw)
	if len(homes) != 2 || len(issues) != 2 {
		t.Errorf("homes = %d, want 2; issues = %d, want 2", len(homes), len(issues))
	}
	for _, issue := range issues {
		if !strings.Contains(issue.Error, "value") {
			t.Errorf("issue message = %q, want it to name the offending value index", issue.Error)
		}
	}
}

func TestPluginAccountQueryRequestsParsedAttributes(t *testing.T) {
	// parseAccountHomes reads these Directory Services attributes. The dscl
	// query must name each one rather than rely on implicit output fields.
	for _, attribute := range []string{"NFSHomeDirectory", "UniqueID", "RecordName"} {
		if !slices.Contains(pluginAccountQuery, attribute) {
			t.Errorf("dscl query %q does not request %s", pluginAccountQuery, attribute)
		}
	}
}
