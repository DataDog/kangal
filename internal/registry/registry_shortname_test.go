// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package registry

import (
	"errors"
	"slices"
	"testing"
)

func setShortNameState(t *testing.T) {
	t.Helper()
	setRegistryState(t, map[string]Module{
		"chrome_history": testModule{name: "chrome_history"},
		"safari_history": testModule{name: "safari_history"},
		"login_hooks":    testModule{name: "login_hooks"},
		"history":        testModule{name: "history"},
		"x_chrome":       testModule{name: "x_chrome"},
	}, map[string][]string{
		"browser":              {"chrome_history", "safari_history"},
		"browser/chrome":       {"chrome_history"},
		"browser/safari":       {"safari_history"},
		"x/chrome":             {"x_chrome"},
		"forensic/persistence": {"login_hooks"},
		"logs/history":         {"chrome_history"},
		"persistence2":         {"login_hooks"},
		"safari":               {"login_hooks"},
	})
}

func TestResolveName(t *testing.T) {
	setShortNameState(t)
	for _, tt := range []struct {
		name string
		want string
	}{
		{"chrome_history", "chrome_history"},    // a module
		{"browser/chrome", "browser/chrome"},    // a full group name
		{"browser", "browser"},                  // a top-level group
		{"persistence", "forensic/persistence"}, // a short name
		{"history", "history"},                  // a module wins over logs/history
		{"safari", "safari"},                    // a group wins over browser/safari
	} {
		got, err := ResolveName(tt.name)
		if err != nil || got != tt.want {
			t.Errorf("ResolveName(%q) = %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}
}

func TestResolveNameUnknown(t *testing.T) {
	setShortNameState(t)
	for _, name := range []string{"nope", "", "browser/", "rome"} {
		if got, err := ResolveName(name); !errors.Is(err, ErrUnknownName) {
			t.Errorf("ResolveName(%q) = %q, %v; want ErrUnknownName", name, got, err)
		}
	}
}

func TestResolveNameAmbiguous(t *testing.T) {
	setShortNameState(t)
	_, err := ResolveName("chrome")
	var ambiguous *AmbiguousNameError
	if !errors.As(err, &ambiguous) {
		t.Fatalf("ResolveName(chrome) error = %v, want an AmbiguousNameError", err)
	}
	if want := []string{"browser/chrome", "x/chrome"}; !slices.Equal(ambiguous.Matches, want) {
		t.Errorf("matches = %v, want %v", ambiguous.Matches, want)
	}
	if want := `"chrome" matches browser/chrome and x/chrome; use the full name`; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}

	three := &AmbiguousNameError{Name: "a", Matches: []string{"x/a", "y/a", "z/a"}}
	if want := `"a" matches x/a, y/a and z/a; use the full name`; three.Error() != want {
		t.Errorf("error = %q, want %q", three.Error(), want)
	}

	empty := &AmbiguousNameError{Name: "a"}
	if want := `"a" is ambiguous; use the full name`; empty.Error() != want {
		t.Errorf("AmbiguousNameError{Name: a}.Error() = %q, want %q", empty.Error(), want)
	}
}

func TestShortName(t *testing.T) {
	setShortNameState(t)
	for _, tt := range []struct {
		group string
		want  string
	}{
		{"forensic/persistence", "persistence"},
		{"browser", ""},        // no "/"
		{"browser/chrome", ""}, // chrome is ambiguous
		{"browser/safari", ""}, // the group safari wins
		{"logs/history", ""},   // the module history wins
		{"nope/none", ""},      // not a group
	} {
		if got := ShortName(tt.group); got != tt.want {
			t.Errorf("ShortName(%q) = %q, want %q", tt.group, got, tt.want)
		}
	}
}

// Short names come from the group names, not from a list: a new nested group
// gets a short name at once.
func TestShortNameForNewGroup(t *testing.T) {
	setShortNameState(t)
	regMu.Lock()
	groups["forensic/new_task"] = []string{"login_hooks"}
	regMu.Unlock()
	if got := ShortName("forensic/new_task"); got != "new_task" {
		t.Errorf("ShortName(forensic/new_task) = %q, want new_task", got)
	}
	if got, err := ResolveName("new_task"); err != nil || got != "forensic/new_task" {
		t.Errorf("ResolveName(new_task) = %q, %v; want forensic/new_task", got, err)
	}
}

func TestResolveModulesAcceptsShortNames(t *testing.T) {
	setShortNameState(t)
	got := ResolveModules([]string{"persistence", "safari_history"})
	if want := []string{"login_hooks", "safari_history"}; !slices.Equal(got, want) {
		t.Errorf("ResolveModules = %v, want %v", got, want)
	}
	// A short name and its full name give each module once.
	got = ResolveModules([]string{"persistence", "forensic/persistence"})
	if want := []string{"login_hooks"}; !slices.Equal(got, want) {
		t.Errorf("ResolveModules([persistence forensic/persistence]) = %v, want %v", got, want)
	}
	// An ambiguous name stays as it is; the caller rejects it.
	if got := ResolveModules([]string{"chrome"}); !slices.Equal(got, []string{"chrome"}) {
		t.Errorf("ResolveModules(chrome) = %v, want [chrome]", got)
	}
}

// A group member is a full name, as in collection. A member that is not
// registered stays unknown, also when it is the short name of a group.
func TestGroupMembersInOrderKeepsMembers(t *testing.T) {
	setShortNameState(t)
	regMu.Lock()
	groups["ordered"] = []string{"safari_history", "persistence"}
	regMu.Unlock()

	got, diagnostics, ok := GroupMembersInOrder("ordered")
	if !ok {
		t.Fatal("GroupMembersInOrder(ordered) found no group")
	}
	if want := []string{"safari_history", "persistence"}; !slices.Equal(got, want) {
		t.Errorf("GroupMembersInOrder(ordered) = %v, want %v", got, want)
	}
	if want := []UnknownGroupModule{{Group: "ordered", Module: "persistence"}}; !slices.Equal(diagnostics.UnknownModules, want) {
		t.Errorf("unknown modules = %v, want %v", diagnostics.UnknownModules, want)
	}
	// kangal list shows the sorted members in the overview and the ordered
	// members in the detail. Both have the same members, so the counts
	// are the same.
	sorted, _ := GroupMembers("ordered")
	if !slices.Equal(slices.Sorted(slices.Values(got)), sorted) {
		t.Errorf("ordered members %v differ from GroupMembers %v", got, sorted)
	}
	if _, _, ok := GroupMembersInOrder("nope"); ok {
		t.Error("GroupMembersInOrder(nope) found a group")
	}
}
