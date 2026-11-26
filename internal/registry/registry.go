// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package registry

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/types"

	"github.com/rs/zerolog/log"
)

// Module describes a collection module.
type Module interface {
	Name() string
	Description() string
	Category() string
	Plan() collection.ModulePlan
	// Stream calls fn for each record. If fn returns an error, streaming stops.
	Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error
}

// GroupDiagnostics describes problems found while expanding a group.
type GroupDiagnostics struct {
	UnknownModules []UnknownGroupModule
	Cycles         []GroupCycle
}

// UnknownGroupModule is a module name referenced by a group but not registered.
type UnknownGroupModule struct {
	Group  string
	Module string
}

// GroupCycle is a cyclic group expansion path.
type GroupCycle struct {
	Group string
	Path  []string
}

var (
	regMu   sync.RWMutex
	modules = make(map[string]Module)
	groups  = make(map[string][]string)
	// categories holds the group names that Register builds from module
	// package paths, such as "browser" and "browser/chrome".
	categories = make(map[string]struct{})
)

func init() {
	// Static groups are defined here
	// Note: Groups can reference other groups for composition

	// Live system state: processes, sockets, neighbors and sessions. This
	// state changes quickly, so triage lists it first. The scheduler sets the
	// start order. connected_devices is not here: it reads the Unified Log,
	// which makes it slow; forensic/peripherals and system include it.
	groups["live"] = []string{
		"process",
		"network_connections",
		"neighbor_cache",
		"utmpx",
	}

	// triage names each module itself (no group references), so that its
	// list order is explicit: first the live state, then persistence
	// (forensic/persistence without git_hooks and ide_automation), then system
	// history, then user activity. This order does not make the live modules
	// start first: the scheduler sets the start order. A test keeps the live
	// and persistence parts in step with the live and forensic/persistence
	// groups.
	groups["triage"] = []string{
		// live
		"process",
		"network_connections",
		"neighbor_cache",
		"utmpx",
		// forensic/persistence without git_hooks and ide_automation
		"at_jobs",
		"authorization_plugins",
		"btm_login_items",
		"chrome_extensions",
		"chrome_notifications",
		"configuration_profiles",
		"cron_jobs",
		"cursor_extensions",
		"dyld_environment",
		"emond",
		"kernel_extensions",
		"launch_items",
		"login_hooks",
		"pam_modules",
		"preference_panes",
		"quicklook_plugins",
		"directory_service_plugins",
		"safari_extensions",
		"safari_notifications",
		"shell_startup_files",
		"spotlight_importers",
		"system_extensions",
		"tal_apps_relaunch",
		"tcc_grants",
		"vscode_extensions",
		// system history and state
		"install_history",
		"firewall",
		// user activity
		"chrome_cookies",
		"chrome_downloads",
		"chrome_history",
		"keychain_items",
		"safari_downloads",
		"safari_history",
		"shell_history",
	}

	// Cross-cutting investigation of attached and nearby devices, such as a
	// KVM-over-IP device or a device on the local network. The group has
	// attached devices, known Wi-Fi networks and Bluetooth devices, the
	// neighbor caches and the open sockets. The modules stay in their source
	// categories.
	groups["forensic/peripherals"] = []string{
		"connected_devices",
		"wireless_devices",
		"neighbor_cache",
		"network_connections",
	}

	// Cross-cutting persistence investigations (modules remain in their source category).
	groups["forensic/persistence"] = []string{
		"at_jobs",
		"authorization_plugins",
		"btm_login_items",
		"chrome_extensions",
		"chrome_notifications",
		"configuration_profiles",
		"cron_jobs",
		"cursor_extensions",
		"dyld_environment",
		"emond",
		"git_hooks",
		"ide_automation",
		"kernel_extensions",
		"launch_items",
		"login_hooks",
		"pam_modules",
		"preference_panes",
		"quicklook_plugins",
		"directory_service_plugins",
		"safari_extensions",
		"safari_notifications",
		"shell_startup_files",
		"spotlight_importers",
		"system_extensions",
		"tal_apps_relaunch",
		"tcc_grants",
		"vscode_extensions",
	}

	// Dynamic groups based on folder structure are built automatically
	// when modules are registered (see Register function)
}

// Register adds a module to the registry. Should be called from init() in module packages.
// Automatically builds groups based on the module's package path.
func Register(m Module) {
	regMu.Lock()
	defer regMu.Unlock()
	name := m.Name()
	_, alreadyRegistered := modules[name]
	modules[name] = m
	if !alreadyRegistered {
		groups["all"] = append(groups["all"], name)
	}

	// Extract package path from module type to build groups dynamically
	modulePath := getModulePackagePath(m)
	if modulePath != "" {
		// Parse path like "github.com/DataDog/kangal/internal/modules/browser/safari" -> "browser/safari"
		if idx := strings.Index(modulePath, "/internal/modules/"); idx != -1 {
			groupPath := modulePath[idx+len("/internal/modules/"):]
			// Build nested groups: "browser/safari" and "browser"
			parts := strings.Split(groupPath, "/")

			// Add to each level of the hierarchy
			for i := 1; i <= len(parts); i++ {
				groupName := strings.Join(parts[:i], "/")
				categories[groupName] = struct{}{}
				if !containsString(groups[groupName], name) {
					groups[groupName] = append(groups[groupName], name)
				}
			}
		}
	}
}

// getModulePackagePath extracts the package path from a module using reflection.
func getModulePackagePath(m Module) string {
	t := reflect.TypeOf(m)
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	pkgPath := t.PkgPath()
	return pkgPath
}

// containsString checks if a slice contains a string.
func containsString(slice []string, s string) bool {
	for _, item := range slice {
		if item == s {
			return true
		}
	}
	return false
}

// Get returns a module by name.
func Get(name string) (Module, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	m, ok := modules[name]
	return m, ok
}

// GetGroup returns module names for a group, or nil if group doesn't exist.
func GetGroup(name string) ([]string, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	g, ok := groups[name]
	if !ok {
		return nil, false
	}
	return append([]string(nil), g...), true
}

// ErrUnknownName is the error of ResolveName for a name that is not a module,
// a group or a short name.
var ErrUnknownName = errors.New("unknown module or group")

// AmbiguousNameError is the error of ResolveName for a short name that is the
// last part of two or more group names.
type AmbiguousNameError struct {
	Name string
	// Matches are the full group names, sorted.
	Matches []string
}

func (e *AmbiguousNameError) Error() string {
	if len(e.Matches) == 0 {
		return fmt.Sprintf("%q is ambiguous; use the full name", e.Name)
	}
	list := e.Matches[len(e.Matches)-1]
	if len(e.Matches) > 1 {
		list = strings.Join(e.Matches[:len(e.Matches)-1], ", ") + " and " + list
	}
	return fmt.Sprintf("%q matches %s; use the full name", e.Name, list)
}

// ResolveName gives the full module or group name for name. A module name or
// a group name gives itself. Else, name can be a short name: the last part of
// a group name with a "/", such as "chrome" for "browser/chrome". Short names
// come from the registered group names, so each new nested group gets one.
// A module name or a full group name always wins over a short name. A short
// name of two or more groups gives an *AmbiguousNameError, and an unknown name
// gives ErrUnknownName.
func ResolveName(name string) (string, error) {
	regMu.RLock()
	defer regMu.RUnlock()
	return resolveNameLocked(name)
}

func resolveNameLocked(name string) (string, error) {
	if _, ok := modules[name]; ok {
		return name, nil
	}
	if _, ok := groups[name]; ok {
		return name, nil
	}
	var matches []string
	if name != "" && !strings.Contains(name, "/") {
		for g := range groups {
			if i := strings.LastIndex(g, "/"); i >= 0 && g[i+1:] == name {
				matches = append(matches, g)
			}
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("%w: %q", ErrUnknownName, name)
	case 1:
		return matches[0], nil
	default:
		sort.Strings(matches)
		return "", &AmbiguousNameError{Name: name, Matches: matches}
	}
}

// ShortName gives the short name of group, such as "chrome" for
// "browser/chrome", or "" when the group has no short name. A group has no
// short name when its name has no "/", or when ResolveName gives a different
// name or an error for the last part.
func ShortName(group string) string {
	regMu.RLock()
	defer regMu.RUnlock()
	i := strings.LastIndex(group, "/")
	if i < 0 {
		return ""
	}
	short := group[i+1:]
	if full, err := resolveNameLocked(short); err != nil || full != group {
		return ""
	}
	return short
}

// GroupMembers returns a group's resolved member names sorted alphabetically.
func GroupMembers(name string) ([]string, bool) {
	out, _, ok := GroupMembersWithDiagnostics(name)
	return out, ok
}

// GroupMembersWithDiagnostics returns resolved group member names plus expansion diagnostics.
func GroupMembersWithDiagnostics(name string) ([]string, GroupDiagnostics, bool) {
	regMu.RLock()
	if _, ok := groups[name]; !ok {
		regMu.RUnlock()
		return nil, GroupDiagnostics{}, false
	}
	out, diagnostics := resolveModulesLocked([]string{name})
	regMu.RUnlock()
	sort.Strings(out)
	return out, diagnostics, true
}

// GroupMembersInOrder returns the resolved member names of a group in the
// group order, plus the expansion diagnostics. The members are full names, as
// in collection: a member is not resolved as a short name.
func GroupMembersInOrder(name string) ([]string, GroupDiagnostics, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	if _, ok := groups[name]; !ok {
		return nil, GroupDiagnostics{}, false
	}
	// Resolve the group name, not its members: resolveModulesLocked
	// resolves only the given names as short names.
	out, diagnostics := resolveModulesLocked([]string{name})
	return out, diagnostics, true
}

// ResolveModules takes a list of names (which can be individual modules, groups
// or short group names, see ResolveName) and returns the resolved list of
// module names with recursive group expansion. An unknown or ambiguous name
// stays in the list as it is; the caller rejects it.
func ResolveModules(names []string) []string {
	regMu.RLock()
	out, diagnostics := resolveModulesLocked(names)
	regMu.RUnlock()
	logGroupDiagnostics(diagnostics)
	return out
}

func resolveModulesLocked(names []string) ([]string, GroupDiagnostics) {
	resolved := make([]string, 0)
	diagnostics := GroupDiagnostics{}
	seenModules := make(map[string]struct{})
	seenUnknowns := make(map[UnknownGroupModule]struct{})
	seenCycles := make(map[string]struct{})
	visitingGroups := make(map[string]int)

	// Recursive helper function to expand groups
	var expandName func(name string, depth int, stack []string)
	expandName = func(name string, depth int, stack []string) {
		// Prevent infinite recursion
		if depth > 10 {
			log.Debug().Str("name", name).Int("depth", depth).Msg("max recursion depth reached during group expansion")
			return
		}

		// Check if it's a group first
		if groupModules, ok := groups[name]; ok {
			if cycleStart, ok := visitingGroups[name]; ok {
				cyclePath := append([]string{}, stack[cycleStart:]...)
				cyclePath = append(cyclePath, name)
				cycleKey := strings.Join(cyclePath, "\x00")
				if _, ok := seenCycles[cycleKey]; !ok {
					diagnostics.Cycles = append(diagnostics.Cycles, GroupCycle{
						Group: name,
						Path:  cyclePath,
					})
					seenCycles[cycleKey] = struct{}{}
				}
				return
			}

			visitingGroups[name] = len(stack)
			stack = append(stack, name)
			for _, modName := range groupModules {
				// Recursively expand in case the group contains other groups
				expandName(modName, depth+1, stack)
			}
			delete(visitingGroups, name)
			return
		}

		if _, ok := modules[name]; !ok && len(stack) > 0 {
			unknown := UnknownGroupModule{Group: stack[len(stack)-1], Module: name}
			if _, ok := seenUnknowns[unknown]; !ok {
				diagnostics.UnknownModules = append(diagnostics.UnknownModules, unknown)
				seenUnknowns[unknown] = struct{}{}
			}
		}

		// It's an individual module (or unknown, let caller handle).
		if _, ok := seenModules[name]; !ok {
			resolved = append(resolved, name)
			seenModules[name] = struct{}{}
		}
	}

	// Expand each name. Only the given names can be short names; the
	// members of a group are full names.
	for _, name := range names {
		if full, err := resolveNameLocked(name); err == nil {
			name = full
		}
		expandName(name, 0, nil)
	}

	return resolved, diagnostics
}

func logGroupDiagnostics(diagnostics GroupDiagnostics) {
	for _, unknown := range diagnostics.UnknownModules {
		log.Debug().
			Str("group", unknown.Group).
			Str("module", unknown.Module).
			Msg("unknown module referenced by group")
	}
	for _, cycle := range diagnostics.Cycles {
		log.Debug().
			Str("group", cycle.Group).
			Strs("expansion_path", cycle.Path).
			Msg("cycle detected during group expansion")
	}
}

// All returns all registered modules sorted by name.
func All() []Module {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Module, 0, len(modules))
	for _, m := range modules {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// AllGroups returns all registered group names sorted.
func AllGroups() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(groups))
	for name := range groups {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Categories returns the sorted names of the groups that Register builds from
// module package paths, such as "browser" and "browser/chrome".
func Categories() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(categories))
	for name := range categories {
		if _, ok := groups[name]; ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// IsCategory reports whether name is a group that Register builds from module
// package paths.
func IsCategory(name string) bool {
	regMu.RLock()
	defer regMu.RUnlock()
	_, isCategory := categories[name]
	_, isGroup := groups[name]
	return isCategory && isGroup
}
