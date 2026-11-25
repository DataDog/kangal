// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package npmlayouttest holds the npm and pnpm layout cases that the shared
// walker tests and the npm_packages module tests both run. The walker routes
// a path and the module reads its pnpm store location from the same path. The
// table keeps the two sides in agreement.
package npmlayouttest

// Case is one directory path below a home root.
type Case struct {
	// Name describes the case.
	Name string
	// Path is the path below the home root, one element per path component.
	Path []string
	// Routed is true when the walker routes the path as an npm candidate.
	Routed bool
	// InStore is true when the module puts the path in a pnpm store. Each
	// such path is also Routed.
	InStore bool
	// Store is the .pnpm directory below the home root when InStore is true.
	Store []string
	// Entry is the store entry, empty for the hoisted .pnpm/node_modules.
	Entry string
}

var storePath = []string{"p", "node_modules", ".pnpm"}

func path(parts ...string) []string {
	return append(append([]string{}, storePath...), parts...)
}

// Cases is the shared table.
var Cases = []Case{
	{Name: "plain package", Path: []string{"p", "node_modules", "a"}, Routed: true},
	{Name: "store package", Path: path("a@1", "node_modules", "a"), Routed: true, InStore: true, Store: storePath, Entry: "a@1"},
	{Name: "store package with peer suffix", Path: path("b@1_c@2", "node_modules", "b"), Routed: true, InStore: true, Store: storePath, Entry: "b@1_c@2"},
	{Name: "scoped store package", Path: path("@s+b@1", "node_modules", "@s", "b"), Routed: true, InStore: true, Store: storePath, Entry: "@s+b@1"},
	{Name: "hoisted store package", Path: path("node_modules", "a"), Routed: true, InStore: true, Store: storePath},
	{Name: "hoisted scoped store package", Path: path("node_modules", "@s", "b"), Routed: true, InStore: true, Store: storePath},
	{Name: "slot named node_modules", Path: path("a@1", "node_modules", "node_modules")},
	{Name: "scoped slot named node_modules", Path: path("a@1", "node_modules", "@s", "node_modules")},
	// node_modules and .pnpm match in any letter case, because the default
	// macOS volume ignores letter case. The record keeps the name on the disk.
	{Name: "case-variant slot named node_modules", Path: path("a@1", "node_modules", "Node_Modules")},
	{Name: "case-variant hoisted node_modules as an entry", Path: path("Node_Modules", "node_modules", "x"), Routed: true},
	{Name: "case-variant node_modules package", Path: []string{"p", "Node_Modules", "a"}, Routed: true},
	{Name: "case-variant store directory", Path: []string{"p", "node_modules", ".PNPM", "a@1", "node_modules", "a"},
		Routed: true, InStore: true, Store: []string{"p", "node_modules", ".PNPM"}, Entry: "a@1"},
	{Name: "case-variant store and entry node_modules", Path: []string{"p", "NODE_MODULES", ".Pnpm", "a@1", "NODE_MODULES", "a"},
		Routed: true, InStore: true, Store: []string{"p", "NODE_MODULES", ".Pnpm"}, Entry: "a@1"},
	{Name: "case-variant hoisted store package", Path: path("NODE_MODULES", "a"), Routed: true, InStore: true, Store: storePath},
	{Name: "hidden slot", Path: path("a@1", "node_modules", ".bin")},
	{Name: "scope directory", Path: path("a@1", "node_modules", "@s")},
	{Name: "hidden store entry", Path: path(".hidden", "node_modules", "a")},
	{Name: "store entry", Path: path("a@1")},
	{Name: "store entry node_modules", Path: path("a@1", "node_modules")},
	{Name: "hoisted node_modules", Path: path("node_modules")},
	{Name: "store directory", Path: storePath},
	{Name: "package below a store package", Path: path("a@1", "node_modules", "a", "node_modules", "b"), Routed: true},
	{Name: "package below the hoisted node_modules", Path: path("node_modules", "node_modules", "x"), Routed: true},
	{Name: "store outside node_modules", Path: []string{"p", ".pnpm", "a@1", "node_modules", "a"}},
}
