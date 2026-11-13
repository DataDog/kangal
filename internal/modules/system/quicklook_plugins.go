// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import "github.com/DataDog/kangal/internal/registry"

// Quick Look uses the same narrow installed-bundle contract as Spotlight.
// Registration and modern app extensions are deliberately separate evidence.
func newQuicklookPluginsModule() documentPluginModule {
	return documentPluginModule{name: "quicklook_plugins", subsystem: "QuickLook", suffix: ".qlgenerator"}
}
func init() { registry.Register(newQuicklookPluginsModule()) }
