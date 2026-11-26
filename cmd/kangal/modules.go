// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package main

import (
	_ "github.com/DataDog/kangal/internal/modules/activity"
	_ "github.com/DataDog/kangal/internal/modules/ai/claude"
	_ "github.com/DataDog/kangal/internal/modules/ai/codex"
	_ "github.com/DataDog/kangal/internal/modules/apps/ide"
	_ "github.com/DataDog/kangal/internal/modules/browser/chrome"
	_ "github.com/DataDog/kangal/internal/modules/browser/safari"
	_ "github.com/DataDog/kangal/internal/modules/execution"
	_ "github.com/DataDog/kangal/internal/modules/filesystem"
	_ "github.com/DataDog/kangal/internal/modules/logs"
	_ "github.com/DataDog/kangal/internal/modules/network"
	_ "github.com/DataDog/kangal/internal/modules/packages"
	_ "github.com/DataDog/kangal/internal/modules/system"
)
