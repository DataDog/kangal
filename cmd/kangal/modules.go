// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package main

import (
	_ "kangal/internal/modules/activity"
	_ "kangal/internal/modules/ai/claude"
	_ "kangal/internal/modules/apps/ide"
	_ "kangal/internal/modules/browser/chrome"
	_ "kangal/internal/modules/browser/safari"
	_ "kangal/internal/modules/execution"
	_ "kangal/internal/modules/filesystem"
	_ "kangal/internal/modules/logs"
	_ "kangal/internal/modules/network"
	_ "kangal/internal/modules/packages"
	_ "kangal/internal/modules/system"
)
