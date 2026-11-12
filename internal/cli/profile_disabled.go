// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build !profiling

package cli

import "context"

func startProfiling(bool, string) error {
	return nil
}

func stopProfiling() error {
	return nil
}

func profileRegion(ctx context.Context, _, _ string, fn func(context.Context)) {
	fn(ctx)
}
