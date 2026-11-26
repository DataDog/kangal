// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build !profiling

package cli

import (
	"context"
	"testing"
)

// helpGoldenSuffix names the help golden files of this build.
const helpGoldenSuffix = ""

func TestProfilingFlagsUnavailableInNormalBuild(t *testing.T) {
	for _, name := range []string{"cpuprofile", "memprofile", "blockprofile", "mutexprofile", "trace"} {
		if flag := rootCmd.PersistentFlags().Lookup(name); flag != nil {
			t.Errorf("normal build unexpectedly registered --%s", name)
		}
	}
}

func TestProfileRegionDisabledPassesContextThrough(t *testing.T) {
	type contextKey string
	const key contextKey = "profile-disabled-test"
	ctx := context.WithValue(t.Context(), key, "value")

	called := false
	profileRegion(ctx, "collector", "test", func(got context.Context) {
		called = true
		if value := got.Value(key); value != "value" {
			t.Errorf("context value = %v, want value", value)
		}
	})
	if !called {
		t.Fatal("profile region callback was not called")
	}
}
