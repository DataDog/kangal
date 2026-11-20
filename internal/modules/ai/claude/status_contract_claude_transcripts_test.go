// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package claude

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestClaudeTranscriptsStatusContract runs the shared status checks on one
// empty fixture home.
func TestClaudeTranscriptsStatusContract(t *testing.T) {
	setHomes(t, t.TempDir())
	m := module{}
	run := newTestCollectionRun(t, m)
	statustest.Completed(t, "claude_transcripts", m, run)
	statustest.SinkFailure(t, m, run, 1)
}
