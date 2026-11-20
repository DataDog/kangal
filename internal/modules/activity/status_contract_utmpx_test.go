// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package activity

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

// TestUtmpxStatusContract runs the shared status checks on a fixture root
// that has no utmpx file.
func TestUtmpxStatusContract(t *testing.T) {
	m := utmpxModule{fixtureRoot: writeUtmpxFixture(t, nil)}
	run := newUtmpxTestRun(t, m)
	statustest.Completed(t, "utmpx", m, run)
	statustest.SinkFailure(t, m, run, 1)
}
