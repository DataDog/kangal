// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"testing"

	"github.com/DataDog/kangal/internal/collection/statustest"
)

func TestLoginHooksStatusContract(t *testing.T) {
	m := testHooksModule(nil, nil, nil)
	rec := statustest.Completed(t, "login_hooks", m, newTestCollectionRun(m))
	if rec.Data["partial"] != false {
		t.Errorf("partial = %v, want false on an empty fixture", rec.Data["partial"])
	}
	statustest.SinkFailure(t, m, newTestCollectionRun(m), 1)
}
