// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package main

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestRunDispatchesHelper(t *testing.T) {
	wantErr := errors.New("synthetic helper failure")
	cliCalled := false
	err := run([]string{"helper"}, io.Discard, func() error {
		cliCalled = true
		return nil
	}, func(args []string, _ io.Writer) (bool, error) {
		if len(args) != 1 || args[0] != "helper" {
			t.Fatalf("helper args = %v", args)
		}
		return true, wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("run error = %v, want helper error", err)
	}
	if cliCalled {
		t.Fatal("CLI executed after helper handled invocation")
	}
}

func TestRunDispatchesCLI(t *testing.T) {
	wantErr := errors.New("synthetic CLI failure")
	output := &bytes.Buffer{}
	err := run([]string{"collect"}, output, func() error { return wantErr }, func(args []string, got io.Writer) (bool, error) {
		if len(args) != 1 || args[0] != "collect" || got != output {
			t.Fatalf("helper inputs = %v, %T", args, got)
		}
		return false, nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("run error = %v, want CLI error", err)
	}
}
