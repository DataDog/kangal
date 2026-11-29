// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestDirectoryReportRawSnapshotAndErrors(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[fail], func(t *testing.T) {
			raw := "Modules:\nUnknown Column\nexample /arbitrary/path\n\xff"
			sentinel := errors.New("fixture command failure")
			data := collectDirectoryReport(t.Context(), func(ctx context.Context, stdout, stderr io.Writer) error {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 5*time.Second {
					t.Fatal("missing bounded command deadline")
				}
				if _, err := io.WriteString(stdout, raw); err != nil {
					return err
				}
				if fail {
					if _, err := io.WriteString(stderr, "fixture diagnostic"); err != nil {
						return err
					}
					return sentinel
				}
				return nil
			})
			out := data["stdout"].(map[string]any)
			bytes, err := base64.StdEncoding.DecodeString(out["base64"].(string))
			if err != nil || string(bytes) != raw || out["stream_sha1"] != sha1Sum([]byte(raw)) || out["stream_length"] != len(raw) || out["capture_completed"] != true {
				t.Fatalf("raw evidence=%v", out)
			}
			if data["evidence_partial"] != fail || data["command_file"] == nil || data["finished_at"] == nil {
				t.Fatalf("report=%v", data)
			}
			if _, old := data["command_metadata"]; old {
				t.Fatal("report has the old key command_metadata")
			}
			command := data["command_file"].(map[string]any)
			assertSystemFileObjectKeys(t, "command_file", command)
			if command["path"] != "/usr/bin/odutil" || command["source"] != "fstat" || command["object_type"] != "regular" {
				t.Fatalf("command_file=%v", command)
			}
			if fail && (data["exit_code"] != -1 || len(data["errors"].([]string)) == 0) {
				t.Fatal("failed command hidden")
			}
			if !fail && data["exit_code"] != 0 {
				t.Fatal("wrong successful exit")
			}
		})
	}
}
func TestDirectoryReportKeepsLargeOutputWhole(t *testing.T) {
	first := strings.Repeat("a", 9<<20)
	last := strings.Repeat("z", 1024)
	data := collectDirectoryReport(t.Context(), func(_ context.Context, stdout, stderr io.Writer) error {
		if _, err := io.WriteString(stdout, first); err != nil {
			return err
		}
		_, err := io.WriteString(stderr, last)
		return err
	})
	out, diagnostic := data["stdout"].(map[string]any), data["stderr"].(map[string]any)
	if out["text"] != first || out["stream_length"] != len(first) || out["stream_sha1"] != sha1Sum([]byte(first)) {
		t.Errorf("stdout keeps %d of %d bytes, want the whole stream", out["stream_length"], len(first))
	}
	if diagnostic["text"] != last || diagnostic["stream_length"] != len(last) || diagnostic["stream_sha1"] != sha1Sum([]byte(last)) {
		t.Errorf("stderr = %v, want the whole stream", diagnostic["stream_length"])
	}
	if data["evidence_partial"] != false || len(data["errors"].([]string)) != 0 {
		t.Errorf("evidence_partial = %v, errors = %v, want a complete report", data["evidence_partial"], data["errors"])
	}
	for _, key := range []string{"retention_limit"} {
		if _, ok := data[key]; ok {
			t.Errorf("report has %s, want no retention limit", key)
		}
	}
	for _, key := range []string{"truncated", "retained_length"} {
		if _, ok := out[key]; ok {
			t.Errorf("stdout has %s, want no retention keys", key)
		}
	}
}
func TestDirectoryReportCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	data := collectDirectoryReport(ctx, func(context.Context, io.Writer, io.Writer) error { called = true; return nil })
	if called || data["evidence_partial"] != true || data["stdout"] != nil {
		t.Fatal("pre-cancelled command ran")
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	data = collectDirectoryReport(ctx, func(_ context.Context, stdout, _ io.Writer) error {
		_, err := io.WriteString(stdout, "partial snapshot")
		cancel()
		return err
	})
	if data["evidence_partial"] != true || data["stdout"].(map[string]any)["capture_completed"] != false || len(data["errors"].([]string)) == 0 {
		t.Fatal("interrupted stream appears complete")
	}
}
