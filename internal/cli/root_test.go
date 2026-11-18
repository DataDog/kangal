// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"testing"
)

func TestResolveTCPAddr(t *testing.T) {
	tests := []struct {
		name    string
		flag    string
		want    string
		wantErr bool
	}{
		{name: "unset selects file output"},
		{name: "port only", flag: "9000", want: "127.0.0.1:9000"},
		{name: "host and port dials localhost", flag: "example.test:9000", want: "127.0.0.1:9000"},
		{name: "padded port", flag: " 9000 ", want: "127.0.0.1:9000"},
		{name: "separator without port is rejected", flag: ":", wantErr: true},
		{name: "host without port is rejected", flag: "example.test:", wantErr: true},
		{name: "blank port is rejected", flag: "   ", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveTCPAddr(tt.flag)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("resolveTCPAddr(%q) error = nil, want a rejected --tcp value", tt.flag)
				}
				if got != "" {
					t.Errorf("resolveTCPAddr(%q) = %q, want an empty address on error", tt.flag, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveTCPAddr(%q) error = %v", tt.flag, err)
			}
			if got != tt.want {
				t.Errorf("resolveTCPAddr(%q) = %q, want %q", tt.flag, got, tt.want)
			}
		})
	}
}
