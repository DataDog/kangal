// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package browser

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestUserIteratorForEachStopsAtFirstError(t *testing.T) {
	sentinel := errors.New("stop")
	iter := UserIterator{Homes: []string{"/Users/alice", "/Users/bob", "/Users/carol"}, Hostname: "host"}
	tests := []struct {
		name      string
		preCancel bool
		cancelAt  string
		failAt    string
		wantErr   error
		want      []string
	}{
		{name: "visits every home", want: []string{"alice", "bob", "carol"}},
		{name: "stops at first error", failAt: "bob", wantErr: sentinel, want: []string{"alice", "bob"}},
		{name: "stops when context is canceled", preCancel: true, wantErr: context.Canceled},
		{name: "stops when context is canceled mid-iteration", cancelAt: "alice", wantErr: context.Canceled, want: []string{"alice"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.preCancel {
				cancel()
			}
			var visited []string
			err := iter.ForEach(ctx, func(_, username, _ string) error {
				visited = append(visited, username)
				if username == tt.cancelAt {
					cancel()
				}
				if username == tt.failAt {
					return sentinel
				}
				return nil
			})
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("ForEach() error = %v, want %v", err, tt.wantErr)
			}
			if !slices.Equal(visited, tt.want) {
				t.Errorf("ForEach() visited %v, want %v", visited, tt.want)
			}
		})
	}
}
