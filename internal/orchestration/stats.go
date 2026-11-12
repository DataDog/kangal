// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"slices"
	"sync"
)

// Stats tracks per-module outcomes during one collection. It is the single
// source of truth for module completion/failure: Plan.Execute records into it
// from handleModuleResult, which already has the module's stream error in
// scope, so outcomes are not re-derived at a higher layer.
//
// Completed, failed, and unresolved module lists are mutually exclusive. A
// required shared-source failure overrides a successful Stream return, because
// the module could emit status or partial evidence without duplicating the
// provider-owned error. An unresolved module was requested but never matched
// the registry, so it never started and is not a failure. Stats is safe for
// concurrent use; the recording methods and accessors take the mutex. The zero
// value is a valid, empty Stats.
type Stats struct {
	mu                sync.Mutex
	completedModules  []string
	failedModules     []string
	unresolvedModules []string
}

// NewStats returns a Stats seeded with the requested-but-unknown module names
// so they appear in the final manifest even when no module runs.
func NewStats(unresolvedModules []string) *Stats {
	return &Stats{unresolvedModules: slices.Clone(unresolvedModules)}
}

// RecordCompleted marks a module whose Stream returned nil unless a required
// shared source already marked it failed.
func (s *Stats) RecordCompleted(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.failedModules, name) || slices.Contains(s.completedModules, name) {
		return
	}
	s.completedModules = append(s.completedModules, name)
}

// RecordFailure marks a module whose Stream or required shared source failed.
func (s *Stats) RecordFailure(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completedModules = slices.DeleteFunc(s.completedModules, func(completed string) bool {
		return completed == name
	})
	if slices.Contains(s.failedModules, name) {
		return
	}
	s.failedModules = append(s.failedModules, name)
}

// Completed returns a copy of the modules that completed without a Stream or
// required shared-source failure.
func (s *Stats) Completed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.completedModules)
}

// Failed returns a copy of the modules whose Stream or required shared source
// failed.
func (s *Stats) Failed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.failedModules)
}

// Unresolved returns a copy of the requested-but-unknown module names.
func (s *Stats) Unresolved() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.unresolvedModules)
}
