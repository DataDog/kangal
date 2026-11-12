# Planned Filesystem Consumers

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a module of this variant.

Install a typed handle; never an empty run or a private walk fallback. The
fake follows the provider contract in
[Planned Resource Fixtures](../SKILL.md#planned-resource-fixtures).
Imports: `context`.

```go
type exampleFilesystemFake struct {
	candidates []collection.FilesystemCandidate
	summary    collection.FilesystemSummary
}

func (f *exampleFilesystemFake) Consume(
	ctx context.Context,
	callbacks collection.FilesystemCallbacks,
) (collection.FilesystemSummary, error) {
	for _, candidate := range f.candidates {
		if err := context.Cause(ctx); err != nil {
			return collection.FilesystemSummary{}, err
		}
		if err := callbacks.Candidate(candidate); err != nil {
			return collection.FilesystemSummary{}, err
		}
	}
	if err := context.Cause(ctx); err != nil {
		return collection.FilesystemSummary{}, err
	}
	return f.summary.Clone(), nil
}

// newExampleFilesystemRun installs handle for m's declared filesystem interest.
// opts carries any lazy-service handles m.Plan() also declares.
func newExampleFilesystemRun(
	t *testing.T,
	m exampleModule,
	handle collection.FilesystemHandle,
	opts ...collection.RunOption,
) *collection.Run {
	t.Helper()
	handles, err := collection.WithFilesystemHandles(map[string]collection.FilesystemHandle{m.Name(): handle})
	if err != nil {
		t.Fatalf("WithFilesystemHandles(%q) error = %v", m.Name(), err)
	}
	return newExampleRun(t, m, append([]collection.RunOption{handles}, opts...)...)
}
```

Each candidate produces one record that keeps its observation (A6). The
candidate is a fixture under `exampleTempDir`, so the module's own open reads
it. Imports: `os`, `path/filepath`, `reflect`.

```go
func TestExampleStreamEmitsFilesystemCandidate(t *testing.T) {
	root := exampleTempDir(t)
	path := filepath.Join(root, "<artifact path>")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte("<artifact content>"), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
	candidate, err := collection.NewFilesystemCandidateWithMetadata(root, path, 0,
		collection.FilesystemMetadata{}, "", "", exampleModule{}.Plan().Filesystem)
	if err != nil {
		t.Fatalf("NewFilesystemCandidateWithMetadata(%q) error = %v", path, err)
	}
	m := exampleModule{}
	fake := &exampleFilesystemFake{
		candidates: []collection.FilesystemCandidate{candidate},
		summary:    collection.FilesystemSummary{Roots: []string{root}, RoutedCandidates: 1},
	}
	recs, err := exampleStreamRecords(t, m, newExampleFilesystemRun(t, m, fake))
	if err != nil {
		t.Fatalf("Stream(%s) error = %v", path, err)
	}
	if len(recs) != 2 || !exampleIsStatus(recs[1]) {
		t.Fatalf("Stream(%s) record kinds = %v, want [<record_kind> collection_status]", path, exampleKinds(recs))
	}
	exampleVerifyRecord(t, path, recs[0], path, "<source field and meaning, OUT-2>")
	observation, _ := recs[0].Data["filesystem_observation"].(map[string]any)
	wantObservation := candidate.ObservationData()
	for key, want := range wantObservation {
		if got := observation[key]; !reflect.DeepEqual(got, want) {
			t.Errorf("Stream(%s) filesystem_observation[%q] = %v, want %v", path, key, got, want)
		}
	}
	if len(observation) != len(wantObservation) {
		t.Errorf("Stream(%s) filesystem_observation has %d keys, want %d", path, len(observation), len(wantObservation))
	}
	for key, want := range map[string]any{"termination": "completed", "records_emitted": 1} {
		if got := recs[1].Data[key]; got != want {
			t.Errorf("Stream(%s) status %s = %v, want %v", path, key, got, want)
		}
	}
}
```

Also create candidates through `collection.NewFilesystemCandidateWithMetadata`
with complete and partial metadata. Assert that each candidate record keeps the
complete `ObservationData()` map, and supply candidates in more than one order.
Module tests own the safe content open, integrity checks, parsing and SHA-1 over
owned bytes; provider behavior is listed in the orchestration
[Required validation](../../../references/kangal-collection-orchestration/validation.md#required-validation)
and is not repeated in module tests.
