# Directory Enumeration Modules

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a zero-plan module that reads this source format.

Imports: `os`.

```go
func TestExampleStreamEmitsExtensionDirectories(t *testing.T) {
	dir := exampleTempDir(t)
	extDir := filepath.Join(dir, "extensions", "ext1")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", extDir, err)
	}
	manifest := filepath.Join(extDir, "manifest.json")
	err := os.WriteFile(manifest, []byte(`{"name":"ext1","version":"1.0"}`), 0o644)
	if err != nil {
		t.Fatalf("WriteFile(%q) error = %v", manifest, err)
	}
	m := exampleModule{fixtureRoot: dir}
	data, _ := exampleCollect(t, m, newExampleRun(t, m))
	if len(data) != 1 {
		t.Fatalf("Stream(%s) data records = %d, want 1", dir, len(data))
	}
	exampleVerifyRecord(t, dir, data[0], manifest, "<source field and meaning, OUT-2>")
}
```
