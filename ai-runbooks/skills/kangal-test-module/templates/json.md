# JSON/Config Modules

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a zero-plan module that reads this source format.

Write fixtures as raw text, not `json.Marshal` output, so the fixture shares no
code with the parser (D1); no `encoding/json` import is needed. Include a key
the parser does not know: it must still be emitted (forensic completeness).
Imports: `os`.

```go
func TestExampleStreamKeepsUnknownConfigKeys(t *testing.T) {
	dir := exampleTempDir(t)
	path := filepath.Join(dir, "<config>.json")
	raw := `{"name":"test-package","version":"1.0.0","unexpected_key":"kept"}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
	m := exampleModule{fixtureRoot: dir}
	data, _ := exampleCollect(t, m, newExampleRun(t, m))
	if len(data) != 1 {
		t.Fatalf("Stream(%s) data records = %d, want 1", raw, len(data))
	}
	exampleVerifyRecord(t, raw, data[0], path, "<source field and meaning, OUT-2>")
	config, _ := data[0].Data["<container>"].(map[string]any)
	if got := config["unexpected_key"]; got != "kept" {
		t.Errorf("Stream(%s) <container>[unexpected_key] = %v, want kept", raw, got)
	}
}
```
