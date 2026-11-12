# FIELD Stand-in Test

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a module that decodes plist or SQLite values (it calls
`walkExampleValues`).

Test the FIELD stand-in rule on a nested blob
and an out-of-range nested date; the golden values are computed outside the
module. A stream case asserts the record carries `values` as
`<container>_values`. Imports: `reflect`, `time`.

```go
func TestExampleWalkValuesReplacesUnencodableLeaves(t *testing.T) {
	decoded := map[string]any{"items": []any{map[string]any{
		"blob":      []byte{0x00, 0xff, 0x10},
		"last/Used": time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), // year past 9999
	}}}
	values := map[string]any{}
	root, _ := walkExampleValues(decoded, "", values).(map[string]any)
	items, _ := root["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("walkExampleValues(nested blob and date) items = %v, want 1 item", root["items"])
	}
	item, _ := items[0].(map[string]any)
	wantItem := map[string]any{"blob": "AP8Q", "last/Used": "10000-01-01T00:00:00Z"}
	for key, want := range wantItem {
		if got := item[key]; got != want {
			t.Errorf("walkExampleValues(nested blob and date) items[0][%q] = %v, want %v", key, got, want)
		}
	}
	wantValues := map[string]any{ // keys are RFC 6901 pointers: "/" escapes to "~1"
		"/items/0/blob": map[string]any{
			"value_type": "bytes", "sha1": "a14c2fba17201c1ead45b6c4af4409fbfc16ba8a", "original_length": 3,
		},
		"/items/0/last~1Used": map[string]any{"value_type": "date", "error": "out of range"},
	}
	for pointer, want := range wantValues {
		if got := values[pointer]; !reflect.DeepEqual(got, want) {
			t.Errorf("walkExampleValues(nested blob and date) values[%q] = %v, want %v", pointer, got, want)
		}
	}
	if len(item) != len(wantItem) || len(values) != len(wantValues) {
		t.Errorf("walkExampleValues(nested blob and date) items[0], values = %d, %d keys, want %d, %d",
			len(item), len(values), len(wantItem), len(wantValues))
	}
}
```
