# JSON/Config Files

Template for [`kangal-implement-module`](../SKILL.md) step 9.
Load it only for a module that reads this source format.

Acquire the bytes with
[ACQ-2](../../../references/kangal-module-conventions.md#acq-2-reading-user-writable-paths),
then decode per [ACQ-4](../../../references/kangal-module-conventions.md#acq-4-plist-and-json).
Uses `bytes`, `encoding/json` and `io`.

```go
// decodeExampleJSON decodes one JSON value of any type (ACQ-4).
func decodeExampleJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	var trailing any
	err := dec.Decode(&trailing)
	switch {
	case errors.Is(err, io.EOF):
		return value, nil
	case err == nil:
		return nil, errors.New("decode JSON: artifact contains more than one JSON value")
	default:
		return nil, fmt.Errorf("decode JSON: parse trailing data: %w", err)
	}
}
```

Never convert `json.Number` to `float64`; `9007199254740993` must round-trip.
