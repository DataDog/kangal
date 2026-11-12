# Plist Modules

Template for [`kangal-test-module`](../SKILL.md) "Test Patterns by Data Source".
Load it only for a zero-plan module that reads this source format.

Generate the `bplist00` sample in `testdata/` from a synthetic XML plist you
write, and commit both:
`/usr/bin/plutil -convert binary1 -o testdata/<artifact>.bplist testdata/<artifact>.xml`.
Never commit real host data, and never write the sample with
`howett.net/plist`, the decoder under test (pitfalls D1, D2). Copy it into `exampleTempDir`, because
the checkout path can have a symlinked ancestor (ACQ-2). Imports: `os`.

```go
func TestExampleStreamDecodesBinaryPlist(t *testing.T) {
	sample := filepath.Join("testdata", "<artifact>.bplist")
	raw, err := os.ReadFile(sample)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", sample, err)
	}
	dir := exampleTempDir(t)
	path := filepath.Join(dir, "<artifact>.plist")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
	m := exampleModule{fixtureRoot: dir}
	data, _ := exampleCollect(t, m, newExampleRun(t, m))
	if len(data) != 1 {
		t.Fatalf("Stream(%s) data records = %d, want 1", sample, len(data))
	}
	exampleVerifyRecord(t, sample, data[0], path, "<source field and meaning, OUT-2>")
	plist, _ := data[0].Data["<container>"].(map[string]any) // source keys under one Kangal-named key (FIELD)
	if got, want := plist["<key>"], any("<value in the sample>"); got != want {
		t.Errorf("Stream(%s) <container>[%q] = %v, want %v", sample, "<key>", got, want)
	}
}
```
