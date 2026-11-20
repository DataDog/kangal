// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func visible(s string) string { return ansiPattern.ReplaceAllString(s, "") }

func plainTerminal(width, height int) Terminal {
	return Terminal{Width: width, Height: height, NoColor: true}
}

func newTestDisplay(t *testing.T, term Terminal, verbose bool) (*Display, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	d := New(&out, term, Header{Version: "abc123", Host: "host1", CollectionID: "run-1", Modules: "3 (test)", Output: "x.tar"},
		[]string{"filesystem"}, []string{"cron_jobs", "launch_items", "tcc_sudo"}, verbose)
	clock := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return clock }
	d.start = clock
	return d, &out
}

func TestHalfBlockLogoSize(t *testing.T) {
	for _, trueColor := range []bool{true, false} {
		lines, err := halfBlockLogo(trueColor)
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) != logoRows {
			t.Fatalf("trueColor=%v: %d lines, want %d", trueColor, len(lines), logoRows)
		}
		for i, line := range lines {
			if n := utf8.RuneCountInString(visible(line)); n != logoCols {
				t.Errorf("trueColor=%v line %d: %d cells, want %d", trueColor, i, n, logoCols)
			}
		}
		again, _ := halfBlockLogo(trueColor)
		if strings.Join(again, "\n") != strings.Join(lines, "\n") {
			t.Error("halfBlockLogo is not deterministic")
		}
	}
}

func TestKittyLogoEncodesThePNGInChunks(t *testing.T) {
	seq := kittyLogo()
	if !strings.HasPrefix(seq, "\x1b_Ga=T,f=100,c=24,r=12,C=1,q=2,m=1;") {
		t.Fatalf("kitty logo starts with %q", seq[:40])
	}
	chunks := regexp.MustCompile(`\x1b_G(?:[^;]*);([A-Za-z0-9+/=]*)\x1b\\`).FindAllStringSubmatch(seq, -1)
	var data strings.Builder
	for _, c := range chunks {
		data.WriteString(c[1])
	}
	decoded, err := base64.StdEncoding.DecodeString(data.String())
	if err != nil || !bytes.Equal(decoded, logoPNG) {
		t.Fatalf("decoded kitty payload does not equal the embedded PNG (err %v)", err)
	}
	if !strings.HasSuffix(seq, "\x1b\\") || !strings.Contains(chunks[len(chunks)-1][0], "m=0") {
		t.Error("the last kitty chunk does not end the image (m=0)")
	}
}

func TestITerm2LogoHasTheImageSize(t *testing.T) {
	seq := iterm2Logo()
	if !strings.HasPrefix(seq, "\x1b]1337;File=inline=1;width=24;height=12;preserveAspectRatio=1;") || !strings.HasSuffix(seq, "\a") {
		t.Fatalf("iterm2 logo framing = %q…", seq[:60])
	}
}

func TestFrameShowsRowsAndBar(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), false)
	d.SourceStarted("filesystem", func() int64 { return 41230 })
	d.ModuleStarted("cron_jobs")
	d.RecordWritten("cron_jobs")
	d.ModuleDone("cron_jobs")
	d.ModulePartial("launch_items")
	d.ModuleFailed("tcc_sudo")
	d.ModuleDone("tcc_sudo") // a failed module stays failed

	frame := visible(strings.Join(d.frameLines(), "\n"))
	for _, want := range []string{
		"◐ filesystem walk  41,230 entries",
		"✓ cron_jobs",
		"! launch_items",
		"partial",
		"✗ tcc_sudo",
		"failed",
		"3/3  100%  00:00  1 records",
	} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame has no %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "\x1b") {
		t.Error("NO_COLOR frame has escape sequences")
	}
}

// A list taller than the terminal keeps the rows that need attention and
// counts the others, so the frame still fits.
func TestFrameCollapsesWhenTooTall(t *testing.T) {
	var out bytes.Buffer
	modules := make([]string, 40)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	d := New(&out, plainTerminal(80, 12), Header{}, nil, modules, false)
	d.ModuleDone(modules[0])
	d.ModuleStarted(modules[1])
	d.ModuleFailed(modules[2])
	lines := d.frameLines()
	if len(lines) > 12-1 {
		t.Fatalf("frame has %d lines for a 12-line terminal", len(lines))
	}
	frame := visible(strings.Join(lines, "\n"))
	for _, want := range []string{modules[1], modules[2], "✓ 1 done", "○ 37 pending"} {
		if !strings.Contains(frame, want) {
			t.Errorf("collapsed frame has no %q:\n%s", want, frame)
		}
	}
}

func TestVerboseWindowKeepsLastLines(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), true)
	for i := range 9 {
		_, _ = d.Write([]byte("DBG line " + string(rune('0'+i)) + "\n"))
	}
	_, _ = d.Write([]byte("DBG partial line without newline"))
	frame := visible(strings.Join(d.frameLines(), "\n"))
	if strings.Contains(frame, "DBG line 2") || !strings.Contains(frame, "DBG line 3") || !strings.Contains(frame, "DBG line 8") {
		t.Errorf("window does not hold the last %d lines:\n%s", logLines, frame)
	}
	if strings.Contains(frame, "without newline") {
		t.Error("window shows a line before its newline")
	}
}

func TestFitCutsToTerminalWidth(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 20, Height: 10}, false)
	line := d.fit(d.paint(red, strings.Repeat("x", 50)))
	if n := utf8.RuneCountInString(visible(line)); n != 19 {
		t.Errorf("fit kept %d visible runes, want 19", n)
	}
	if !strings.HasSuffix(line, reset) {
		t.Error("a cut coloured line does not end with a reset")
	}
}

func TestFinishWritesFullListAndSummaryOnce(t *testing.T) {
	d, out := newTestDisplay(t, plainTerminal(100, 40), false)
	d.Start()
	d.ModuleDone("cron_jobs")
	d.ModulePartial("launch_items")
	d.ModuleFailed("tcc_sudo")
	d.Finish(Summary{Results: []string{"output: x.tar"}, DebugLog: "collection_meta/kangal-debug.json.gz in the .tar"})
	d.Finish(Summary{Results: []string{"second"}})

	text := visible(out.String())
	for _, want := range []string{
		"Kangal abc123", "host       host1", "collection run-1",
		"✓ 1 done   ! 1 partial   ✗ 1 failed",
		"launch_items: partial (see its collection_status record)",
		"tcc_sudo: failed (see the final manifest)",
		"output: x.tar",
		"debug log: collection_meta/kangal-debug.json.gz in the .tar",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output has no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "second") {
		t.Error("a second Finish wrote output")
	}
	// The cursor stays visible, so an interrupted run leaves it usable.
	if strings.Contains(out.String(), "\x1b[?25l") {
		t.Error("the display hides the cursor")
	}
}

func TestImageFromEnv(t *testing.T) {
	tests := []struct {
		env  map[string]string
		want ImageProtocol
	}{
		{env: map[string]string{"TERM_PROGRAM": "ghostty"}, want: ImageKitty},
		{env: map[string]string{"TERM": "xterm-kitty"}, want: ImageKitty},
		{env: map[string]string{"TERM": "xterm-ghostty"}, want: ImageKitty},
		{env: map[string]string{"TERM_PROGRAM": "WezTerm"}, want: ImageKitty},
		{env: map[string]string{"TERM_PROGRAM": "iTerm.app"}, want: ImageITerm2},
		{env: map[string]string{"LC_TERMINAL": "iTerm2"}, want: ImageITerm2},
		{env: map[string]string{"TERM_PROGRAM": "Apple_Terminal"}, want: ImageNone},
		{env: map[string]string{}, want: ImageNone},
	}
	for _, test := range tests {
		got := imageFromEnv(func(k string) string { return test.env[k] })
		if got != test.want {
			t.Errorf("imageFromEnv(%v) = %v, want %v", test.env, got, test.want)
		}
	}
}

func TestFormatCountAndElapsed(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 54310: "54,310", 1234567: "1,234,567"} {
		if got := formatCount(n); got != want {
			t.Errorf("formatCount(%d) = %q, want %q", n, got, want)
		}
	}
	if got := formatElapsed(134 * time.Second); got != "02:14" {
		t.Errorf("formatElapsed = %q", got)
	}
	if got := formatElapsed(3723 * time.Second); got != "1:02:03" {
		t.Errorf("formatElapsed = %q", got)
	}
}

// blockingWriter accepts writes until block is closed, then blocks every
// write until release is closed, as a terminal that stops reading does.
type blockingWriter struct {
	mu      sync.Mutex
	blocked bool
	hit     chan struct{} // closed when the first write blocks
	release chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	blocked := w.blocked
	w.mu.Unlock()
	if blocked {
		w.once.Do(func() { close(w.hit) })
		<-w.release
	}
	return len(p), nil
}

// A terminal that stops reading must not stop the collection: the record
// path and the observer calls must not wait for the terminal.
func TestBlockedTerminalDoesNotBlockRecords(t *testing.T) {
	w := &blockingWriter{hit: make(chan struct{}), release: make(chan struct{})}
	d := New(w, plainTerminal(80, 24), Header{}, nil, []string{"m"}, false)
	d.Start()
	w.mu.Lock()
	w.blocked = true
	w.mu.Unlock()
	select {
	case <-w.hit: // the redraw loop is now blocked in a write
	case <-time.After(5 * time.Second):
		t.Fatal("the redraw loop did not write")
	}
	done := make(chan struct{})
	go func() {
		d.RecordWritten("m")
		d.ModuleDone("m")
		_, _ = d.Write([]byte("DBG line\n"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RecordWritten waited for the blocked terminal")
	}
	close(w.release)
	d.Finish(Summary{})
}

// Every frame, with and without -v, fits the terminal height with the cursor
// line, or the redraw cannot move back to its start.
func TestFrameFitsTerminalHeight(t *testing.T) {
	modules := make([]string, 30)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i))
	}
	for _, verbose := range []bool{false, true} {
		for _, height := range []int{4, 6, 8, 12, 16, 24, 60} {
			d := New(&bytes.Buffer{}, plainTerminal(80, height), Header{}, []string{"filesystem"}, modules, verbose)
			for i, m := range modules {
				switch i % 3 {
				case 0:
					d.ModuleStarted(m)
				case 1:
					d.ModuleFailed(m)
				}
			}
			if got := len(d.frameLines()); got > height-1 {
				t.Errorf("verbose=%v height=%d: frame has %d lines", verbose, height, got)
			}
		}
	}
}

// A wide character takes two cells, so fit keeps the line on one row.
func TestFitCountsWideCharacters(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 20, Height: 10, NoColor: true}, false)
	cells := 0
	for _, r := range d.fit(strings.Repeat("漢", 30)) {
		cells += cellWidth(r)
	}
	if cells > 19 {
		t.Errorf("fit kept %d cells, want at most 19", cells)
	}
}

// Summary lines keep their full text: they can hold a path and a SHA-1.
func TestSummaryLinesAreNotCut(t *testing.T) {
	d, out := newTestDisplay(t, plainTerminal(40, 24), false)
	d.Start()
	long := "upload not verified; local file kept: /a/very/long/path/to/the/output.tar (sha1 " + strings.Repeat("a", 40) + ")"
	d.Finish(Summary{Results: []string{long}})
	if !strings.Contains(out.String(), long) {
		t.Errorf("the summary cut the result line:\n%s", out.String())
	}
}

func TestSummaryCountsModulesThatDidNotFinish(t *testing.T) {
	d, out := newTestDisplay(t, plainTerminal(100, 24), false)
	d.Start()
	d.ModuleStarted("cron_jobs")
	d.Finish(Summary{})
	if !strings.Contains(visible(out.String()), "3 not finished") {
		t.Errorf("summary has no not-finished count:\n%s", visible(out.String()))
	}
}

// Log text cannot move the cursor or change the terminal.
func TestLogLinesDropControlCharacters(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), true)
	_, _ = d.Write([]byte("DBG a\tb\rc\x1b]0;title\x07d\x1b[31me\n"))
	if got := d.log[len(d.log)-1]; got != "DBG a bc]0;titlede" {
		t.Errorf("log line = %q", got)
	}
}
