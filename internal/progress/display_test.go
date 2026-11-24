// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
)

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func visible(s string) string { return ansiPattern.ReplaceAllString(s, "") }

func plainTerminal(width, height int) Terminal {
	return Terminal{Width: width, Height: height, WidthKnown: true, NoColor: true}
}

func newTestDisplay(t *testing.T, term Terminal, verbose bool) (*Display, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	d := New(&out, term, Header{Version: "abc123", Host: "host1", CollectionID: "run-1", Group: "test", Output: "x.tar"},
		[]string{"filesystem"}, []string{"cron_jobs", "launch_items", "tcc_grants"}, verbose)
	clock := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return clock }
	d.start = clock
	return d, &out
}

func TestKittyLogoEncodesThePNGInChunks(t *testing.T) {
	seq := kittyLogo(0)
	if !strings.HasPrefix(seq, "\x1b_Ga=T,f=100,r=7,C=1,q=2,m=1;") {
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
	seq := iterm2Logo(logoCols(0))
	if !strings.HasPrefix(seq, "\x1b]1337;File=inline=1;width=12;height=7;preserveAspectRatio=1;") || !strings.HasSuffix(seq, "\a") {
		t.Fatalf("iterm2 logo framing = %q…", seq[:60])
	}
}

func TestFrameShowsRowsAndBar(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), false)
	d.SourceStarted("filesystem", func() int64 { return 41230 })
	d.ModuleStarted("cron_jobs")
	d.RecordWritten("cron_jobs")
	d.ModuleDone("cron_jobs")
	d.ModulePartial("launch_items", nil)
	d.ModuleDone("launch_items") // partial shows when the module is done
	d.ModuleFailed("tcc_grants")
	d.ModuleDone("tcc_grants") // a failed module stays failed

	frame := visible(strings.Join(d.frameLines(), "\n"))
	for _, want := range []string{
		"41,230 entries",
		"◐ filesystem walk",
		"✓ cron_jobs",
		"! launch_items",
		"partial",
		"✗ tcc_grants",
		"failed",
		"test  3/3  100%  00:00  1 records",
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
	d, _ := newTestDisplay(t, Terminal{Width: 20, Height: 10, WidthKnown: true}, false)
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
	d.ModulePartial("launch_items", nil)
	d.ModuleDone("launch_items")
	d.ModuleFailed("tcc_grants")
	d.Finish(Summary{Results: []string{"uploaded: x.tar (sha1 abc, verified; local file deleted)"}})
	d.Finish(Summary{Results: []string{"second"}})

	text := visible(out.String())
	for _, want := range []string{
		"Kangal abc123", "macOS Forensics", "host       host1", "collection run-1",
		"✓ 1 done   ! 1 partial   ✗ 1 failed",
		"launch_items: partial (see its collection_status record)",
		"tcc_grants: failed (see the final manifest)",
		"uploaded: x.tar (sha1 abc, verified; local file deleted)",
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

func TestImageFromAnswer(t *testing.T) {
	const da1 = "\x1b[?62;4c"
	tests := []struct {
		name, answer string
		want         ImageProtocol
	}{
		{"kitty", "\x1bP>|kitty(0.39.1)\x1b\\" + da1, ImageKitty},
		{"ghostty", "\x1bP>|ghostty 1.2.0\x1b\\" + da1, ImageKitty},
		{"Ghostty in capitals", "\x1bP>|Ghostty 1.2.0\x1b\\" + da1, ImageKitty},
		{"WezTerm", "\x1bP>|WezTerm 20240203-110809-5046fc22\x1b\\" + da1, ImageKitty},
		{"iTerm2", "\x1bP>|iTerm2 3.5.14\x1b\\" + da1, ImageITerm2},
		{"unknown name", "\x1bP>|XTerm(390)\x1b\\" + da1, ImageNone},
		{"Terminal.app: DA1 only", da1, ImageNone},
		// Kangal sends no Kitty graphics query, so a Kitty answer alone
		// does not decide.
		{"Kitty answer only", "\x1b_Gi=31;OK\x1b\\" + da1, ImageNone},
		{"no answer", "", ImageNone},
	}
	for _, test := range tests {
		if got := imageFromAnswer([]byte(test.answer)); got != test.want {
			t.Errorf("%s: imageFromAnswer() = %v, want %v", test.name, got, test.want)
		}
	}
}

// Terminal.app does not know APC sequences and prints their payload. Thus
// the query must not contain a Kitty graphics query.
func TestImageQueryHasNoAPC(t *testing.T) {
	if strings.Contains(imageQuery, "\x1b_") {
		t.Errorf("imageQuery %q contains an APC sequence", imageQuery)
	}
	if imageQuery != "\x1b[>q\x1b[c" {
		t.Errorf("imageQuery = %q, want XTVERSION and DA1 only", imageQuery)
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

// blockingWriter accepts writes until blocked is set, then blocks every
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
	d := New(w, plainTerminal(80, 24), Header{}, []string{"filesystem"}, []string{"m"}, false)
	d.Start()
	var releaseOnce sync.Once
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(w.release) })
		d.Finish(Summary{})
	})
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
		d.SourceStarted("filesystem", nil)
		d.ModuleStarted("m")
		d.RecordWritten("m")
		d.ModuleFailed("m")
		_, _ = d.Write([]byte("DBG line\n"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the record path waited for the blocked terminal")
	}
}

// Every frame, with and without -v, fits the terminal height with the cursor
// line, or the redraw cannot move back to its start.
func TestFrameFitsTerminalHeight(t *testing.T) {
	modules := make([]string, 30)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i))
	}
	for _, verbose := range []bool{false, true} {
		for _, height := range []int{1, 4, 5, 6, 8, 11, 12, 13, 16, 24, 60} {
			d := New(&bytes.Buffer{}, plainTerminal(80, height), Header{}, []string{"filesystem"}, modules, verbose)
			for i, m := range modules {
				switch i % 3 {
				case 0:
					d.ModuleStarted(m)
				case 1:
					d.ModuleFailed(m)
				}
			}
			if got, want := len(d.frameLines()), max(height-1, 1); got > want {
				t.Errorf("verbose=%v height=%d: frame has %d lines, want at most %d", verbose, height, got, want)
			}
		}
	}
}

// A wide character takes two cells, so fit keeps the line on one row.
func TestFitCountsWideCharacters(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 20, Height: 10, WidthKnown: true, NoColor: true}, false)
	if got, want := d.fit(strings.Repeat("漢", 30)), strings.Repeat("漢", 9); got != want {
		t.Errorf("fit = %q, want %q (9 wide runes fill 18 of 19 cells)", got, want)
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
	d.ModuleDone("launch_items")
	d.Finish(Summary{})
	if !strings.Contains(visible(out.String()), "2 not finished") {
		t.Errorf("summary has no not-finished count of 2:\n%s", visible(out.String()))
	}

	all, allOut := newTestDisplay(t, plainTerminal(100, 24), false)
	all.Start()
	for _, m := range []string{"cron_jobs", "launch_items", "tcc_grants"} {
		all.ModuleDone(m)
	}
	all.Finish(Summary{})
	if strings.Contains(visible(allOut.String()), "not finished") {
		t.Error("summary has a not-finished count when every module finished")
	}
}

// At 5 rows the list has room for only two lines; they still count the
// running, partial and failed modules.
func TestShortFrameCountsEveryState(t *testing.T) {
	d := New(&bytes.Buffer{}, plainTerminal(80, 5), Header{}, nil, []string{"a", "b", "c"}, false)
	d.ModuleStarted("a")
	d.ModuleFailed("b")
	frame := visible(strings.Join(d.frameLines(), "\n"))
	if !strings.Contains(frame, "+ 2 running, partial or failed") || !strings.Contains(frame, "○ 1 pending") {
		t.Errorf("short frame = %q", frame)
	}
}

// After a resize, the next frame fits the new height and clears the lines of
// the last frame.
func TestFrameFollowsResize(t *testing.T) {
	modules := make([]string, 30)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i))
	}
	d := New(&bytes.Buffer{}, plainTerminal(80, 40), Header{}, nil, modules, false)
	height := 40
	d.WatchSize(func() (int, int) { return 80, height })
	first := d.renderFrameLocked()
	firstLines := d.drawn
	height = 8
	second := d.renderFrameLocked()
	if !strings.HasPrefix(second, fmt.Sprintf("\x1b[%dA", firstLines)) {
		t.Errorf("second frame does not move up %d lines: %q", firstLines, second[:12])
	}
	if d.drawn > 8-1 {
		t.Errorf("frame after resize has %d lines for 8 rows", d.drawn)
	}
	_ = first
}

// Log text cannot move the cursor or change the terminal.
func TestLogLinesDropControlCharacters(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), true)
	_, _ = d.Write([]byte("DBG a\tb\rc\x1b]0;title\x07d\x1b[31me\n"))
	if len(d.log) != 1 {
		t.Fatalf("log has %d lines, want 1", len(d.log))
	}
	if got, want := d.log[0], "DBG a bc]0;titlede"; got != want {
		t.Errorf("log line = %q, want %q", got, want)
	}
}

// The logo width keeps the shape of the PNG for the cell shape that the
// terminal reports, so the image is not squeezed or stretched.
func TestLogoColsKeepThePNGShape(t *testing.T) {
	for _, aspect := range []float64{0, 2, 2.2, 2.5} {
		cols := logoCols(aspect)
		cellAspect := aspect
		if cellAspect == 0 {
			cellAspect = 2
		}
		// Width over height of the logo box, in pixels of one cell width.
		got := float64(cols) / (logoRows * cellAspect)
		want := float64(logoPixelsW) / logoPixelsH
		if diff := got/want - 1; diff > 0.07 || diff < -0.07 {
			t.Errorf("aspect %v: %d cols give a shape off by %.0f%%", aspect, cols, diff*100)
		}
	}
}

// The five header lines sit in the middle of the taller logo, and the
// header has no modules line: the bar and the list give the modules.
func TestHeaderCentresTextNextToLogo(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 100, Height: 40, WidthKnown: true, TrueColor: true, Image: ImageKitty}, false)
	header := d.renderHeader()
	header = header[strings.LastIndex(header, "\x1b\\")+2:] // drop the image
	lines := strings.Split(visible(header), "\n")
	if !strings.Contains(lines[1], "Kangal abc123") || !strings.Contains(lines[2], "macOS Forensics") || !strings.Contains(lines[5], "output") {
		t.Errorf("header lines = %q", lines[:logoRows])
	}
	if strings.Contains(lines[0], "Kangal") || strings.Contains(lines[6], "output") || strings.Contains(strings.Join(lines, "\n"), "modules") {
		t.Errorf("text is not centred: %q", lines[:logoRows])
	}
}

// Each shared source lists the modules that read it as a tree; the other
// modules follow.
func TestListShowsSourceConsumersAsTree(t *testing.T) {
	d := New(&bytes.Buffer{}, plainTerminal(100, 40), Header{}, []string{"filesystem"}, []string{"git_hooks", "at_jobs", "npm_packages"}, false)
	d.SetConsumers([]string{"filesystem"}, map[string][]string{"filesystem": {"git_hooks", "npm_packages"}})
	lines := d.fullListLines()
	got := visible(strings.Join(lines, "\n"))
	for _, want := range []string{"○ filesystem walk", "    ├ ○ git_hooks", "    └ ○ npm_packages", "  ○ at_jobs"} {
		if !strings.Contains(got, want) {
			t.Errorf("list has no %q:\n%s", want, got)
		}
	}
	if strings.Index(got, "npm_packages") > strings.Index(got, "at_jobs") {
		t.Errorf("standalone module before a tree child:\n%s", got)
	}
}

// A long list of standalone modules uses two columns in a wide terminal,
// and one column in a narrow one.
func TestStandaloneModulesUseTwoColumns(t *testing.T) {
	modules := make([]string, 12)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i))
	}
	wide := New(&bytes.Buffer{}, plainTerminal(100, 40), Header{}, nil, modules, false)
	if got := len(wide.fullListLines()); got != 6 {
		t.Errorf("wide terminal: %d lines for 12 modules, want 6", got)
	}
	first := visible(wide.fullListLines()[0])
	if !strings.Contains(first, "module_a") || !strings.Contains(first, "module_g") {
		t.Errorf("first line = %q, want module_a and module_g (filled top to bottom)", first)
	}
	narrow := New(&bytes.Buffer{}, plainTerminal(30, 40), Header{}, nil, modules, false)
	if got := len(narrow.fullListLines()); got != 12 {
		t.Errorf("narrow terminal: %d lines for 12 modules, want 12", got)
	}
}

func TestTwoColumnsKeepATreeTogether(t *testing.T) {
	modules := []string{"git_hooks", "ide_automation"}
	for i := 0; i < 12; i++ {
		modules = append(modules, "module_"+string(rune('a'+i)))
	}
	d := New(&bytes.Buffer{}, plainTerminal(100, 40), Header{}, []string{"filesystem"}, modules, false)
	d.SetConsumers([]string{"filesystem"}, map[string][]string{"filesystem": {"git_hooks", "ide_automation"}})
	d.ModuleStarted("git_hooks")
	d.ModulePartial("git_hooks", nil)
	d.ModuleDone("git_hooks")
	lines := d.fullListLines()
	if len(lines) != 8 {
		t.Fatalf("%d lines for 15 list lines, want 8:\n%s", len(lines), visible(strings.Join(lines, "\n")))
	}
	for i, want := range []string{"  ○ filesystem walk", "    ├ ! git_hooks", "    └ ○ ide_automation"} {
		if got := visible(lines[i]); !strings.HasPrefix(got, want) {
			t.Errorf("line %d = %q, want the prefix %q", i, got, want)
		}
	}
	if got := visible(lines[0]); !strings.Contains(got, "module_f") {
		t.Errorf("line 0 = %q, want module_f in the right column", got)
	}
	if got := visible(strings.Join(lines, "\n")); strings.Contains(got, "partial") {
		t.Errorf("two-column list has a state label, want the symbol only:\n%s", got)
	}
}

func TestFrameHasLegend(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), false)
	got := visible(strings.Join(d.frameLines(), "\n"))
	if !strings.Contains(got, "○ pending  ◐ running  ✓ done  ! partial  ✗ failed") {
		t.Errorf("frame has no legend:\n%s", got)
	}
}

func TestFormatShort(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 9_999: "9,999", 41_230: "41.2k", 12_867_968: "12.9M", 2_500_000_000: "2.5G"} {
		if got := formatShort(n); got != want {
			t.Errorf("formatShort(%d) = %q, want %q", n, got, want)
		}
	}
}

// A terminal narrower than the text logo gets the details only.
func TestHeaderWithoutImageIsTextOnlyWhenNarrow(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 50, Height: 40, WidthKnown: true, TrueColor: true}, false)
	header := d.renderHeader()
	if strings.ContainsAny(header, "█╗╚") {
		t.Errorf("header has the text logo, want text only:\n%s", header)
	}
	got := visible(header)
	for _, want := range []string{"  Kangal abc123\n", "  macOS Forensics\n", "  host       host1\n", "  collection run-1\n", "  output     x.tar\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("header has no %q:\n%s", want, got)
		}
	}
}

func textLogoRows() []string { return strings.Split(textLogo, "\n") }

func TestTextLogoRowsHaveTheSameWidth(t *testing.T) {
	rows := textLogoRows()
	if len(rows) != textLogoHeight {
		t.Fatalf("text logo has %d rows, want %d", len(rows), textLogoHeight)
	}
	for i, row := range rows {
		if w := lineWidth(row); w != textLogoWidth {
			t.Errorf("row %d is %d cells wide, want %d: %q", i, w, textLogoWidth, row)
		}
	}
	if !strings.HasPrefix(rows[0], "██╗  ██╗ █████╗") || !strings.HasPrefix(rows[5], "╚═╝  ╚═╝╚═╝  ╚═╝") {
		t.Errorf("text logo = %q", rows)
	}
}

// In a wide terminal without images, the text logo is on the left and the
// details are on the right, in the tan title colour.
func TestHeaderTextLogoBesideDetailsWhenWide(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 120, Height: 40, WidthKnown: true, TrueColor: true}, false)
	header := d.renderHeader()
	if !strings.Contains(header, d.tan()+textLogoRows()[0]+reset) {
		t.Errorf("text logo is not in the tan colour:\n%q", header)
	}
	lines := strings.Split(visible(header), "\n")
	art := textLogoRows()
	want := []string{"Kangal abc123", "macOS Forensics", "host       host1", "collection run-1", "output     x.tar"}
	for i, row := range art {
		if !strings.HasPrefix(lines[i], "  "+row) {
			t.Errorf("line %d = %q, want the text logo row %q first", i, lines[i], row)
		}
	}
	top := (textLogoHeight - len(want)) / 2
	for i, text := range want {
		if got := lines[top+i]; got != "  "+art[top+i]+"  "+text {
			t.Errorf("line %d = %q, want the logo row and %q", top+i, got, text)
		}
	}
	if lines[textLogoHeight] != "" {
		t.Errorf("line after the logo = %q, want a blank line", lines[textLogoHeight])
	}
}

// In a medium terminal, the text logo is above the details.
func TestHeaderTextLogoAboveDetailsWhenMedium(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 70, Height: 40, WidthKnown: true, TrueColor: true}, false)
	lines := strings.Split(visible(d.renderHeader()), "\n")
	for i, row := range textLogoRows() {
		if lines[i] != "  "+row {
			t.Errorf("line %d = %q, want only the text logo row %q", i, lines[i], row)
		}
	}
	want := []string{"  Kangal abc123", "  macOS Forensics", "  host       host1", "  collection run-1", "  output     x.tar", ""}
	if got := lines[textLogoHeight : textLogoHeight+len(want)]; !slices.Equal(got, want) {
		t.Errorf("details = %q, want %q", got, want)
	}
}

// With NO_COLOR, the text logo shows without escape sequences.
func TestHeaderTextLogoWithoutColor(t *testing.T) {
	for _, width := range []int{120, 70, 50} {
		d, _ := newTestDisplay(t, Terminal{Width: width, Height: 40, WidthKnown: true, NoColor: true}, false)
		header := d.renderHeader()
		if strings.Contains(header, "\x1b") {
			t.Errorf("width %d: header has an escape sequence:\n%q", width, header)
		}
		if width >= 70 && !strings.Contains(header, textLogoRows()[0]) {
			t.Errorf("width %d: header has no text logo:\n%s", width, header)
		}
	}
}

// No header line without an image is wider than the terminal, with a short
// or a long output path, and the header holds the whole path. Below 30
// columns, wrapDetail gives a long path as one line that the terminal wraps.
func TestHeaderTextLogoFitsTheWidth(t *testing.T) {
	long := "/Users/analyst/cases/2026/incident-0042/" + strings.Repeat("x", 60) + "/20261120-120626-host-kangal.tar"
	for width := 30; width <= 160; width++ {
		for _, output := range []string{"x.tar", long} {
			for _, noColor := range []bool{false, true} {
				d := New(&bytes.Buffer{}, Terminal{Width: width, Height: 40, WidthKnown: true, NoColor: noColor}, Header{Version: "abc123", Host: "host1", CollectionID: "run-1", Output: output}, nil, nil, false)
				header := d.renderHeader()
				var joined strings.Builder
				for _, line := range strings.Split(header, "\n") {
					if w := lineWidth(line); w > width-1 {
						t.Errorf("width %d output=%q noColor=%v: line is %d cells wide: %q", width, output, noColor, w, visible(line))
					}
					joined.WriteString(strings.ReplaceAll(visible(line), "output", ""))
				}
				text := strings.Map(func(r rune) rune {
					if strings.ContainsRune("█╗╔╝╚═║ ", r) {
						return -1
					}
					return r
				}, joined.String())
				if !strings.Contains(text, output) {
					t.Errorf("width %d output=%q noColor=%v: header does not hold the whole path:\n%s", width, output, noColor, visible(header))
				}
			}
		}
	}
}

// The image header has no text logo.
func TestImageHeaderHasNoTextLogo(t *testing.T) {
	for _, image := range []ImageProtocol{ImageKitty, ImageITerm2} {
		d, _ := newTestDisplay(t, Terminal{Width: 120, Height: 40, WidthKnown: true, TrueColor: true, Image: image}, false)
		if header := d.renderHeader(); strings.ContainsAny(header, "█╗╚") {
			t.Errorf("image %v: header has the text logo", image)
		}
	}
}

// When the terminal narrows, it wraps the lines of the last frame into more
// rows. The next frame moves up over all of them.
func TestClearCountsWrappedRowsAfterNarrowing(t *testing.T) {
	modules := []string{"a_module_with_a_long_name_number_one", "a_module_with_a_long_name_number_two"}
	d := New(&bytes.Buffer{}, plainTerminal(80, 40), Header{}, nil, modules, false)
	clock := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return clock }
	d.start = clock
	width := 80
	d.WatchSize(func() (int, int) { return width, 40 })
	d.renderFrameLocked()
	// At 80 columns the frame has 5 lines of 40, 40, 0, 53 and 51 cells. At
	// 20 columns they take 2 + 2 + 1 + 3 + 3 rows.
	const want = 11
	width = 20
	second := d.renderFrameLocked()
	if !strings.HasPrefix(second, fmt.Sprintf("\x1b[%dA", want)) {
		t.Errorf("frame after narrowing starts %q, want a move up of %d rows", second[:8], want)
	}
}

// Without the cell size, the Kitty image gets the width that the header
// reserves, so the text cannot overlap it.
func TestKittyLogoWidthWhenCellSizeUnknown(t *testing.T) {
	d, _ := newTestDisplay(t, Terminal{Width: 100, Height: 40, WidthKnown: true, Image: ImageKitty}, false)
	if want := fmt.Sprintf("c=%d,", logoCols(0)); !strings.Contains(d.renderHeader(), want) {
		t.Errorf("Kitty header has no %q", want)
	}
	known, _ := newTestDisplay(t, Terminal{Width: 100, Height: 40, WidthKnown: true, Image: ImageKitty, CellAspect: 2.2}, false)
	if strings.Contains(known.renderHeader(), "c=") {
		t.Error("Kitty header gives a width although the cell size is known")
	}
}

// A long record count shows whole in the list at every width.
func TestListShowsLongCountsWhole(t *testing.T) {
	modules := make([]string, 12)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i))
	}
	for width := 40; width <= 120; width++ {
		d := New(&bytes.Buffer{}, plainTerminal(width, 40), Header{}, nil, modules, false)
		d.ModuleStarted("module_l")
		d.byName["module_l"].count = 12_345_678
		found := false
		for _, line := range d.fullListLines() {
			got := visible(d.fit(line))
			if !strings.Contains(got, "module_l") {
				continue
			}
			found = true
			if !strings.Contains(got, "12,345,678") {
				t.Errorf("width %d: %q, want the count 12,345,678", width, got)
			}
		}
		if !found {
			t.Errorf("width %d: no line shows module_l", width)
		}
	}
}

// The column split chooses the block boundary that gives the lowest
// columns: blocks of 2, 4, 1, 1, 1 and 1 lines give 6 and 4 lines.
func TestTwoColumnsBalanceBlocks(t *testing.T) {
	d := New(&bytes.Buffer{}, plainTerminal(120, 40), Header{}, []string{"filesystem", "unified_log"},
		[]string{"a", "b", "c", "d", "e", "f", "g", "h"}, false)
	d.SetConsumers([]string{"filesystem", "unified_log"}, map[string][]string{"filesystem": {"a"}, "unified_log": {"b", "c", "d"}})
	if got := len(d.fullListLines()); got != 6 {
		t.Errorf("%d lines, want 6:\n%s", got, visible(strings.Join(d.fullListLines(), "\n")))
	}
}

// A one-column row shortens a long name, not the count.
func TestOneColumnRowKeepsTheCountWhole(t *testing.T) {
	modules := []string{"directory_service_plugins", "authorization_plugins"}
	for width := 40; width <= 120; width++ {
		d := New(&bytes.Buffer{}, plainTerminal(width, 40), Header{}, []string{"filesystem"}, modules, false)
		d.SetConsumers([]string{"filesystem"}, map[string][]string{"filesystem": {"authorization_plugins"}})
		for _, name := range modules {
			d.ModuleStarted(name)
			d.ModulePartial(name, nil)
			d.ModuleDone(name)
			d.byName[name].count = 12_345_678
		}
		for _, line := range d.fullListLines() {
			got := visible(d.fit(line))
			if strings.Contains(got, "plugins") || strings.Contains(got, "…") {
				if !strings.Contains(got, "12,345,678") {
					t.Errorf("width %d: %q, want the count 12,345,678", width, got)
				}
			}
		}
	}
}

// Control characters in the header and the upload result lines cannot move
// the cursor or change the terminal.
func TestHeaderAndResultsDropControlCharacters(t *testing.T) {
	var out bytes.Buffer
	d := New(&out, plainTerminal(100, 40), Header{Version: "v1\x1b[2J", Host: "host\r\x1b]0;x\a", CollectionID: "id\n2", Group: "tri\x1bage", Output: "out\x1b[1A.tar"},
		nil, []string{"at_jobs"}, false)
	d.Start()
	d.Finish(Summary{Results: []string{"uploaded: a\x1b[2Kb.tar (sha1 abc)"}})
	text := out.String()
	for _, bad := range []string{"\x1b[2J", "host\r", "\x1b]0;", "\x1b[1A", "\x1b[2K", "id\n2", "tri\x1bage"} {
		if strings.Contains(text, bad) {
			t.Errorf("output has %q", bad)
		}
	}
	for _, want := range []string{"host]0;x", "id2", "out[1A.tar", "uploaded: a[2Kb.tar (sha1 abc)"} {
		if !strings.Contains(text, want) {
			t.Errorf("output has no %q", want)
		}
	}
}

// countingWriter counts the writes that hold the header subtitle and all
// writes.
type countingWriter struct {
	mu      sync.Mutex
	headers int
	writes  int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	if strings.Contains(string(p), subtitle) {
		w.headers++
	}
	return len(p), nil
}

func (w *countingWriter) counts() (int, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.headers, w.writes
}

// A second Start does nothing: one header, and no redraw loop runs after
// Finish.
func TestStartTwiceStartsOneRedrawLoop(t *testing.T) {
	var w countingWriter
	d := New(&w, plainTerminal(80, 24), Header{}, nil, []string{"at_jobs"}, false)
	d.Start()
	d.Start()
	d.Finish(Summary{})
	headers, writes := w.counts()
	if headers != 1 {
		t.Errorf("%d headers, want 1", headers)
	}
	time.Sleep(3 * tickInterval)
	if _, later := w.counts(); later != writes {
		t.Errorf("%d writes after Finish, want none: a redraw loop still runs", later-writes)
	}
}

// Format characters, such as a bidi override or a zero-width space, cannot
// change how a hostname looks.
func TestPrintableDropsFormatCharacters(t *testing.T) {
	if got := printable("ho\u202est\u200b\u2066x\u2069"); got != "hostx" {
		t.Errorf("printable() = %q, want %q", got, "hostx")
	}
}

// The two-column list reads a live source count once for each frame, so
// the width and the cell use the same value.
func TestTwoColumnsReadALiveCountOnce(t *testing.T) {
	modules := make([]string, 12)
	for i := range modules {
		modules[i] = "module_" + string(rune('a'+i))
	}
	d := New(&bytes.Buffer{}, plainTerminal(120, 40), Header{}, []string{"filesystem"}, modules, false)
	d.SetConsumers([]string{"filesystem"}, map[string][]string{"filesystem": {"module_a"}})
	calls := int64(0)
	d.SourceStarted("filesystem", func() int64 { calls++; return 9_999_999 + calls })
	if lines := d.fullListLines(); len(lines) >= 13 {
		t.Fatalf("one column (%d lines), want two columns", len(lines))
	}
	if calls != 1 {
		t.Errorf("the live count was read %d times in one frame, want 1", calls)
	}
}

// A partial status record that comes while the module still runs does not
// finish the module: the bar counts it when the module is done. The record
// can also come after ModuleDone.
var stateNames = map[state]string{statePending: "pending", stateRunning: "running", stateDone: "done", statePartial: "partial", stateFailed: "failed"}

func TestPartialWhileRunningKeepsTheModuleRunning(t *testing.T) {
	d, _ := newTestDisplay(t, plainTerminal(100, 40), false)
	d.ModuleStarted("cron_jobs")
	d.ModulePartial("cron_jobs", nil)
	if got := visible(d.barLine()); !strings.Contains(got, "0/3") {
		t.Errorf("bar = %q, want 0/3 while cron_jobs runs", got)
	}
	if r := d.byName["cron_jobs"]; r.state != stateRunning {
		t.Errorf("state = %s, want running", stateNames[r.state])
	}
	d.ModuleDone("cron_jobs")
	if r := d.byName["cron_jobs"]; r.state != statePartial {
		t.Errorf("state after done = %s, want partial", stateNames[r.state])
	}
	d.ModuleStarted("launch_items")
	d.ModuleDone("launch_items")
	d.ModulePartial("launch_items", nil) // the record comes after ModuleDone
	if r := d.byName["launch_items"]; r.state != statePartial {
		t.Errorf("launch_items state = %s, want partial", stateNames[r.state])
	}
	d.ModuleStarted("tcc_grants")
	d.ModulePartial("tcc_grants", nil)
	d.ModuleFailed("tcc_grants")
	if r := d.byName["tcc_grants"]; r.state != stateFailed {
		t.Errorf("tcc_grants state = %s, want failed", stateNames[r.state])
	}
	if got := visible(d.barLine()); !strings.Contains(got, "3/3") {
		t.Errorf("bar = %q, want 3/3", got)
	}
}

// A long output path wraps at the text column, next to the logo, so no part
// of it goes under the image, and every character shows.
func TestHeaderWrapsALongPathBesideTheLogo(t *testing.T) {
	path := "/Users/analyst/cases/2026/incident-0042/" + strings.Repeat("x", 60) + "/20261120-120626-host-kangal.tar"
	cols := logoCols(0)
	for _, test := range []struct {
		image  ImageProtocol
		prefix string // each detail row starts with this cursor move, past the logo
	}{
		{ImageKitty, fmt.Sprintf("\x1b[%dC ", cols+1)},
		{ImageITerm2, fmt.Sprintf("\r\x1b[%dC ", cols+1)},
		{ImageNone, "  "},
	} {
		d := New(&bytes.Buffer{}, Terminal{Width: 60, Height: 40, WidthKnown: true, NoColor: true, Image: test.image}, Header{Output: path}, nil, nil, false)
		header := d.renderHeader()
		if i := strings.LastIndex(header, "\x1b\\"); i >= 0 {
			header = header[i+2:] // drop the Kitty image
		}
		header = regexp.MustCompile(`^[^\n]*\a\r\x1b\[\d+A`).ReplaceAllString(header, "") // drop the iTerm2 image
		textCol := 2
		if test.image != ImageNone {
			textCol = cols + 2
		}
		var joined strings.Builder
		for _, line := range strings.Split(strings.TrimRight(header, "\n"), "\n") {
			if line == "" {
				continue
			}
			if !strings.HasPrefix(line, test.prefix) {
				t.Errorf("image %v: row %q does not start in the text column", test.image, line)
				continue
			}
			text := strings.TrimPrefix(line, test.prefix)
			if w := textCol + lineWidth(text); w > 60-1 {
				t.Errorf("image %v: row ends at column %d, want at most 59: %q", test.image, w, text)
			}
			joined.WriteString(strings.TrimSpace(strings.TrimPrefix(text, "output")))
		}
		if !strings.Contains(joined.String(), path) {
			t.Errorf("image %v: header does not hold the whole path:\n%q", test.image, header)
		}
	}
}

func TestWrapDetail(t *testing.T) {
	const label = "output     " // 11 cells
	tests := []struct {
		name  string
		value string
		room  int
		want  []string
	}{
		{"fits", "/a/b", 40, []string{label + "/a/b"}},
		{"unknown width", strings.Repeat("x", 80), 0, []string{label + strings.Repeat("x", 80)}},
		{"room too small", strings.Repeat("x", 30), 20, []string{label + strings.Repeat("x", 30)}},
		{"empty value", "", 40, []string{label}},
		{"wraps", strings.Repeat("x", 25), 21, []string{label + strings.Repeat("x", 10), "           " + strings.Repeat("x", 10), "           xxxxx"}},
		{"wide rune at the break", strings.Repeat("x", 9) + "界" + "y", 21, []string{label + strings.Repeat("x", 9), "           界y"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := wrapDetail(label, test.value, test.room)
			if !slices.Equal(got, test.want) {
				t.Errorf("wrapDetail(%q, %d) = %q, want %q", test.value, test.room, got, test.want)
			}
			for _, line := range got {
				if test.room > 0 && len(got) > 1 && lineWidth(line) > test.room {
					t.Errorf("line %q is %d cells, want at most %d", line, lineWidth(line), test.room)
				}
			}
		})
	}
}

// partialSummary finishes module as partial with reasons and returns the
// summary lines of the display as plain text.
func partialSummary(t *testing.T, root bool, module string, reasons collection.Reasons) []string {
	t.Helper()
	d := New(&bytes.Buffer{}, plainTerminal(100, 40), Header{Root: root}, nil, []string{module}, false)
	d.ModuleStarted(module)
	d.ModulePartial(module, reasons)
	d.ModuleDone(module)
	var lines []string
	for _, line := range d.summaryLines(Summary{}) {
		lines = append(lines, visible(line))
	}
	return lines
}

// moduleBlock returns the summary lines from the module line to the end.
func moduleBlock(t *testing.T, lines []string, module string) []string {
	t.Helper()
	for i, line := range lines {
		if strings.HasPrefix(line, "  ! "+module+":") {
			return lines[i:]
		}
	}
	t.Fatalf("no line for %s in:\n%s", module, strings.Join(lines, "\n"))
	return nil
}

// The summary groups the reasons by cause: privacy, then root, then other.
// Each cause gives its count, its sample paths and its fix.
func TestPartialSummaryGroupsReasonsByCause(t *testing.T) {
	reasons := collection.Reasons{
		{Cause: collection.CausePrivacy, Source: "read", Path: "/Users/a/Library/Mail", Text: "open: operation not permitted"},
		{Cause: collection.CausePrivacy, Source: "read", Path: "/Users/a/Library/Safari", Text: "open: operation not permitted"},
		{Cause: collection.CauseRoot, Source: "read", Path: "/private/var/at/tabs/root", Text: "open: permission denied"},
		{Cause: collection.CauseOther, Source: "crontab", Text: "exit status 1"},
		{Cause: collection.CauseOther, Source: "read_errors", Text: "3"},
	}
	got := moduleBlock(t, partialSummary(t, false, "cron_jobs", reasons), "cron_jobs")
	want := []string{
		"  ! cron_jobs: partial",
		"      macOS privacy (Full Disk Access): 2 paths",
		"        /Users/a/Library/Mail",
		"        /Users/a/Library/Safari",
		"      fix: give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent), then run Kangal again",
		"      needs root: 1 path",
		"        /private/var/at/tabs/root",
		"      fix: run Kangal with sudo",
		"      other: crontab exit status 1; read_errors 3",
	}
	if !slices.Equal(got, want) {
		t.Errorf("summary =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A cause with more than 3 paths shows 3 and the number of the others. The
// paths stay whole.
func TestPartialSummaryShowsThreePathsAndTheRest(t *testing.T) {
	long := "/Users/a/Library/" + strings.Repeat("deep/", 40) + "file.db"
	var reasons collection.Reasons
	for _, path := range []string{long, "/b", "/c", "/d", "/e"} {
		reasons = append(reasons, collection.Reason{Cause: collection.CausePrivacy, Source: "read", Path: path, Text: "operation not permitted"})
	}
	got := moduleBlock(t, partialSummary(t, false, "cron_jobs", reasons), "cron_jobs")
	want := []string{
		"  ! cron_jobs: partial",
		"      macOS privacy (Full Disk Access): 5 paths",
		"        " + long,
		"        /b",
		"        /c",
		"        and 2 more",
		"      fix: give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent), then run Kangal again",
	}
	if !slices.Equal(got, want) {
		t.Errorf("summary =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The root fix shows only when the run is not root. As root, the line says
// that root also got "permission denied". The privacy fix always shows.
func TestPartialSummaryRootHintOnlyWithoutRoot(t *testing.T) {
	reasons := collection.Reasons{
		{Cause: collection.CausePrivacy, Source: "read", Path: "/p", Text: "operation not permitted"},
		{Cause: collection.CauseRoot, Source: "read", Path: "/r", Text: "permission denied"},
	}
	asRoot := moduleBlock(t, partialSummary(t, true, "cron_jobs", reasons), "cron_jobs")
	want := []string{
		"  ! cron_jobs: partial",
		"      macOS privacy (Full Disk Access): 1 path",
		"        /p",
		"      fix: give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent), then run Kangal again",
		"      permission denied as root: 1 path",
		"        /r",
	}
	if !slices.Equal(asRoot, want) {
		t.Errorf("as root =\n%s\nwant\n%s", strings.Join(asRoot, "\n"), strings.Join(want, "\n"))
	}
	notRoot := strings.Join(partialSummary(t, false, "cron_jobs", reasons), "\n")
	for _, line := range []string{"needs root: 1 path", "fix: run Kangal with sudo"} {
		if !strings.Contains(notRoot, line) {
			t.Errorf("without root, the summary has no %q:\n%s", line, notRoot)
		}
	}
}

// Control characters in a reason cannot move the cursor or change the
// terminal.
func TestPartialSummaryDropsControlCharacters(t *testing.T) {
	reasons := collection.Reasons{
		{Cause: collection.CausePrivacy, Source: "read", Path: "/Users/a/\x1b[2Jevil\nname", Text: "operation not permitted"},
		{Cause: collection.CauseOther, Source: "ps\x1b]0;x\a", Text: "exit\r status 1"},
	}
	d := New(&bytes.Buffer{}, plainTerminal(100, 40), Header{}, nil, []string{"process"}, false)
	d.ModulePartial("process", reasons)
	d.ModuleDone("process")
	text := strings.Join(d.summaryLines(Summary{}), "\n")
	for _, bad := range []string{"\x1b", "\r", "\a", "evil\n"} {
		if strings.Contains(text, bad) {
			t.Errorf("summary holds %q:\n%q", bad, text)
		}
	}
	for _, want := range []string{"/Users/a/[2Jevilname", "other: ps]0;x exit status 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary has no %q:\n%q", want, text)
		}
	}
}

// A partial module with no reasons keeps the short line.
func TestPartialSummaryWithoutReasons(t *testing.T) {
	got := moduleBlock(t, partialSummary(t, false, "cron_jobs", nil), "cron_jobs")
	want := []string{"  ! cron_jobs: partial (see its collection_status record)"}
	if !slices.Equal(got, want) {
		t.Errorf("summary = %q, want %q", got, want)
	}
}

// Other issues with a path show the path with the issue kind and text. A
// reason without a path names its source. A second status record adds to
// the first.
func TestPartialSummaryOtherPathsAndSecondRecord(t *testing.T) {
	d := New(&bytes.Buffer{}, plainTerminal(100, 40), Header{}, nil, []string{"git_hooks"}, false)
	d.ModulePartial("git_hooks", collection.Reasons{{Cause: collection.CauseOther, Source: "walk", Path: "/repo", Text: "loop"}})
	d.ModulePartial("git_hooks", collection.Reasons{{Cause: collection.CausePrivacy, Source: "dscl", Text: "operation not permitted"}})
	d.ModuleDone("git_hooks")
	var got []string
	for _, line := range d.summaryLines(Summary{}) {
		got = append(got, visible(line))
	}
	got = moduleBlock(t, got, "git_hooks")
	want := []string{
		"  ! git_hooks: partial",
		"      macOS privacy (Full Disk Access): 1 path",
		"        dscl",
		"      fix: give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent), then run Kangal again",
		"      other issues: 1 path",
		"        /repo (walk: loop)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("summary =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A source_errors entry for a file or directory source is a path. The
// summary groups such entries under "other issues" with three sample paths
// and the number of the others, not in one long "other" line.
func TestPartialSummaryGroupsSourceErrorPaths(t *testing.T) {
	data := map[string]any{
		"termination": "completed",
		"source_errors": map[string]string{
			"/a": "read: input/output error",
			"/b": "read: input/output error",
			"/c": "read: input/output error",
			"/d": "read: input/output error",
			"/e": "read: input/output error",
		},
	}
	got := moduleBlock(t, partialSummary(t, false, "cron_jobs", collection.PartialReasons(data)), "cron_jobs")
	want := []string{
		"  ! cron_jobs: partial",
		"      other issues: 5 paths",
		"        /a (read: input/output error)",
		"        /b (read: input/output error)",
		"        /c (read: input/output error)",
		"        and 2 more",
	}
	if !slices.Equal(got, want) {
		t.Errorf("summary =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
