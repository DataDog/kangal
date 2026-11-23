// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package progress draws the collect --progress display on stderr. The
// display has a header with the Kangal logo and the run details. The logo is
// an image when the terminal can draw images, and text when it cannot and is
// wide enough. In a narrower terminal, the header has only the details. Then
// it has one line for each shared source and module, the last log lines with
// -v, a progress bar and a legend. It never writes records or stdout.
package progress

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
)

// write sends s to the terminal. A failed write to stderr has nowhere to be
// reported, and the run goes on without the display.
func (d *Display) write(s string) { _, _ = io.WriteString(d.out, s) }

// state of one row in the list.
type state int

const (
	statePending state = iota
	stateRunning
	stateDone
	statePartial
	stateFailed
)

const (
	reset  = "\x1b[0m"
	grey   = "\x1b[90m"
	green  = "\x1b[32m"
	yellow = "\x1b[33m"
	red    = "\x1b[31m"
	bold   = "\x1b[1m"
)

// escapeSequence matches an ANSI CSI sequence, such as a colour.
var escapeSequence = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// spinner frames for a running row.
var spinner = []string{"◐", "◓", "◑", "◒"}

// logLines is the number of -v log lines that the display shows.
const logLines = 6

// tickInterval is the redraw interval.
const tickInterval = 100 * time.Millisecond

// Header gives the run details next to the logo.
type Header struct {
	Version      string
	Host         string
	CollectionID string
	Group        string // the -m value as typed, for example "triage"; the bar shows it
	Output       string // the full path, for example "/Users/a/cases/20261120-120626-host-kangal.tar"
	// Root is true when the run has root rights. The summary then does not
	// tell the analyst to run Kangal with sudo.
	Root bool
}

// Summary gives the end-of-run lines below the final list.
type Summary struct {
	Results []string // upload result lines; the header already gives the output path
}

type row struct {
	name    string
	unit    string // "entries" or "lines" for a source; empty for a module
	state   state
	count   int64
	counter func() int64
	// A partial status record sets partial. The row shows partial only when
	// the module is done, so a running module does not count as finished.
	partial bool
	// reasons holds the causes from the partial status records, for the
	// summary.
	reasons reasonSummary
}

// samplePaths is the number of paths that the summary shows for each cause.
const samplePaths = 3

// pathGroup counts the reasons of one cause and keeps the first paths.
type pathGroup struct {
	count   int
	samples []string
}

func (g *pathGroup) add(path string) {
	g.count++
	if len(g.samples) < samplePaths {
		g.samples = append(g.samples, path)
	}
}

// reasonSummary is the short form of the partial reasons of one module:
// for each cause the count and the first paths, and the other reasons
// without a path in full. The status record keeps every reason.
type reasonSummary struct {
	privacy pathGroup
	root    pathGroup
	other   pathGroup // other reasons with a path
	notes   []string  // other reasons without a path: a source, a counter, the termination
}

func (s *reasonSummary) empty() bool {
	return s.privacy.count == 0 && s.root.count == 0 && s.other.count == 0 && len(s.notes) == 0
}

// add puts the reasons in their groups. A privacy or root reason without a
// path names its source.
func (s *reasonSummary) add(reasons collection.Reasons) {
	for _, r := range reasons {
		path := r.Path
		if path == "" {
			path = r.Source
		}
		switch r.Cause {
		case collection.CausePrivacy:
			s.privacy.add(printable(path))
		case collection.CauseRoot:
			s.root.add(printable(path))
		default:
			switch {
			case r.Path != "" && r.Path == r.Source:
				// A source_errors entry for a file or directory source.
				s.other.add(printable(r.Path + " (" + r.Text + ")"))
			case r.Path != "":
				s.other.add(printable(r.Path + " (" + r.Source + ": " + r.Text + ")"))
			default:
				s.notes = append(s.notes, printable(r.Source+" "+r.Text))
			}
		}
	}
}

// Display is the --progress display. Its methods are safe to call from
// several goroutines.
type Display struct {
	mu      sync.Mutex
	out     io.Writer
	term    Terminal
	header  Header
	verbose bool
	sources []*row
	modules []*row
	byName  map[string]*row
	records int64
	log     []string
	logPart []byte
	start   time.Time
	now     func() time.Time
	frame   int
	drawn   int // lines of the last frame, to move the cursor back up
	// drawnWidths holds the cell width of each line of the last frame.
	// drawnCols is the terminal width at that time. A narrower terminal
	// wraps the lines into more rows.
	drawnWidths []int
	drawnCols   int
	size        func() (int, int) // when not nil, gives the terminal width and height on each redraw
	// children holds, for each source row, the module rows that read the
	// source, and standalone the module rows that read no shared source.
	children   map[*row][]*row
	standalone []*row
	stop       chan struct{}
	stopped    chan struct{}
	running    bool
}

// New returns a display that writes to out. modules are the planned modules,
// in order, and sources the shared sources ("filesystem", "unified_log").
func New(out io.Writer, term Terminal, header Header, sources, modules []string, verbose bool) *Display {
	d := &Display{out: out, term: term, header: header, verbose: verbose, byName: map[string]*row{}, now: time.Now}
	for _, name := range sources {
		r := &row{name: sourceLabel(name), unit: sourceUnit(name)}
		d.sources = append(d.sources, r)
		d.byName["source:"+name] = r
	}
	for _, name := range modules {
		r := &row{name: name}
		d.modules = append(d.modules, r)
		d.byName[name] = r
	}
	d.standalone = d.modules
	return d
}

// SetConsumers gives, for each shared source, the modules that read it. The
// list then shows them under their source as a tree. A module that reads
// two sources shows under the first. Call it before Start.
func (d *Display) SetConsumers(sources []string, consumers map[string][]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.children = map[*row][]*row{}
	placed := map[*row]bool{}
	for _, name := range sources {
		source := d.byName["source:"+name]
		for _, module := range consumers[name] {
			if r := d.byName[module]; source != nil && r != nil && !placed[r] {
				d.children[source] = append(d.children[source], r)
				placed[r] = true
			}
		}
	}
	d.standalone = nil
	for _, r := range d.modules {
		if !placed[r] {
			d.standalone = append(d.standalone, r)
		}
	}
}

func sourceLabel(name string) string {
	switch name {
	case "filesystem":
		return "filesystem walk"
	case "unified_log":
		return "unified log"
	}
	return name
}

func sourceUnit(name string) string {
	if name == "unified_log" {
		return "lines"
	}
	return "entries"
}

// WatchSize makes the display read the terminal size from size on each
// redraw, so a resized window keeps a correct frame. Call it before Start.
func (d *Display) WatchSize(size func() (width, height int)) { d.size = size }

// Start draws the header and starts the redraw loop.
//
// The display never writes to the terminal while it holds its lock. The
// record path and the scheduler take the lock. A terminal that stops reading
// (Ctrl-S, a stalled ssh session) must stall only the display, not the
// collection. The cursor stays visible, so an interrupted run leaves the
// terminal usable.
func (d *Display) Start() {
	d.mu.Lock()
	if d.running {
		d.mu.Unlock()
		return // already started: one redraw loop only
	}
	d.start = d.now()
	d.running = true
	stop, stopped := make(chan struct{}), make(chan struct{})
	d.stop, d.stopped = stop, stopped
	text := d.renderHeader() + d.renderFrameLocked()
	d.mu.Unlock()
	d.write(text)
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				d.mu.Lock()
				d.frame++
				text := d.renderFrameLocked()
				d.mu.Unlock()
				d.write(text)
			}
		}
	}()
}

// Finish stops the redraw loop and writes the final list and the summary.
// Later calls do nothing.
func (d *Display) Finish(summary Summary) {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return
	}
	d.running = false
	d.mu.Unlock()
	close(d.stop)
	<-d.stopped

	d.mu.Lock()
	if d.size != nil {
		d.term.Width, d.term.Height = d.size()
	}
	var b strings.Builder
	b.WriteString(d.clearLocked())
	// The full list, not collapsed. The list lines fit the width. The
	// summary lines can hold a path and a SHA-1 that must stay whole, so
	// they do not fit the width: the terminal wraps them.
	for _, line := range d.listLines(len(d.sources) + len(d.modules)) {
		b.WriteString(d.fit(line) + "\n")
	}
	b.WriteString("\n" + d.fit(d.barLine()) + "\n" + d.fit(d.legend()) + "\n")
	for _, line := range d.summaryLines(summary) {
		b.WriteString(line + "\n")
	}
	d.mu.Unlock()
	d.write(b.String())
}

// ModuleStarted marks a module as running.
func (d *Display) ModuleStarted(name string) { d.set(name, stateRunning) }

// ModuleDone marks a module as done. A partial or failed module stays so.
func (d *Display) ModuleDone(name string) { d.set(name, stateDone) }

// ModulePartial marks a module as partial: it finished with an omission.
// reasons are the causes from the status record, for the summary. The
// status record can come before or after ModuleDone.
func (d *Display) ModulePartial(name string, reasons collection.Reasons) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r := d.byName[name]; r != nil {
		r.partial = true
		r.reasons.add(reasons)
		if r.state == stateDone {
			r.state = statePartial
		}
	}
}

// ModuleFailed marks a module as failed.
func (d *Display) ModuleFailed(name string) { d.set(name, stateFailed) }

// SourceStarted marks a shared source as running. counter, when not nil,
// gives its live count.
func (d *Display) SourceStarted(name string, counter func() int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r := d.byName["source:"+name]; r != nil {
		r.counter = counter
		r.state = max(r.state, stateRunning)
	}
}

// SourceDone marks a shared source as done.
func (d *Display) SourceDone(name string) { d.set("source:"+name, stateDone) }

// SourceFailed marks a shared source as failed.
func (d *Display) SourceFailed(name string) { d.set("source:"+name, stateFailed) }

// RecordWritten counts one record of module.
func (d *Display) RecordWritten(module string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.records++
	if r := d.byName[module]; r != nil {
		r.count++
	}
}

// set moves a row to s. A row never goes back: failed beats partial, and
// partial beats done.
func (d *Display) set(key string, s state) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r := d.byName[key]; r != nil {
		if s == stateDone && r.partial {
			s = statePartial
		}
		if s > r.state {
			r.state = s
		}
	}
}

// CompactLog asks the logger for short console lines without the time and
// the fields that every line has.
func (d *Display) CompactLog() bool { return true }

// Write takes console log text for the -v lines. It keeps the last logLines
// lines. It never fails.
func (d *Display) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// The console writer colours its text; the display paints the lines grey.
	d.logPart = append(d.logPart, escapeSequence.ReplaceAll(p, nil)...)
	for {
		i := bytes.IndexByte(d.logPart, '\n')
		if i < 0 {
			break
		}
		d.log = append(d.log, printable(string(d.logPart[:i])))
		d.logPart = d.logPart[i+1:]
	}
	if len(d.log) > logLines {
		d.log = append([]string(nil), d.log[len(d.log)-logLines:]...)
	}
	return len(p), nil
}

// printable replaces tabs with a space and drops the other control and
// format characters. Thus a log line, a header value or a result line cannot
// move the cursor or change the terminal. Only the display changes; the
// records keep the values.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0, unicode.Is(unicode.Cf, r):
			return -1 // control and format characters (bidi, zero width)
		}
		return r
	}, s)
}

// renderFrameLocked returns the text that replaces the last frame with the
// current one. Each frame line fits the width, so it takes one row.
func (d *Display) renderFrameLocked() string {
	if d.size != nil {
		d.term.Width, d.term.Height = d.size()
	}
	var b strings.Builder
	b.WriteString(d.clearLocked())
	lines := d.frameLines()
	d.drawnWidths = d.drawnWidths[:0]
	for _, line := range lines {
		line = d.fit(line)
		b.WriteString(line + "\n")
		d.drawnWidths = append(d.drawnWidths, lineWidth(line))
	}
	d.drawn = len(lines)
	d.drawnCols = d.term.Width
	return b.String()
}

// clearLocked returns the text that moves the cursor to the start of the
// last frame and clears the screen below it.
func (d *Display) clearLocked() string {
	if d.drawn == 0 {
		return ""
	}
	rows := d.drawn
	if cols := d.term.Width; cols > 0 && cols < d.drawnCols && len(d.drawnWidths) == d.drawn {
		// The terminal wrapped each line that is wider than it now is.
		rows = 0
		for _, w := range d.drawnWidths {
			rows += max(1, (w+cols-1)/cols)
		}
	}
	text := fmt.Sprintf("\x1b[%dA\r\x1b[J", rows)
	d.drawn = 0
	return text
}

// lineWidth returns the terminal cells of line, without its ANSI escape
// sequences.
func lineWidth(line string) int {
	n := 0
	for i := 0; i < len(line); {
		if line[i] == '\x1b' && i+1 < len(line) && line[i+1] == '[' {
			j := i + 2
			for j < len(line) && (line[j] < 0x40 || line[j] > 0x7e) {
				j++
			}
			i = j + 1
			continue
		}
		r, size := utf8.DecodeRuneInString(line[i:])
		n += cellWidth(r)
		i += size
	}
	return n
}

// frameLines returns the lines below the header. The frame must fit the
// terminal height, or the cursor cannot move back to its start. The frame
// and the cursor line take at most Height rows. In a short terminal, the
// log lines go first.
func (d *Display) frameLines() []string {
	const minList = 3
	if d.term.Height < 5 { // too short for a list: show only the bar
		return []string{d.barLine()}
	}
	// The blank line and the bar, and the legend when the list keeps at
	// least 2 rows.
	showLegend := d.term.Height-1-3 >= 2
	fixed := 2
	if showLegend {
		fixed++
	}
	showLog := d.verbose && d.term.Height-fixed-1-(logLines+1) >= minList
	if showLog {
		fixed += logLines + 1
	}
	room := max(d.term.Height-fixed-1, 2)
	lines := d.listLines(room)
	if showLog {
		lines = append(lines, "")
		for i := 0; i < logLines; i++ {
			text := ""
			if i < len(d.log) {
				text = "  " + d.log[i]
			}
			lines = append(lines, d.paint(grey, text))
		}
	}
	lines = append(lines, "", d.barLine())
	if showLegend {
		lines = append(lines, d.legend())
	}
	return lines
}

// twoColumnMin is the number of list lines from which the list uses two
// columns, when the terminal is wide enough.
const twoColumnMin = 9

// listLines returns the source and module rows. When they do not fit in
// room lines, it keeps the running, partial and failed rows and counts the
// others.
func (d *Display) listLines(room int) []string {
	if lines := d.fullListLines(); len(lines) <= room {
		return lines
	}
	return d.collapsedLines(room)
}

// fullListLines returns every row: each shared source with the modules that
// read it as a tree, then the other modules. A long list uses two columns,
// where each source with its tree is one block.
func (d *Display) fullListLines() []string {
	if cols := d.twoColumns(); cols != nil {
		return cols
	}
	nameW := 0
	for _, r := range d.modules {
		nameW = max(nameW, utf8.RuneCountInString(r.name))
	}
	for _, r := range d.sources {
		nameW = max(nameW, utf8.RuneCountInString(r.name)-4)
	}
	var lines []string
	for _, source := range d.sources {
		lines = append(lines, d.rowLine(source, "  ", nameW+4))
		kids := d.children[source]
		for i, r := range kids {
			lines = append(lines, d.rowLine(r, "    "+d.paint(grey, branch(i, len(kids)))+" ", nameW))
		}
	}
	for _, r := range d.standalone {
		lines = append(lines, d.rowLine(r, "  ", nameW+4))
	}
	return lines
}

func branch(i, n int) string {
	if i == n-1 {
		return "└"
	}
	return "├"
}

// listCell is one line of a block in the two-column list.
type listCell struct {
	indent string // "" for a source or module, "  ├ " or "  └ " for a tree child
	r      *row
	count  string // the count text of this frame, from cellCount
}

// blocks returns the list as blocks: each source with its tree, then each
// other module alone. A block never splits across the two columns.
func (d *Display) blocks() [][]listCell {
	var blocks [][]listCell
	for _, source := range d.sources {
		block := []listCell{{r: source}}
		kids := d.children[source]
		for i, r := range kids {
			block = append(block, listCell{indent: "  " + branch(i, len(kids)) + " ", r: r})
		}
		blocks = append(blocks, block)
	}
	for _, r := range d.standalone {
		blocks = append(blocks, []listCell{{r: r}})
	}
	return blocks
}

// twoColumns returns the list in two columns, or nil when it is short or the
// terminal is too narrow. The blocks fill the left column, then the right,
// so the columns have about the same height.
func (d *Display) twoColumns() []string {
	blocks := d.blocks()
	const gap = 3
	total, labelW, countW := 0, 0, 7
	for _, block := range blocks {
		total += len(block)
		for i := range block {
			c := &block[i]
			c.count = cellCount(c.r) // read a live count once for each frame
			labelW = max(labelW, utf8.RuneCountInString(c.indent)+utf8.RuneCountInString(c.r.name))
			countW = max(countW, len(c.count))
		}
	}
	if total < twoColumnMin {
		return nil
	}
	cellW := 2 + labelW + 1 + countW
	if d.term.Width > 0 && 2+2*cellW+gap > d.term.Width-1 {
		return nil
	}
	// Split at the block boundary that gives the lowest columns; on a tie,
	// the left column is the taller one. The blocks keep their order: the
	// left column, then the right.
	split, best, rows := 1, total, 0
	for i, block := range blocks[:len(blocks)-1] {
		rows += len(block)
		if height := max(rows, total-rows); height <= best {
			split, best = i+1, height
		}
	}
	var left, right []listCell
	for i, block := range blocks {
		if i < split {
			left = append(left, block...)
		} else {
			right = append(right, block...)
		}
	}
	lines := make([]string, 0, max(len(left), len(right)))
	for i := 0; i < max(len(left), len(right)); i++ {
		line := "  "
		if i < len(left) {
			line += d.cell(left[i], labelW, countW)
		} else {
			line += strings.Repeat(" ", cellW)
		}
		if i < len(right) {
			line += strings.Repeat(" ", gap) + d.cell(right[i], labelW, countW)
		}
		lines = append(lines, strings.TrimRight(line, " "))
	}
	return lines
}

// cell is one line in the two-column list: the tree branch, the symbol, the
// name and the count. The symbol alone shows partial and failed, to keep the
// columns narrow; the legend under the bar explains the symbols. A source
// count is short, such as 12.9M.
func (d *Display) cell(c listCell, labelW, countW int) string {
	r := c.r
	count := c.count
	label := d.paint(grey, c.indent) + d.symbol(r.state) + " " + r.name
	pad := labelW - utf8.RuneCountInString(c.indent) - utf8.RuneCountInString(r.name)
	return label + strings.Repeat(" ", pad) + " " + fmt.Sprintf("%*s", countW, count)
}

// cellCount is the count in the two-column list: short for a source, whole
// for a module, and none while the row is pending.
func cellCount(r *row) string {
	switch {
	case r.state == statePending:
		return ""
	case r.counter != nil:
		return formatShort(r.counter())
	case r.unit != "":
		return formatShort(r.count)
	}
	return formatCount(r.count)
}

// formatShort gives a count in at most 6 characters: 41,230 is "41.2k" and
// 12,867,968 is "12.9M".
func formatShort(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fG", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 10_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return formatCount(n)
}

// legend explains the list symbols.
func (d *Display) legend() string {
	return fmt.Sprintf("  %s pending  %s running  %s done  %s partial  %s failed",
		d.paint(grey, "○"), d.paint(d.tan(), "◐"), d.paint(green, "✓"), d.paint(yellow, "!"), d.paint(red, "✗"))
}

// collapsedLines counts the rows that do not fit: it keeps the running,
// partial and failed rows that fit, and counts the done and pending ones.
func (d *Display) collapsedLines(room int) []string {
	rows := append(append([]*row(nil), d.sources...), d.modules...)
	width := 0
	for _, r := range rows {
		width = max(width, utf8.RuneCountInString(r.name))
	}
	var lines []string
	done, pending, more := 0, 0, 0
	for _, r := range rows {
		switch r.state {
		case stateDone:
			done++
		case statePending:
			pending++
		default:
			if len(lines) < room-3 {
				lines = append(lines, d.rowLine(r, "  ", width))
			} else {
				more++
			}
		}
	}
	if room < 3 {
		// Too short for a row: count every state in two lines.
		return []string{
			fmt.Sprintf("  + %d running, partial or failed   %s %d done", len(lines)+more, d.paint(green, "✓"), done),
			fmt.Sprintf("  %s %d pending", d.paint(grey, "○"), pending),
		}
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf("  + %d more running, partial or failed", more))
	}
	return append(lines,
		fmt.Sprintf("  %s %d done", d.paint(green, "✓"), done),
		fmt.Sprintf("  %s %d pending", d.paint(grey, "○"), pending))
}

func (d *Display) rowLine(r *row, prefix string, width int) string {
	symbol := d.symbol(r.state)
	count := r.count
	if r.counter != nil {
		count = r.counter()
	}
	detail := ""
	switch {
	case r.unit != "" && r.state != statePending:
		detail = fmt.Sprintf("%s %s", formatCount(count), r.unit)
	case r.unit == "" && r.state != statePending:
		detail = formatCount(count)
	}
	label := ""
	switch r.state {
	case statePartial:
		label = "  " + d.paint(yellow, "partial")
	case stateFailed:
		label = "  " + d.paint(red, "failed")
	}
	// In a narrow terminal, the name gets shorter, so the count and the
	// state stay whole.
	name := r.name
	if avail := d.term.Width - 1; avail > 0 {
		fixed := lineWidth(prefix) + 2 + 2 + max(10, len(detail)) + lineWidth(label)
		width = min(width, max(avail-fixed, 1))
		name = shorten(name, width)
	}
	line := fmt.Sprintf("%s%s %-*s  %10s", prefix, symbol, width, name, detail) + label
	return strings.TrimRight(line, " ")
}

// shorten cuts s to at most width runes, with "…" as the last rune when it
// cuts.
func shorten(s string, width int) string {
	runes := []rune(s)
	if len(runes) <= width {
		return s
	}
	return string(runes[:max(width-1, 0)]) + "…"
}

func (d *Display) symbol(s state) string {
	switch s {
	case stateRunning:
		return d.paint(d.tan(), spinner[d.frame%len(spinner)])
	case stateDone:
		return d.paint(green, "✓")
	case statePartial:
		return d.paint(yellow, "!")
	case stateFailed:
		return d.paint(red, "✗")
	}
	return d.paint(grey, "○")
}

func (d *Display) barLine() string {
	total, finished := len(d.modules), 0
	for _, r := range d.modules {
		if r.state >= stateDone {
			finished++
		}
	}
	const barWidth = 24
	filled := 0
	percent := 100
	if total > 0 {
		filled = finished * barWidth / total
		percent = finished * 100 / total
	}
	bar := d.paint(d.tan(), strings.Repeat("█", filled)) + d.paint(grey, strings.Repeat("░", barWidth-filled))
	group := ""
	if d.header.Group != "" {
		group = printable(d.header.Group) + "  "
	}
	return fmt.Sprintf("  %s  %s%d/%d  %d%%  %s  %s records", bar, group, finished, total, percent,
		formatElapsed(d.now().Sub(d.start)), formatCount(d.records))
}

func (d *Display) summaryLines(s Summary) []string {
	counts := map[state]int{}
	for _, r := range d.modules {
		counts[r.state]++
	}
	line := fmt.Sprintf("  %s %d done   %s %d partial   %s %d failed",
		d.paint(green, "✓"), counts[stateDone], d.paint(yellow, "!"), counts[statePartial], d.paint(red, "✗"), counts[stateFailed])
	if n := counts[statePending] + counts[stateRunning]; n > 0 {
		line += fmt.Sprintf("   %d not finished", n)
	}
	lines := []string{"", line}
	for _, r := range d.modules {
		switch r.state {
		case statePartial:
			lines = append(lines, d.partialLines(r)...)
		case stateFailed:
			lines = append(lines, fmt.Sprintf("  %s %s: failed (see the final manifest)", d.paint(red, "✗"), r.name))
		}
	}
	for _, result := range s.Results {
		lines = append(lines, "  "+printable(result)) // a path can hold control characters
	}
	return lines
}

// partialLines gives the summary lines of a partial module: the causes, the
// first paths of each cause and the fix. The paths stay whole.
func (d *Display) partialLines(r *row) []string {
	mark := d.paint(yellow, "!")
	if r.reasons.empty() {
		return []string{fmt.Sprintf("  %s %s: partial (see its collection_status record)", mark, r.name)}
	}
	lines := []string{fmt.Sprintf("  %s %s: partial", mark, r.name)}
	group := func(label string, g pathGroup, fix string) {
		if g.count == 0 {
			return
		}
		lines = append(lines, fmt.Sprintf("      %s: %s", label, countPaths(g.count)))
		for _, path := range g.samples {
			lines = append(lines, "        "+path)
		}
		if more := g.count - len(g.samples); more > 0 {
			lines = append(lines, fmt.Sprintf("        and %d more", more))
		}
		if fix != "" {
			lines = append(lines, "      fix: "+fix)
		}
	}
	s := &r.reasons
	group("macOS privacy (Full Disk Access)", s.privacy, "give Full Disk Access to the app that starts Kangal (the terminal app, or the EDR agent), then run Kangal again")
	if d.header.Root {
		group("permission denied as root", s.root, "")
	} else {
		group("needs root", s.root, "run Kangal with sudo")
	}
	group("other issues", s.other, "")
	if len(s.notes) > 0 {
		lines = append(lines, "      other: "+strings.Join(s.notes, "; "))
	}
	return lines
}

// countPaths gives "1 path" or "N paths".
func countPaths(n int) string {
	if n == 1 {
		return "1 path"
	}
	return fmt.Sprintf("%d paths", n)
}

// subtitle is the second header line.
const subtitle = "macOS Forensics"

// renderHeader draws the logo with the run details next to it: the title
// with the version, the subtitle, the host, the collection and the output.
// The text is centred next to the logo. A long detail wraps in the text
// column and can go on below the logo. Without an image protocol, the logo
// is text: see renderTextHeader.
func (d *Display) renderHeader() string {
	if d.term.Image == ImageNone {
		return d.renderTextHeader()
	}
	cols := logoCols(d.term.CellAspect)
	textCol := cols + 2 // the text column: after the logo and a space
	room := 0           // cells for one detail line; 0 means the width is not known
	if d.term.Width > 0 {
		room = d.term.Width - 1 - textCol
	}
	details := d.headerDetails(room)
	// Centre the text next to the taller logo. A long path can make the text
	// taller than the logo; it then goes on below the logo, in the same
	// column.
	top := max((logoRows-len(details))/2, 0)
	rows := max(logoRows, top+len(details))
	detail := func(row int) string {
		if i := row - top; i >= 0 && i < len(details) {
			return details[i]
		}
		return ""
	}
	var b strings.Builder
	switch d.term.Image {
	case ImageKitty:
		// The terminal keeps the shape of the image when it knows its cell
		// size. Without the cell size, cols is a guess: give it as the
		// width, so the image cannot overlap the text.
		width := 0
		if d.term.CellAspect <= 0 {
			width = cols
		}
		b.WriteString(kittyLogo(width))
		for i := 0; i < rows; i++ {
			fmt.Fprintf(&b, "\x1b[%dC %s\n", cols+1, detail(i))
		}
	case ImageITerm2:
		b.WriteString(iterm2Logo(cols))
		fmt.Fprintf(&b, "\r\x1b[%dA", logoRows-1)
		for i := 0; i < rows; i++ {
			fmt.Fprintf(&b, "\r\x1b[%dC %s\n", cols+1, detail(i))
		}
	}
	b.WriteString("\n")
	return b.String()
}

// headerDetails returns the header text lines. A long detail wraps to fit
// room cells, as wrapDetail does.
func (d *Display) headerDetails(room int) []string {
	details := []string{
		d.paint(bold+d.tan(), "Kangal") + " " + d.paint(grey, printable(d.header.Version)),
		d.paint(d.tan(), subtitle),
	}
	details = append(details, wrapDetail("host       ", printable(d.header.Host), room)...)
	details = append(details, wrapDetail("collection ", printable(d.header.CollectionID), room)...)
	details = append(details, wrapDetail("output     ", printable(d.header.Output), room)...)
	return details
}

// textIndent is the indent of the text header and of the text logo.
const textIndent = "  "

// textGap is the space between the text logo and the details.
const textGap = "  "

// renderTextHeader draws the header for a terminal without an image
// protocol. When the text logo, the gap and the details fit the width, the
// logo is on the left and the details are on the right, centred as in the
// image header. When only the logo fits, the logo is above the details. In
// a narrower terminal, or when the width is not known, the header has the
// details only.
func (d *Display) renderTextHeader() string {
	var b strings.Builder
	art := strings.Split(textLogo, "\n")
	width := d.term.Width
	if !d.term.WidthKnown {
		width = 0 // the fallback width is a guess: no text logo
	}
	sideCol := len(textIndent) + textLogoWidth + len(textGap)
	switch {
	case width > 0 && fitsRoom(d.headerDetails(width-1-sideCol), width-1-sideCol):
		details := d.headerDetails(width - 1 - sideCol)
		top := max((textLogoHeight-len(details))/2, 0)
		rows := max(textLogoHeight, top+len(details))
		for row := 0; row < rows; row++ {
			logo := strings.Repeat(" ", textLogoWidth)
			if row < textLogoHeight {
				logo = d.paint(d.tan(), art[row])
			}
			line := textIndent + logo
			if i := row - top; i >= 0 && i < len(details) {
				line += textGap + details[i]
			}
			b.WriteString(line + "\n")
		}
	case width > 0 && len(textIndent)+textLogoWidth <= width-1:
		for _, row := range art {
			b.WriteString(textIndent + d.paint(d.tan(), row) + "\n")
		}
		for _, text := range d.headerDetails(width - 1 - len(textIndent)) {
			b.WriteString(textIndent + text + "\n")
		}
	default:
		room := 0 // 0 means the width is not known: the terminal wraps a long line
		if width > 0 {
			room = width - 1 - len(textIndent)
		}
		for _, text := range d.headerDetails(room) {
			b.WriteString(textIndent + text + "\n")
		}
	}
	b.WriteString("\n")
	return b.String()
}

// fitsRoom reports whether each line is at most room cells wide.
func fitsRoom(lines []string, room int) bool {
	if room <= 0 {
		return false
	}
	for _, line := range lines {
		if lineWidth(line) > room {
			return false
		}
	}
	return true
}

// wrapDetail returns label and value as one or more header lines that fit
// room cells. The next lines start under the value, so a long path stays
// whole and in the text column. With room 0, or a room that leaves fewer
// than 10 cells for the value, it returns one line, and the terminal wraps
// it.
func wrapDetail(label, value string, room int) []string {
	first := label + value
	valueRoom := room - utf8.RuneCountInString(label)
	if room <= 0 || valueRoom < 10 || lineWidth(first) <= room {
		return []string{first}
	}
	indent := strings.Repeat(" ", utf8.RuneCountInString(label))
	var lines []string
	var part strings.Builder
	width := 0
	for _, r := range value {
		w := cellWidth(r)
		if width+w > valueRoom {
			lines = append(lines, part.String())
			part.Reset()
			width = 0
		}
		part.WriteRune(r)
		width += w
	}
	lines = append(lines, part.String())
	for i := range lines {
		if i == 0 {
			lines[i] = label + lines[i]
		} else {
			lines[i] = indent + lines[i]
		}
	}
	return lines
}

func (d *Display) tan() string {
	if d.term.TrueColor {
		return "\x1b[38;2;201;164;108m"
	}
	return "\x1b[38;5;180m"
}

// paint wraps text in a colour, unless colour is off.
func (d *Display) paint(color, text string) string {
	if d.term.NoColor || text == "" {
		return text
	}
	return color + text + reset
}

// fit cuts line to the terminal width, so a frame line never wraps. It
// counts only visible runes, not ANSI escape sequences.
func (d *Display) fit(line string) string {
	width := d.term.Width
	if width <= 0 {
		return line
	}
	var b strings.Builder
	visible := 0
	for i := 0; i < len(line); {
		if line[i] == '\x1b' {
			j := i + 1
			if j < len(line) && line[j] == '[' {
				j++
				for j < len(line) && (line[j] < 0x40 || line[j] > 0x7e) {
					j++
				}
				j++
			}
			b.WriteString(line[i:min(j, len(line))])
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(line[i:])
		w := cellWidth(r)
		if visible+w > width-1 {
			break
		}
		b.WriteRune(r)
		visible += w
		i += size
	}
	if strings.Contains(line, "\x1b[") && !d.term.NoColor {
		b.WriteString(reset)
	}
	return b.String()
}

// cellWidth returns the terminal cells of r: 2 for East Asian wide runes and
// for emoji that terminals draw wide, 1 for the others. Glyphs of ambiguous
// width, such as the bar and spinner, count as 1.
func cellWidth(r rune) int {
	switch {
	case r == 0x231a, r == 0x231b, r >= 0x23e9 && r <= 0x23ec, r == 0x23f0, r == 0x23f3,
		r == 0x25fd, r == 0x25fe, r == 0x2614, r == 0x2615, r >= 0x2648 && r <= 0x2653,
		r == 0x267f, r == 0x2693, r == 0x26a1, r == 0x26aa, r == 0x26ab, r == 0x26bd, r == 0x26be,
		r == 0x26c4, r == 0x26c5, r == 0x26ce, r == 0x26d4, r == 0x26ea, r == 0x26f2, r == 0x26f3,
		r == 0x26f5, r == 0x26fa, r == 0x26fd, r == 0x2705, r == 0x270a, r == 0x270b, r == 0x2728,
		r == 0x274c, r == 0x274e, r >= 0x2753 && r <= 0x2755, r == 0x2757, r >= 0x2795 && r <= 0x2797,
		r == 0x27b0, r == 0x27bf, r == 0x2b1b, r == 0x2b1c, r == 0x2b50, r == 0x2b55,
		r == 0x1f004, r == 0x1f0cf, r == 0x1f18e, r >= 0x1f191 && r <= 0x1f19a, r >= 0x1f200 && r <= 0x1f2ff:
		return 2
	case r >= 0x1100 && r <= 0x115f,
		r >= 0x2e80 && r <= 0xa4cf,
		r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe4f,
		r >= 0xff00 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x1f300 && r <= 0x1faff,
		r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

func formatCount(n int64) string {
	s := fmt.Sprint(n)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func formatElapsed(d time.Duration) string {
	s := int(d.Seconds())
	if s >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}
