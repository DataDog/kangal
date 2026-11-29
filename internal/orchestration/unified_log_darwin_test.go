// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/DataDog/kangal/internal/collection"
)

type unifiedLogTestCapture struct {
	kind       collection.UnifiedLogItemKind
	fields     map[string]any
	raw        []byte
	parseError string
}

type unifiedLogConsumeResult struct {
	items   []unifiedLogTestCapture
	summary collection.UnifiedLogSummary
	err     error
}

type unifiedLogRunnerCapture struct {
	mu       sync.Mutex
	calls    int
	args     []string
	env      []string
	ctx      context.Context
	waited   atomic.Bool
	stdout   io.ReadCloser
	stderr   string
	waitErr  error
	startErr error
}

func (c *unifiedLogRunnerCapture) run(ctx context.Context, args []string, env []string) (*unifiedLogProcess, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.args = slices.Clone(args)
	c.env = slices.Clone(env)
	c.ctx = ctx
	if c.startErr != nil {
		return nil, c.startErr
	}
	return &unifiedLogProcess{
		stdout: c.stdout,
		wait: func() error {
			c.waited.Store(true)
			return c.waitErr
		},
		stderr: func() string { return c.stderr },
	}, nil
}

func TestUnifiedLogSourceRunsOneFullQueryAndRoutesConsumers(t *testing.T) {
	end := time.Date(2026, 8, 27, 16, 15, 14, 900, time.UTC)
	stdout := strings.Join([]string{
		`{"timestamp":"2026-08-27 10:00:00.000000+0000","eventType":"logEvent","eventMessage":"ordinary entry","threadID":9007199254740993}`,
		`{"timestamp":"2026-08-27 10:00:01.000000+0000","eventType":"logEvent","eventMessage":"USB device connected","subsystem":"com.apple.iokit"}`,
		`not-json`,
		`{"finished":1,"count":2}`,
	}, "\n") + "\n"
	runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(stdout))}
	request := unifiedLogRequest{
		interests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		end:       end,
		consumers: []sourceConsumer{
			{moduleName: "unifiedlogs", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}},
			{moduleName: "connected_devices", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}},
		},
	}
	source, handles, err := newUnifiedLogSource(t.Context(), request, runner.run, 4)
	if err != nil {
		t.Fatalf("newUnifiedLogSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}

	allResult := consumeUnifiedLog(t, handles["unifiedlogs"])
	deviceResult := consumeUnifiedLog(t, handles["connected_devices"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	all := receiveUnifiedLogResult(t, allResult)
	devices := receiveUnifiedLogResult(t, deviceResult)

	runner.mu.Lock()
	if runner.calls != 1 {
		t.Errorf("runner calls = %d, want 1", runner.calls)
	}
	args := slices.Clone(runner.args)
	env := slices.Clone(runner.env)
	runner.mu.Unlock()
	if containsUnifiedLogArg(args, "--predicate") {
		t.Fatalf("All query args contain focused predicate: %v", args)
	}
	if got := unifiedLogArgValue(args, "--end"); got != "2026-08-27 16:15:15+0000" {
		t.Errorf("--end = %q, want whole-second boundary after fractional snapshot", got)
	}
	if got := handles["unifiedlogs"].Query().End; !got.Equal(time.Date(2026, 8, 27, 16, 15, 15, 0, time.UTC)) {
		t.Errorf("Query().End = %v, want effective command boundary", got)
	}
	if !slices.Contains(env, "HOME=/var/empty") {
		t.Errorf("environment lacks HOME=/var/empty: %v", env)
	}
	if !runner.waited.Load() {
		t.Fatal("log process was not reaped")
	}

	if all.err != nil {
		t.Fatalf("All Consume() error = %v", all.err)
	}
	if got, want := captureKinds(all.items), []collection.UnifiedLogItemKind{
		collection.UnifiedLogItemEntry,
		collection.UnifiedLogItemEntry,
		collection.UnifiedLogItemMalformed,
		collection.UnifiedLogItemTrailer,
	}; !slices.Equal(got, want) {
		t.Fatalf("All item kinds = %v, want %v", got, want)
	}
	threadID, ok := all.items[0].fields["threadID"].(json.Number)
	if !ok || threadID.String() != "9007199254740993" {
		t.Errorf("threadID = %T %v, want exact json.Number", all.items[0].fields["threadID"], all.items[0].fields["threadID"])
	}
	if got := string(all.items[2].raw); got != "not-json" {
		t.Errorf("malformed raw line = %q, want not-json", got)
	}
	if all.items[2].parseError == "" {
		t.Error("malformed item has no parse error")
	}
	assertUnifiedLogSourceSummary(t, all.summary)
	if all.summary.RoutedEntries != 2 || all.summary.RoutedMalformed != 1 || all.summary.RoutedTrailers != 1 {
		t.Errorf("All routed summary = %+v", all.summary)
	}

	if devices.err != nil {
		t.Fatalf("device Consume() error = %v", devices.err)
	}
	if got, want := captureKinds(devices.items), []collection.UnifiedLogItemKind{collection.UnifiedLogItemEntry}; !slices.Equal(got, want) {
		t.Fatalf("device item kinds = %v, want %v", got, want)
	}
	if got := devices.items[0].fields["eventMessage"]; got != "USB device connected" {
		t.Errorf("routed device message = %v", got)
	}
	assertUnifiedLogSourceSummary(t, devices.summary)
	if devices.summary.RoutedLines != 1 || devices.summary.RoutedEntries != 1 {
		t.Errorf("device routed summary = %+v", devices.summary)
	}
	if devices.summary.UnroutableMalformed != 1 {
		t.Errorf("device unroutable malformed = %d, want 1", devices.summary.UnroutableMalformed)
	}
	if devices.summary.RoutedTrailers != 0 {
		t.Errorf("global trailer routed to focused consumer: %+v", devices.summary)
	}
}

// A source scoped to one focused interest is filtered by that interest's
// predicate, so every line, including malformed lines and the trailer, routes
// to its consumer.
func TestUnifiedLogSourceFocusedQueryRoutesCommandResults(t *testing.T) {
	end := time.Date(2026, 8, 27, 17, 0, 0, 0, time.FixedZone("offset", 2*60*60))
	for _, tc := range []struct {
		name      string
		consumer  sourceConsumer
		predicate string
	}{
		{name: "connected devices", consumer: devicesConsumerForTest(), predicate: unifiedLogConnectedDevicesPredicate},
		{name: "sudo commands", consumer: sudoConsumerForTest(), predicate: unifiedLogSudoPredicate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout := strings.Join([]string{
				`{"timestamp":"2026-08-27 10:00:00.000000+0000","eventType":"logEvent","eventMessage":"command already selected this row"}`,
				`bad-focused-line`,
				`{"finished":1,"count":1}`,
			}, "\n")
			runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(stdout))}
			source, handles, err := newUnifiedLogSource(t.Context(), unifiedLogRequest{
				interests: tc.consumer.unifiedLogInterests,
				end:       end,
				consumers: []sourceConsumer{tc.consumer},
			}, runner.run, 4)
			if err != nil {
				t.Fatalf("newUnifiedLogSource() error = %v", err)
			}
			t.Cleanup(func() { _ = source.Close() })
			if err := source.Prepare(t.Context()); err != nil {
				t.Fatalf("Prepare() error = %v", err)
			}
			result := consumeUnifiedLog(t, handles[tc.consumer.moduleName])
			if err := source.Run(t.Context()); err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			got := receiveUnifiedLogResult(t, result)
			if got.err != nil {
				t.Fatalf("Consume() error = %v", got.err)
			}
			want := []collection.UnifiedLogItemKind{
				collection.UnifiedLogItemEntry,
				collection.UnifiedLogItemMalformed,
				collection.UnifiedLogItemTrailer,
			}
			if kinds := captureKinds(got.items); !slices.Equal(kinds, want) {
				t.Fatalf("focused item kinds = %v, want %v", kinds, want)
			}
			if got.summary.RoutedLines != 3 || got.summary.RoutedMalformed != 1 || got.summary.RoutedTrailers != 1 || got.summary.UnroutableMalformed != 0 {
				t.Errorf("focused summary = %+v, want 3 routed lines, 1 malformed, 1 trailer, 0 unroutable", got.summary)
			}

			runner.mu.Lock()
			args := slices.Clone(runner.args)
			runner.mu.Unlock()
			if got := unifiedLogArgValue(args, "--predicate"); got != tc.predicate {
				t.Fatalf("focused predicate = %q, want %q", got, tc.predicate)
			}
			if gotEnd := unifiedLogArgValue(args, "--end"); gotEnd != "2026-08-27 15:00:00+0000" {
				t.Errorf("focused --end = %q, want UTC snapshot start", gotEnd)
			}
		})
	}
}

func TestUnifiedLogConnectedDeviceCandidateMatchesFocusedFieldRules(t *testing.T) {
	tests := []struct {
		name   string
		fields map[string]any
		want   bool
	}{
		{
			name: "direct message term",
			fields: map[string]any{
				"eventType":    "logEvent",
				"eventMessage": "USB device connected",
			},
			want: true,
		},
		{
			name: "lifecycle and IO subsystem",
			fields: map[string]any{
				"eventType":    "logEvent",
				"eventMessage": "device connected",
				"subsystem":    "com.apple.IOUSBHost",
			},
			want: true,
		},
		{
			name: "lifecycle and generic category",
			fields: map[string]any{
				"eventType":    "logEvent",
				"eventMessage": "device attached",
				"category":     "display",
			},
			want: true,
		},
		{
			name: "generic process term is not predicate match",
			fields: map[string]any{
				"eventType":        "logEvent",
				"eventMessage":     "device connected",
				"processImagePath": "/usr/libexec/thunderboltd",
			},
		},
		{
			name: "generic subsystem term is not predicate match",
			fields: map[string]any{
				"eventType":    "logEvent",
				"eventMessage": "device attached",
				"subsystem":    "com.apple.audio",
			},
		},
		{
			name: "non log event",
			fields: map[string]any{
				"eventType":    "activityCreateEvent",
				"eventMessage": "USB device connected",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unifiedLogConnectedDeviceCandidate(tt.fields); got != tt.want {
				t.Errorf("unifiedLogConnectedDeviceCandidate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCaptureUnifiedLogTrailerRequiresFinishedOne(t *testing.T) {
	for _, fields := range []map[string]any{
		{"finished": json.Number("0"), "count": json.Number("12")},
		{"finished": json.Number("bad"), "count": json.Number("12")},
		{"finished": true, "count": json.Number("12")},
	} {
		summary := collection.UnifiedLogSummary{}
		captureUnifiedLogTrailer(fields, &summary)
		if summary.SourceCountSet || summary.SourceReportedCount != 0 || summary.SourceCountRaw != "" {
			t.Errorf("incomplete trailer %+v produced count summary %+v", fields, summary)
		}
	}
}

// Every malformed line keeps its evidence, with or without an all consumer:
// an invalid line keeps its raw bytes and parse error, and a 9 MiB line, larger
// than the former 8 MiB limit, keeps all its bytes. A combined focused source
// has no consumer that can classify the line, so every consumer retains it.
func TestUnifiedLogSourceRetainsMalformedLineEvidence(t *testing.T) {
	invalid := "not-json"
	large := strings.Repeat("x", 9<<20)
	all := sourceConsumer{moduleName: "unifiedlogs", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}}
	for _, tc := range []struct {
		name      string
		interests []collection.UnifiedLogInterest
		consumers []sourceConsumer
	}{
		{
			name:      "broad source",
			interests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
			consumers: []sourceConsumer{all},
		},
		{
			name: "combined focused source",
			interests: []collection.UnifiedLogInterest{
				collection.UnifiedLogInterestConnectedDevices,
				collection.UnifiedLogInterestSudoCommands,
			},
			consumers: []sourceConsumer{devicesConsumerForTest(), sudoConsumerForTest()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := runUnifiedLogSource(t, invalid+"\n"+large+"\n", tc.interests, tc.consumers)
			for _, consumer := range tc.consumers {
				name := consumer.moduleName
				got := results[name]
				var retained []unifiedLogTestCapture
				for _, item := range got.items {
					if item.kind == collection.UnifiedLogItemMalformed {
						retained = append(retained, item)
					}
				}
				if len(retained) != 2 || got.summary.RoutedMalformed != 2 || got.summary.UnroutableMalformed != 0 {
					t.Errorf("%s retained %d malformed lines, summary %+v, want 2 retained and 0 unroutable", name, len(retained), got.summary)
					continue
				}
				bad, big := retained[0], retained[1]
				if string(bad.raw) != invalid || bad.parseError == "" {
					t.Errorf("%s invalid line = %+v, want raw %q with a parse error", name, bad, invalid)
				}
				if string(big.raw) != large || big.parseError == "" {
					t.Errorf("%s large line = %d raw bytes, parse error %q, want all %d bytes", name, len(big.raw), big.parseError, len(large))
				}
			}
		})
	}
}

func TestReadUnifiedLogLineDoesNotReserveReaderBufferForNormalLine(t *testing.T) {
	raw := strings.Repeat("x", 96)
	reader := bufio.NewReaderSize(strings.NewReader(raw+"\n"), 64<<10)
	line, present, err := readUnifiedLogLine(reader)
	if err != nil || !present {
		t.Fatalf("readUnifiedLogLine() present, error = %v, %v, want true, nil", present, err)
	}
	if got := string(line); got != raw {
		t.Fatalf("raw line = %q, want %q", got, raw)
	}
	if cap(line) > 2*len(raw) {
		t.Fatalf("normal line capacity = %d, want a small allocation near %d bytes", cap(line), len(raw))
	}
}

// readUnifiedLogLine keeps every byte of a line that is longer than the reader
// buffer, and drops only the line terminator.
func TestReadUnifiedLogLineKeepsWholeLines(t *testing.T) {
	long := strings.Repeat("x", 100)
	errRead := errors.New("read failed")
	for _, tc := range []struct {
		name    string
		input   string
		readErr error // returned after input; nil means EOF
		want    []string
		err     error // the error that comes with the last line
	}{
		{name: "line across fragments", input: long + "\nnext\n", want: []string{long, "next"}},
		{name: "CRLF across fragments", input: strings.Repeat("x", 15) + "\r\n", want: []string{strings.Repeat("x", 15)}},
		{name: "empty line", input: "\n", want: []string{""}},
		{name: "empty CRLF line", input: "\r\n", want: []string{""}},
		{name: "last line without terminator", input: long, want: []string{long}, err: io.EOF},
		{name: "CR kept without line feed", input: "abc\r", want: []string{"abc\r"}, err: io.EOF},
		{name: "read error after fragments", input: long, readErr: errRead, want: []string{long}, err: errRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var source io.Reader = strings.NewReader(tc.input)
			if tc.readErr != nil {
				source = io.MultiReader(source, iotest.ErrReader(tc.readErr))
			}
			reader := bufio.NewReaderSize(source, 16)
			var got []string
			for {
				line, present, err := readUnifiedLogLine(reader)
				if present {
					got = append(got, string(line))
				}
				if err != nil {
					if !present && err == io.EOF {
						err = nil
					}
					if !errors.Is(err, tc.err) {
						t.Fatalf("readUnifiedLogLine() error = %v, want %v", err, tc.err)
					}
					break
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("lines = %q, want %q", got, tc.want)
			}
		})
	}
}

// A valid entry larger than the former 8 MiB limit decodes as an entry and
// keeps its whole message.
func TestUnifiedLogSourceDecodesLargeEntryWhole(t *testing.T) {
	message := strings.Repeat("m", 9<<20)
	line := `{"timestamp":"2026-08-27 10:00:00+0000","eventType":"logEvent","eventMessage":"` + message + `"}`
	all := sourceConsumer{moduleName: "unifiedlogs", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}}
	results := runUnifiedLogSource(t, line+"\n", []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}, []sourceConsumer{all})
	items := results["unifiedlogs"].items
	if len(items) != 1 || items[0].kind != collection.UnifiedLogItemEntry {
		t.Fatalf("items = %d, want one entry", len(items))
	}
	got, _ := items[0].fields["eventMessage"].(string)
	if got != message || string(items[0].raw) != line {
		t.Errorf("entry eventMessage/raw = %d/%d bytes, want %d/%d", len(got), len(items[0].raw), len(message), len(line))
	}
}

func TestUnifiedLogSourceBackpressureAndLastRelease(t *testing.T) {
	stdout := strings.Join([]string{
		`{"timestamp":"2026-08-27 10:00:00+0000","eventType":"logEvent","eventMessage":"first"}`,
		`{"timestamp":"2026-08-27 10:00:01+0000","eventType":"logEvent","eventMessage":"second"}`,
		`{"timestamp":"2026-08-27 10:00:02+0000","eventType":"logEvent","eventMessage":"third"}`,
	}, "\n")
	runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(stdout))}
	request := unifiedLogRequest{
		interests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		end:       time.Unix(1, 0),
		consumers: []sourceConsumer{{
			moduleName:          "unifiedlogs",
			unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		}},
	}
	source, handles, err := newUnifiedLogSource(t.Context(), request, runner.run, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	backpressureStarted := make(chan struct{})
	var backpressureOnce sync.Once
	source.onBackpressure = func(moduleName string) {
		if moduleName == "unifiedlogs" {
			backpressureOnce.Do(func() { close(backpressureStarted) })
		}
	}

	callbackStarted := make(chan struct{})
	allowCallback := make(chan struct{})
	result := make(chan unifiedLogConsumeResult, 1)
	go func() {
		var items []unifiedLogTestCapture
		summary, consumeErr := handles["unifiedlogs"].Consume(t.Context(), func(item collection.UnifiedLogItem) error {
			items = append(items, captureUnifiedLogItem(item))
			if len(items) == 1 {
				close(callbackStarted)
				<-allowCallback
			}
			return nil
		})
		result <- unifiedLogConsumeResult{items: items, summary: summary, err: consumeErr}
	}()
	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(t.Context()) }()
	waitUnifiedLogSignal(t, callbackStarted, "first callback")
	waitUnifiedLogSignal(t, backpressureStarted, "provider backpressure")
	close(allowCallback)
	if err := receiveUnifiedLogError(t, runResult); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveUnifiedLogResult(t, result)
	if got.err != nil || len(got.items) != 3 {
		t.Fatalf("Consume() = %d items, %v", len(got.items), got.err)
	}
	if got.summary.BackpressureEvents == 0 || got.summary.BackpressureDuration <= 0 {
		t.Errorf("backpressure was not measured: %+v", got.summary)
	}

	// Release is idempotent. The final release cancels the provider context even
	// after a successful run, so a future blocked send cannot remain alive.
	source.Release("unifiedlogs")
	source.Release("unifiedlogs")
	runner.mu.Lock()
	runCtx := runner.ctx
	runner.mu.Unlock()
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("last consumer release did not cancel the provider context")
	}
}

func TestUnifiedLogSendItemMeasuresInterruptedBackpressure(t *testing.T) {
	consumer := &unifiedLogConsumer{
		moduleName: "unifiedlogs",
		queue:      make(chan unifiedLogDelivery, 1),
		done:       make(chan struct{}),
	}
	consumer.queue <- unifiedLogDelivery{}
	backpressureStarted := make(chan struct{})
	source := &unifiedLogSource{onBackpressure: func(string) {
		close(backpressureStarted)
	}}
	ctx, cancel := context.WithCancelCause(t.Context())
	result := make(chan error, 1)
	go func() {
		result <- source.sendItem(ctx, consumer, unifiedLogDelivery{})
	}()
	waitUnifiedLogSignal(t, backpressureStarted, "provider backpressure")
	cancel(context.DeadlineExceeded)
	if err := receiveUnifiedLogError(t, result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("sendItem() error = %v, want context deadline", err)
	}
	if got := consumer.stats.backpressureEvents; got != 1 {
		t.Errorf("backpressure events = %d, want 1", got)
	}
	if got := consumer.stats.backpressureTime; got <= 0 {
		t.Errorf("backpressure duration = %s, want a positive duration", got)
	}
}

func TestUnifiedLogSourceEarlyReleaseDoesNotStopRemainingConsumer(t *testing.T) {
	stdout := strings.Join([]string{
		`{"timestamp":"2026-08-27 10:00:00+0000","eventType":"logEvent","eventMessage":"USB device connected one"}`,
		`{"timestamp":"2026-08-27 10:00:01+0000","eventType":"logEvent","eventMessage":"USB device connected two"}`,
		`{"timestamp":"2026-08-27 10:00:02+0000","eventType":"logEvent","eventMessage":"USB device connected three"}`,
		`{"finished":1,"count":3}`,
	}, "\n")
	runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(stdout))}
	request := unifiedLogRequest{
		interests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		end:       time.Unix(1, 0),
		consumers: []sourceConsumer{
			{moduleName: "unifiedlogs", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}},
			{moduleName: "connected_devices", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}},
		},
	}
	source, handles, err := newUnifiedLogSource(t.Context(), request, runner.run, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}

	allResult := consumeUnifiedLog(t, handles["unifiedlogs"])
	stopErr := errors.New("device consumer stopped")
	deviceResult := make(chan unifiedLogConsumeResult, 1)
	go func() {
		summary, consumeErr := handles["connected_devices"].Consume(t.Context(), func(collection.UnifiedLogItem) error {
			return stopErr
		})
		deviceResult <- unifiedLogConsumeResult{summary: summary, err: consumeErr}
	}()
	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(t.Context()) }()

	device := receiveUnifiedLogResult(t, deviceResult)
	if !errors.Is(device.err, stopErr) {
		t.Fatalf("device Consume() error = %v, want callback error", device.err)
	}
	source.Release("connected_devices")
	if err := receiveUnifiedLogError(t, runResult); err != nil {
		t.Fatalf("Run() after focused consumer release = %v", err)
	}
	all := receiveUnifiedLogResult(t, allResult)
	if all.err != nil {
		t.Fatalf("All Consume() error = %v", all.err)
	}
	if got := len(all.items); got != 4 {
		t.Fatalf("All items after focused release = %d, want 4", got)
	}
	if all.summary.RoutedEntries != 3 || all.summary.RoutedTrailers != 1 {
		t.Errorf("All summary after focused release = %+v", all.summary)
	}
}

func TestUnifiedLogSourceReportsStartReadAndWaitPhases(t *testing.T) {
	t.Run("prepare", func(t *testing.T) {
		// A real prepare failure: the collection is live, but every consumer
		// was released before Prepare. A cancelled Prepare is covered by
		// TestUnifiedLogPrepareCancellationIsNotSourceFailure.
		runner := &unifiedLogRunnerCapture{}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner.run, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		source.Release("unifiedlogs")
		err = source.Prepare(t.Context())
		assertUnifiedLogSourceError(t, err, collection.UnifiedLogErrorPrepare, context.Canceled)
		if runner.calls != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.calls)
		}
	})

	errStart := errors.New("start failed")
	t.Run("start", func(t *testing.T) {
		runner := &unifiedLogRunnerCapture{startErr: errStart}
		source, handles := newSingleAllUnifiedLogSource(t, runner)
		result := consumeUnifiedLog(t, handles["unifiedlogs"])
		err := source.Run(t.Context())
		assertUnifiedLogSourceError(t, err, collection.UnifiedLogErrorStart, errStart)
		got := receiveUnifiedLogResult(t, result)
		if got.err != nil || got.summary.StartError == "" {
			t.Fatalf("terminal result = %+v, %v", got.summary, got.err)
		}
		if runner.waited.Load() {
			t.Fatal("start failure unexpectedly waited on a process")
		}
	})

	errRead := errors.New("stream read failed")
	errWait := errors.New("exit status 1")
	t.Run("read and wait after partial data", func(t *testing.T) {
		line := []byte(`{"timestamp":"2026-08-27 10:00:00+0000","eventType":"logEvent","eventMessage":"partial"}`)
		runner := &unifiedLogRunnerCapture{
			stdout:  &unifiedLogErrorReadCloser{data: line, err: errRead},
			waitErr: errWait,
			stderr:  "log diagnostic",
		}
		source, handles := newSingleAllUnifiedLogSource(t, runner)
		result := consumeUnifiedLog(t, handles["unifiedlogs"])
		err := source.Run(t.Context())
		if !errors.Is(err, errRead) || !errors.Is(err, errWait) {
			t.Fatalf("Run() error = %v, want read and wait errors", err)
		}
		assertJoinedUnifiedLogSourcePhases(t, err, collection.UnifiedLogErrorRead, collection.UnifiedLogErrorWait)
		got := receiveUnifiedLogResult(t, result)
		if got.err != nil {
			t.Fatalf("Consume() error = %v, want nil", got.err)
		}
		if len(got.items) != 1 || got.items[0].kind != collection.UnifiedLogItemEntry {
			t.Fatalf("partial items = %+v", captureKinds(got.items))
		}
		if got.summary.ReadError == "" || got.summary.WaitError == "" || got.summary.Stderr != "log diagnostic" {
			t.Errorf("terminal summary = %+v", got.summary)
		}
		if !runner.waited.Load() {
			t.Fatal("failed process was not reaped")
		}
	})
}

// The default runner keeps the whole stderr text. The stand-in program writes
// more than the old 64 KiB stderr limit, and the summary keeps all of it.
func TestUnifiedLogDefaultRunnerKeepsWholeStderr(t *testing.T) {
	dir := t.TempDir()
	want := strings.Repeat("log: diagnostic line\n", 8<<10) + "last line"
	if len(want) <= 64<<10 {
		t.Fatalf("stderr text is %d bytes, want more than 64 KiB", len(want))
	}
	stderrPath := filepath.Join(dir, "stderr.txt")
	if err := os.WriteFile(stderrPath, []byte("\n"+want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "log")
	script := "#!/bin/sh\nexec cat '" + stderrPath + "' >&2\n"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil { // #nosec G306 -- the test program must be executable.
		t.Fatal(err)
	}
	original := unifiedLogBinary
	unifiedLogBinary = program
	t.Cleanup(func() { unifiedLogBinary = original })

	source, handles, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), defaultUnifiedLogRunner, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	result := consumeUnifiedLog(t, handles["unifiedlogs"])
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	got := receiveUnifiedLogResult(t, result)
	if got.summary.Stderr != want {
		t.Errorf("summary.Stderr has %d bytes, want %d bytes of the program stderr", len(got.summary.Stderr), len(want))
	}
}

func TestUnifiedLogSourceCancellationDistinguishesReleaseFromCollectionCancel(t *testing.T) {
	t.Run("default runner marks release before process start", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(errUnifiedLogLastRelease)
		proc, err := defaultUnifiedLogRunner(ctx, nil, nil)
		if proc != nil {
			t.Fatal("default runner returned a process after pre-start release")
		}
		if !errors.Is(err, errUnifiedLogLastRelease) {
			t.Fatalf("default runner error = %v, want last-release cause", err)
		}
	})

	t.Run("release before process start is a successful stop", func(t *testing.T) {
		runnerEntered := make(chan struct{})
		runner := func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
			close(runnerEntered)
			<-ctx.Done()
			return nil, context.Cause(ctx)
		}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, runnerEntered, "Unified Log runner entry")
		source.Release("unifiedlogs")
		if err := receiveUnifiedLogError(t, runResult); err != nil {
			t.Fatalf("Run() after release during start = %v, want nil", err)
		}
	})

	t.Run("release does not hide an independent start error", func(t *testing.T) {
		errStart := errors.New("independent start failure")
		runnerEntered := make(chan struct{})
		runner := func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
			close(runnerEntered)
			<-ctx.Done()
			return nil, errStart
		}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, runnerEntered, "Unified Log runner entry")
		source.Release("unifiedlogs")
		runErr := receiveUnifiedLogError(t, runResult)
		assertUnifiedLogSourceError(t, runErr, collection.UnifiedLogErrorStart, errStart)
		if errors.Is(runErr, errUnifiedLogLastRelease) {
			t.Fatalf("Run() after concurrent start failure retained last-release error: %v", runErr)
		}
	})

	t.Run("release does not hide an independent read error", func(t *testing.T) {
		errRead := errors.New("independent read failure")
		stdout, writer := io.Pipe()
		runnerEntered := make(chan struct{})
		runner := func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
			close(runnerEntered)
			return &unifiedLogProcess{
				stdout: stdout,
				wait: func() error {
					<-ctx.Done()
					return context.Cause(ctx)
				},
				stderr: func() string { return "" },
			}, nil
		}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, runnerEntered, "Unified Log runner entry")
		source.Release("unifiedlogs")
		if err := writer.CloseWithError(errRead); err != nil {
			t.Fatal(err)
		}
		runErr := receiveUnifiedLogError(t, runResult)
		assertUnifiedLogSourceError(t, runErr, collection.UnifiedLogErrorRead, errRead)
		if errors.Is(runErr, errUnifiedLogLastRelease) {
			t.Fatalf("Run() after concurrent read failure retained last-release error: %v", runErr)
		}
		if _, joined := runErr.(interface{ Unwrap() []error }); joined {
			t.Fatalf("Run() after concurrent read failure = %v, want one read-phase error", runErr)
		}
	})

	t.Run("release does not hide an independent wait error", func(t *testing.T) {
		errWait := errors.New("independent wait failure")
		waitStarted := make(chan struct{})
		allowWait := make(chan struct{})
		runner := func(context.Context, []string, []string) (*unifiedLogProcess, error) {
			return &unifiedLogProcess{
				stdout: io.NopCloser(strings.NewReader("")),
				wait: func() error {
					close(waitStarted)
					<-allowWait
					return errWait
				},
				stderr: func() string { return "" },
			}, nil
		}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, waitStarted, "Unified Log process wait")
		source.Release("unifiedlogs")
		close(allowWait)
		runErr := receiveUnifiedLogError(t, runResult)
		assertUnifiedLogSourceError(t, runErr, collection.UnifiedLogErrorWait, errWait)
		if errors.Is(runErr, errUnifiedLogLastRelease) {
			t.Fatalf("Run() after concurrent wait failure retained last-release error: %v", runErr)
		}
		if _, joined := runErr.(interface{ Unwrap() []error }); joined {
			t.Fatalf("Run() after concurrent wait failure = %v, want one wait-phase error", runErr)
		}
	})

	t.Run("last release is a successful stop", func(t *testing.T) {
		started := make(chan struct{})
		runner := blockingUnifiedLogRunner(started)
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, started, "Unified Log process start")
		source.Release("unifiedlogs")
		if err := receiveUnifiedLogError(t, runResult); err != nil {
			t.Fatalf("Run() after last release = %v, want nil", err)
		}
	})

	t.Run("collection cancellation remains contextual", func(t *testing.T) {
		started := make(chan struct{})
		runner := blockingUnifiedLogRunner(started)
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithCancel(t.Context())
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(runCtx) }()
		waitUnifiedLogSignal(t, started, "Unified Log process start")
		cancel()
		if err := receiveUnifiedLogError(t, runResult); !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() after collection cancellation = %v, want context.Canceled", err)
		}
	})
}

// TestUnifiedLogPrepareCancellationIsNotSourceFailure covers R12: a Prepare
// that fails only because the caller or collection context is cancelled
// returns the cancellation. It is not a prepare-phase source error and it
// sends no terminal summary with a PrepareError.
func TestUnifiedLogPrepareCancellationIsNotSourceFailure(t *testing.T) {
	prepareCause := errors.New("prepare canceled")

	t.Run("caller context cancelled", func(t *testing.T) {
		runner := &unifiedLogRunnerCapture{}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner.run, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		prepareCtx, cancel := context.WithCancelCause(t.Context())
		cancel(prepareCause)
		err = source.Prepare(prepareCtx)
		assertUnifiedLogPrepareCancelled(t, source, err, prepareCause)
		if runner.calls != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.calls)
		}
	})

	t.Run("collection context cancelled", func(t *testing.T) {
		runner := &unifiedLogRunnerCapture{}
		collectionCtx, cancel := context.WithCancelCause(t.Context())
		source, _, err := newUnifiedLogSource(collectionCtx, singleAllUnifiedLogRequest(), runner.run, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		cancel(prepareCause)
		err = source.Prepare(t.Context())
		assertUnifiedLogPrepareCancelled(t, source, err, prepareCause)
		if runner.calls != 0 {
			t.Fatalf("runner calls = %d, want 0", runner.calls)
		}
	})
}

func assertUnifiedLogPrepareCancelled(t *testing.T, source *unifiedLogSource, err, cause error) {
	t.Helper()
	var sourceErr *collection.UnifiedLogSourceError
	if errors.As(err, &sourceErr) {
		t.Fatalf("Prepare() error = %v, want the cancellation, not a source error", err)
	}
	if !errors.Is(err, cause) {
		t.Fatalf("Prepare() error = %v, want cause %v", err, cause)
	}
	for _, consumer := range source.consumers {
		select {
		case delivery := <-consumer.queue:
			if delivery.terminal && delivery.summary.PrepareError != "" {
				t.Fatalf("consumer %s terminal summary PrepareError = %q after cancellation, want none",
					consumer.moduleName, delivery.summary.PrepareError)
			}
		default:
		}
	}
}

// TestUnifiedLogSourceCollectionCancelIsNotSourceFailure covers R12: when the
// collection context is cancelled, the stopped log process and the cancelled
// read are not source failures. An independent failure stays a source error.
func TestUnifiedLogSourceCollectionCancelIsNotSourceFailure(t *testing.T) {
	// killedOnCancelRunner fakes a log process that the cancellation stops:
	// stdout closes with the cancel cause and wait returns the exec-style
	// error of a killed process.
	killedOnCancelRunner := func(started chan<- struct{}) unifiedLogRunner {
		return func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
			stdout, writer := io.Pipe()
			close(started)
			go func() {
				<-ctx.Done()
				_ = writer.CloseWithError(context.Cause(ctx))
			}()
			return &unifiedLogProcess{
				stdout: stdout,
				wait: func() error {
					<-ctx.Done()
					return errors.New("signal: killed")
				},
				stderr: func() string { return "" },
			}, nil
		}
	}

	t.Run("collection cancel while the process runs", func(t *testing.T) {
		started := make(chan struct{})
		collectionCtx, cancelCollection := context.WithCancel(t.Context())
		source, _, err := newUnifiedLogSource(collectionCtx, singleAllUnifiedLogRequest(), killedOnCancelRunner(started), 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, started, "Unified Log process start")
		cancelCollection()
		runErr := receiveUnifiedLogError(t, runResult)
		var sourceErr *collection.UnifiedLogSourceError
		if errors.As(runErr, &sourceErr) {
			t.Fatalf("Run() after collection cancel = %v, want the cancellation, not a source error", runErr)
		}
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run() after collection cancel = %v, want context.Canceled", runErr)
		}
		assertNoUnifiedLogTerminalFailure(t, source)
	})

	t.Run("collection cancel before the process starts", func(t *testing.T) {
		runnerEntered := make(chan struct{})
		runner := func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
			close(runnerEntered)
			<-ctx.Done()
			return nil, context.Cause(ctx)
		}
		collectionCtx, cancelCollection := context.WithCancel(t.Context())
		source, _, err := newUnifiedLogSource(collectionCtx, singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, runnerEntered, "Unified Log runner entry")
		cancelCollection()
		runErr := receiveUnifiedLogError(t, runResult)
		var sourceErr *collection.UnifiedLogSourceError
		if errors.As(runErr, &sourceErr) {
			t.Fatalf("Run() after collection cancel during start = %v, want the cancellation, not a source error", runErr)
		}
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run() after collection cancel during start = %v, want context.Canceled", runErr)
		}
		assertNoUnifiedLogTerminalFailure(t, source)
	})

	t.Run("independent wait error while the collection is live", func(t *testing.T) {
		errWait := errors.New("independent wait failure")
		runner := func(context.Context, []string, []string) (*unifiedLogProcess, error) {
			return &unifiedLogProcess{
				stdout: io.NopCloser(strings.NewReader("")),
				wait:   func() error { return errWait },
				stderr: func() string { return "" },
			}, nil
		}
		source, _, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runErr := source.Run(t.Context())
		assertUnifiedLogSourceError(t, runErr, collection.UnifiedLogErrorWait, errWait)
		summary := receiveUnifiedLogTerminalSummary(t, source)
		if !strings.Contains(summary.WaitError, errWait.Error()) {
			t.Fatalf("terminal summary WaitError = %q, want %q", summary.WaitError, errWait)
		}
	})

	t.Run("independent wait error after collection cancel", func(t *testing.T) {
		errWait := errors.New("independent wait failure")
		started := make(chan struct{})
		runner := func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
			close(started)
			return &unifiedLogProcess{
				stdout: io.NopCloser(strings.NewReader("")),
				wait: func() error {
					<-ctx.Done()
					return errWait
				},
				stderr: func() string { return "" },
			}, nil
		}
		collectionCtx, cancelCollection := context.WithCancel(t.Context())
		source, _, err := newUnifiedLogSource(collectionCtx, singleAllUnifiedLogRequest(), runner, 4)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = source.Close() })
		if err := source.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
		runResult := make(chan error, 1)
		go func() { runResult <- source.Run(t.Context()) }()
		waitUnifiedLogSignal(t, started, "Unified Log process start")
		cancelCollection()
		runErr := receiveUnifiedLogError(t, runResult)
		assertUnifiedLogSourceError(t, runErr, collection.UnifiedLogErrorWait, errWait)
		summary := receiveUnifiedLogTerminalSummary(t, source)
		if !strings.Contains(summary.WaitError, errWait.Error()) {
			t.Fatalf("terminal summary WaitError = %q, want %q", summary.WaitError, errWait)
		}
	})
}

// assertNoUnifiedLogTerminalFailure fails when Run sent a terminal summary
// with a source failure to a consumer queue.
func assertNoUnifiedLogTerminalFailure(t *testing.T, source *unifiedLogSource) {
	t.Helper()
	for _, consumer := range source.consumers {
		for {
			select {
			case delivery := <-consumer.queue:
				if !delivery.terminal {
					continue
				}
				s := delivery.summary
				if s.StartError != "" || s.ReadError != "" || s.WaitError != "" {
					t.Fatalf("consumer %s terminal summary has a source failure after collection cancel: start=%q read=%q wait=%q",
						consumer.moduleName, s.StartError, s.ReadError, s.WaitError)
				}
				continue
			default:
			}
			break
		}
	}
}

// receiveUnifiedLogTerminalSummary returns the terminal summary that Run sent
// to the first consumer queue.
func receiveUnifiedLogTerminalSummary(t *testing.T, source *unifiedLogSource) collection.UnifiedLogSummary {
	t.Helper()
	for {
		select {
		case delivery := <-source.consumers[0].queue:
			if delivery.terminal {
				return delivery.summary
			}
		default:
			t.Fatal("no terminal Unified Log summary in the consumer queue")
			return collection.UnifiedLogSummary{}
		}
	}
}

func TestUnifiedLogReleaseWaitClassification(t *testing.T) {
	t.Run("independent exit is preserved", func(t *testing.T) {
		err := exec.Command("/bin/sh", "-c", "exit 42").Run()
		if err == nil {
			t.Fatal("independent failing process returned nil")
		}
		if unifiedLogWaitWasReleaseKill(err, true) {
			t.Fatalf("independent process exit = %v, classified as release kill", err)
		}
	})

	t.Run("SIGKILL after release is owned", func(t *testing.T) {
		err := exec.Command("/bin/sh", "-c", "kill -9 $$").Run()
		if err == nil {
			t.Fatal("SIGKILL process returned nil")
		}
		if !unifiedLogWaitWasReleaseKill(err, true) {
			t.Fatalf("SIGKILL process exit = %v, want release-kill classification", err)
		}
	})
}

func TestFocusedLogLifetime(t *testing.T) {
	started := make(chan struct{})
	stdout, writer := io.Pipe()
	runner := func(context.Context, []string, []string) (*unifiedLogProcess, error) {
		close(started)
		return &unifiedLogProcess{
			stdout: stdout,
			wait:   func() error { return nil },
			stderr: func() string { return "" },
		}, nil
	}
	request := unifiedLogRequest{
		interests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices},
		end:       time.Unix(1, 0),
		consumers: []sourceConsumer{{
			moduleName:          "connected_devices",
			unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices},
		}},
	}
	source, handles, err := newUnifiedLogSource(t.Context(), request, runner, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	t.Cleanup(func() { _ = writer.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	result := consumeUnifiedLog(t, handles["connected_devices"])
	runResult := make(chan error, 1)
	go func() { runResult <- source.Run(t.Context()) }()
	waitUnifiedLogSignal(t, started, "focused Unified Log process start")

	select {
	case err := <-runResult:
		t.Fatalf("focused Run() ended before source completion: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := receiveUnifiedLogError(t, runResult); err != nil {
		t.Fatalf("focused Run() error = %v, want nil", err)
	}
	got := receiveUnifiedLogResult(t, result)
	if got.err != nil || got.summary.ReadError != "" || got.summary.WaitError != "" {
		t.Fatalf("focused terminal result = %+v, %v", got.summary, got.err)
	}
}

func TestUnifiedLogPrepareDoesNotStartSource(t *testing.T) {
	runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(""))}
	source, _ := newSingleAllUnifiedLogSource(t, runner)
	runner.mu.Lock()
	calls := runner.calls
	runner.mu.Unlock()
	if calls != 0 {
		t.Fatalf("runner calls after Prepare = %d, want 0", calls)
	}
	if defaultResourceProviders().unifiedLog == nil {
		t.Fatal("default Unified Log provider is nil")
	}
	if err := source.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

type unifiedLogErrorReadCloser struct {
	data []byte
	err  error
	done bool
}

func (r *unifiedLogErrorReadCloser) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return copy(p, r.data), r.err
}

func (*unifiedLogErrorReadCloser) Close() error { return nil }

func newSingleAllUnifiedLogSource(t *testing.T, runner *unifiedLogRunnerCapture) (*unifiedLogSource, map[string]collection.UnifiedLogHandle) {
	t.Helper()
	source, handles, err := newUnifiedLogSource(t.Context(), singleAllUnifiedLogRequest(), runner.run, 4)
	if err != nil {
		t.Fatalf("newUnifiedLogSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	return source, handles
}

func singleAllUnifiedLogRequest() unifiedLogRequest {
	return unifiedLogRequest{
		interests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		end:       time.Unix(1, 0),
		consumers: []sourceConsumer{{
			moduleName:          "unifiedlogs",
			unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		}},
	}
}

func blockingUnifiedLogRunner(started chan<- struct{}) unifiedLogRunner {
	return func(ctx context.Context, _ []string, _ []string) (*unifiedLogProcess, error) {
		stdout, writer := io.Pipe()
		close(started)
		go func() {
			<-ctx.Done()
			_ = writer.CloseWithError(context.Cause(ctx))
		}()
		return &unifiedLogProcess{
			stdout: stdout,
			wait: func() error {
				<-ctx.Done()
				return context.Cause(ctx)
			},
			stderr: func() string { return "" },
		}, nil
	}
}

func consumeUnifiedLog(t *testing.T, handle collection.UnifiedLogHandle) <-chan unifiedLogConsumeResult {
	t.Helper()
	result := make(chan unifiedLogConsumeResult, 1)
	go func() {
		var items []unifiedLogTestCapture
		summary, err := handle.Consume(t.Context(), func(item collection.UnifiedLogItem) error {
			items = append(items, captureUnifiedLogItem(item))
			return nil
		})
		result <- unifiedLogConsumeResult{items: items, summary: summary, err: err}
	}()
	return result
}

func captureUnifiedLogItem(item collection.UnifiedLogItem) unifiedLogTestCapture {
	return unifiedLogTestCapture{
		kind:       item.Kind(),
		fields:     item.Fields(),
		raw:        slices.Clone(item.Raw()),
		parseError: item.ParseError(),
	}
}

func captureKinds(items []unifiedLogTestCapture) []collection.UnifiedLogItemKind {
	kinds := make([]collection.UnifiedLogItemKind, len(items))
	for i, item := range items {
		kinds[i] = item.kind
	}
	return kinds
}

func assertUnifiedLogSourceSummary(t *testing.T, summary collection.UnifiedLogSummary) {
	t.Helper()
	if summary.SourceLines != 4 || summary.SourceEntries != 2 || summary.SourceMalformed != 1 || summary.SourceTrailers != 1 {
		t.Errorf("source summary = %+v", summary)
	}
	if !summary.SourceCountSet || summary.SourceReportedCount != 2 {
		t.Errorf("source trailer count = %d/%v, want 2/true", summary.SourceReportedCount, summary.SourceCountSet)
	}
}

func assertUnifiedLogSourceError(t *testing.T, err error, phase collection.UnifiedLogErrorPhase, cause error) {
	t.Helper()
	var sourceErr *collection.UnifiedLogSourceError
	if !errors.As(err, &sourceErr) {
		t.Fatalf("error = %T %v, want *collection.UnifiedLogSourceError", err, err)
	}
	if sourceErr.Phase != phase {
		t.Errorf("source error phase = %q, want %q", sourceErr.Phase, phase)
	}
	if !errors.Is(err, cause) {
		t.Errorf("source error = %v, want cause %v", err, cause)
	}
}

func assertJoinedUnifiedLogSourcePhases(t *testing.T, err error, want ...collection.UnifiedLogErrorPhase) {
	t.Helper()
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("error = %T %v, want joined source errors", err, err)
	}
	children := joined.Unwrap()
	if len(children) != len(want) {
		t.Fatalf("joined errors = %d, want %d", len(children), len(want))
	}
	for i, child := range children {
		var sourceErr *collection.UnifiedLogSourceError
		if !errors.As(child, &sourceErr) {
			t.Fatalf("joined error %d = %T %v, want *collection.UnifiedLogSourceError", i, child, child)
		}
		if sourceErr.Phase != want[i] {
			t.Errorf("joined error %d phase = %q, want %q", i, sourceErr.Phase, want[i])
		}
	}
}

func receiveUnifiedLogResult(t *testing.T, result <-chan unifiedLogConsumeResult) unifiedLogConsumeResult {
	t.Helper()
	select {
	case got := <-result:
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Unified Log consumer")
		return unifiedLogConsumeResult{}
	}
}

func receiveUnifiedLogError(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Unified Log source")
		return nil
	}
}

func waitUnifiedLogSignal(t *testing.T, signal <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func containsUnifiedLogArg(args []string, want string) bool {
	return slices.Contains(args, want)
}

func unifiedLogArgValue(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func TestUnifiedLogQueryScopesResolvesFocusedSets(t *testing.T) {
	scopes, err := unifiedLogQueryScopes([]collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices})
	if err != nil || len(scopes) != 1 || scopes[0] != collection.UnifiedLogInterestConnectedDevices {
		t.Fatalf("single focused scopes = %v err = %v", scopes, err)
	}
	scopes, err = unifiedLogQueryScopes([]collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands})
	if err != nil || len(scopes) != 1 || scopes[0] != collection.UnifiedLogInterestSudoCommands {
		t.Fatalf("sudo scopes = %v err = %v", scopes, err)
	}
	if got := unifiedLogPrimaryScope(scopes); got != collection.UnifiedLogInterestSudoCommands {
		t.Errorf("sudo primary scope = %v, want sudo_commands", got)
	}
	scopes, err = unifiedLogQueryScopes([]collection.UnifiedLogInterest{
		collection.UnifiedLogInterestSudoCommands,
		collection.UnifiedLogInterestConnectedDevices,
	})
	if err != nil {
		t.Fatalf("combined scopes error = %v", err)
	}
	want := []collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
		collection.UnifiedLogInterestSudoCommands,
	}
	if !slices.Equal(scopes, want) {
		t.Fatalf("combined scopes = %v, want %v", scopes, want)
	}
	if got := unifiedLogPrimaryScope(scopes); got != 0 {
		t.Errorf("combined primary scope = %v, want zero", got)
	}
	scopes, err = unifiedLogQueryScopes([]collection.UnifiedLogInterest{
		collection.UnifiedLogInterestAll,
		collection.UnifiedLogInterestSudoCommands,
	})
	if err != nil || len(scopes) != 1 || scopes[0] != collection.UnifiedLogInterestAll {
		t.Fatalf("all subsumes focused: scopes = %v err = %v", scopes, err)
	}
	if got := unifiedLogPrimaryScope(scopes); got != collection.UnifiedLogInterestAll {
		t.Errorf("all primary scope = %v, want all", got)
	}
	if _, err := unifiedLogQueryScopes(nil); err == nil {
		t.Fatal("empty interests must error")
	}
}

func TestUnifiedLogArgsCombinesFocusedPredicates(t *testing.T) {
	end := time.Date(2026, 8, 27, 15, 0, 0, 0, time.UTC)
	sudoOnly := unifiedLogArgs([]collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands}, end)
	if got := unifiedLogArgValue(sudoOnly, "--predicate"); got != unifiedLogSudoPredicate {
		t.Fatalf("sudo predicate = %q", got)
	}
	combined := unifiedLogArgs([]collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
		collection.UnifiedLogInterestSudoCommands,
	}, end)
	got := unifiedLogArgValue(combined, "--predicate")
	if !strings.Contains(got, "("+unifiedLogConnectedDevicesPredicate+") OR ("+unifiedLogSudoPredicate+")") {
		t.Fatalf("combined predicate = %q", got)
	}
}

func TestUnifiedLogSudoCandidateMatchesFocusedFieldRules(t *testing.T) {
	sudoEntry := func(process string, message string, extra map[string]any) map[string]any {
		fields := map[string]any{
			"eventType":    "logEvent",
			"process":      process,
			"eventMessage": message,
		}
		for k, v := range extra {
			fields[k] = v
		}
		return fields
	}
	if !unifiedLogSudoCandidate(sudoEntry("sudo", "user : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", nil)) {
		t.Error("sudo COMMAND entry must match")
	}
	if unifiedLogSudoCandidate(sudoEntry("sudo", "user opened a session", nil)) {
		t.Error("sudo entry without COMMAND= must not match")
	}
	// Split notices: a long working directory can push COMMAND= out of the
	// initial part, and continuation parts carry no field prefix.
	for _, message := range []string{
		"    user : TTY=ttys001 ;",
		"    user : user NOT in sudoers ; TTY=ttys001 ;",
		"    user : PWD=/Users/user/" + strings.Repeat("d", 900),
		"    user : TTY=ttys001 ; PWD=/Users/user/" + strings.Repeat("d", 900),
		"    user : (command continued) arg2 arg3",
	} {
		if !unifiedLogSudoCandidate(sudoEntry("sudo", message, nil)) {
			t.Errorf("sudo split-notice part %.40q must match", message)
		}
		if unifiedLogSudoCandidate(sudoEntry("tccd", message, nil)) {
			t.Errorf("non-sudo text %.40q must not match", message)
		}
	}
	// The sudo-only query runs the predicate alone (no Go matcher), so every
	// arm must be present in it.
	// Bare TTY=/PWD= substrings in unrelated sudo lines are not routed.
	if unifiedLogSudoCandidate(sudoEntry("sudo", "pam_unix(sudo:auth): authentication failure; TTY=ttys001", nil)) {
		t.Error("sudo line with an unanchored TTY= must not match")
	}
	for _, arm := range []string{
		`eventMessage CONTAINS "COMMAND="`,
		`eventMessage CONTAINS " : TTY="`,
		`eventMessage CONTAINS " ; TTY="`,
		`eventMessage CONTAINS " : PWD="`,
		`eventMessage CONTAINS " ; PWD="`,
		`eventMessage CONTAINS "(command continued)"`,
	} {
		if !strings.Contains(unifiedLogSudoPredicate, arm) {
			t.Errorf("sudo predicate %q lacks %s", unifiedLogSudoPredicate, arm)
		}
	}
	if !strings.Contains(unifiedLogSudoPredicate, `process == "sudo" AND (`) || !strings.HasSuffix(unifiedLogSudoPredicate, ")") {
		t.Errorf("sudo predicate %q must parenthesize its message arms", unifiedLogSudoPredicate)
	}
	if unifiedLogSudoCandidate(sudoEntry("tccd", "user : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", nil)) {
		t.Error("non-sudo process must not match")
	}
	if unifiedLogSudoCandidate(sudoEntry("sudo", "user : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", map[string]any{"eventType": "logArchive"})) {
		t.Error("non-logEvent entry must not match")
	}
	// processImagePath fallback for streams without a bare process name.
	if !unifiedLogSudoCandidate(map[string]any{
		"eventType":        "logEvent",
		"processImagePath": "/usr/bin/sudo",
		"eventMessage":     "user : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
	}) {
		t.Error("sudo processImagePath entry must match")
	}
}

func TestUnifiedLogRouteDecisionMultiInterestConsumer(t *testing.T) {
	source := &unifiedLogSource{query: collection.UnifiedLogQuery{
		Scopes: []collection.UnifiedLogInterest{
			collection.UnifiedLogInterestConnectedDevices,
			collection.UnifiedLogInterestSudoCommands,
		},
	}}
	both := &unifiedLogConsumer{interests: []collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
		collection.UnifiedLogInterestSudoCommands,
	}}
	sudoEntry := map[string]any{
		"eventType":    "logEvent",
		"process":      "sudo",
		"eventMessage": "alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
	}
	deviceEntry := map[string]any{
		"eventType":    "logEvent",
		"process":      "kernel",
		"eventMessage": "USB device attached",
	}
	unrelated := map[string]any{
		"eventType":    "logEvent",
		"process":      "loginwindow",
		"eventMessage": "session started",
	}

	// A consumer declaring both focused interests receives the union of its
	// matchers: each interest's entries route, and neither short-circuits the
	// other.
	if route, unroutable := source.routeDecision(both, collection.UnifiedLogItemEntry, sudoEntry); !route || unroutable {
		t.Errorf("multi-interest consumer sudo entry route = %v unroutable = %v, want true/false", route, unroutable)
	}
	if route, _ := source.routeDecision(both, collection.UnifiedLogItemEntry, deviceEntry); !route {
		t.Error("multi-interest consumer device entry must route")
	}
	if route, _ := source.routeDecision(both, collection.UnifiedLogItemEntry, unrelated); route {
		t.Error("multi-interest consumer unrelated entry must not route")
	}
	// A combined source cannot classify a malformed line, so it routes it.
	if route, unroutable := source.routeDecision(both, collection.UnifiedLogItemMalformed, nil); !route || unroutable {
		t.Errorf("multi-interest consumer malformed line route = %v unroutable = %v, want true/false", route, unroutable)
	}

	// Single-interest consumers still never receive the other interest's
	// entries from a combined source.
	devicesOnly := &unifiedLogConsumer{interests: []collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
	}}
	if route, _ := source.routeDecision(devicesOnly, collection.UnifiedLogItemEntry, sudoEntry); route {
		t.Error("devices-only consumer must not receive sudo entries")
	}
}

func TestUnifiedLogQueryReturnsIndependentScopes(t *testing.T) {
	request := unifiedLogRequest{
		interests: []collection.UnifiedLogInterest{
			collection.UnifiedLogInterestConnectedDevices,
			collection.UnifiedLogInterestSudoCommands,
		},
		end: time.Date(2026, 8, 27, 15, 0, 0, 0, time.UTC),
		consumers: []sourceConsumer{{
			moduleName:          "sudo_history",
			unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
		}},
	}
	source, handles, err := newUnifiedLogSource(t.Context(), request, func(context.Context, []string, []string) (*unifiedLogProcess, error) {
		return nil, nil
	}, 4)
	if err != nil {
		t.Fatalf("newUnifiedLogSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })

	first := handles["sudo_history"].Query()
	if len(first.Scopes) != 2 || first.Scope != 0 {
		t.Fatalf("combined query scopes = %v, scope = %v, want 2 scopes and zero scope", first.Scopes, first.Scope)
	}
	// A consumer mutating the returned slice must not change provider
	// routing state seen by later queries.
	first.Scopes[0] = collection.UnifiedLogInterestAll
	second := handles["sudo_history"].Query()
	if second.Scopes[0] != collection.UnifiedLogInterestConnectedDevices {
		t.Fatalf("mutated query leaked into provider state: %v", second.Scopes)
	}
}

// gapSourceLines is a sudo notice, an undecodable line, a device entry, a
// sudo continuation part, and the trailer.
func gapSourceLines() []string {
	return []string{
		`{"timestamp":"2026-08-27 10:00:00.000000+0000","eventType":"logEvent","process":"sudo","eventMessage":"alice : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/vim /etc/a"}`,
		`bad-sudo-line`,
		`{"timestamp":"2026-08-27 10:00:00.000050+0000","eventType":"logEvent","process":"kernel","eventMessage":"USB device attached"}`,
		`{"timestamp":"2026-08-27 10:00:00.000100+0000","eventType":"logEvent","process":"sudo","eventMessage":"alice : (command continued) /etc/b"}`,
		`{"finished":1,"count":3}`,
	}
}

// runUnifiedLogSource runs one source over stdout and returns each consumer's
// delivered items and terminal summary.
func runUnifiedLogSource(t *testing.T, stdout string, interests []collection.UnifiedLogInterest, consumers []sourceConsumer) map[string]unifiedLogConsumeResult {
	t.Helper()
	runner := &unifiedLogRunnerCapture{stdout: io.NopCloser(strings.NewReader(stdout))}
	source, handles, err := newUnifiedLogSource(t.Context(), unifiedLogRequest{
		interests: interests,
		end:       time.Date(2026, 8, 27, 17, 0, 0, 0, time.UTC),
		consumers: consumers,
	}, runner.run, 4)
	if err != nil {
		t.Fatalf("newUnifiedLogSource() error = %v", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if err := source.Prepare(t.Context()); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	pending := map[string]<-chan unifiedLogConsumeResult{}
	for _, consumer := range consumers {
		pending[consumer.moduleName] = consumeUnifiedLog(t, handles[consumer.moduleName])
	}
	if err := source.Run(t.Context()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	results := map[string]unifiedLogConsumeResult{}
	for name, result := range pending {
		got := receiveUnifiedLogResult(t, result)
		if got.err != nil {
			t.Fatalf("%s Consume() error = %v", name, got.err)
		}
		results[name] = got
	}
	return results
}

func sudoConsumerForTest() sourceConsumer {
	return sourceConsumer{moduleName: "sudo_history", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands}}
}

func devicesConsumerForTest() sourceConsumer {
	return sourceConsumer{moduleName: "connected_devices", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}}
}

// On a broad source, a sudo-interest consumer whose routing withholds a
// malformed source line receives one payload-free gap control at that line's
// position, before any later entry. A consumer that receives the malformed
// line itself, including every consumer of a combined source, gets no
// control. Controls are not source, routed or malformed lines.
func TestUnifiedLogSourceGapControlRecipients(t *testing.T) {
	const (
		entry     = collection.UnifiedLogItemEntry
		malformed = collection.UnifiedLogItemMalformed
		trailer   = collection.UnifiedLogItemTrailer
		gap       = collection.UnifiedLogItemGap
	)
	all := sourceConsumer{moduleName: "unifiedlogs", unifiedLogInterests: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}}
	both := sourceConsumer{moduleName: "both", unifiedLogInterests: []collection.UnifiedLogInterest{
		collection.UnifiedLogInterestConnectedDevices,
		collection.UnifiedLogInterestSudoCommands,
	}}
	type want struct {
		kinds           []collection.UnifiedLogItemKind
		routedMalformed int
		unroutable      int
	}
	for _, tc := range []struct {
		name      string
		interests []collection.UnifiedLogInterest
		consumers []sourceConsumer
		want      map[string]want
	}{
		{
			name: "combined focused source",
			interests: []collection.UnifiedLogInterest{
				collection.UnifiedLogInterestConnectedDevices,
				collection.UnifiedLogInterestSudoCommands,
			},
			consumers: []sourceConsumer{devicesConsumerForTest(), sudoConsumerForTest(), both},
			want: map[string]want{
				"connected_devices": {kinds: []collection.UnifiedLogItemKind{malformed, entry}, routedMalformed: 1},
				"sudo_history":      {kinds: []collection.UnifiedLogItemKind{entry, malformed, entry}, routedMalformed: 1},
				"both":              {kinds: []collection.UnifiedLogItemKind{entry, malformed, entry, entry}, routedMalformed: 1},
			},
		},
		{
			name: "broad source with focused consumers",
			interests: []collection.UnifiedLogInterest{
				collection.UnifiedLogInterestAll,
				collection.UnifiedLogInterestConnectedDevices,
				collection.UnifiedLogInterestSudoCommands,
			},
			consumers: []sourceConsumer{all, devicesConsumerForTest(), sudoConsumerForTest(), both},
			want: map[string]want{
				"unifiedlogs":       {kinds: []collection.UnifiedLogItemKind{entry, malformed, entry, entry, trailer}, routedMalformed: 1},
				"connected_devices": {kinds: []collection.UnifiedLogItemKind{entry}, unroutable: 1},
				"sudo_history":      {kinds: []collection.UnifiedLogItemKind{entry, gap, entry}, unroutable: 1},
				"both":              {kinds: []collection.UnifiedLogItemKind{entry, gap, entry, entry}, unroutable: 1},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := gapSourceLines()
			results := runUnifiedLogSource(t, strings.Join(lines, "\n"), tc.interests, tc.consumers)
			for _, consumer := range tc.consumers {
				name := consumer.moduleName
				want := tc.want[name]
				got := results[name]
				if kinds := captureKinds(got.items); !slices.Equal(kinds, want.kinds) {
					t.Errorf("%s item kinds = %v, want %v", name, kinds, want.kinds)
				}
				s := got.summary
				// Source counters describe the command's lines only.
				if s.SourceLines != len(lines) || s.SourceMalformed != 1 || s.SourceTrailers != 1 {
					t.Errorf("%s source summary = %+v, want %d lines, 1 malformed, 1 trailer", name, s, len(lines))
				}
				wantRouted := 0
				for _, kind := range want.kinds {
					if kind != gap {
						wantRouted++
					}
				}
				if s.RoutedLines != wantRouted || s.RoutedMalformed != want.routedMalformed || s.UnroutableMalformed != want.unroutable {
					t.Errorf("%s routed lines/malformed/unroutable = %d/%d/%d, want %d/%d/%d", name,
						s.RoutedLines, s.RoutedMalformed, s.UnroutableMalformed, wantRouted, want.routedMalformed, want.unroutable)
				}
			}
		})
	}
}

// A combined focused source delivers each malformed line, unchanged, to every
// consumer that is reading, as the provider reads it: an undecodable line
// keeps its raw bytes and parse error, and a line longer than the reader
// buffer keeps all its bytes. Each reader counts the line as routed
// malformed and gets no gap control or unroutable count. A consumer whose
// callback failed is skipped. A cancellation while the provider waits on a
// full queue fails the route. The consumer that owns that queue does not count
// the line, and a later consumer does not receive it.
func TestUnifiedLogSourceCombinedMalformedReachesEveryReader(t *testing.T) {
	long := strings.Repeat("x", 128<<10)
	for _, tc := range []struct {
		name string
		line string
	}{
		{name: "undecodable line", line: "not-json"},
		{name: "long line", line: long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item, _ := combinedTestItem(t, tc.line)
			if item.Kind() != collection.UnifiedLogItemMalformed {
				t.Fatalf("newUnifiedLogItem() kind = %v, want malformed", item.Kind())
			}
			if item.ParseError() == "" {
				t.Fatal("newUnifiedLogItem() parse error is empty, want one")
			}
			source := combinedTestSource()
			if err := source.routeItem(t.Context(), item, nil); err != nil {
				t.Fatalf("routeItem() error = %v", err)
			}
			for _, consumer := range source.consumers {
				assertCombinedMalformed(t, consumer, item, tc.line)
			}
		})
	}
	t.Run("consumer stopped by its callback", func(t *testing.T) {
		source, handles, err := newUnifiedLogSource(t.Context(), unifiedLogRequest{
			interests: []collection.UnifiedLogInterest{
				collection.UnifiedLogInterestConnectedDevices,
				collection.UnifiedLogInterestSudoCommands,
			},
			end:       time.Unix(1, 0),
			consumers: []sourceConsumer{devicesConsumerForTest(), sudoConsumerForTest()},
		}, (&unifiedLogRunnerCapture{}).run, 2)
		if err != nil {
			t.Fatalf("newUnifiedLogSource() error = %v", err)
		}
		t.Cleanup(func() { _ = source.Close() })
		stopErr := errors.New("device consumer stopped")
		stopped := make(chan error, 1)
		go func() {
			_, consumeErr := handles["connected_devices"].Consume(t.Context(), func(collection.UnifiedLogItem) error {
				return stopErr
			})
			stopped <- consumeErr
		}()
		entry, fields := combinedTestItem(t, `{"timestamp":"2026-08-27 10:00:00+0000","eventType":"logEvent","process":"kernel","eventMessage":"USB device attached"}`)
		if entry.Kind() != collection.UnifiedLogItemEntry {
			t.Fatalf("device line kind = %v, want entry", entry.Kind())
		}
		if err := source.routeItem(t.Context(), entry, fields); err != nil {
			t.Fatalf("routeItem(entry) error = %v", err)
		}
		if err := receiveUnifiedLogError(t, stopped); !errors.Is(err, stopErr) {
			t.Fatalf("devices Consume() error = %v, want callback error", err)
		}
		devices := source.byModule["connected_devices"]
		if devices.reading() {
			t.Error("stopped consumer reading() = true, want false")
		}
		malformed, _ := combinedTestItem(t, "not-json")
		if err := source.routeItem(t.Context(), malformed, nil); err != nil {
			t.Fatalf("routeItem(malformed) error = %v", err)
		}
		if got := len(devices.queue); got != 0 {
			t.Errorf("stopped consumer queued %d items after its stop, want 0", got)
		}
		if s := devices.stats; s.routedLines != 1 || s.routedMalformed != 0 || s.unroutableMalformed != 0 {
			t.Errorf("stopped consumer stats = %+v, want only the entry before its stop", s)
		}
		assertCombinedMalformed(t, source.byModule["sudo_history"], malformed, "not-json")
	})
	t.Run("canceled while first queue full", func(t *testing.T) {
		source := combinedTestSource()
		devices, sudo := source.consumers[0], source.consumers[1]
		for len(devices.queue) < cap(devices.queue) {
			devices.queue <- unifiedLogDelivery{}
		}
		backpressureStarted := make(chan struct{})
		source.onBackpressure = func(string) { close(backpressureStarted) }
		errStop := errors.New("collection stopped")
		ctx, cancel := context.WithCancelCause(t.Context())
		malformed, _ := combinedTestItem(t, "not-json")
		result := make(chan error, 1)
		go func() { result <- source.routeItem(ctx, malformed, nil) }()
		waitUnifiedLogSignal(t, backpressureStarted, "first consumer backpressure")
		cancel(errStop)
		if err := receiveUnifiedLogError(t, result); !errors.Is(err, errStop) {
			t.Fatalf("routeItem() error = %v, want cancellation cause", err)
		}
		if got := len(sudo.queue); got != 0 {
			t.Errorf("later consumer queued %d items, want 0", got)
		}
		if sudo.stats != (unifiedLogConsumerStats{}) {
			t.Errorf("later consumer stats = %+v, want none", sudo.stats)
		}
	})
	t.Run("canceled while own queue full", func(t *testing.T) {
		source := combinedTestSource()
		sudo := source.consumers[1]
		for len(sudo.queue) < cap(sudo.queue) {
			sudo.queue <- unifiedLogDelivery{}
		}
		backpressureStarted := make(chan struct{})
		source.onBackpressure = func(string) { close(backpressureStarted) }
		errStop := errors.New("collection stopped")
		ctx, cancel := context.WithCancelCause(t.Context())
		malformed, _ := combinedTestItem(t, "not-json")
		result := make(chan error, 1)
		go func() { result <- source.routeItem(ctx, malformed, nil) }()
		waitUnifiedLogSignal(t, backpressureStarted, "target consumer backpressure")
		cancel(errStop)
		if err := receiveUnifiedLogError(t, result); !errors.Is(err, errStop) {
			t.Fatalf("routeItem() error = %v, want cancellation cause", err)
		}
		if got := sudo.stats.routedMalformed; got != 0 {
			t.Errorf("target consumer routed malformed = %d, want 0", got)
		}
	})
}

// combinedTestItem reads one source line into its item and decoded fields.
func combinedTestItem(t *testing.T, raw string) (collection.UnifiedLogItem, map[string]any) {
	t.Helper()
	line, _, err := readUnifiedLogLine(bufio.NewReader(strings.NewReader(raw + "\n")))
	if err != nil {
		t.Fatalf("readUnifiedLogLine() error = %v", err)
	}
	item, fields, err := newUnifiedLogItem(line)
	if err != nil {
		t.Fatalf("newUnifiedLogItem() error = %v", err)
	}
	return item, fields
}

// combinedTestSource is a combined focused source with a devices consumer and
// a sudo consumer, in that order.
func combinedTestSource() *unifiedLogSource {
	devices, sudo := gapTestConsumer("connected_devices", 2), gapTestConsumer("sudo_history", 2)
	devices.interests = []collection.UnifiedLogInterest{collection.UnifiedLogInterestConnectedDevices}
	return &unifiedLogSource{
		query: collection.UnifiedLogQuery{Scopes: []collection.UnifiedLogInterest{
			collection.UnifiedLogInterestConnectedDevices,
			collection.UnifiedLogInterestSudoCommands,
		}},
		consumers: []*unifiedLogConsumer{devices, sudo},
	}
}

// assertCombinedMalformed checks that the consumer queued only the malformed
// line, unchanged, and counted it as one routed malformed line.
func assertCombinedMalformed(t *testing.T, consumer *unifiedLogConsumer, want collection.UnifiedLogItem, wantRaw string) {
	t.Helper()
	if got := len(consumer.queue); got != 1 {
		t.Errorf("%s queued %d items, want only the malformed line", consumer.moduleName, got)
		return
	}
	got := (<-consumer.queue).item
	if got.Kind() != collection.UnifiedLogItemMalformed {
		t.Errorf("%s item kind = %v, want malformed", consumer.moduleName, got.Kind())
	}
	if string(got.Raw()) != wantRaw {
		t.Errorf("%s raw = %d bytes, want the %d-byte line", consumer.moduleName, len(got.Raw()), len(wantRaw))
	}
	if got.ParseError() != want.ParseError() {
		t.Errorf("%s parse error = %q, want %q", consumer.moduleName, got.ParseError(), want.ParseError())
	}
	if s := consumer.stats; s.routedLines != 1 || s.routedMalformed != 1 || s.unroutableMalformed != 0 {
		t.Errorf("%s stats = %+v, want 1 routed malformed line and 0 unroutable", consumer.moduleName, s)
	}
}

func gapTestMalformedItem(t *testing.T) collection.UnifiedLogItem {
	t.Helper()
	item, err := collection.NewUnifiedLogItem(collection.UnifiedLogItemMalformed, nil, []byte("bad"), "unexpected token")
	if err != nil {
		t.Fatalf("NewUnifiedLogItem(malformed) error = %v", err)
	}
	return item
}

// gapTestSource is a broad source, the only source whose sudo-interest
// consumers withhold malformed lines and receive gap controls.
func gapTestSource(consumers ...*unifiedLogConsumer) *unifiedLogSource {
	return &unifiedLogSource{
		query: collection.UnifiedLogQuery{
			Scope:  collection.UnifiedLogInterestAll,
			Scopes: []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll},
		},
		consumers: consumers,
	}
}

func gapTestConsumer(name string, queueCapacity int) *unifiedLogConsumer {
	return &unifiedLogConsumer{
		moduleName: name,
		interests:  []collection.UnifiedLogInterest{collection.UnifiedLogInterestSudoCommands},
		queue:      make(chan unifiedLogDelivery, queueCapacity),
		done:       make(chan struct{}),
		stopped:    make(chan struct{}),
	}
}

// A full queue delays the control; it never drops it. The wait is a
// measured backpressure event, and the control is still not a routed line.
func TestUnifiedLogRouteItemGapWaitsForQueue(t *testing.T) {
	consumer := gapTestConsumer("sudo_history", 1)
	consumer.queue <- unifiedLogDelivery{}
	source := gapTestSource(consumer)
	backpressureStarted := make(chan struct{})
	source.onBackpressure = func(string) { close(backpressureStarted) }
	malformed := gapTestMalformedItem(t)
	result := make(chan error, 1)
	go func() { result <- source.routeItem(t.Context(), malformed, nil) }()
	waitUnifiedLogSignal(t, backpressureStarted, "gap control backpressure")
	if filler := <-consumer.queue; filler.terminal || filler.item.Kind() != 0 {
		t.Fatalf("first queued delivery = %+v, want the filler", filler)
	}
	if err := receiveUnifiedLogError(t, result); err != nil {
		t.Fatalf("routeItem() error = %v", err)
	}
	select {
	case delivery := <-consumer.queue:
		if delivery.terminal || delivery.item.Kind() != collection.UnifiedLogItemGap {
			t.Fatalf("delivery after backpressure = %+v, want a gap control", delivery)
		}
	default:
		t.Fatal("gap control was dropped under backpressure")
	}
	stats := consumer.stats
	if stats.backpressureEvents != 1 {
		t.Errorf("backpressure events = %d, want 1", stats.backpressureEvents)
	}
	if stats.unroutableMalformed != 1 || stats.routedLines != 0 || stats.routedMalformed != 0 || stats.routedEntries != 0 || stats.routedTrailers != 0 {
		t.Errorf("consumer stats = %+v, want only one unroutable malformed line", stats)
	}
}

// Cancellation while a control waits for queue space fails the route with
// the cancellation cause, as for any item; it does not report success
// without delivering the control. A released consumer is skipped: a released
// all consumer gets no line while the reading all consumer receives it, and a
// released sudo-interest consumer gets no control while another sudo-interest
// consumer receives its control.
func TestUnifiedLogRouteItemGapCancellationAndRelease(t *testing.T) {
	t.Run("canceled while queue full", func(t *testing.T) {
		consumer := gapTestConsumer("sudo_history", 1)
		consumer.queue <- unifiedLogDelivery{}
		source := gapTestSource(consumer)
		backpressureStarted := make(chan struct{})
		source.onBackpressure = func(string) { close(backpressureStarted) }
		errStop := errors.New("collection stopped")
		ctx, cancel := context.WithCancelCause(t.Context())
		malformed := gapTestMalformedItem(t)
		result := make(chan error, 1)
		go func() { result <- source.routeItem(ctx, malformed, nil) }()
		waitUnifiedLogSignal(t, backpressureStarted, "gap control backpressure")
		cancel(errStop)
		if err := receiveUnifiedLogError(t, result); !errors.Is(err, errStop) {
			t.Fatalf("routeItem() error = %v, want cancellation cause", err)
		}
		if got := len(consumer.queue); got != 1 {
			t.Errorf("queue length after cancellation = %d, want only the filler", got)
		}
		if consumer.stats.routedLines != 0 || consumer.stats.unroutableMalformed != 1 {
			t.Errorf("consumer stats = %+v, want one unroutable and no routed line", consumer.stats)
		}
	})
	t.Run("released consumer skipped", func(t *testing.T) {
		released := gapTestConsumer("released", 1)
		released.interests = []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}
		released.detach()
		if released.reading() {
			t.Error("released consumer reading() = true, want false")
		}
		owner := gapTestConsumer("owner", 1)
		owner.interests = []collection.UnifiedLogInterest{collection.UnifiedLogInterestAll}
		releasedGap := gapTestConsumer("released_gap", 1)
		releasedGap.detach()
		if releasedGap.reading() {
			t.Error("released gap consumer reading() = true, want false")
		}
		remaining := gapTestConsumer("remaining", 1)
		source := gapTestSource(released, owner, releasedGap, remaining)
		if err := source.routeItem(t.Context(), gapTestMalformedItem(t), nil); err != nil {
			t.Fatalf("routeItem() error = %v", err)
		}
		if got := len(released.queue) + len(releasedGap.queue); got != 0 {
			t.Errorf("released consumer queue lengths = %d, want 0", got)
		}
		select {
		case delivery := <-owner.queue:
			if delivery.item.Kind() != collection.UnifiedLogItemMalformed || string(delivery.item.Raw()) != "bad" {
				t.Fatalf("all consumer delivery = %+v, want the malformed line", delivery)
			}
		default:
			t.Fatal("all consumer did not receive the malformed line")
		}
		select {
		case delivery := <-remaining.queue:
			if delivery.item.Kind() != collection.UnifiedLogItemGap {
				t.Fatalf("remaining consumer delivery = %+v, want a gap control", delivery)
			}
		default:
			t.Fatal("remaining sudo consumer did not receive the gap control")
		}
	})
}

// unifiedLogDecodeCases are NDJSON lines where the v2 fast path and the v1
// decoder could disagree.
var unifiedLogDecodeCases = []string{
	`{"timestamp":"2026-01-02 03:04:05.000000-0800","eventMessage":"hello"}`,
	`{"finished":1,"count":42}`,
	`{"a":1,"a":2}`,
	`{"a":{"x":1},"a":{"y":2}}`,
	`{"a":[1],"a":[2,3]}`,
	`{"a":"x","a":null}`,
	`{"a":null,"a":1}`,
	`{"a":"x","a":1}`,
	`{"a":{"b":1},"a":{"b":2}}`,
	"{\"bad\":\"\xff\xfe\"}",
	"{\"\xff\":1}",
	`{"big":1e999,"neg":-0,"zero":0,"frac":-1.50E+10}`,
	`{"int":123456789012345678901234567890}`,
	`{"esc":"\u0041\ud800\u2028\"\\"}`,
	`{"nested":{"a":[1,{"b":[true,false,null,"s",-2.5e-3]}],"c":{}}}`,
	` {"a":1} `,
	"\t{\"a\":1}\r",
	`null`,
	` null `,
	`{"a":1}{"b":2}`,
	`{"a":1} {"b":2}`,
	`{"a":1}x`,
	`{"a":1}]`,
	`{"a":1`,
	`{"a":01}`,
	`{"a":1.}`,
	`{"a":tru}`,
	`[1,2]`,
	`"s"`,
	`1`,
	``,
	` `,
	`{}`,
	`{"a":[],"b":{}}`,
	`{"a":"\x"}`,
	"\ufeff{\"a\":1}",
}

func TestUnifiedLogDecodeMatchesV1(t *testing.T) {
	for _, raw := range unifiedLogDecodeCases {
		assertUnifiedLogDecodeMatchesV1(t, []byte(raw))
	}
}

func FuzzUnifiedLogDecodeMatchesV1(f *testing.F) {
	for _, raw := range unifiedLogDecodeCases {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		assertUnifiedLogDecodeMatchesV1(t, raw)
	})
}

// assertUnifiedLogDecodeMatchesV1 checks that newUnifiedLogItem, with its
// fast path, gives the same item and fields as the v1 decoder.
func assertUnifiedLogDecodeMatchesV1(t *testing.T, raw []byte) {
	t.Helper()
	item, fields, err := newUnifiedLogItem(raw)
	wantItem, wantFields, wantErr := decodeUnifiedLogItemV1(raw)
	if (err == nil) != (wantErr == nil) {
		t.Fatalf("%q: error = %v, want %v", raw, err, wantErr)
	}
	if item.Kind() != wantItem.Kind() || item.ParseError() != wantItem.ParseError() || !bytes.Equal(item.Raw(), wantItem.Raw()) {
		t.Fatalf("%q: item = %v %q raw %q, want %v %q raw %q", raw, item.Kind(), item.ParseError(), item.Raw(), wantItem.Kind(), wantItem.ParseError(), wantItem.Raw())
	}
	if !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("%q: returned fields = %#v, want %#v", raw, fields, wantFields)
	}
	if !reflect.DeepEqual(item.Fields(), wantItem.Fields()) {
		t.Fatalf("%q: item fields = %#v, want %#v", raw, item.Fields(), wantItem.Fields())
	}
}

// TestUnifiedLogDecodeFastPath checks that a valid line uses the fast path.
func TestUnifiedLogDecodeFastPath(t *testing.T) {
	var fields map[string]any
	if err := jsonv2.Unmarshal([]byte(`{"a":1,"b":[]}`), &fields, unifiedLogJSONOptions); err != nil {
		t.Fatalf("fast path error = %v", err)
	}
	if want := map[string]any{"a": json.Number("1"), "b": []any{}}; !reflect.DeepEqual(fields, want) {
		t.Fatalf("fast path fields = %#v, want %#v", fields, want)
	}
}

var unifiedLogBenchLine = []byte(`{"traceID":1234567890123,"eventMessage":"USB device attached: vendor 0x05ac product 0x12a8 location 0x01100000","eventType":"logEvent","source":null,"formatString":"%{public}s","activityIdentifier":0,"subsystem":"com.apple.iokit","category":"usb","threadID":987654,"senderImageUUID":"4C4C4416-5555-3144-A1A1-0123456789AB","backtrace":{"frames":[{"imageOffset":12345,"imageUUID":"4C4C4416-5555-3144-A1A1-0123456789AB"}]},"bootUUID":"","processImagePath":"/usr/libexec/usbd","timestamp":"2026-11-26 05:00:00.123456+0100","senderImagePath":"/usr/libexec/usbd","machTimestamp":123456789012345,"messageType":"Default","processImageUUID":"4C4C4416-5555-3144-A1A1-0123456789AB","processID":321,"senderProgramCounter":4567,"parentActivityIdentifier":0,"timezoneName":""}`)

func BenchmarkUnifiedLogDecodeFast(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := newUnifiedLogItem(unifiedLogBenchLine); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnifiedLogDecodeV1(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := decodeUnifiedLogItemV1(unifiedLogBenchLine); err != nil {
			b.Fatal(err)
		}
	}
}
