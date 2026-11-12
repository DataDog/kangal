// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type wantEvent struct {
	id       uint64
	path     string
	flags    uint32
	node     *int64
	trailing *uint32
}

func parseFixture(t *testing.T, name string) ([]parsedPage, []parsedEvent, []parseIssue, parserStats, error) {
	t.Helper()
	file, err := os.Open(filepath.Join("testdata", "fsevents", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, file) })
	var pages []parsedPage
	var events []parsedEvent
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), file, parserCallbacks{
		OnPage: func(page *parsedPage) error {
			pages = append(pages, *page)
			return nil
		},
		OnEvent: func(event *parsedEvent) error {
			events = append(events, *event)
			return nil
		},
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	return pages, events, issues, stats, err
}

func parseBytes(t *testing.T, compressed []byte) ([]parsedPage, []parsedEvent, []parseIssue, []parsedGZIPMember, parserStats, error) {
	t.Helper()
	var pages []parsedPage
	var events []parsedEvent
	var issues []parseIssue
	var members []parsedGZIPMember
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnPage: func(page *parsedPage) error {
			pages = append(pages, *page)
			return nil
		},
		OnEvent: func(event *parsedEvent) error {
			events = append(events, *event)
			return nil
		},
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
		OnMember: func(member *parsedGZIPMember) error {
			members = append(members, *member)
			return nil
		},
	})
	return pages, events, issues, members, stats, err
}

func TestGoldenVersions(t *testing.T) {
	tests := []struct {
		name        string
		fixture     string
		wantVersion dlsVersion
		wantPages   int
		wantEvents  []wantEvent
	}{
		{
			name:        "DLS1",
			fixture:     "dls1_single.gz",
			wantVersion: dlsVersion1,
			wantPages:   1,
			wantEvents: []wantEvent{
				{
					id:    0x0102030405060708,
					path:  "Users/alice/report.txt",
					flags: 0x00800001,
				},
				{
					id:    0x0102030405060709,
					path:  "private/var/log/asl/2026.09.07.test.asl",
					flags: 0x00800001,
				},
			},
		},
		{
			name:        "DLS2 multi-page",
			fixture:     "dls2_multi_page.gz",
			wantVersion: dlsVersion2,
			wantPages:   2,
			wantEvents: []wantEvent{
				{
					id:    100,
					path:  "tmp/renamed",
					flags: 0x00800008,
					node:  int64Pointer(42),
				},
				{
					id:    101,
					path:  "dir",
					flags: 0x01000080,
					node:  int64Pointer(43),
				},
			},
		},
		{
			name:        "DLS3",
			fixture:     "dls3_single.gz",
			wantVersion: dlsVersion3,
			wantPages:   1,
			wantEvents: []wantEvent{
				{
					id:       0xFEDCBA9876543210,
					path:     "Users/alice/new.bin",
					flags:    0x00800011,
					node:     int64Pointer(0x0102030405060708),
					trailing: uint32Pointer(501),
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pages, events, issues, stats, err := parseFixture(t, test.fixture)
			if err != nil {
				t.Fatalf("parseGZIPDLS() error = %v, want nil", err)
			}
			if len(issues) != 0 {
				t.Fatalf("issues = %#v, want none", issues)
			}
			if len(pages) != test.wantPages || stats.Pages != test.wantPages {
				t.Fatalf("pages = %d, stats.Pages = %d, want %d", len(pages), stats.Pages, test.wantPages)
			}
			if len(events) != len(test.wantEvents) || stats.Events != len(test.wantEvents) {
				t.Fatalf("events = %d, stats.Events = %d, want %d", len(events), stats.Events, len(test.wantEvents))
			}
			for index, want := range test.wantEvents {
				got := events[index]
				if got.DLSVersion != test.wantVersion {
					t.Errorf("event %d DLSVersion = %d, want %d", index, got.DLSVersion, test.wantVersion)
				}
				if got.EventID != want.id {
					t.Errorf("event %d EventID = %#x, want %#x", index, got.EventID, want.id)
				}
				if got.Path != want.path {
					t.Errorf("event %d Path = %q, want %q", index, got.Path, want.path)
				}
				if got.Flags != want.flags {
					t.Errorf("event %d Flags = %#x, want %#x", index, got.Flags, want.flags)
				}
				assertOptional(t, fmt.Sprintf("event %d NodeID", index), got.NodeID, want.node)
				assertOptional(t, fmt.Sprintf("event %d DLS3Trailing", index), got.DLS3Trailing, want.trailing)
			}
			if events[0].DecompressedOffset != dlsHeaderSize {
				t.Errorf("DecompressedOffset = %d, want %d", events[0].DecompressedOffset, dlsHeaderSize)
			}
			if !pages[0].Complete {
				t.Error("first page Complete = false, want true")
			}
		})
	}
}

func TestEmptyContainers(t *testing.T) {
	tests := []struct {
		name      string
		input     []byte
		wantStats parserStats
		version   dlsVersion
	}{
		{
			name:      "empty gzip member",
			input:     gzipForTest(t, nil),
			wantStats: parserStats{GZIPMembers: 1},
		},
		{
			name:      "DLS1 header only",
			input:     gzipForTest(t, []byte{'1', 'S', 'L', 'D', 0, 0, 0, 0, 12, 0, 0, 0}),
			wantStats: parserStats{GZIPMembers: 1, Pages: 1, DecompressedBytes: 12},
			version:   dlsVersion1,
		},
		{
			name:      "DLS2 header only",
			input:     gzipForTest(t, []byte{'2', 'S', 'L', 'D', 0, 0, 0, 0, 12, 0, 0, 0}),
			wantStats: parserStats{GZIPMembers: 1, Pages: 1, DecompressedBytes: 12},
			version:   dlsVersion2,
		},
		{
			name:      "DLS3 header only",
			input:     gzipForTest(t, []byte{'3', 'S', 'L', 'D', 0, 0, 0, 0, 12, 0, 0, 0}),
			wantStats: parserStats{GZIPMembers: 1, Pages: 1, DecompressedBytes: 12},
			version:   dlsVersion3,
		},
		{
			name:      "zero bytes are not gzip",
			wantStats: parserStats{Malformed: 1},
		},
		{
			name:      "invalid gzip header",
			input:     []byte("not a gzip stream"),
			wantStats: parserStats{Malformed: 1},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var pages []parsedPage
			var issues []parseIssue
			events := 0
			stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(test.input), parserCallbacks{
				OnPage: func(page *parsedPage) error {
					pages = append(pages, *page)
					return nil
				},
				OnEvent: func(*parsedEvent) error {
					events++
					return nil
				},
				OnIssue: func(issue parseIssue) error {
					issues = append(issues, issue)
					return nil
				},
			})
			if err != nil {
				t.Fatalf("parseGZIPDLS() error = %v, want nil", err)
			}
			if stats != test.wantStats {
				t.Errorf("stats = %+v, want %+v", stats, test.wantStats)
			}
			if len(pages) != test.wantStats.Pages || events != 0 || len(issues) != test.wantStats.Malformed {
				t.Fatalf("page/event/issue callbacks = %d/%d/%d, want %d/0/%d", len(pages), events, len(issues), test.wantStats.Pages, test.wantStats.Malformed)
			}
			for _, page := range pages {
				if !page.Complete || page.Version != test.version || page.DeclaredSize != 12 || page.AvailableSize != 12 || page.Events != 0 || page.Malformed != 0 {
					t.Errorf("page = %+v, want complete header-only version %d", page, test.version)
				}
			}
			for _, issue := range issues {
				if issue.RecordKind != "malformed_record" || issue.Stage != "gzip_header" {
					t.Errorf("issue = %+v, want malformed_record at gzip_header", issue)
				}
			}
		})
	}
}

func TestGZIPMembers(t *testing.T) {
	compressed, err := os.ReadFile(filepath.Join("testdata", "fsevents", "multi_member.gz"))
	if err != nil {
		t.Fatal(err)
	}
	pages, events, issues, members, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 {
		t.Fatalf("issues = %#v, want none", issues)
	}
	if len(pages) != 2 || len(events) != 2 || stats.Pages != 2 || stats.Events != 2 {
		t.Fatalf("pages/events/stats = %d/%d/%d/%d, want 2/2/2/2", len(pages), len(events), stats.Pages, stats.Events)
	}
	if events[0].Path != "member/one" || events[1].Path != "member/two" {
		t.Fatalf("paths = %q, %q, want member/one, member/two", events[0].Path, events[1].Path)
	}
	wantMembers := []parsedGZIPMember{
		{
			Index: 0, CompressedOffset: 0, CompressedLength: 49,
			DecompressedOffset: 0, DecompressedLength: 35, Complete: true,
			Header: parsedGZIPHeader{Flags: 0, ModTime: 0, ExtraFlags: 2, OS: 19},
		},
		{
			Index: 1, CompressedOffset: 49, CompressedLength: 54,
			DecompressedOffset: 35, DecompressedLength: 47, Complete: true,
			Header: parsedGZIPHeader{Flags: 0, ModTime: 0, ExtraFlags: 2, OS: 19},
		},
	}
	assertGZIPMembersEqual(t, members, wantMembers)
	if stats.GZIPMembers != len(wantMembers) {
		t.Fatalf("GZIPMembers = %d, want %d", stats.GZIPMembers, len(wantMembers))
	}
}

func TestGZIPMembersFormOneDecompressedStream(t *testing.T) {
	page := makeTestPage("1SLD", appendTestEvent(nil, "split/across/members", 42))
	parts := [][]byte{nil, page[:5], nil, page[5:]}
	var compressed []byte
	var wantMembers []parsedGZIPMember
	var compressedOffset, decompressedOffset int64
	for index, part := range parts {
		member := gzipForTest(t, part)
		compressed = append(compressed, member...)
		wantMembers = append(wantMembers, parsedGZIPMember{
			Index:              index,
			CompressedOffset:   compressedOffset,
			CompressedLength:   int64(len(member)),
			DecompressedOffset: decompressedOffset,
			DecompressedLength: int64(len(part)),
			Complete:           true,
			Header:             parsedGZIPHeader{Flags: 0, ModTime: 0, ExtraFlags: 0, OS: 255},
		})
		compressedOffset += int64(len(member))
		decompressedOffset += int64(len(part))
	}

	pages, events, issues, members, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 || len(pages) != 1 || len(events) != 1 || events[0].Path != "split/across/members" {
		t.Fatalf("pages/events/issues = %#v/%#v/%#v, want one complete event across members", pages, events, issues)
	}
	assertGZIPMembersEqual(t, members, wantMembers)
	if stats.GZIPMembers != len(parts) || stats.DecompressedBytes != int64(len(page)) {
		t.Fatalf("stats = %#v, want %d members and %d decompressed bytes", stats, len(parts), len(page))
	}
}

func TestGZIPMemberHeaderMetadata(t *testing.T) {
	page := makeTestPage("3SLD", nil)
	compressed := richGZIPForTest(t, page)
	pages, events, issues, members, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || len(events) != 0 || len(issues) != 0 || stats.GZIPMembers != 1 {
		t.Fatalf("pages/events/issues/stats = %#v/%#v/%#v/%#v, want one valid member", pages, events, issues, stats)
	}
	wantHeader := parsedGZIPHeader{
		Flags:      0x02 | gzipFlagExtra | gzipFlagName | gzipFlagComment | 0x40,
		ModTime:    0x12345678,
		ExtraFlags: 7,
		OS:         3,
		Name:       "journal-source",
		Comment:    "forensic comment",
		Extra:      []byte{0xde, 0xad, 0xbe, 0xef},
	}
	if len(members) != 1 {
		t.Fatalf("members = %d, want 1", len(members))
	}
	if !members[0].Complete {
		t.Error("member Complete = false, want true")
	}
	assertGZIPHeaderEqual(t, "member 0 header", members[0].Header, wantHeader)
}

func TestGZIPMemberLargeOptionalHeaderPreservesFixedMetadata(t *testing.T) {
	extra := bytes.Repeat([]byte{0xa5}, 5000)
	compressed := richGZIPWithExtraForTest(t, makeTestPage("3SLD", nil), extra)
	_, _, issues, members, _, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 {
		t.Fatalf("issues = %#v, want none", issues)
	}
	if len(members) != 1 {
		t.Fatalf("members = %d, want 1", len(members))
	}
	assertGZIPHeaderEqual(t, "member 0 header", members[0].Header, parsedGZIPHeader{
		Flags:      0x02 | gzipFlagExtra | gzipFlagName | gzipFlagComment | 0x40,
		ModTime:    0x12345678,
		ExtraFlags: 7,
		OS:         3,
		Name:       "journal-source",
		Comment:    "forensic comment",
		Extra:      extra,
	})
}

func TestGZIPTrailingData(t *testing.T) {
	valid := gzipForTest(t, makeTestPage("3SLD", nil))
	for _, test := range []struct {
		name    string
		trailer []byte
		want    error
	}{
		{name: "short header", trailer: []byte{0x1f}, want: io.ErrUnexpectedEOF},
		{name: "invalid header", trailer: []byte("not-a-gzip"), want: gzip.ErrHeader},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := append(bytes.Clone(valid), test.trailer...)
			pages, _, issues, members, stats, err := parseBytes(t, input)
			if err != nil {
				t.Fatal(err)
			}
			if len(pages) != 1 || len(members) != 1 || !members[0].Complete || stats.GZIPMembers != 1 {
				t.Fatalf("pages/members/stats = %#v/%#v/%#v, want one complete source member", pages, members, stats)
			}
			if len(issues) != 1 || issues[0].Stage != "gzip_stream" || !strings.Contains(issues[0].Message, test.want.Error()) {
				t.Fatalf("issues = %#v, want one gzip_stream issue containing %q", issues, test.want)
			}
		})
	}
}

func TestBadChecksumGZIPMember(t *testing.T) {
	compressed := gzipForTest(t, makeTestPage("3SLD", nil))
	compressed[len(compressed)-8] ^= 1
	pages, events, issues, members, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || len(events) != 0 || len(issues) != 1 ||
		issues[0].Stage != "gzip_stream" || !strings.Contains(issues[0].Message, gzip.ErrChecksum.Error()) {
		t.Fatalf("pages/events/issues = %#v/%#v/%#v, want page plus checksum diagnostic", pages, events, issues)
	}
	if len(members) != 1 || members[0].Complete || stats.GZIPMembers != 1 {
		t.Fatalf("members/stats = %#v/%#v, want one incomplete checksum-failed member", members, stats)
	}
	if members[0].CompressedOffset != 0 || members[0].CompressedLength != int64(len(compressed)) ||
		members[0].DecompressedOffset != 0 || members[0].DecompressedLength != dlsHeaderSize {
		t.Fatalf("member = %#v, want full consumed compressed and decompressed spans", members[0])
	}
}

func TestTerminalDLSFailureStillEnumeratesGZIPMembers(t *testing.T) {
	undersized := makeUndersizedTestPage()
	first := gzipForTest(t, undersized)
	secondPayload := makeTestPage(
		"1SLD",
		appendTestEvent(nil, "Users/alice/Library/LaunchAgents/persistence.plist", 42),
	)
	second := gzipForTest(t, secondPayload)

	pages, events, issues, members, stats, err := parseBytes(t, append(first, second...))
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || len(events) != 0 || len(issues) != 2 ||
		issues[0].Stage != "page_size" || issues[1].Stage != "unparsed_tail" {
		t.Fatalf("pages/events/issues = %#v/%#v/%#v, want page_size and unparsed_tail evidence without resynchronization", pages, events, issues)
	}
	if len(members) != 2 || !members[0].Complete || !members[1].Complete || stats.GZIPMembers != 2 {
		t.Fatalf("members/stats = %#v/%#v, want two complete enumerated members", members, stats)
	}
	if members[1].CompressedOffset != int64(len(first)) ||
		members[1].DecompressedOffset != int64(len(undersized)) ||
		members[1].DecompressedLength != int64(len(secondPayload)) {
		t.Fatalf("second member = %#v, want offsets %d/%d and length %d",
			members[1], len(first), len(undersized), len(secondPayload))
	}
	sum := sha256.Sum256(secondPayload)
	tail := issues[1]
	if tail.DecompressedOffset != int64(len(undersized)) ||
		tail.RawTotalLength != int64(len(secondPayload)) ||
		tail.RawSHA256 != hex.EncodeToString(sum[:]) ||
		tail.RawTruncated ||
		!bytes.Equal(tail.Raw, secondPayload) {
		t.Fatalf("unparsed tail = %#v, want exact later-member evidence at offset %d", tail, len(undersized))
	}
	if stats.Malformed != 2 || stats.DecompressedBytes != int64(len(undersized)+len(secondPayload)) {
		t.Fatalf("stats = %#v, want two diagnostics and all decompressed bytes", stats)
	}
}

func TestTerminalDLSFailureBoundsLongTailEvidence(t *testing.T) {
	undersized := makeUndersizedTestPage()
	tailRaw := bytes.Repeat([]byte{0xa5}, fseventsPreviewLimit+123)
	compressed := append(gzipForTest(t, undersized), gzipForTest(t, tailRaw)...)

	_, _, issues, _, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 2 || issues[1].Stage != "unparsed_tail" {
		t.Fatalf("issues = %#v, want page_size and unparsed_tail evidence", issues)
	}
	sum := sha256.Sum256(tailRaw)
	tail := issues[1]
	if tail.DecompressedOffset != int64(len(undersized)) ||
		tail.RawTotalLength != int64(len(tailRaw)) ||
		tail.RawSHA256 != hex.EncodeToString(sum[:]) ||
		!tail.RawTruncated ||
		!bytes.Equal(tail.Raw, tailRaw[:fseventsPreviewLimit]) {
		t.Fatalf("unparsed tail = %#v, want full hash, length, and bounded preview", tail)
	}
	if stats.DecompressedBytes != int64(len(undersized)+len(tailRaw)) {
		t.Fatalf("DecompressedBytes = %d, want %d", stats.DecompressedBytes, len(undersized)+len(tailRaw))
	}
}

func TestTerminalDLSFailurePreservesTailBeforeDamagedTrailer(t *testing.T) {
	undersized := makeUndersizedTestPage()
	tailRaw := []byte("unparsed source evidence before damaged trailer")
	second := gzipForTest(t, tailRaw)
	second[len(second)-8] ^= 1
	compressed := append(gzipForTest(t, undersized), second...)

	_, _, issues, members, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 3 ||
		issues[0].Stage != "page_size" ||
		issues[1].Stage != "unparsed_tail" ||
		issues[2].Stage != "gzip_stream" ||
		!strings.Contains(issues[2].Message, gzip.ErrChecksum.Error()) {
		t.Fatalf("issues = %#v, want page_size, unparsed_tail, and gzip checksum diagnostics", issues)
	}
	sum := sha256.Sum256(tailRaw)
	if issues[1].RawTotalLength != int64(len(tailRaw)) ||
		issues[1].RawSHA256 != hex.EncodeToString(sum[:]) ||
		!bytes.Equal(issues[1].Raw, tailRaw) {
		t.Fatalf("unparsed tail = %#v, want evidence retained before checksum failure", issues[1])
	}
	if len(members) != 2 || !members[0].Complete || members[1].Complete || stats.GZIPMembers != 2 {
		t.Fatalf("members/stats = %#v/%#v, want complete first and incomplete second member", members, stats)
	}
}

func TestTerminalDLSFailurePropagatesTailCallbackRejection(t *testing.T) {
	sentinel := errors.New("reject unparsed tail")
	compressed := append(
		gzipForTest(t, makeUndersizedTestPage()),
		gzipForTest(t, []byte("unparsed source evidence"))...,
	)
	var stages []string
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnIssue: func(issue parseIssue) error {
			stages = append(stages, issue.Stage)
			if issue.Stage == "unparsed_tail" {
				return sentinel
			}
			return nil
		},
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want callback rejection", err)
	}
	if !slices.Equal(stages, []string{"page_size", "unparsed_tail"}) || stats.Malformed != 2 {
		t.Fatalf("stages/stats = %v/%#v, want two diagnostics followed by rejection", stages, stats)
	}
}

func TestTruncatedGZIP(t *testing.T) {
	compressed, err := os.ReadFile(filepath.Join("testdata", "fsevents", "truncated.gz"))
	if err != nil {
		t.Fatal(err)
	}
	pages, events, issues, members, stats, err := parseBytes(t, compressed)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventID != 200 {
		t.Fatalf("events = %#v, want complete event 200", events)
	}
	if len(pages) != 1 || stats.Pages != 1 {
		t.Fatalf("pages = %d, stats.Pages = %d, want 1", len(pages), stats.Pages)
	}
	if len(issues) == 0 || stats.Malformed == 0 {
		t.Fatalf("issues = %#v, stats.Malformed = %d, want checksum/truncation issue", issues, stats.Malformed)
	}
	if len(members) != 1 || members[0].Complete {
		t.Fatalf("members = %#v, want one incomplete member", members)
	}
	if stats.GZIPMembers != 1 {
		t.Fatalf("GZIPMembers = %d, want 1", stats.GZIPMembers)
	}
}

func TestUnknownPage(t *testing.T) {
	raw := makeTestPage("4SLD", []byte("opaque future payload"))
	compressed := gzipForTest(t, raw)
	var pages []parsedPage
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnPage: func(page *parsedPage) error {
			pages = append(pages, *page)
			return nil
		},
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || pages[0].Version != dlsVersionUnknown {
		t.Fatalf("pages = %#v, want one unknown page", pages)
	}
	if len(issues) != 1 || issues[0].RecordKind != "unsupported_page" {
		t.Fatalf("issues = %#v, want one unsupported_page", issues)
	}
	if issues[0].RawTotalLength != int64(len(raw)) || issues[0].RawSHA256 == "" {
		t.Fatalf("raw evidence = %#v, want length %d and hash", issues[0], len(raw))
	}
	if stats.Unsupported != 1 {
		t.Fatalf("Unsupported = %d, want 1", stats.Unsupported)
	}
	if pages[0].Malformed != 0 {
		t.Fatalf("pages[0].Malformed = %d, want 0 (unsupported magic is not a malformed record)", pages[0].Malformed)
	}
	if stats.Malformed != 0 {
		t.Fatalf("Malformed = %d, want 0", stats.Malformed)
	}
}

// TestUnknownTruncation covers a page with
// both an unrecognized magic and a truncated read: it must report once, as
// unsupported_page, not double-report the same truncation as malformed too.
func TestUnknownTruncation(t *testing.T) {
	full := makeTestPage("4SLD", []byte("opaque future payload"))
	truncated := full[:dlsHeaderSize+8] // header intact; declared payload cut short mid-stream
	compressed := gzipForTest(t, truncated)
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].RecordKind != "unsupported_page" || issues[0].Stage != "page_magic" {
		t.Fatalf("issues = %#v, want exactly one unsupported_page/page_magic issue", issues)
	}
	if stats.Unsupported != 1 || stats.Malformed != 0 {
		t.Fatalf("Unsupported = %d, Malformed = %d, want 1 and 0 (truncation folded into the one issue)", stats.Unsupported, stats.Malformed)
	}
}

func TestMalformedPath(t *testing.T) {
	payload := append([]byte("unterminated"), []byte{1, 2, 3}...)
	compressed := gzipForTest(t, makeTestPage("1SLD", payload))
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].Stage != "record_path" {
		t.Fatalf("issues = %#v, want record_path", issues)
	}
	if issues[0].RawTotalLength != int64(len(payload)) || issues[0].RawSHA256 == "" {
		t.Fatalf("raw evidence = %#v, want complete malformed tail", issues[0])
	}
	if stats.Malformed != 1 {
		t.Fatalf("Malformed = %d, want 1", stats.Malformed)
	}
}

func TestMalformedSuffix(t *testing.T) {
	payload := append([]byte("path\x00"), []byte{1, 2, 3, 4}...)
	compressed := gzipForTest(t, makeTestPage("3SLD", payload))
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].Stage != "record_suffix" {
		t.Fatalf("issues = %#v, want record_suffix", issues)
	}
	if issues[0].RawTotalLength != int64(len(payload)) || issues[0].RawSHA256 == "" || stats.Malformed != 1 {
		t.Fatalf("issue/stats = %#v/%#v, want full hashed payload and one malformed record", issues[0], stats)
	}
}

func TestPayloadTruncation(t *testing.T) {
	suffix := make([]byte, 12)
	binary.LittleEndian.PutUint64(suffix[0:8], 777)
	record := append([]byte{'a', 0}, suffix...) // one complete DLS1 record: path + NUL + 12-byte suffix

	page := make([]byte, dlsHeaderSize+len(record))
	copy(page[:4], "1SLD")
	// Declare a second record's worth of bytes that never actually arrives.
	binary.LittleEndian.PutUint32(page[8:12], uint32(dlsHeaderSize+2*len(record)))
	copy(page[dlsHeaderSize:], record)

	compressed := gzipForTest(t, page)
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].Stage != "page_payload" {
		t.Fatalf("issues = %#v, want one page_payload issue", issues)
	}
	if issues[0].RawTotalLength != int64(len(record)) || issues[0].RawSHA256 == "" {
		t.Fatalf("raw evidence = %#v, want the %d bytes actually read, hashed", issues[0], len(record))
	}
	if stats.Malformed != 1 {
		t.Fatalf("Malformed = %d, want 1", stats.Malformed)
	}
}

// TestIncompleteTail covers a truncated tail inside a second record after one
// complete record was already parsed: the page's own malformed count must
// still reflect the suppressed fragment, even though it isn't double-reported.
func TestIncompleteTail(t *testing.T) {
	suffix := make([]byte, 12)
	binary.LittleEndian.PutUint64(suffix[0:8], 777)
	record := append([]byte{'a', 0}, suffix...)      // one complete DLS1 record: 14 bytes
	partial := append([]byte{'b', 0}, suffix[:5]...) // second record, cut mid-suffix: 7 bytes

	payload := append(append([]byte{}, record...), partial...)
	page := make([]byte, dlsHeaderSize+len(payload))
	copy(page[:4], "1SLD")
	// Declare a second full record's worth of bytes that never actually arrives.
	binary.LittleEndian.PutUint32(page[8:12], uint32(dlsHeaderSize+2*len(record)))
	copy(page[dlsHeaderSize:], payload)

	compressed := gzipForTest(t, page)
	var pages []parsedPage
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnPage: func(p *parsedPage) error {
			pages = append(pages, *p)
			return nil
		},
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 {
		t.Fatalf("pages = %#v, want exactly one page", pages)
	}
	if pages[0].Events != 1 || pages[0].Malformed != 1 {
		t.Fatalf("page = %#v, want 1 event and 1 malformed (the suppressed trailing fragment still counted)", pages[0])
	}
	if len(issues) != 1 || issues[0].Stage != "page_payload" {
		t.Fatalf("issues = %#v, want only the one page_payload issue, not a duplicate record_suffix issue", issues)
	}
	if stats.Malformed != 1 {
		t.Fatalf("Malformed = %d, want 1 (not double-counted)", stats.Malformed)
	}
	// Raw must be anchored at the suppressed partial record, not the page
	// start, so a large leading run of complete records doesn't crowd it
	// out of the preview.
	wantOffset := int64(dlsHeaderSize + len(record))
	if issues[0].DecompressedOffset != wantOffset || !bytes.Equal(issues[0].Raw, partial) {
		t.Fatalf("issue = %#v, want DecompressedOffset %d and Raw %x", issues[0], wantOffset, partial)
	}
}

func TestInvalidSize(t *testing.T) {
	raw := make([]byte, dlsHeaderSize)
	copy(raw, "1SLD")
	binary.LittleEndian.PutUint32(raw[8:12], 8)
	var pages []parsedPage
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(gzipForTest(t, raw)), parserCallbacks{
		OnPage: func(page *parsedPage) error {
			pages = append(pages, *page)
			return nil
		},
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || len(issues) != 1 || issues[0].Stage != "page_size" {
		t.Fatalf("pages/issues = %#v/%#v, want one page and one page_size issue", pages, issues)
	}
	if stats.Pages != 1 || stats.Malformed != 1 {
		t.Fatalf("stats = %#v, want Pages=1 and Malformed=1", stats)
	}
}

func TestOversizedPages(t *testing.T) {
	for _, test := range []struct {
		name        string
		complete    bool
		badChecksum bool
	}{
		{name: "truncated source"},
		{name: "complete source", complete: true},
		{name: "truncated source with checksum error", badChecksum: true},
		{name: "complete source with checksum error", complete: true, badChecksum: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			size := dlsHeaderSize
			if test.complete {
				size = fseventsPageLimit + 1
			}
			raw := make([]byte, size)
			copy(raw, "1SLD")
			binary.LittleEndian.PutUint32(raw[8:12], fseventsPageLimit+1)
			compressed := gzipForTest(t, raw)
			if test.badChecksum {
				// Change the gzip trailer CRC without changing the page bytes.
				compressed[len(compressed)-8] ^= 1
			}
			var pages []parsedPage
			var issues []parseIssue
			stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
				OnPage: func(page *parsedPage) error {
					pages = append(pages, *page)
					return nil
				},
				OnIssue: func(issue parseIssue) error {
					issues = append(issues, issue)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(pages) != 1 || pages[0].Complete != test.complete || pages[0].AvailableSize != size {
				t.Errorf("pages = %+v, want one page with Complete=%t and AvailableSize=%d", pages, test.complete, size)
			}
			if len(issues) != 1 || issues[0].RecordKind != "unsupported_page" || issues[0].RawTruncated != test.complete {
				t.Fatalf("issues = %#v, want one unsupported_page with preview truncated=%t", issues, test.complete)
			}
			if issues[0].Stage != "page_size" || strings.Contains(issues[0].Message, gzip.ErrChecksum.Error()) != test.badChecksum {
				t.Errorf("issue = %#v, want page_size diagnostic with checksum error=%t", issues[0], test.badChecksum)
			}
			sum := sha256.Sum256(raw)
			if issues[0].RawTotalLength != int64(size) || issues[0].RawSHA256 != hex.EncodeToString(sum[:]) ||
				!bytes.Equal(issues[0].Raw, raw[:min(size, fseventsPreviewLimit)]) {
				t.Fatalf("raw evidence = %#v, want length %d, full SHA-256, and bounded preview", issues[0], size)
			}
			if stats.Pages != 1 || stats.Unsupported != 1 || stats.Malformed != 0 || stats.DecompressedBytes != int64(size) {
				t.Fatalf("stats = %#v, want one unsupported page, no malformed records, and %d bytes", stats, size)
			}
		})
	}
}

type endingReader struct {
	*bytes.Reader
	err error
}

func (r endingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.Len() == 0 {
		return n, r.err
	}
	return n, err
}

type cancelingReader struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (r cancelingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.cancel()
	return n, err
}

func TestDrainCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	r := cancelingReader{r: bytes.NewReader([]byte("abc")), cancel: cancel}
	evidence, err := consumeRawEvidence(ctx, r, 10, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	sum := sha256.Sum256([]byte("abc"))
	if evidence.totalLength != 3 || !bytes.Equal(evidence.preview, []byte("abc")) || evidence.sha256 != hex.EncodeToString(sum[:]) {
		t.Errorf("evidence = %+v, want three captured bytes and their hash", evidence)
	}
}

func TestOversizedCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	r := cancelingReader{r: bytes.NewReader([]byte("abc")), cancel: cancel}
	var stats parserStats
	page := parsedPage{DeclaredSize: fseventsPageLimit + 1, AvailableSize: dlsHeaderSize}
	calls := 0
	stop, err := handleOversizedPage(ctx, parserCallbacks{
		OnPage:  func(*parsedPage) error { calls++; return nil },
		OnIssue: func(parseIssue) error { calls++; return nil },
	}, &stats, r, &page, make([]byte, dlsHeaderSize))
	if !stop || !errors.Is(err, context.Canceled) || calls != 0 || stats.Pages != 0 || stats.Unsupported != 0 {
		t.Fatalf("stop/error/callbacks/stats = %t/%v/%d/%+v, want cancellation without callbacks", stop, err, calls, stats)
	}
}

func TestUnknownCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	compressed := gzipForTest(t, makeTestPage("4SLD", []byte("opaque")))
	// Supply only the gzip header before cancellation during decompression.
	r := io.MultiReader(bytes.NewReader(compressed[:10]), cancelingReader{
		r: bytes.NewReader(compressed[10:]), cancel: cancel,
	})
	calls := 0
	_, err := parseGZIPDLS(ctx, r, parserCallbacks{
		OnMember: func(*parsedGZIPMember) error { calls++; return nil },
		OnPage:   func(*parsedPage) error { calls++; return nil },
		OnIssue:  func(parseIssue) error { calls++; return nil },
	})
	if !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatalf("error/callbacks = %v/%d, want context.Canceled/0", err, calls)
	}
}

func TestEvidenceEOF(t *testing.T) {
	for _, test := range []struct {
		name    string
		content string
		readErr error
		wantErr error
	}{
		{name: "exact final bytes with EOF", content: "abc", readErr: io.EOF},
		{name: "short final bytes with EOF", content: "ab", readErr: io.EOF, wantErr: io.EOF},
		{name: "exact final bytes with checksum error", content: "abc", readErr: gzip.ErrChecksum, wantErr: gzip.ErrChecksum},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := endingReader{Reader: bytes.NewReader([]byte(test.content)), err: test.readErr}
			got, err := consumeRawEvidence(t.Context(), r, 3, []byte("header"))
			if !errors.Is(err, test.wantErr) {
				t.Errorf("error = %v, want %v", err, test.wantErr)
			}
			want := []byte("header" + test.content)
			sum := sha256.Sum256(want)
			if got.totalLength != int64(len(want)) || !bytes.Equal(got.preview, want) || got.sha256 != hex.EncodeToString(sum[:]) {
				t.Errorf("evidence = %+v, want complete captured bytes %q and their SHA-256", got, want)
			}
		})
	}
}

func TestBadGZIP(t *testing.T) {
	var issues []parseIssue
	stats, err := parseGZIPDLS(t.Context(), bytes.NewReader([]byte("not gzip")), parserCallbacks{
		OnIssue: func(issue parseIssue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].Stage != "gzip_header" || stats.Malformed != 1 {
		t.Fatalf("issues/stats = %#v/%#v, want one gzip_header issue and Malformed=1", issues, stats)
	}
	if issues[0].RawTotalLength == 0 || issues[0].RawSHA256 == "" || len(issues[0].Raw) == 0 {
		t.Fatalf("gzip raw evidence = %#v, want non-empty raw bytes, length, and SHA-256", issues[0])
	}
}

func TestInvalidPath(t *testing.T) {
	payload := append([]byte{'b', 'a', 'd', 0xff, 0}, make([]byte, 12)...)
	binary.LittleEndian.PutUint64(payload[5:13], 9)
	binary.LittleEndian.PutUint32(payload[13:17], flagCreated)
	compressed := gzipForTest(t, makeTestPage("1SLD", payload))
	var got parsedEvent
	_, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), parserCallbacks{
		OnEvent: func(event *parsedEvent) error {
			got = *event
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.PathValidUTF8 {
		t.Fatal("PathValidUTF8 = true, want false")
	}
	if !bytes.Equal(got.PathRaw, []byte{'b', 'a', 'd', 0xff}) {
		t.Fatalf("PathRaw = %x, want 626164ff", got.PathRaw)
	}
}

func TestParserRejection(t *testing.T) {
	sentinel := errors.New("stop")
	file, err := os.Open(filepath.Join("testdata", "fsevents", "dls1_single.gz"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, file) })
	calls := 0
	_, err = parseGZIPDLS(t.Context(), file, parserCallbacks{
		OnEvent: func(*parsedEvent) error {
			calls++
			return sentinel
		},
		OnPage: func(*parsedPage) error {
			t.Fatal("page callback called after event callback rejected output")
			return nil
		},
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want sentinel", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestGZIPMemberCallbackRejection(t *testing.T) {
	sentinel := errors.New("reject gzip member")
	for _, test := range []struct {
		name string
		raw  []byte
	}{
		{name: "while reading DLS header"},
		{name: "while reading page payload", raw: makeTestPage("1SLD", appendTestEvent(nil, "payload", 1))},
	} {
		t.Run(test.name, func(t *testing.T) {
			otherCallbacks := 0
			stats, err := parseGZIPDLS(t.Context(), bytes.NewReader(gzipForTest(t, test.raw)), parserCallbacks{
				OnMember: func(*parsedGZIPMember) error { return sentinel },
				OnPage:   func(*parsedPage) error { otherCallbacks++; return nil },
				OnEvent:  func(*parsedEvent) error { otherCallbacks++; return nil },
				OnIssue:  func(parseIssue) error { otherCallbacks++; return nil },
			})
			if !errors.Is(err, sentinel) {
				t.Fatalf("error = %v, want sentinel", err)
			}
			if otherCallbacks != 0 || stats.GZIPMembers != 1 || stats.Malformed != 0 {
				t.Fatalf("other callbacks/stats = %d/%#v, want no false parser output and one member", otherCallbacks, stats)
			}
		})
	}
}

func TestGZIPMemberCallbackRejectionWhileSkippingOversizedPage(t *testing.T) {
	sentinel := errors.New("reject gzip member")
	var stats parserStats
	page := parsedPage{DeclaredSize: fseventsPageLimit + 1, AvailableSize: dlsHeaderSize}
	callbacks := 0
	stop, err := handleOversizedPage(t.Context(), parserCallbacks{
		OnPage:  func(*parsedPage) error { callbacks++; return nil },
		OnIssue: func(parseIssue) error { callbacks++; return nil },
	}, &stats, endingReader{
		Reader: bytes.NewReader(nil),
		err:    memberCallbackError{Err: sentinel},
	}, &page, make([]byte, dlsHeaderSize))
	if !stop || !errors.Is(err, sentinel) || callbacks != 0 || stats != (parserStats{}) {
		t.Fatalf("stop/error/callbacks/stats = %t/%v/%d/%#v, want callback rejection without parser output",
			stop, err, callbacks, stats)
	}
}

func TestNoGZIPMembersAfterParserCallbackRejection(t *testing.T) {
	sentinel := errors.New("reject parser output")
	for _, test := range []struct {
		name      string
		first     []byte
		callbacks parserCallbacks
	}{
		{
			name:  "event callback",
			first: makeTestPage("1SLD", appendTestEvent(nil, "first", 1)),
			callbacks: parserCallbacks{
				OnEvent: func(*parsedEvent) error { return sentinel },
			},
		},
		{
			name:  "issue callback",
			first: makeTestPage("4SLD", []byte("unsupported")),
			callbacks: parserCallbacks{
				OnIssue: func(parseIssue) error { return sentinel },
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			compressed := append(gzipForTest(t, test.first), gzipForTest(t, nil)...)
			var members []int
			callbacks := test.callbacks
			callbacks.OnMember = func(member *parsedGZIPMember) error {
				members = append(members, member.Index)
				return nil
			}
			_, err := parseGZIPDLS(t.Context(), bytes.NewReader(compressed), callbacks)
			if !errors.Is(err, sentinel) {
				t.Fatalf("error = %v, want callback rejection", err)
			}
			for _, index := range members {
				if index > 0 {
					t.Fatalf("member callbacks = %v, want none after parser callback rejection", members)
				}
			}
		})
	}
}

type cancelingHeaderReader struct {
	cancel context.CancelFunc
}

func (r cancelingHeaderReader) Read([]byte) (int, error) {
	r.cancel()
	return 0, context.Canceled
}

func TestHeaderCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	calls := 0
	stats, err := parseGZIPDLS(ctx, cancelingHeaderReader{cancel: cancel}, parserCallbacks{
		OnEvent: func(*parsedEvent) error {
			calls++
			return nil
		},
		OnPage: func(*parsedPage) error {
			calls++
			return nil
		},
		OnIssue: func(parseIssue) error {
			calls++
			return nil
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if calls != 0 || stats != (parserStats{}) {
		t.Errorf("callbacks/stats = %d/%+v, want no callbacks and zero stats", calls, stats)
	}
}

func TestEventCancellation(t *testing.T) {
	file, err := os.Open(filepath.Join("testdata", "fsevents", "dls3_single.gz"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestFile(t, file) })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	events, pages, issues := 0, 0, 0
	stats, err := parseGZIPDLS(ctx, file, parserCallbacks{
		OnEvent: func(*parsedEvent) error {
			events++
			cancel()
			return nil
		},
		OnPage: func(*parsedPage) error {
			pages++
			return nil
		},
		OnIssue: func(parseIssue) error {
			issues++
			return nil
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if events != 1 || pages != 0 || issues != 0 {
		t.Errorf("event/page/issue callbacks = %d/%d/%d, want 1/0/0", events, pages, issues)
	}
	if stats.Events != 1 || stats.Pages != 0 || stats.Malformed != 0 || stats.Unsupported != 0 {
		t.Errorf("stats = %+v, want one event and no pages or diagnostics", stats)
	}
}

func TestParserCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	_, err := parseGZIPDLS(ctx, bytes.NewReader(nil), parserCallbacks{
		OnIssue: func(parseIssue) error {
			calls++
			return nil
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if calls != 0 {
		t.Fatalf("callback calls = %d, want 0", calls)
	}
}

func makeTestPage(magic string, payload []byte) []byte {
	page := make([]byte, dlsHeaderSize+len(payload))
	copy(page[:4], magic)
	binary.LittleEndian.PutUint32(page[8:12], uint32(len(page)))
	copy(page[12:], payload)
	return page
}

func makeUndersizedTestPage() []byte {
	page := make([]byte, dlsHeaderSize)
	copy(page, "1SLD")
	binary.LittleEndian.PutUint32(page[8:12], dlsHeaderSize-1)
	return page
}

func assertGZIPMembersEqual(t *testing.T, got, want []parsedGZIPMember) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("members = %d, want %d", len(got), len(want))
	}
	for index := range want {
		if got[index].Index != want[index].Index {
			t.Errorf("member %d Index = %d, want %d", index, got[index].Index, want[index].Index)
		}
		if got[index].CompressedOffset != want[index].CompressedOffset {
			t.Errorf("member %d CompressedOffset = %d, want %d", index, got[index].CompressedOffset, want[index].CompressedOffset)
		}
		if got[index].CompressedLength != want[index].CompressedLength {
			t.Errorf("member %d CompressedLength = %d, want %d", index, got[index].CompressedLength, want[index].CompressedLength)
		}
		if got[index].DecompressedOffset != want[index].DecompressedOffset {
			t.Errorf("member %d DecompressedOffset = %d, want %d", index, got[index].DecompressedOffset, want[index].DecompressedOffset)
		}
		if got[index].DecompressedLength != want[index].DecompressedLength {
			t.Errorf("member %d DecompressedLength = %d, want %d", index, got[index].DecompressedLength, want[index].DecompressedLength)
		}
		if got[index].Complete != want[index].Complete {
			t.Errorf("member %d Complete = %t, want %t", index, got[index].Complete, want[index].Complete)
		}
		assertGZIPHeaderEqual(t, fmt.Sprintf("member %d header", index), got[index].Header, want[index].Header)
	}
}

func assertGZIPHeaderEqual(t *testing.T, label string, got, want parsedGZIPHeader) {
	t.Helper()
	if got.Flags != want.Flags {
		t.Errorf("%s Flags = %#x, want %#x", label, got.Flags, want.Flags)
	}
	if got.ModTime != want.ModTime {
		t.Errorf("%s ModTime = %#x, want %#x", label, got.ModTime, want.ModTime)
	}
	if got.ExtraFlags != want.ExtraFlags {
		t.Errorf("%s ExtraFlags = %#x, want %#x", label, got.ExtraFlags, want.ExtraFlags)
	}
	if got.OS != want.OS {
		t.Errorf("%s OS = %#x, want %#x", label, got.OS, want.OS)
	}
	if got.Name != want.Name {
		t.Errorf("%s Name = %q, want %q", label, got.Name, want.Name)
	}
	if got.Comment != want.Comment {
		t.Errorf("%s Comment = %q, want %q", label, got.Comment, want.Comment)
	}
	if !bytes.Equal(got.Extra, want.Extra) {
		t.Errorf("%s Extra = %x, want %x", label, got.Extra, want.Extra)
	}
}

func gzipForTest(t *testing.T, raw []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func richGZIPForTest(t *testing.T, raw []byte) []byte {
	t.Helper()
	return richGZIPWithExtraForTest(t, raw, []byte{0xde, 0xad, 0xbe, 0xef})
}

func richGZIPWithExtraForTest(t *testing.T, raw, extra []byte) []byte {
	t.Helper()
	base := gzipForTest(t, raw)
	header := []byte{
		0x1f, 0x8b, 8,
		0x02 | gzipFlagExtra | gzipFlagName | gzipFlagComment | 0x40,
		0x78, 0x56, 0x34, 0x12,
		7,
		3,
	}
	header = binary.LittleEndian.AppendUint16(header, uint16(len(extra)))
	header = append(header, extra...)
	header = append(header, "journal-source"...)
	header = append(header, 0)
	header = append(header, "forensic comment"...)
	header = append(header, 0)
	header = binary.LittleEndian.AppendUint16(header, uint16(crc32.ChecksumIEEE(header)))
	return append(header, base[gzipHeaderBase:]...)
}

func int64Pointer(value int64) *int64    { return &value }
func uint32Pointer(value uint32) *uint32 { return &value }

func assertOptional[T ~int64 | ~uint32](t *testing.T, field string, got, want *T) {
	t.Helper()
	if got == nil {
		if want != nil {
			t.Errorf("%s = nil, want %d", field, *want)
		}
		return
	}
	if want == nil {
		t.Errorf("%s = %d, want nil", field, *got)
		return
	}
	if *got != *want {
		t.Errorf("%s = %d, want %d", field, *got, *want)
	}
}
