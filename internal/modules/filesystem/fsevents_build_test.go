// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DataDog/kangal/internal/types"
)

// approximateTime builds the approximate_time object of eventID with no memo.
func approximateTime(eventID uint64, anchors []dateAnchor, fallback time.Time) map[string]any {
	idx, exact := anchorPosition(eventID, anchors)
	return approximateTimeAt(idx, exact, anchors, fallback)
}

// TestFSEventCachedBuild checks that the fsevent records with the shared
// event_flags cache and approximate_time memo are the same as records built
// with no cache.
func TestFSEventCachedBuild(t *testing.T) {
	journals := map[string][]parsedEvent{"out of order IDs": buildTestEvents([]uint64{20, 15, 10, 5, 25, 20, 30, 30, 1, 0, 2, 40})}
	for _, name := range []string{"dls1_single.gz", "dls2_multi_page.gz", "dls3_single.gz", "multi_member.gz", "truncated.gz"} {
		content, err := os.ReadFile(filepath.Join("testdata", "fsevents", name))
		if err != nil {
			t.Fatal(err)
		}
		var events []parsedEvent
		_, err = parseGZIPDLS(t.Context(), bytes.NewReader(content), parserCallbacks{OnEvent: func(event *parsedEvent) error {
			events = append(events, *event)
			return nil
		}})
		// truncated.gz stops with a parse error after its complete events.
		if err != nil && name != "truncated.gz" {
			t.Fatalf("%s: %v", name, err)
		}
		if len(events) == 0 {
			t.Fatalf("%s has no events", name)
		}
		journals[name] = events
	}
	for name, events := range journals {
		t.Run(name, func(t *testing.T) {
			ids := make([]uint64, len(events))
			for i, event := range events {
				ids[i] = event.EventID
			}
			for _, anchors := range [][]dateAnchor{nil, buildTestAnchors(ids)} {
				cached, uncached := buildTestRecords(t, events, anchors, true), buildTestRecords(t, events, anchors, false)
				if len(cached) != len(events) || len(uncached) != len(events) {
					t.Fatalf("records = %d cached, %d uncached, want %d", len(cached), len(uncached), len(events))
				}
				for i := range cached {
					if !bytes.Equal(cached[i], uncached[i]) {
						t.Fatalf("event %d record =\n%s\nwant\n%s", i, cached[i], uncached[i])
					}
				}
			}
		})
	}
}

// buildTestEvents returns events with the given IDs and a few flags values.
func buildTestEvents(ids []uint64) []parsedEvent {
	flags := []uint32{flagCreated | flagFile, flagRemoved | flagDirectory, flagCreated | flagDirectory, flagCreated | 0x80000000}
	events := make([]parsedEvent, len(ids))
	for i, id := range ids {
		events[i] = parsedEvent{Path: "private/var/log/file", PathValidUTF8: true, EventID: id, Flags: flags[i%len(flags)]}
	}
	return events
}

// buildTestAnchors puts anchors with different dates and methods on every
// second ID, so events fall on an anchor, between anchors, and outside them.
func buildTestAnchors(ids []uint64) []dateAnchor {
	var anchors []dateAnchor
	for i, id := range ids {
		if i%2 != 0 {
			continue
		}
		anchor := dateAnchor{EventID: id, Date: time.Date(2026, 9, 1+i%20, 0, 0, 0, 0, time.UTC), Method: "embedded_dated_path"}
		if i%4 == 0 {
			anchor.Method = "previous_journal_mtime"
		}
		anchors = append(anchors, anchor)
	}
	return normalizeDateAnchors(anchors)
}

// buildTestRecords returns the encoded data of each fsevent record. With
// cached false, every event starts with an empty cache and memo.
func buildTestRecords(t testing.TB, events []parsedEvent, anchors []dateAnchor, cached bool) [][]byte {
	t.Helper()
	var records [][]byte
	c := newCollector(newTestRun(t).Snapshot(), func(record types.Record) error {
		encoded, err := json.Marshal(record.Data)
		records = append(records, encoded)
		return err
	})
	store := storeInfo{VolumeRoot: "/", UUID: "test-uuid"}
	journal := journalInfo{Path: "journal", Meta: testJournalMeta(t, 1)}
	journal.Meta.ModTime = time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	var estimate approximateTimeMemo
	for i := range events {
		if !cached {
			clear(c.eventFlags)
			estimate = approximateTimeMemo{}
		}
		if err := c.emitFSEvent(&store, &journal, &events[i], anchors, &estimate); err != nil {
			t.Fatal(err)
		}
	}
	return records
}

func benchmarkFSEventBuild(b *testing.B, cached bool) {
	ids := make([]uint64, 10000)
	for i := range ids {
		ids[i] = uint64(i)
	}
	events := buildTestEvents(ids)
	anchors := normalizeDateAnchors([]dateAnchor{
		{EventID: 2500, Date: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), Method: "embedded_dated_path"},
		{EventID: 7500, Date: time.Date(2026, 9, 5, 0, 0, 0, 0, time.UTC), Method: "embedded_dated_path"},
	})
	c := newCollector(newTestRun(b).Snapshot(), func(types.Record) error { return nil })
	store := storeInfo{VolumeRoot: "/", UUID: "test-uuid"}
	journal := journalInfo{Path: "journal", Meta: testJournalMeta(b, 1)}
	b.ReportAllocs()
	for b.Loop() {
		var estimate approximateTimeMemo
		for i := range events {
			if !cached {
				clear(c.eventFlags)
				estimate = approximateTimeMemo{}
			}
			if err := c.emitFSEvent(&store, &journal, &events[i], anchors, &estimate); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(events)), "ns/event")
}

func BenchmarkFSEventBuildCached(b *testing.B)   { benchmarkFSEventBuild(b, true) }
func BenchmarkFSEventBuildUncached(b *testing.B) { benchmarkFSEventBuild(b, false) }
