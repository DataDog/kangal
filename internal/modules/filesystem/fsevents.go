// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package filesystem collects macOS filesystem metadata artifacts.
package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	fseventsModuleName = "fsevents"
	fseventsCategory   = "filesystem"

	fseventsUUIDName  = "fseventsd-uuid"
	noLogName         = "no_log"
	fseventsUUIDLimit = 4 << 10

	storeBatchSize = 256
	// maxMountAttempts bounds retries when the mount list changes
	// between the count and enumeration calls.
	maxMountAttempts   = 3
	evidenceBufferSize = 4 << 10
)

var (
	errContentLimit = errors.New("content limit exceeded")

	journalNamePattern = regexp.MustCompile(`^[0-9A-Fa-f]{16}$`)
	uuidTextPattern    = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

	dottedDatePattern  = regexp.MustCompile(`(?:^|[^0-9])([0-9]{4})[.]([0-9]{2})[.]([0-9]{2})(?:[^0-9]|$)`)
	compactDatePattern = regexp.MustCompile(`(?:^|[^0-9])([0-9]{4})([0-9]{2})([0-9]{2})(?:T?[0-9]{6})?(?:[^0-9]|$)`)
)

type fseventsModule struct {
	storesResolver func(context.Context) ([]string, error)
}

func (m fseventsModule) Name() string { return fseventsModuleName }

func (m fseventsModule) Description() string {
	return "Parse retained macOS FSEvents journals from live local volumes, preserving DLS records, provenance, approximate date bounds, and collection gaps."
}

func (m fseventsModule) Category() string { return fseventsCategory }

func (m fseventsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(fseventsModule{}) }

var _ registry.Module = fseventsModule{}

type collectionStats struct {
	discoveryErrors      int
	storeCandidates      int
	storesFound          int
	storeErrors          int
	storeEntries         int
	storeUnknownEntries  int
	journalsFound        int
	journalsOpened       int
	journalErrors        int
	journalChanges       int
	gzipMembers          int
	pages                int
	events               int
	malformed            int
	malformedTruncated   int
	unsupported          int
	unsupportedTruncated int
	uuidUnparsed         int
	invalidUTF8Paths     int
	unknownFlagRecords   int
	dateAnchors          int
}

type collector struct {
	snapshot    collection.Snapshot
	collectedAt time.Time
	// st counts every record and writes the collection status.
	st         *collection.Status
	stats      collectionStats
	seenStores map[fileID]seenStore
	// eventFlags holds the decoded event_flags object per flags value,
	// because journals repeat a few flags values. Records share the map and
	// do not change it.
	eventFlags map[uint32]map[string]any
}

type fileID struct {
	dev uint64
	ino uint64
}

// seenStore records which path first claimed a store identity, and whether
// its directory listing came back incomplete, so a later deduplicated alias
// of the same identity can say its own skip might also be incomplete.
type seenStore struct {
	path       string
	incomplete bool
}

// fileMeta is one stat of a store, store entry or journal. The typed fields
// drive the module logic and the event time; Metadata is the complete stat
// that the record writes as the shared file object.
type fileMeta struct {
	Path         string
	Mode         os.FileMode
	Size         int64
	ModTime      time.Time
	Dev          uint64
	Ino          uint64
	Symlink      string
	SymlinkError string
	// Source is the stat that produced the metadata, one of the
	// collection.FileSource constants. An empty source means no stat.
	Source   string
	Metadata collection.FilesystemMetadata
}

type storeInfo struct {
	Path       string
	VolumeRoot string
	UUID       string
	NoLog      bool
	Meta       fileMeta
	// Dir is the store directory, opened once with O_NOFOLLOW. Entries are
	// stat'd and opened relative to this descriptor to prevent TOCTOU via
	// an ancestor symlink swap.
	Dir *os.File
}

type journalInfo struct {
	Path  string
	Name  string
	Meta  fileMeta
	MaxID uint64
	IDOK  bool
	// Rejected entries retain their numeric position as date-anchor gaps. Their
	// inspection diagnostic was already emitted; do not open or count them.
	Rejected bool
	// file is the file object of Meta, built once per journal because every
	// emitted record repeats it. Records share the map and do not change it.
	file map[string]any
	// QueuedIdentity is the identity captured by the single Fstatat call that
	// discovered this journal. collectJournal validates the dirfd-relative
	// open against it instead of re-lstat'ing the pathname.
	QueuedIdentity statIdentity
}

type dateAnchor struct {
	EventID uint64
	Date    time.Time
	// EndDate retains the latest date when embedded paths disagree for an ID.
	// A zero value means Date; normalization fills it for every anchor.
	EndDate time.Time
	Method  string
}

func (m fseventsModule) Stream(ctx context.Context, run *collection.Run, emit func(types.Record) error) error {
	c := newCollector(run.Snapshot(), emit)
	storePaths, err := m.collect(ctx, c)
	return c.finish(ctx, storePaths, err)
}

// newCollector returns a collector that sends every record through one
// collection status.
func newCollector(snapshot collection.Snapshot, emit func(types.Record) error) *collector {
	collectedAt := time.Now().UTC()
	return &collector{
		snapshot:    snapshot,
		collectedAt: collectedAt,
		st: collection.NewStatus(collection.StatusEnvelope{
			Module:       fseventsModuleName,
			Category:     fseventsCategory,
			Hostname:     snapshot.Hostname(),
			CollectionID: snapshot.CollectionID(),
			CollectedAt:  collectedAt,
		}, emit),
		seenStores: make(map[fileID]seenStore),
		eventFlags: make(map[uint32]map[string]any),
	}
}

// collect reads every live store. It returns the store paths and the error
// that stops the run. Finish writes the status for every result.
func (m fseventsModule) collect(ctx context.Context, c *collector) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	log.Debug().Str("module", m.Name()).Msg("fsevents: starting collection")

	resolver := m.storesResolver
	if resolver == nil {
		resolver = defaultStorePaths
	}
	storePaths, resolveErr := resolver(ctx)
	storePaths = uniqueSortedPaths(storePaths)
	c.stats.storeCandidates = len(storePaths)
	if err := ctx.Err(); err != nil {
		return storePaths, err
	}
	if resolveErr != nil {
		c.stats.discoveryErrors++
		log.Debug().Err(resolveErr).Msg("fsevents: mount enumeration failed")
		if err := c.st.SourceFailure("mount_enumeration", "", "getfsstat", resolveErr); err != nil {
			return storePaths, err
		}
	}

	log.Debug().Int("store_candidates", len(storePaths)).Msg("fsevents: resolved live store candidates")
	for _, storePath := range storePaths {
		if err := ctx.Err(); err != nil {
			return storePaths, err
		}
		if err := c.collectStore(ctx, storePath); err != nil {
			return storePaths, err
		}
	}

	if err := ctx.Err(); err != nil {
		return storePaths, err
	}
	log.Debug().
		Int("discovery_errors", c.stats.discoveryErrors).
		Int("stores_found", c.stats.storesFound).
		Int("journals_opened", c.stats.journalsOpened).
		Int("gzip_members", c.stats.gzipMembers).
		Int("pages", c.stats.pages).
		Int("events", c.stats.events).
		Int("malformed_records", c.stats.malformed).
		Int("unsupported_pages", c.stats.unsupported).
		Msg("fsevents: collection complete")
	return storePaths, nil
}

func defaultStorePaths(ctx context.Context) ([]string, error) {
	paths := []string{
		"/.fseventsd",
		"/System/Volumes/Data/.fseventsd",
	}
	if err := ctx.Err(); err != nil {
		return paths, err
	}

	count, err := sysretry.Getfsstat(ctx, nil, unix.MNT_NOWAIT)
	if err != nil {
		return paths, fmt.Errorf("counting mounted filesystems: %w", err)
	}
	for attempts := 0; attempts < maxMountAttempts; attempts++ {
		if err := ctx.Err(); err != nil {
			return paths, err
		}
		mounts := make([]unix.Statfs_t, count+8)
		n, getErr := sysretry.Getfsstat(ctx, mounts, unix.MNT_NOWAIT)
		if getErr != nil {
			return paths, fmt.Errorf("enumerating mounted filesystems: %w", getErr)
		}
		if n >= len(mounts) {
			count = n
			continue
		}
		for _, mount := range mounts[:n] {
			if mount.Flags&unix.MNT_LOCAL == 0 {
				continue
			}
			root := unix.ByteSliceToString(mount.Mntonname[:])
			if root == "" {
				continue
			}
			paths = append(paths, filepath.Join(root, ".fseventsd"))
		}
		return uniqueSortedPaths(paths), nil
	}
	return uniqueSortedPaths(paths), errors.New("mounted filesystem list changed repeatedly during enumeration")
}

func uniqueSortedPaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		if path == "" {
			continue
		}
		clean := filepath.Clean(path)
		if !filepath.IsAbs(clean) {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	slices.Sort(out)
	return out
}

// emitLstatEntry stats name relative to dirFD and emits it as a
// volume_store entry of entryKind. When the stat itself fails, the entry is a
// failed source at statStage and no store entry is emitted for it.
func (c *collector) emitLstatEntry(dirFD int, name, path string, store storeInfo, entryKind, statStage string) error {
	entryMeta, _, statErr := lstatAtMeta(dirFD, name, path)
	if statErr != nil {
		c.stats.storeErrors++
		return c.entryFailure(path, statStage, statErr, nil)
	}
	return c.emitStoreEntry(path, store, entryKind, &entryMeta, nil)
}

func (c *collector) collectStore(ctx context.Context, storePath string) error {
	log.Debug().Str("store", storePath).Msg("fsevents: collecting store")
	info, err := os.Lstat(storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Debug().Str("store", storePath).Msg("fsevents: live store is absent")
			return c.st.Excluded("stores_absent_excluded", storePath, "the store path does not exist")
		}
		return c.storeFailure(storePath, "store_lstat", err, nil)
	}
	meta := buildFileMeta(storePath, collection.FileSourceLstat, info)
	if info.Mode()&os.ModeSymlink != 0 {
		return c.storeFailure(storePath, "store_symlink", errors.New("store is a symbolic link, target not followed"), &meta)
	}
	if !info.IsDir() {
		return c.storeFailure(storePath, "store_type", errors.New("store is not a directory"), &meta)
	}
	id := fileID{dev: meta.Dev, ino: meta.Ino}
	if first, duplicate := c.seenStores[id]; duplicate {
		log.Debug().Str("store", storePath).Str("first_store", first.path).Msg("fsevents: deduplicated store by device and inode")
		if first.incomplete {
			c.st.Issue(collection.Issue{
				Kind:  "store_deduplicated_incomplete",
				Path:  storePath,
				Error: fmt.Sprintf("deduplicated against %s, whose directory listing failed partway; this alias's own journals were not retried and may be incomplete", first.path),
			})
		}
		return c.st.Excluded("stores_deduplicated_excluded", storePath,
			fmt.Sprintf("the store has the same device and inode as %s, which the module collects", first.path))
	}

	dir, openedInfo, integrityIssues, err := openPinnedDirectory(storePath, info)
	if err != nil {
		return c.emitStoreOpenFailure(storePath, meta, integrityIssues, err)
	}
	// Only mark this identity seen once the open actually succeeds, so a
	// failed alias doesn't permanently block a later, healthier alias of
	// the same physical store.
	c.seenStores[id] = seenStore{path: storePath}
	c.stats.storesFound++
	defer closeDebug(dir, storePath)
	meta = buildFileMeta(storePath, collection.FileSourceFstat, openedInfo)
	log.Debug().
		Str("store", storePath).
		Str("volume_root", storeVolumeRoot(storePath)).
		Msg("fsevents: opened store directory")

	entries, readErr := readDirectoryEntries(ctx, dir)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if readErr != nil {
		c.seenStores[id] = seenStore{path: storePath, incomplete: true}
		if err := c.storeFailure(storePath, "store_readdir", readErr, &meta); err != nil {
			return err
		}
	}
	c.stats.storeEntries += len(entries)
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	store := storeInfo{
		Path:       storePath,
		VolumeRoot: storeVolumeRoot(storePath),
		Meta:       meta,
		Dir:        dir,
	}
	previousFound := c.stats.journalsFound
	journals, err := c.collectEntries(ctx, &store, entries)
	if err != nil {
		return err
	}
	if err := c.emitStoreSummary(store, len(entries), c.stats.journalsFound-previousFound, readErr); err != nil {
		return err
	}
	return c.collectJournals(ctx, &store, journals)
}

func (c *collector) emitStoreOpenFailure(storePath string, meta fileMeta, integrityIssues []string, openErr error) error {
	c.stats.storeErrors++
	data := map[string]any{
		"record_kind":      "volume_store",
		"source_type":      "store",
		"entry_kind":       "store_open_error",
		"volume_root":      storeVolumeRoot(storePath),
		"file":             meta.toMap(),
		"read_error":       openErr.Error(),
		"evidence_partial": true,
	}
	if len(integrityIssues) > 0 {
		data["integrity_issues"] = integrityIssues
	}
	if err := c.emitRecord(storePath, meta.ModTime, "FSEvents store modification time", data); err != nil {
		return err
	}
	return c.st.SourceFailure(storePath, storePath, "store_open", openErr)
}

// collectEntries emits companions and queues journals using the pinned directory.
func (c *collector) collectEntries(ctx context.Context, store *storeInfo, entries []os.DirEntry) ([]journalInfo, error) {
	dirFD := int(store.Dir.Fd())
	var journals []journalInfo
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		path := filepath.Join(store.Path, name)
		switch {
		case name == fseventsUUIDName:
			uuid, err := c.collectUUID(ctx, *store, name)
			if err != nil {
				return nil, err
			}
			store.UUID = uuid
		case name == noLogName:
			store.NoLog = true
			if err := c.emitLstatEntry(dirFD, name, path, *store, "no_log", "no_log_stat"); err != nil {
				return nil, err
			}
		case journalNamePattern.MatchString(name):
			journal, ok, err := c.inspectJournal(store, name)
			if err != nil {
				return nil, err
			}
			journal.Rejected = !ok
			journals = append(journals, journal)
			if ok {
				c.stats.journalsFound++
			}
		default:
			c.stats.storeUnknownEntries++
			if err := c.emitLstatEntry(dirFD, name, path, *store, "unrecognized_entry", "unrecognized_entry_stat"); err != nil {
				return nil, err
			}
		}
	}
	return journals, nil
}

func (c *collector) emitStoreSummary(store storeInfo, entries, journals int, readErr error) error {
	data := map[string]any{
		"record_kind":        "volume_store",
		"source_type":        "store",
		"entry_kind":         "store_summary",
		"volume_root":        store.VolumeRoot,
		"volume_uuid":        store.UUID,
		"no_log":             store.NoLog,
		"entries_seen":       entries,
		"journal_candidates": journals,
		"file":               store.Meta.toMap(),
	}
	if readErr != nil {
		data["read_error"] = readErr.Error()
		data["evidence_partial"] = true
	}
	return c.emitRecord(store.Path, store.Meta.ModTime, "FSEvents store modification time", data)
}

func (c *collector) collectJournals(ctx context.Context, store *storeInfo, journals []journalInfo) error {
	slices.SortFunc(journals, func(a, b journalInfo) int {
		switch {
		case a.MaxID < b.MaxID:
			return -1
		case a.MaxID > b.MaxID:
			return 1
		default:
			return strings.Compare(a.Path, b.Path)
		}
	})
	var previous *journalInfo
	for i := range journals {
		if err := ctx.Err(); err != nil {
			return err
		}
		if journals[i].Rejected {
			previous = nil
			continue
		}
		anchorOK, err := c.collectJournal(ctx, store, &journals[i], previous)
		if err != nil {
			return err
		}
		previous = nil
		if anchorOK {
			previous = &journals[i]
		}
	}
	return nil
}

func (c *collector) collectUUID(ctx context.Context, store storeInfo, name string) (string, error) {
	path := filepath.Join(store.Path, name)
	dirFD := int(store.Dir.Fd())
	meta, identity, err := lstatAtMeta(dirFD, name, path)
	if err != nil {
		c.stats.storeErrors++
		return "", c.entryFailure(path, "uuid_lstat", err, nil)
	}
	if meta.Mode&os.ModeSymlink != 0 || !meta.Mode.IsRegular() {
		c.stats.storeErrors++
		if emitErr := c.emitStoreEntry(path, store, "fseventsd_uuid", &meta, map[string]any{
			"read_error":       "UUID source is not a regular non-symlink file",
			"evidence_partial": true,
		}); emitErr != nil {
			return "", emitErr
		}
		return "", c.entryFailure(path, "uuid_type", errors.New("UUID source is not a regular non-symlink file"), nil)
	}

	file, openedInfo, issues, err := openRegularAt(dirFD, name, path, identity)
	if len(issues) > 0 {
		c.stats.storeErrors++
		return "", c.entryFailure(path, "uuid_integrity", errors.New(strings.Join(issues, ", ")), &meta)
	}
	if err != nil {
		c.stats.storeErrors++
		return "", c.entryFailure(path, "uuid_open", err, &meta)
	}
	defer closeDebug(file, path)
	meta = buildFileMeta(path, collection.FileSourceFstat, openedInfo)
	content, evidence, readErr := readBoundedEvidence(ctx, io.NewSectionReader(file, 0, meta.Size), fseventsUUIDLimit)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	readStage := "uuid_read"
	afterInfo, statErr := file.Stat()
	if statErr != nil {
		readStage = "uuid_post_stat"
		readErr = errors.Join(readErr, fmt.Errorf("post-read fstat: %w", statErr))
	} else {
		after := buildFileMeta(path, collection.FileSourceFstat, afterInfo)
		if after.Size != meta.Size || !after.ModTime.Equal(meta.ModTime) ||
			after.Dev != meta.Dev || after.Ino != meta.Ino {
			readStage = "uuid_changed_during_read"
			readErr = errors.Join(readErr, errors.New("UUID source metadata changed during fixed-size read"))
		}
	}
	candidate := strings.TrimSpace(string(content))
	validUTF8 := utf8.Valid(content)
	validUUID := readErr == nil && validUTF8 && uuidTextPattern.MatchString(candidate)
	data := map[string]any{
		"uuid_candidate": candidate,
		"valid":          validUUID,
		"raw_length":     evidence.totalLength,
		"raw_sha256":     evidence.sha256,
		"file":           meta.toMap(),
	}
	if validUUID {
		data["uuid"] = candidate
	}
	if len(content) > 0 && (readErr != nil || !validUTF8 || !validUUID) {
		data["raw_preview_b64"] = base64.StdEncoding.EncodeToString(content)
	}
	// A complete read whose content is not one canonical UUID keeps the raw
	// bytes in raw_preview_b64. That is a neutral count, not an error (R4).
	if readErr == nil && !validUUID {
		data["parse_error"] = "UUID source does not contain one canonical UUID"
		c.stats.uuidUnparsed++
	}
	if readErr != nil {
		data["read_error"] = readErr.Error()
		data["evidence_partial"] = true
		c.stats.storeErrors++
	}
	if err := c.emitStoreEntry(path, store, "fseventsd_uuid", &meta, data); err != nil {
		return "", err
	}
	if readErr != nil {
		if err := c.st.SourceFailure(path, path, readStage, readErr); err != nil {
			return "", err
		}
	}
	if !validUUID {
		return "", nil
	}
	return candidate, nil
}

func (c *collector) inspectJournal(store *storeInfo, name string) (journalInfo, bool, error) {
	path := filepath.Join(store.Path, name)
	maxID, err := strconv.ParseUint(name, 16, 64)
	if err != nil {
		c.stats.journalErrors++
		return journalInfo{}, false, c.entryFailure(path, "journal_name", err, nil)
	}
	// Keep the filename boundary even if metadata is unavailable or unsafe.
	// The caller retains rejected entries as gaps in the sorted journal list.
	journal := journalInfo{Path: path, Name: name, MaxID: maxID, IDOK: true}
	meta, identity, err := lstatAtMeta(int(store.Dir.Fd()), name, path)
	if err != nil {
		c.stats.journalErrors++
		return journal, false, c.entryFailure(path, "journal_lstat", err, nil)
	}
	if meta.Mode&os.ModeSymlink != 0 || !meta.Mode.IsRegular() {
		c.stats.journalErrors++
		return journal, false, c.entryFailure(path, "journal_type", errors.New("journal is not a regular non-symlink file"), &meta)
	}
	return journalInfo{
		Path:           path,
		Name:           name,
		Meta:           meta,
		MaxID:          maxID,
		IDOK:           true,
		QueuedIdentity: identity,
	}, true, nil
}

// collectJournal retains verified metadata and reports whether this journal can
// supply the next journal's date anchor. A surfaced rejection is not acceptance,
// even when the diagnostic callback returns nil. The queued identity remains the
// safe-open baseline.
func (c *collector) collectJournal(ctx context.Context, store *storeInfo, journal *journalInfo, previous *journalInfo) (anchorOK bool, retErr error) {
	log.Debug().Str("journal", journal.Path).Msg("fsevents: collecting journal")
	file, openedInfo, issues, err := openRegularAt(int(store.Dir.Fd()), journal.Name, journal.Path, journal.QueuedIdentity)
	if len(issues) > 0 {
		c.stats.journalErrors++
		return false, c.entryFailure(journal.Path, "journal_integrity", errors.New(strings.Join(issues, ", ")), &journal.Meta)
	}
	if err != nil {
		c.stats.journalErrors++
		return false, c.entryFailure(journal.Path, "journal_open", err, &journal.Meta)
	}
	defer closeDebug(file, journal.Path)
	journal.Meta = buildFileMeta(journal.Path, collection.FileSourceFstat, openedInfo)
	journal.file = nil
	c.stats.journalsOpened++

	parsed, err := c.parseJournal(ctx, store, journal, previous, file)
	if err != nil {
		return false, err
	}

	after, statErr := file.Stat()
	if statErr != nil {
		c.stats.journalErrors++
		return false, c.entryFailure(journal.Path, "journal_post_stat", statErr, &journal.Meta)
	}
	afterMeta := buildFileMeta(journal.Path, collection.FileSourceFstat, after)
	if afterMeta.Size != journal.Meta.Size || !afterMeta.ModTime.Equal(journal.Meta.ModTime) ||
		afterMeta.Dev != journal.Meta.Dev || afterMeta.Ino != journal.Meta.Ino {
		c.stats.journalChanges++
		c.stats.journalErrors++
		return false, c.entryFailure(journal.Path, "journal_changed_during_read",
			errors.New("journal metadata changed while reading fixed initial-size snapshot"), &afterMeta)
	}
	log.Debug().
		Str("journal", journal.Path).
		Int("pages", parsed.Pages).
		Int("events", parsed.Events).
		Int("gzip_members", parsed.GZIPMembers).
		Int("malformed_records", parsed.Malformed).
		Int("unsupported_pages", parsed.Unsupported).
		Msg("fsevents: finished processing journal")
	return true, nil
}

// parseJournal reads both passes from the same fixed-size source. The first
// pass finalizes embedded-path date anchors before the second pass emits
// records with those estimates. The ReaderAt parameter is a private seam for
// transient-read tests, not a source override.
func (c *collector) parseJournal(ctx context.Context, store *storeInfo, journal *journalInfo, previous *journalInfo, source io.ReaderAt) (parserStats, error) {
	anchors := boundaryAnchors(previous, *journal)
	_, err := parseGZIPDLS(ctx, io.NewSectionReader(source, 0, journal.Meta.Size), parserCallbacks{
		OnEvent: func(event *parsedEvent) error {
			if event.Flags&flagCreated == 0 {
				return nil
			}
			date, ok := embeddedPathDate(event.Path)
			if ok {
				anchors = append(anchors, dateAnchor{EventID: event.EventID, Date: date, Method: "embedded_dated_path"})
			}
			return nil
		},
		OnIssue: func(issue parseIssue) error {
			return c.recordParseIssue(store, journal, issue, "anchor_discovery", source)
		},
	})
	if err != nil {
		return parserStats{}, err
	}
	anchors = normalizeDateAnchors(anchors)
	c.stats.dateAnchors += len(anchors)

	// Only the collection pass contributes emitted page and event counts.
	var estimate approximateTimeMemo
	return parseGZIPDLS(ctx, io.NewSectionReader(source, 0, journal.Meta.Size), parserCallbacks{
		OnMember: func(member *parsedGZIPMember) error {
			c.stats.gzipMembers++
			return c.emitGZIPMember(store, journal, member)
		},
		OnPage: func(page *parsedPage) error {
			c.stats.pages++
			return c.emitJournalPage(store, journal, page)
		},
		OnEvent: func(event *parsedEvent) error {
			c.stats.events++
			return c.emitFSEvent(store, journal, event, anchors, &estimate)
		},
		OnIssue: func(issue parseIssue) error {
			return c.recordParseIssue(store, journal, issue, "event_collection", source)
		},
	})
}

func (c *collector) emitGZIPMember(store *storeInfo, journal *journalInfo, member *parsedGZIPMember) error {
	header := map[string]any{
		"flags":       member.Header.Flags,
		"mtime":       member.Header.ModTime,
		"extra_flags": member.Header.ExtraFlags,
		"os":          member.Header.OS,
	}
	if member.Header.Flags&gzipFlagExtra != 0 {
		header["extra_b64"] = base64.StdEncoding.EncodeToString(member.Header.Extra)
	}
	if member.Header.Flags&gzipFlagName != 0 {
		header["name"] = member.Header.Name
	}
	if member.Header.Flags&gzipFlagComment != 0 {
		header["comment"] = member.Header.Comment
	}
	data := map[string]any{
		"record_kind":         "gzip_member",
		"volume_root":         store.VolumeRoot,
		"volume_uuid":         store.UUID,
		"no_log":              store.NoLog,
		"file":                journal.fileObject(),
		"member_index":        member.Index,
		"compressed_offset":   member.CompressedOffset,
		"compressed_length":   member.CompressedLength,
		"decompressed_offset": member.DecompressedOffset,
		"decompressed_length": member.DecompressedLength,
		"complete":            member.Complete,
		"header":              header,
	}
	return c.emitRecord(journal.Path, journal.Meta.ModTime,
		"source journal modification time (not FSEvent occurrence time)", data)
}

func (c *collector) emitFSEvent(store *storeInfo, journal *journalInfo, event *parsedEvent, anchors []dateAnchor, estimate *approximateTimeMemo) error {
	flags, ok := c.eventFlags[event.Flags]
	if !ok {
		flags = decodeEventFlags(event.Flags)
		c.eventFlags[event.Flags] = flags
	}
	data := map[string]any{
		"record_kind": "fsevent",
		"volume_root": store.VolumeRoot,
		"volume_uuid": store.UUID,
		"no_log":      store.NoLog,
		// No journal file object: the journal_page and gzip_member records
		// of the same journal (source_path) carry it once.
		"dls_version":      int(event.DLSVersion),
		"page_index":       event.PageIndex,
		"record_offset":    event.DecompressedOffset,
		"record_length":    event.RecordLength,
		"event_id_hex":     hexPadded64(event.EventID),
		"path":             event.Path,
		"event_flags":      flags,
		"approximate_time": estimate.get(event.EventID, anchors, journal.Meta.ModTime),
	}
	// The map value is a boxed uint32; comparing against a bare 0 would compare
	// against an int and never match.
	if flags["unknown_value"] != uint32(0) {
		c.stats.unknownFlagRecords++
	}
	if !event.PathValidUTF8 {
		c.stats.invalidUTF8Paths++
		data["path"] = strings.ToValidUTF8(event.Path, "\uFFFD")
		data["path_raw"] = binaryData(event.PathRaw)
		data["path_decode_error"] = "path is not valid UTF-8; replacement text and lossless bytes are preserved"
	}
	if event.NodeID != nil {
		data["node_id"] = *event.NodeID
	}
	if event.DLS3Trailing != nil {
		data["dls3_trailing"] = *event.DLS3Trailing
	}
	return c.emitRecord(journal.Path, journal.Meta.ModTime,
		"source journal modification time (not FSEvent occurrence time)", data)
}

func (c *collector) emitJournalPage(store *storeInfo, journal *journalInfo, page *parsedPage) error {
	data := map[string]any{
		"record_kind":          "journal_page",
		"source_type":          "dls_page",
		"volume_root":          store.VolumeRoot,
		"volume_uuid":          store.UUID,
		"no_log":               store.NoLog,
		"journal_path":         journal.Path,
		"journal_name":         journal.Name,
		"file":                 journal.fileObject(),
		"page_index":           page.Index,
		"dls_version":          int(page.Version),
		"magic":                page.Magic,
		"unknown_header_value": page.UnknownHeaderValue,
		"unknown_header_hex":   hexPadded32(page.UnknownHeaderValue),
		"declared_size":        page.DeclaredSize,
		"available_size":       page.AvailableSize,
		"decompressed_offset":  page.DecompressedOffset,
		"complete":             page.Complete,
		"events":               page.Events,
		"malformed_records":    page.Malformed,
	}
	return c.emitRecord(journal.Path, journal.Meta.ModTime,
		"source journal modification time (not FSEvent occurrence time)", data)
}

// recordParseIssue emits one parser diagnostic record. A record that keeps
// all of its raw bytes is a neutral count (R4): malformed_emitted or
// unsupported_pages_emitted. A record whose raw bytes are cut at the preview
// limit has evidence_partial and counts in malformed_truncated_skipped or
// unsupported_pages_truncated_skipped, with an issue.
//
// A gzip_header or gzip_stream failure stops the parser after the bytes it
// consumed, which can be less than the journal. The record then keeps an
// excerpt of the journal, read again from the same open source, of at most
// fseventsRawExcerptLimit bytes. A journal that fits is complete evidence. A
// larger journal keeps the first fseventsRawExcerptLimit bytes and the record
// is partial. A failed read keeps the consumed evidence and the record is
// partial.
func (c *collector) recordParseIssue(store *storeInfo, journal *journalInfo, issue parseIssue, pass string, source io.ReaderAt) error {
	var excerptErr error
	var unreadBytes int64
	if source != nil && (issue.Stage == "gzip_header" || issue.Stage == "gzip_stream") &&
		(issue.RawTruncated || issue.RawTotalLength != journal.Meta.Size) {
		excerptSize := max(min(journal.Meta.Size, fseventsRawExcerptLimit), 0)
		excerpt := make([]byte, excerptSize)
		if _, err := io.ReadFull(io.NewSectionReader(source, 0, excerptSize), excerpt); err == nil {
			sum := sha256.Sum256(excerpt)
			issue.Raw, issue.RawTotalLength, issue.RawSHA256 = excerpt, excerptSize, hex.EncodeToString(sum[:])
			unreadBytes = journal.Meta.Size - excerptSize
			issue.RawTruncated = unreadBytes > 0
		} else {
			excerptErr = fmt.Errorf("read the journal excerpt: %w", err)
		}
	}
	rawComplete := excerptErr == nil && !issue.RawTruncated && int64(len(issue.Raw)) == issue.RawTotalLength
	switch {
	case issue.RecordKind == "unsupported_page" && rawComplete:
		c.stats.unsupported++
	case issue.RecordKind == "unsupported_page":
		c.stats.unsupportedTruncated++
	case rawComplete:
		c.stats.malformed++
	default:
		c.stats.malformedTruncated++
	}
	data := map[string]any{
		"parser_pass":         pass,
		"record_kind":         issue.RecordKind,
		"source_type":         "parser_diagnostic",
		"volume_root":         store.VolumeRoot,
		"volume_uuid":         store.UUID,
		"no_log":              store.NoLog,
		"journal_path":        journal.Path,
		"journal_name":        journal.Name,
		"file":                journal.fileObject(),
		"stage":               issue.Stage,
		"error":               issue.Message,
		"page_index":          issue.PageIndex,
		"decompressed_offset": issue.DecompressedOffset,
		"raw_length":          issue.RawTotalLength,
	}
	if issue.RawSHA256 != "" {
		data["raw_sha256"] = issue.RawSHA256
	}
	preview := issue.Raw[:min(len(issue.Raw), fseventsPreviewLimit)]
	if len(issue.Raw) > 0 {
		data["raw_preview_b64"] = base64.StdEncoding.EncodeToString(preview)
		data["raw_preview_length"] = len(preview)
		if rawComplete || unreadBytes > 0 {
			data["raw_b64"] = base64.StdEncoding.EncodeToString(issue.Raw)
		}
	}
	if issue.RawTruncated || len(preview) < len(issue.Raw) {
		data["raw_preview_truncated"] = true
	}
	if !rawComplete {
		data["evidence_partial"] = true
		message := fmt.Sprintf("%s: %s; the record keeps %d of %d raw bytes", issue.Stage, issue.Message, len(issue.Raw), issue.RawTotalLength)
		switch {
		case excerptErr != nil:
			message = fmt.Sprintf("%s: %s; the record keeps %d of %d journal bytes: %v", issue.Stage, issue.Message, len(issue.Raw), journal.Meta.Size, excerptErr)
		case unreadBytes > 0:
			message = fmt.Sprintf("%s: %s; the record keeps the first %d of %d journal bytes; %d bytes are not read (%d-byte raw diagnostic excerpt limit)",
				issue.Stage, issue.Message, len(issue.Raw), journal.Meta.Size, unreadBytes, fseventsRawExcerptLimit)
		}
		c.st.Issue(collection.Issue{
			Kind:  issue.RecordKind + "_raw_truncated",
			Path:  journal.Path,
			Error: message,
		})
	}
	log.Debug().
		Str("journal", journal.Path).
		Str("stage", issue.Stage).
		Str("parser_pass", pass).
		Str("record_kind", issue.RecordKind).
		Str("issue_message", issue.Message).
		Msg("fsevents: parser diagnostic emitted")
	return c.emitRecord(journal.Path, journal.Meta.ModTime,
		"source journal modification time (parser diagnostic, not FSEvent occurrence time)", data)
}

func (c *collector) emitStoreEntry(
	path string,
	store storeInfo,
	entryKind string,
	meta *fileMeta,
	extra map[string]any,
) error {
	data := map[string]any{
		"record_kind": "volume_store",
		"source_type": "store_entry",
		"entry_kind":  entryKind,
		"volume_root": store.VolumeRoot,
		"volume_uuid": store.UUID,
		"file":        meta.toMap(),
	}
	maps.Copy(data, extra)
	if meta.SymlinkError != "" {
		c.stats.storeErrors++
		c.st.Issue(collection.Issue{Kind: "symlink_target", Path: path, Error: meta.SymlinkError})
	}
	if meta.Mode&os.ModeSymlink != 0 {
		data["integrity_issues"] = []string{"source_is_symlink"}
		data["read_error"] = "symbolic link target not followed"
	}
	return c.emitRecord(path, meta.ModTime, "FSEvents store entry modification time", data)
}

// storeFailure counts one failed store and records it as a failed source.
func (c *collector) storeFailure(storePath, stage string, sourceErr error, meta *fileMeta) error {
	c.stats.storeErrors++
	return c.sourceFailure("store", storePath, stage, sourceErr, meta)
}

// entryFailure records one failed store entry or journal as a failed source.
// The caller counts it.
func (c *collector) entryFailure(path, stage string, sourceErr error, meta *fileMeta) error {
	return c.sourceFailure("store_entry", path, stage, sourceErr, meta)
}

// sourceFailure records one failed file or directory source (R1, R2). When
// file metadata is available, a volume_store record with entry_kind
// source_error keeps it first. Then the helper writes source_errors[path] and
// the collection_error record. A nil sourceErr becomes an explicit marker, so
// a caller mistake cannot hide a failure.
func (c *collector) sourceFailure(sourceType, path, stage string, sourceErr error, meta *fileMeta) error {
	log.Debug().Err(sourceErr).Str("path", path).Str("stage", stage).Msg("fsevents: source failed")
	if sourceErr == nil {
		sourceErr = errors.New("unspecified error")
	}
	if meta != nil {
		storePath := path
		if sourceType == "store_entry" {
			storePath = filepath.Dir(path)
		}
		data := map[string]any{
			"record_kind":      "volume_store",
			"source_type":      sourceType,
			"entry_kind":       "source_error",
			"volume_root":      storeVolumeRoot(storePath),
			"file":             meta.toMap(),
			"read_error":       stage + ": " + sourceErr.Error(),
			"evidence_partial": true,
		}
		eventTime := c.collectedAt
		eventDesc := "collection time (source error)"
		if !meta.ModTime.IsZero() {
			eventTime = meta.ModTime
			eventDesc = "source modification time (source error)"
		}
		if err := c.emitRecord(path, eventTime, eventDesc, data); err != nil {
			return err
		}
	}
	return c.st.SourceFailure(path, path, stage, sourceErr)
}

// finish adds the module fields to the status and writes it. It runs on
// every exit path.
func (c *collector) finish(ctx context.Context, storePaths []string, err error) error {
	st := c.st
	if storePaths == nil {
		storePaths = []string{}
	}
	st.Set("store_paths", storePaths)
	st.Set("event_time_semantics", "per-event event_time is source journal mtime, not operation time")
	st.Set("actor_attribution", "not present in FSEvents")
	st.Set("global_order_guaranteed", false)
	for _, counter := range []struct {
		name string
		n    int
	}{
		{"discovery_errors", c.stats.discoveryErrors},
		{"store_candidates_count", c.stats.storeCandidates},
		{"stores_found_count", c.stats.storesFound},
		// Excluded counts these; Add 0 keeps the keys present.
		{"stores_absent_excluded", 0},
		{"stores_deduplicated_excluded", 0},
		{"store_errors", c.stats.storeErrors},
		{"store_entries_count", c.stats.storeEntries},
		{"store_unknown_entries_count", c.stats.storeUnknownEntries},
		{"journals_found_count", c.stats.journalsFound},
		{"journals_opened_count", c.stats.journalsOpened},
		{"journal_errors", c.stats.journalErrors},
		{"journal_changes_count", c.stats.journalChanges},
		{"gzip_members_emitted", c.stats.gzipMembers},
		{"pages_emitted", c.stats.pages},
		{"events_emitted", c.stats.events},
		{"malformed_emitted", c.stats.malformed},
		{"malformed_truncated_skipped", c.stats.malformedTruncated},
		{"unsupported_pages_emitted", c.stats.unsupported},
		{"unsupported_pages_truncated_skipped", c.stats.unsupportedTruncated},
		{"uuid_unparsed_count", c.stats.uuidUnparsed},
		{"invalid_utf8_paths_count", c.stats.invalidUTF8Paths},
		{"unknown_flag_emitted", c.stats.unknownFlagRecords},
		{"date_anchors_count", c.stats.dateAnchors},
	} {
		st.Add(counter.name, counter.n)
	}
	if c.stats.events == 0 &&
		(c.stats.discoveryErrors > 0 || c.stats.storeErrors > 0 || c.stats.journalErrors > 0 || c.stats.malformed > 0 || c.stats.malformedTruncated > 0 || c.stats.unsupported > 0 || c.stats.unsupportedTruncated > 0) {
		st.Set("note", "No FSEvent record was collected. Inspect the collection_error records. Run as root with Full Disk Access when required.")
	}
	return st.Finish(ctx, err)
}

func (c *collector) emitRecord(sourcePath string, eventTime time.Time, eventDesc string, data map[string]any) error {
	record := types.Record{
		Module:        fseventsModuleName,
		Category:      fseventsCategory,
		CollectionID:  c.snapshot.CollectionID(),
		Hostname:      c.snapshot.Hostname(),
		Collected:     c.collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
	return c.st.Emit(record)
}

// openPinnedDirectory uses O_NOFOLLOW and verifies the opened directory identity.
func openPinnedDirectory(path string, lstatInfo os.FileInfo) (*os.File, os.FileInfo, []string, error) {
	before, ok := statSnapshot(lstatInfo)
	if !ok {
		return nil, nil, nil, fmt.Errorf("missing lstat identity for %s", path)
	}
	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open directory %s without following symlinks: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	opened, err := file.Stat()
	if err != nil {
		closeDebug(file, path)
		return nil, nil, nil, fmt.Errorf("fstat directory %s: %w", path, err)
	}
	after, ok := statSnapshot(opened)
	if !ok {
		closeDebug(file, path)
		return nil, nil, nil, fmt.Errorf("missing opened directory identity for %s", path)
	}
	issues := identityIssues(before, after)
	if !opened.IsDir() {
		issues = append(issues, "opened_source_not_directory")
	}
	if len(issues) > 0 {
		closeDebug(file, path)
		return nil, opened, issues, fmt.Errorf("directory identity changed while opening %s", path)
	}
	return file, opened, nil, nil
}

// openRegularAt uses O_NOFOLLOW relative to dirFD, so an ancestor swapped
// for a symlink after the caller's lstat cannot redirect the open.
// before is the identity from that lstat; a mismatch means name was replaced.
func openRegularAt(dirFD int, name, path string, before statIdentity) (*os.File, os.FileInfo, []string, error) {
	fd, err := sysretry.Openat(context.Background(), dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open file %s without following symlinks: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	opened, err := file.Stat()
	if err != nil {
		closeDebug(file, path)
		return nil, nil, nil, fmt.Errorf("fstat file %s: %w", path, err)
	}
	after, ok := statSnapshot(opened)
	if !ok {
		closeDebug(file, path)
		return nil, nil, nil, fmt.Errorf("missing opened file identity for %s", path)
	}
	issues := identityIssues(before, after)
	if before.size != after.size {
		issues = append(issues, "size_changed")
	}
	if !opened.Mode().IsRegular() {
		issues = append(issues, "opened_source_not_regular")
	}
	if len(issues) > 0 {
		closeDebug(file, path)
		return nil, opened, issues, fmt.Errorf("file identity changed while opening %s", path)
	}
	return file, opened, nil, nil
}

type statIdentity struct {
	dev  uint64
	ino  uint64
	mode uint32
	uid  uint32
	gid  uint32
	size int64
}

func statSnapshot(info os.FileInfo) (statIdentity, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return statIdentity{}, false
	}
	return statIdentity{
		dev:  uint64(stat.Dev),
		ino:  stat.Ino,
		mode: uint32(stat.Mode),
		uid:  stat.Uid,
		gid:  stat.Gid,
		size: stat.Size,
	}, true
}

func identityIssues(before, after statIdentity) []string {
	var issues []string
	if before.dev != after.dev {
		issues = append(issues, "device_changed")
	}
	if before.ino != after.ino {
		issues = append(issues, "inode_changed")
	}
	if before.mode != after.mode {
		issues = append(issues, "mode_changed")
	}
	if before.uid != after.uid {
		issues = append(issues, "uid_changed")
	}
	if before.gid != after.gid {
		issues = append(issues, "gid_changed")
	}
	return issues
}

func readDirectoryEntries(ctx context.Context, dir *os.File) ([]os.DirEntry, error) {
	var entries []os.DirEntry
	for {
		if err := ctx.Err(); err != nil {
			return entries, err
		}
		batch, err := dir.ReadDir(storeBatchSize)
		entries = append(entries, batch...)
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return entries, err
		}
	}
}

// readBoundedEvidence reads at most contentLimit+1 bytes to detect oversized
// sources. It hashes the captured prefix and retains at most contentLimit bytes
// as a preview. Evidence is finalized on every exit path, including cancellation.
func readBoundedEvidence(ctx context.Context, reader io.Reader, contentLimit int) (content []byte, evidence fseventsRawEvidence, retErr error) {
	reader = io.LimitReader(reader, int64(contentLimit)+1)
	h := sha256.New()
	buf := make([]byte, evidenceBufferSize)
	defer func() {
		evidence.preview = content
		evidence.sha256 = hex.EncodeToString(h.Sum(nil))
	}()
	for {
		if err := ctx.Err(); err != nil {
			return content, evidence, err
		}
		n, err := reader.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			evidence.totalLength += int64(n)
			if len(content) < contentLimit {
				take := n
				if take > contentLimit-len(content) {
					take = contentLimit - len(content)
				}
				content = append(content, buf[:take]...)
			}
		}
		if evidence.totalLength > int64(contentLimit) {
			limitErr := fmt.Errorf("source exceeds %d-byte content limit: %w", contentLimit, errContentLimit)
			if err != nil && !errors.Is(err, io.EOF) {
				limitErr = errors.Join(limitErr, err)
			}
			return content, evidence, limitErr
		}
		if errors.Is(err, io.EOF) {
			return content, evidence, nil
		}
		if err != nil {
			return content, evidence, err
		}
		if n == 0 {
			return content, evidence, io.ErrNoProgress
		}
	}
}

func closeDebug(file *os.File, path string) {
	if file == nil {
		return
	}
	if err := file.Close(); err != nil {
		log.Debug().Err(err).Str("path", path).Msg("fsevents: close failed")
	}
}

// lstatAtMeta stats name relative to dirFD with AT_SYMLINK_NOFOLLOW, keeping
// ancestor resolution pinned to the caller's directory descriptor. path is
// used only for display. Also returns a statIdentity for validating an open.
func lstatAtMeta(dirFD int, name, path string) (fileMeta, statIdentity, error) {
	return readEntryMeta(dirFD, name, path, fseventsReadlinkat)
}

// fseventsReadlinkat is readlinkat that repeats after EINTR (sysretry).
func fseventsReadlinkat(dirfd int, name string, buffer []byte) (int, error) {
	return sysretry.Readlinkat(context.Background(), dirfd, name, buffer)
}

// readEntryMeta keeps a private readlink seam for metadata-failure tests.
func readEntryMeta(dirFD int, name, path string, readlink func(int, string, []byte) (int, error)) (fileMeta, statIdentity, error) {
	var raw unix.Stat_t
	if err := sysretry.Fstatat(context.Background(), dirFD, name, &raw, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fileMeta{}, statIdentity{}, fmt.Errorf("stat %s without following symlinks: %w", path, err)
	}
	mode := decodeFileMode(uint32(raw.Mode))
	meta := fileMeta{
		Path:     path,
		Mode:     mode,
		Size:     raw.Size,
		ModTime:  time.Unix(raw.Mtim.Sec, raw.Mtim.Nsec).UTC(),
		Dev:      uint64(raw.Dev),
		Ino:      raw.Ino,
		Source:   collection.FileSourceFstatat,
		Metadata: fstatatMetadata(&raw),
	}
	if mode&os.ModeSymlink != 0 {
		buf := make([]byte, unix.PathMax)
		n, err := readlink(dirFD, name, buf)
		if err != nil {
			meta.SymlinkError = err.Error()
			log.Debug().Err(err).Str("path", path).Msg("fsevents: readlinkat failed on symlink")
		} else {
			meta.Symlink = string(buf[:n])
		}
	}
	identity := statIdentity{
		dev:  uint64(raw.Dev),
		ino:  raw.Ino,
		mode: uint32(raw.Mode),
		uid:  raw.Uid,
		gid:  raw.Gid,
		size: raw.Size,
	}
	return meta, identity, nil
}

// fstatatMetadata returns the metadata of one Fstatat result. A stat has no
// Darwin write generation, so that field is not available.
func fstatatMetadata(raw *unix.Stat_t) collection.FilesystemMetadata {
	identity := collection.FileIdentity{
		Device: uint64(raw.Dev), Inode: raw.Ino, Generation: raw.Gen, Mode: uint32(raw.Mode),
		LinkCount: uint64(raw.Nlink), UID: raw.Uid, GID: raw.Gid, Size: raw.Size, Flags: raw.Flags,
		ATimeSec: raw.Atim.Sec, ATimeNsec: raw.Atim.Nsec,
		MTimeSec: raw.Mtim.Sec, MTimeNsec: raw.Mtim.Nsec,
		CTimeSec: raw.Ctim.Sec, CTimeNsec: raw.Ctim.Nsec,
		BTimeSec: raw.Btim.Sec, BTimeNsec: raw.Btim.Nsec,
	}
	available := collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode |
		collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask |
		collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
		collection.FilesystemMetadataUID | collection.FilesystemMetadataGID |
		collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags |
		collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
		collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime
	// The only possible error is a missing source or invalid bits, and both
	// are constant here.
	metadata, _ := collection.NewFilesystemMetadata(collection.FileSourceFstatat, identity, 0, 0, available)
	return metadata
}

// decodeFileMode translates a raw POSIX st_mode into os.FileMode,
// mirroring the stdlib's unexported fillFileStatFromSys (os/stat_darwin.go).
func decodeFileMode(rawMode uint32) os.FileMode {
	mode := os.FileMode(rawMode & 0777)
	switch rawMode & unix.S_IFMT {
	case unix.S_IFBLK, unix.S_IFWHT:
		mode |= os.ModeDevice
	case unix.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	case unix.S_IFDIR:
		mode |= os.ModeDir
	case unix.S_IFIFO:
		mode |= os.ModeNamedPipe
	case unix.S_IFLNK:
		mode |= os.ModeSymlink
	case unix.S_IFREG:
		// no extra bit
	case unix.S_IFSOCK:
		mode |= os.ModeSocket
	}
	if rawMode&unix.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if rawMode&unix.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if rawMode&unix.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// buildFileMeta keeps info, the result of the stat that source names.
func buildFileMeta(path, source string, info os.FileInfo) fileMeta {
	meta := fileMeta{
		Path:     path,
		Mode:     info.Mode(),
		Size:     info.Size(),
		ModTime:  info.ModTime().UTC(),
		Source:   source,
		Metadata: collection.FilesystemMetadataFromInfo(source, info),
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.Dev = uint64(stat.Dev)
		meta.Ino = stat.Ino
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(path); err == nil {
			meta.Symlink = target
		} else {
			meta.SymlinkError = err.Error()
			log.Debug().Err(err).Str("path", path).Msg("fsevents: readlink failed on symlink")
		}
	}
	return meta
}

// toMap returns the shared file metadata object of the stat.
func (m fileMeta) toMap() map[string]any {
	if m.Source == "" {
		return collection.FileObjectNotObserved(m.Path)
	}
	return collection.FileObject(m.Path, m.Source, m.Metadata, collection.FileObjectOptions{
		SymlinkTarget:      m.Symlink,
		SymlinkTargetError: m.SymlinkError,
	})
}

// fileObject returns the file object of the journal, built once from Meta.
func (j *journalInfo) fileObject() map[string]any {
	if j.file == nil {
		j.file = j.Meta.toMap()
	}
	return j.file
}

func storeVolumeRoot(storePath string) string {
	return filepath.Dir(storePath)
}

const (
	flagCreated           uint32 = 0x00000001
	flagRemoved           uint32 = 0x00000002
	flagInodeMetadata     uint32 = 0x00000004
	flagRenamed           uint32 = 0x00000008
	flagModified          uint32 = 0x00000010
	flagExchange          uint32 = 0x00000020
	flagFinderInfo        uint32 = 0x00000040
	flagDirectoryCreated  uint32 = 0x00000080
	flagPermissionChanged uint32 = 0x00000100
	flagXattrModified     uint32 = 0x00000200
	flagXattrRemoved      uint32 = 0x00000400
	flagDocumentCreated   uint32 = 0x00000800
	flagDocumentRevision  uint32 = 0x00001000
	flagUnmountPending    uint32 = 0x00002000
	flagItemCloned        uint32 = 0x00004000
	flagModeClone         uint32 = 0x00010000
	flagTruncatedPath     uint32 = 0x00020000
	flagRemoteDirectory   uint32 = 0x00040000
	flagHardlinkRemoved   uint32 = 0x00080000
	flagHardlink          uint32 = 0x00100000
	flagSymbolicLink      uint32 = 0x00400000
	flagFile              uint32 = 0x00800000
	flagDirectory         uint32 = 0x01000000
	flagMount             uint32 = 0x02000000
	flagUnmount           uint32 = 0x04000000
	flagTransactionEnd    uint32 = 0x20000000
)

// Gaps in these masks are not assigned in Apple's public FSEvents header.
// decodeEventFlags preserves any such bits in unknown_value.
type namedFlag struct {
	value uint32
	name  string
}

var eventReasonFlags = []namedFlag{
	{flagCreated, "created"},
	{flagRemoved, "removed"},
	{flagInodeMetadata, "inode_metadata_modified"},
	{flagRenamed, "renamed"},
	{flagModified, "modified"},
	{flagExchange, "exchange"},
	{flagFinderInfo, "finder_info_modified"},
	{flagDirectoryCreated, "directory_created"},
	{flagPermissionChanged, "permission_changed"},
	{flagXattrModified, "extended_attribute_modified"},
	{flagXattrRemoved, "extended_attribute_removed"},
	{flagDocumentCreated, "document_id_created"},
	{flagDocumentRevision, "document_revision"},
	{flagUnmountPending, "unmount_pending"},
	{flagItemCloned, "item_cloned"},
	{flagModeClone, "mode_clone"},
	{flagTruncatedPath, "truncated_path"},
	{flagRemoteDirectory, "remote_directory_event"},
	{flagHardlinkRemoved, "last_hardlink_removed"},
	{flagMount, "mount"},
	{flagUnmount, "unmount"},
	{flagTransactionEnd, "end_of_transaction"},
}

var eventTypeFlags = []namedFlag{
	{flagHardlink, "hard_link"},
	{flagSymbolicLink, "symbolic_link"},
	{flagFile, "file"},
	{flagDirectory, "directory"},
}

func decodeEventFlags(value uint32) map[string]any {
	reasons, reasonMask := namesForFlags(value, eventReasonFlags)
	objectTypes, typeMask := namesForFlags(value, eventTypeFlags)
	known := reasonMask | typeMask
	unknown := value &^ known
	return map[string]any{
		"value":         value,
		"reasons":       reasons,
		"object_types":  objectTypes,
		"unknown_value": unknown,
	}
}

func namesForFlags(value uint32, definitions []namedFlag) ([]string, uint32) {
	// Keep a non-nil empty slice so JSON records use [] instead of null.
	names := make([]string, 0)
	var known uint32
	for _, definition := range definitions {
		if value&definition.value == 0 {
			continue
		}
		names = append(names, definition.name)
		known |= definition.value
	}
	return names, known
}

// boundaryAnchors seeds the approximate-time lattice from the modification
// times of neighbouring journals, using each journal's highest event ID as the
// point the mtime is attached to. These are proxies, never exact event times.
func boundaryAnchors(previous *journalInfo, current journalInfo) []dateAnchor {
	anchors := make([]dateAnchor, 0, 2)
	if previous != nil && previous.IDOK && !previous.Meta.ModTime.IsZero() {
		anchors = append(anchors, dateAnchor{
			EventID: previous.MaxID,
			Date:    dateOnly(previous.Meta.ModTime),
			Method:  "previous_journal_mtime",
		})
	}
	if current.IDOK && !current.Meta.ModTime.IsZero() {
		anchors = append(anchors, dateAnchor{
			EventID: current.MaxID,
			Date:    dateOnly(current.Meta.ModTime),
			Method:  "current_journal_mtime",
		})
	}
	return anchors
}

// normalizeDateAnchors keeps one date range per ID for binary search, preferring
// embedded dated paths over journal mtimes. Conflicting embedded dates retain
// their minimum and maximum instead of selecting one path. It reuses the backing
// array, so callers must not reuse the input slice.
func normalizeDateAnchors(anchors []dateAnchor) []dateAnchor {
	slices.SortFunc(anchors, func(a, b dateAnchor) int {
		switch {
		case a.EventID < b.EventID:
			return -1
		case a.EventID > b.EventID:
			return 1
		default:
			return strings.Compare(a.Method, b.Method)
		}
	})
	out := anchors[:0]
	for _, anchor := range anchors {
		if anchor.EndDate.IsZero() {
			anchor.EndDate = anchor.Date
		}
		if len(out) == 0 || out[len(out)-1].EventID != anchor.EventID {
			out = append(out, anchor)
			continue
		}
		if anchor.Method != "embedded_dated_path" {
			continue
		}
		previous := &out[len(out)-1]
		if previous.Method != anchor.Method {
			*previous = anchor
			continue
		}
		if anchor.Date.Before(previous.Date) {
			previous.Date = anchor.Date
		}
		if anchor.EndDate.After(previous.EndDate) {
			previous.EndDate = anchor.EndDate
		}
	}
	return out
}

// anchorRange includes all dates retained by either selected anchor.
func anchorRange(lower, upper dateAnchor) (time.Time, time.Time, bool) {
	start, end := lower.Date, lower.Date
	conflicts := false
	for _, anchor := range [2]dateAnchor{lower, upper} {
		if anchor.Date.Before(start) {
			start = anchor.Date
		}
		if anchor.Date.After(end) {
			end = anchor.Date
		}
		if anchor.EndDate.After(end) {
			end = anchor.EndDate
		}
		conflicts = conflicts || anchor.EndDate.After(anchor.Date)
	}
	return start, end, conflicts
}

// approximateTimeMemo keeps the last approximate_time object of one journal
// pass. The object depends only on the anchor position of the event ID, and
// consecutive events usually have the same position. Records share the map and
// do not change it.
type approximateTimeMemo struct {
	idx   int
	exact bool
	value map[string]any
}

// get returns approximateTime(eventID, anchors, fallback). Every call of one
// memo must use the same anchors and fallback.
func (m *approximateTimeMemo) get(eventID uint64, anchors []dateAnchor, fallback time.Time) map[string]any {
	idx, exact := anchorPosition(eventID, anchors)
	if m.value == nil || m.idx != idx || m.exact != exact {
		*m = approximateTimeMemo{idx: idx, exact: exact, value: approximateTimeAt(idx, exact, anchors, fallback)}
	}
	return m.value
}

func approximateTime(eventID uint64, anchors []dateAnchor, fallback time.Time) map[string]any {
	idx, exact := anchorPosition(eventID, anchors)
	return approximateTimeAt(idx, exact, anchors, fallback)
}

// anchorPosition binary-searches the anchors for eventID. anchors is sorted
// ascending by EventID and unique per EventID (see normalizeDateAnchors).
func anchorPosition(eventID uint64, anchors []dateAnchor) (int, bool) {
	return slices.BinarySearchFunc(anchors, eventID, func(a dateAnchor, id uint64) int {
		switch {
		case a.EventID < id:
			return -1
		case a.EventID > id:
			return 1
		default:
			return 0
		}
	})
}

// approximateTimeAt builds the approximate_time object for the anchor
// position that anchorPosition returns.
func approximateTimeAt(idx int, exact bool, anchors []dateAnchor, fallback time.Time) map[string]any {
	lower := dateAnchor{Date: dateOnly(fallback), Method: "current_journal_mtime"}
	upper := lower
	lowerFound := false
	upperFound := false
	if idx < len(anchors) {
		upper = anchors[idx]
		upperFound = true
	}
	if exact {
		lower = anchors[idx]
		lowerFound = true
	} else if idx > 0 {
		lower = anchors[idx-1]
		lowerFound = true
	}
	if !lowerFound && upperFound {
		lower = upper
	}
	if lowerFound && !upperFound {
		upper = lower
	}
	start, end, conflicts := anchorRange(lower, upper)
	method := lower.Method
	if upper.Method != lower.Method {
		method = lower.Method + "_to_" + upper.Method
	}
	uncertaintyDays := int(end.Sub(start)/(24*time.Hour)) + 1
	confidence := "low"
	if !conflicts && (lower.Method == "embedded_dated_path" || upper.Method == "embedded_dated_path") {
		confidence = "medium"
	}
	result := map[string]any{
		"start_date":       start.Format(time.DateOnly),
		"end_date":         end.Format(time.DateOnly),
		"method":           method,
		"confidence":       confidence,
		"uncertainty_days": uncertaintyDays,
		"exact":            false,
	}
	if conflicts {
		result["conflicting_dates"] = true
	}
	return result
}

func embeddedPathDate(path string) (time.Time, bool) {
	clean := strings.TrimPrefix(path, "/")
	var match []string
	switch {
	case strings.HasPrefix(clean, "private/var/log/asl/"),
		strings.HasPrefix(clean, "private/var/log/DiagnosticMessages/"),
		strings.HasPrefix(clean, "private/var/log/com.apple.clouddocs.asl/"),
		strings.HasPrefix(clean, "private/var/log/powermanagement/"):
		match = dottedDatePattern.FindStringSubmatch(clean)
		if len(match) != 4 {
			match = compactDatePattern.FindStringSubmatch(clean)
		}
	case strings.HasPrefix(clean, "private/var/audit/"),
		strings.HasPrefix(clean, "mobile/Library/Logs/CrashReporter/DiagnosticLogs/"):
		match = compactDatePattern.FindStringSubmatch(clean)
	default:
		return time.Time{}, false
	}
	if len(match) != 4 {
		return time.Time{}, false
	}
	parsed, err := time.ParseInLocation(time.DateOnly, match[1]+"-"+match[2]+"-"+match[3], time.UTC)
	return parsed, err == nil
}

func dateOnly(value time.Time) time.Time {
	value = value.UTC()
	return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
}

func binaryData(value []byte) map[string]any {
	return map[string]any{
		"length": len(value),
		"hex":    strings.ToUpper(hex.EncodeToString(value)),
		"base64": base64.StdEncoding.EncodeToString(value),
	}
}

const upperHexDigits = "0123456789ABCDEF"

// hexPadded32 encodes value as a zero-padded uppercase eight-digit hex string.
// It avoids fmt.Sprintf's reflection overhead at this module's event volume.
func hexPadded32(value uint32) string {
	var buf [10]byte
	buf[0], buf[1] = '0', 'x'
	for i := 0; i < 4; i++ {
		b := byte(value >> (24 - 8*i))
		buf[2+i*2] = upperHexDigits[b>>4]
		buf[3+i*2] = upperHexDigits[b&0x0f]
	}
	return string(buf[:])
}

// hexPadded64 is the 64-bit counterpart of hexPadded32.
func hexPadded64(value uint64) string {
	var buf [18]byte
	buf[0], buf[1] = '0', 'x'
	for i := 0; i < 8; i++ {
		b := byte(value >> (56 - 8*i))
		buf[2+i*2] = upperHexDigits[b>>4]
		buf[3+i*2] = upperHexDigits[b&0x0f]
	}
	return string(buf[:])
}
