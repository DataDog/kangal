// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

const moduleName = "chrome_notifications"

// maxPrefsFileSize is the maximum size of a Chrome Preferences file we will
// read into memory. Real files are typically 50-500 KB; this guards against
// a corrupted or replaced file exhausting process memory.
// A Preferences file above the limit, or with a failed read, keeps the bytes
// that Kangal read, up to this limit, as chrome_extensions does (never drop
// data).
const maxPrefsFileSize = 32 * 1024 * 1024 // 32 MiB

const maxExactBinaryDataSize = 128 * 1024
const maxExactTextDataSize = 256 * 1024
const maxExactRecordDataSize = 920 * 1024
const maxKeyComponentTextSize = maxExactTextDataSize
const maxRecordTypeTextSize = 64
const maxKeyTypeBytesSize = 16

const maxProtoFields = 4096
const maxUnknownProtoFields = 256
const maxProtoActions = 256
const maxProtoParseErrors = 32
const maxProtoRepeatedValues = 4096

// errNotificationCallback marks errors returned by the stream callback.
var errNotificationCallback = errors.New("chrome notifications callback error")

type levelDBParser func(context.Context, io.Reader, string, func(ldbEntry) error) error

// levelDBTableParser reads one LevelDB table (SSTable) of size bytes from
// the reader. parseLevelDBTable is the production parser.
type levelDBTableParser func(context.Context, io.ReaderAt, int64, string, func(ldbEntry) error) error

type platformArtifact struct {
	name  string
	path  string
	entry os.DirEntry
}

type notificationProfileLocation struct {
	path        string
	browserName string
	profileName string
	phase       string
	dir         *os.File
	status      string
	err         error
	info        os.FileInfo
	// infoSource is the stat that gave info, a collection.FileSource
	// value.
	infoSource string
	// integrityIssues are the integrity issues of a failed open, for
	// example opened_file_mismatch.
	integrityIssues []string
	entryName       string // non-empty when the entry was skipped due to symlink
	// prefsLink is set when Preferences is a symbolic link. Kangal does not
	// follow it, by design, and still reads the Platform Notifications
	// store of the profile.
	prefsLink *notificationLink
}

func (loc *notificationProfileLocation) close() {
	if loc.dir != nil {
		_ = loc.dir.Close()
		loc.dir = nil
	}
}

type notificationsModule struct {
	logParser levelDBParser
	// tableParser replaces parseLevelDBTable in tests.
	tableParser levelDBTableParser
}

// collectionStats accumulates cross-profile counters that are reported in the
// collection_status record at the end of every Stream run.
type collectionStats struct {
	st                  *collection.Status
	unreadable          int // whole sources that could not be opened, read, or parsed
	preferencesUnparsed int // Preferences files that did not parse; the raw bytes are kept
}

// failSource records one whole source that failed (R1, R8, R10): a
// directory, a Preferences file, a WAL log or an SSTable that Kangal could
// not open, read or parse. It writes source_errors[path] and a
// collection_error record, and counts the source in read_errors. The record
// has the account of info and fields as more keys. It also has
// chrome_profile, unless fields has chrome_variant (a Chrome variant
// directory has no profile). fields can be nil. It returns only a callback
// error, wrapped in errNotificationCallback.
func (stats *collectionStats) failSource(info profileInfo, path, stage string, err error, fields map[string]any) error {
	stats.unreadable++
	if fields == nil {
		fields = map[string]any{}
	}
	if _, variant := fields["chrome_variant"]; !variant {
		fields["chrome_profile"] = notificationProfileData(info)
	}
	if e := stats.st.Fail(collection.Failure{Source: path, Path: path, Stage: stage, Err: err, Username: info.username, Fields: fields}); e != nil {
		return fmt.Errorf("%w: %w", errNotificationCallback, e)
	}
	return nil
}

// failOrExcludeVariant records the failed open of the Chrome variant
// directory path below home. A directory that macOS protects
// (protectedRead) is an excluded_entry with fields. Any other error is a
// failed source (failSource) with uf_datavault_error when Kangal could not
// read the flags. It returns only a callback error.
func (stats *collectionStats) failOrExcludeVariant(ctx context.Context, info profileInfo, home, path, phase string, loc *notificationProfileLocation, fields map[string]any) error {
	file, _ := fields["file"].(map[string]any)
	protected, failureFields := protectedRead(ctx, loc.err, path, home, info.username, phase, file)
	if protected == nil {
		for k, v := range failureFields {
			fields[k] = v
		}
		return stats.failSource(info, path, phase, notificationSourceError(loc.status, loc.err, loc.info, loc.integrityIssues), fields)
	}
	for k, v := range fields {
		if k != "file" {
			protected.Fields[k] = v
		}
	}
	if e := stats.st.Exclude(*protected); e != nil {
		return fmt.Errorf("%w: %w", errNotificationCallback, e)
	}
	return nil
}

// notificationProfileData returns the chrome_profile value of info, with
// the same keys as the chrome_profile of a data record.
func notificationProfileData(info profileInfo) map[string]any {
	profile := map[string]any{"directory": info.profileName, "browser": info.browserName}
	if info.profileDisplayName != "" {
		profile["name"] = info.profileDisplayName
	}
	if info.profileEmail != "" {
		profile["email"] = info.profileEmail
	}
	if info.profileGaiaID != "" {
		profile["gaia_id"] = info.profileGaiaID
	}
	return profile
}

// notificationSourceFields returns the descriptive keys of a failed source:
// the failure status, file (the file object of fi, the stat of path from
// source; a not_observed object when fi is nil) and the integrity issues.
func notificationSourceFields(status, path string, fi os.FileInfo, source string, integrityIssues []string) map[string]any {
	return notificationSourceFieldsWith(status, path, fi, source, integrityIssues, collection.FileObjectOptions{})
}

// notificationSourceFieldsWith is notificationSourceFields with the options
// of the file object. A symbolic link with no link text and no reason gets
// symlink_target_error "not read".
func notificationSourceFieldsWith(status, path string, fi os.FileInfo, source string, integrityIssues []string, options collection.FileObjectOptions) map[string]any {
	if fi != nil && fi.Mode()&os.ModeSymlink != 0 && options.SymlinkTarget == "" && options.SymlinkTargetError == "" {
		options.SymlinkTargetError = collection.SymlinkTargetNotRead
	}
	fields := map[string]any{"file": collection.FileObjectFromInfo(path, source, fi, options)}
	if status != "" {
		fields["status"] = status
	}
	if len(integrityIssues) > 0 {
		fields["integrity_issues"] = integrityIssues
	}
	return fields
}

// platformLogFields returns the descriptive keys of the WAL log at path
// that failed. fi is the stat of the open (from source), or nil. When the
// open gave no file information, the Lstat of the directory entry gives the
// file object, or stat_error keeps the error of the entry stat.
func platformLogFields(status, path string, fi os.FileInfo, source string, entry os.DirEntry, integrityIssues []string) map[string]any {
	if fi == nil && entry != nil {
		var statErr error
		if fi, statErr = entry.Info(); statErr != nil {
			fields := notificationSourceFields(status, path, nil, "", integrityIssues)
			fields["stat_error"] = statErr.Error()
			return fields
		}
		source = collection.FileSourceLstat
	}
	return notificationSourceFields(status, path, fi, source, integrityIssues)
}

// notificationSourceError returns the error of a failed source. The text has
// the failure status, the error, the file mode and the integrity issues when
// they are known, because the collection_error record has no other fields.
func notificationSourceError(status string, err error, info os.FileInfo, integrityIssues []string) error {
	text := "the source failed without error text"
	if err != nil && err.Error() != "" {
		text = err.Error()
	}
	if status != "" {
		text = status + ": " + text
	}
	if info != nil && !strings.Contains(text, "mode ") {
		text += "; mode " + info.Mode().String()
	}
	if len(integrityIssues) > 0 {
		text += "; integrity issues: " + strings.Join(integrityIssues, ", ")
	}
	return errors.New(text)
}

func (m notificationsModule) parser() levelDBParser {
	if m.logParser != nil {
		return m.logParser
	}
	return parseLevelDBLog
}

func (m notificationsModule) sstableParser() levelDBTableParser {
	if m.tableParser != nil {
		return m.tableParser
	}
	return parseLevelDBTable
}

func (notificationsModule) Name() string { return moduleName }
func (notificationsModule) Description() string {
	return "Chrome notification permissions and interaction history (Preferences) plus delivered platform notifications and deletion entries (Platform Notifications LevelDB WAL logs and SSTables)."
}
func (notificationsModule) Category() string { return "browser" }

func (notificationsModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(notificationsModule{}) }

// Stream collects Chrome notification permissions from Preferences and platform
// notification history from LevelDB WAL logs, for each user's Chrome profile.
// Any error from fn aborts iteration across all remaining profiles (streaming contract).
// A whole source that fails becomes a collection_error record, and a
// symlinked profile directory becomes an excluded_entry record. The last
// record is the collection_status record.
func (m notificationsModule) Stream(ctx context.Context, run *collection.Run, sink func(types.Record) error) error {
	log.Debug().Msg("chrome_notifications: starting collection")
	st := newModuleStatus(moduleName, run, sink)
	// Every record goes through the status. After a sink error, Emit does
	// not call the sink again, and Finish does not write the status record.
	fn := st.Emit

	iter := newUserIterator()
	log.Debug().Int("candidate_homes", len(iter.Homes)).Msg("chrome_notifications: built home list")

	var profilesProcessed, recordsEmitted int
	stats := collectionStats{st: st}
	var streamErr error

outer:
	for _, home := range iter.Homes {
		if err := ctx.Err(); err != nil {
			streamErr = err
			break outer
		}
		username := filepath.Base(home)
		locations, err := findNotificationProfiles(ctx, home)
		if err != nil {
			streamErr = err
			break outer
		}
		for locIdx := range locations {
			loc := &locations[locIdx]
			select {
			case <-ctx.Done():
				streamErr = ctx.Err()
				closeProfileLocations(locations[locIdx:])
				break outer
			default:
			}

			info := profileInfo{
				username:    username,
				hostname:    iter.Hostname,
				profilePath: loc.path,
				profileName: loc.profileName,
				browserName: loc.browserName,
			}
			if loc.entryName != "" {
				info.profileName = loc.entryName
			}

			if loc.entryName != "" {
				// A symlinked profile directory is out of scope by design (R6).
				fields := map[string]any{"chrome_profile": notificationProfileData(info), "chrome_variant": loc.browserName, "chrome_variant_path": loc.path}
				if loc.info != nil {
					fields["chrome_variant_file"] = collection.FileObjectFromInfo(loc.path, loc.infoSource, loc.info, collection.FileObjectOptions{})
				}
				excluded := collection.Exclusion{
					Counter: profilesExcludedCounter, Path: filepath.Join(loc.path, loc.entryName), Reason: symlinkedProfileReason,
					Username: info.username, Fields: fields,
				}
				if err := st.Exclude(excluded); err != nil {
					streamErr = fmt.Errorf("user %s excluded profile %s: %w", info.username, loc.entryName, err)
					closeProfileLocations(locations[locIdx+1:])
					break outer
				}
				recordsEmitted++
				continue
			}

			profilesProcessed++
			log.Debug().Str("path", info.profilePath).Msg("chrome_notifications: checking profile")

			if loc.err != nil {
				path, phase := profileLocationSource(loc)
				fields := notificationSourceFields(loc.status, path, loc.info, loc.infoSource, loc.integrityIssues)
				if strings.HasPrefix(phase, "chrome_variant_directory_") {
					fields["chrome_variant"] = loc.browserName
				}
				var diagErr error
				if phase == "chrome_variant_directory_open" {
					// A variant directory that macOS protects is not partial.
					diagErr = stats.failOrExcludeVariant(ctx, info, home, path, phase, loc, fields)
				} else {
					diagErr = stats.failSource(info, path, phase, notificationSourceError(loc.status, loc.err, loc.info, loc.integrityIssues), fields)
				}
				loc.close()
				if diagErr != nil {
					streamErr = fmt.Errorf("user %s profile %s profile directory failure: %w", info.username, info.profileName, diagErr)
					closeProfileLocations(locations[locIdx+1:])
					break outer
				}
				recordsEmitted++
				continue
			}

			// Parse Preferences once per profile; both stream functions share the result.
			var prefs notificationPrefsData
			if loc.prefsLink != nil {
				prefs = notificationPrefsData{path: filepath.Join(info.profilePath, "Preferences"), status: prefsLinkStatus}
				if err := stats.excludeNotificationLink(info, prefs.path, loc.prefsLink); err != nil {
					streamErr = fmt.Errorf("user %s profile %s excluded Preferences: %w", info.username, info.profileName, err)
					closeProfileLocations(locations[locIdx:])
					break outer
				}
				recordsEmitted++
			} else {
				prefs = loadNotificationPrefs(info, loc.dir)
			}
			if err := ctx.Err(); err != nil {
				streamErr = err
				closeProfileLocations(locations[locIdx:])
				break outer
			}
			info.profileDisplayName = prefs.profileDisplayName
			info.profileEmail = prefs.profileEmail
			info.profileGaiaID = prefs.profileGaiaID

			prefCount, err := streamProfileNotifications(ctx, info, prefs, &stats, fn)
			recordsEmitted += prefCount
			if err != nil {
				wrapped := fmt.Errorf("user %s profile %s preference notifications: %w", info.username, info.profileName, err)
				if shouldAbortStream(err) {
					log.Debug().Str("path", info.profilePath).Msg("chrome_notifications: profile failed; aborting collection")
					streamErr = wrapped
					closeProfileLocations(locations[locIdx:])
					break outer
				}
				log.Debug().Str("path", info.profilePath).Msg("chrome_notifications: profile preference parse/IO failed; emitting diagnostic and continuing")
				if diagErr := stats.failSource(info, prefs.path, "preference_notifications", err, nil); diagErr != nil {
					streamErr = fmt.Errorf("%w; recording the failed source: %w", wrapped, diagErr)
					closeProfileLocations(locations[locIdx:])
					break outer
				}
				loc.close()
				recordsEmitted++
				continue
			}
			platformCount, err := streamPlatformNotifications(ctx, loc.dir, info, prefs, m.parser(), m.sstableParser(), &stats, fn)
			recordsEmitted += platformCount
			loc.close()
			if err != nil {
				wrapped := fmt.Errorf("user %s profile %s platform notifications: %w", info.username, info.profileName, err)
				if shouldAbortStream(err) {
					log.Debug().Str("path", info.profilePath).Msg("chrome_notifications: platform notifications failed; aborting collection")
					streamErr = wrapped
					closeProfileLocations(locations[locIdx+1:])
					break outer
				}
				log.Debug().Str("path", info.profilePath).Msg("chrome_notifications: profile platform parse/IO failed; emitting diagnostic and continuing")
				if diagErr := stats.failSource(info, filepath.Join(info.profilePath, "Platform Notifications"), "platform_notifications", err, nil); diagErr != nil {
					streamErr = fmt.Errorf("%w; recording the failed source: %w", wrapped, diagErr)
					closeProfileLocations(locations[locIdx+1:])
					break outer
				}
				recordsEmitted++
				continue
			}
			log.Debug().Int("preference_records", prefCount).Int("platform_records", platformCount).Msg("chrome_notifications: finished profile")
		}
	}

	if profilesProcessed > 0 && recordsEmitted == 0 && streamErr == nil {
		log.Debug().Int("profiles_processed", profilesProcessed).Msg("chrome_notifications: processed profiles but emitted zero records; Preferences may be missing notification data")
	}
	log.Debug().Int("profiles_processed", profilesProcessed).Int("records_emitted", recordsEmitted).Msg("chrome_notifications: finished iterating profiles")

	st.Add("profiles_count", profilesProcessed)
	st.Add("read_errors", stats.unreadable)
	st.Add("preferences_unparsed_count", stats.preferencesUnparsed)
	st.Add(profilesExcludedCounter, 0)
	st.Add(browser.SymlinksExcludedCounter, 0)
	addProtectedCounters(st)
	return st.Finish(ctx, streamErr)
}

func findNotificationProfiles(ctx context.Context, home string) ([]notificationProfileLocation, error) {
	appSupportBase := filepath.Join(home, "Library", "Application Support")
	var profiles []notificationProfileLocation

	for _, variant := range chromeVariants {
		if err := ctx.Err(); err != nil {
			closeProfileLocations(profiles)
			return nil, err
		}
		chromeDir := filepath.Join(appSupportBase, variant.dir)
		if !strings.HasPrefix(chromeDir, appSupportBase+string(filepath.Separator)) {
			continue
		}

		openedChromeDir := notificationsOpenVariantDir(chromeDir)
		if openedChromeDir.err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				closeProfileLocations(profiles)
				return nil, ctxErr
			}
			if errors.Is(openedChromeDir.err, os.ErrNotExist) {
				continue
			}
			log.Debug().Str("path", chromeDir).Err(openedChromeDir.err).Msg("chrome_notifications: failed to safely open Chrome variant directory; emitting diagnostic")
			profiles = append(profiles, notificationProfileLocation{
				path:        chromeDir,
				browserName: variant.name,
				phase:       "chrome_variant_directory_open",
				status:      openedChromeDir.status,
				err:         openedChromeDir.err,
				info:        openedChromeDir.info,
				infoSource:  openedChromeDir.infoSource,
			})
			continue
		}

		dirEntries, err := openedChromeDir.file.ReadDir(-1)
		if err != nil {
			_ = openedChromeDir.file.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				closeProfileLocations(profiles)
				return nil, ctxErr
			}
			log.Debug().Str("path", chromeDir).Err(err).Msg("chrome_notifications: failed to read Chrome variant directory; emitting diagnostic")
			profiles = append(profiles, notificationProfileLocation{
				path:        chromeDir,
				browserName: variant.name,
				phase:       "chrome_variant_directory_read",
				status:      "chrome_directory_read_failed",
				err:         err,
				info:        openedChromeDir.info,
				infoSource:  openedChromeDir.infoSource,
			})
			continue
		}

		for _, entry := range dirEntries {
			if err := ctx.Err(); err != nil {
				_ = openedChromeDir.file.Close()
				closeProfileLocations(profiles)
				return nil, err
			}
			if entry.Type()&os.ModeSymlink != 0 {
				log.Debug().Str("path", chromeDir).Msg("chrome_notifications: skipping symlinked profile directory entry")
				profiles = append(profiles, notificationProfileLocation{
					path:        chromeDir,
					browserName: variant.name,
					phase:       "find_notification_profiles",
					status:      "symlinked_profile_skipped",
					err:         fmt.Errorf("symlinked directory entry %q skipped for safe traversal", entry.Name()),
					info:        openedChromeDir.info,
					infoSource:  openedChromeDir.infoSource,
					entryName:   entry.Name(),
				})
				continue
			}
			if !entry.IsDir() {
				continue
			}
			profileName := entry.Name()
			profilePath := filepath.Join(chromeDir, profileName)
			openedProfileDir := openRegularDirAt(openedChromeDir.file, profileName, profilePath)
			if openedProfileDir.err != nil {
				log.Debug().Str("path", profilePath).Err(openedProfileDir.err).Msg("chrome_notifications: cannot safely open Chrome profile directory; emitting diagnostic")
				profiles = append(profiles, notificationProfileLocation{
					path:            profilePath,
					browserName:     variant.name,
					profileName:     profileName,
					status:          openedProfileDir.status,
					err:             openedProfileDir.err,
					info:            openedProfileDir.info,
					infoSource:      openedProfileDir.infoSource,
					integrityIssues: openedProfileDir.integrityIssues,
				})
				continue
			}

			prefsPath := filepath.Join(profilePath, "Preferences")
			prefsProbe := openRegularFileAt(openedProfileDir.file, "Preferences", prefsPath)
			if prefsProbe.link != nil {
				log.Debug().Str("path", prefsPath).Msg("chrome_notifications: Preferences is a symbolic link; not followed")
				profiles = append(profiles, notificationProfileLocation{
					path:        profilePath,
					browserName: variant.name,
					profileName: profileName,
					dir:         openedProfileDir.file,
					status:      "ok",
					prefsLink:   prefsProbe.link,
				})
				continue
			}
			if prefsProbe.err != nil {
				if errors.Is(prefsProbe.err, os.ErrNotExist) {
					_ = openedProfileDir.file.Close()
					continue
				}
				log.Debug().Str("path", prefsPath).Err(prefsProbe.err).Msg("chrome_notifications: Preferences probe failed; emitting diagnostic")
				profiles = append(profiles, notificationProfileLocation{
					path:            profilePath,
					browserName:     variant.name,
					profileName:     profileName,
					dir:             openedProfileDir.file,
					phase:           "preferences_probe",
					status:          prefsProbe.status,
					err:             prefsProbe.err,
					info:            prefsProbe.info,
					infoSource:      prefsProbe.infoSource,
					integrityIssues: prefsProbe.integrityIssues,
				})
				continue
			}
			_ = prefsProbe.file.Close()

			profiles = append(profiles, notificationProfileLocation{
				path:        profilePath,
				browserName: variant.name,
				profileName: profileName,
				dir:         openedProfileDir.file,
				status:      "ok",
			})
			log.Debug().Str("path", profilePath).Msg("chrome_notifications: found profile")
		}
		_ = openedChromeDir.file.Close()
	}
	return profiles, nil
}

func closeProfileLocations(locations []notificationProfileLocation) {
	for i := range locations {
		locations[i].close()
	}
}

// notificationPrefsData holds parsed notification fields and diagnostic evidence
// recovered from the Chrome Preferences file. path is always populated. On
// failures, status/errorMessage describe the problem, and metadata plus
// raw/rawCapture fields may be populated when recoverable.
type notificationPrefsData struct {
	path  string
	mtime time.Time
	size  int64
	// info is the stat of the Preferences file, or nil, and infoSource
	// names that stat (a collection.FileSource value).
	info             os.FileInfo
	infoSource       string
	status           string
	errorMessage     string
	integrityIssues  []string
	raw              []byte
	rawTotalLength   int64
	rawIncomplete    bool
	rawCaptureStatus string
	rawCaptureError  string
	contentSettings  map[string]any
	permissions      map[string]any
	interactions     map[string]any
	diagnostics      []notificationPrefsDiagnostic

	profileDisplayName string
	profileEmail       string
	profileGaiaID      string

	// permByOrigin and interByOrigin index permissions/interactions by a
	// normalized "scheme://host" origin. They exist solely to enrich platform
	// notification records, whose origin is derived from the notification URL
	// as "scheme://host" and therefore never matches the raw content-settings
	// keys (which carry a ":port,*" pattern suffix).
	permByOrigin  map[string]map[string]any
	interByOrigin map[string]map[string]any
}

// prefsLinkStatus is the notificationPrefsData status of a Preferences file
// that is a symbolic link. Kangal does not read it, by design.
const prefsLinkStatus = "symlink_not_followed"

// loadNotificationPrefs reads and parses the Chrome Preferences file for the given profile.
// The returned struct's path is always set for logging. On errors, status,
// errorMessage, metadata, and any recoverable raw prefix are populated for diagnostics.
func loadNotificationPrefs(info profileInfo, profileDir *os.File) notificationPrefsData {
	prefs := notificationPrefsData{
		path:   filepath.Join(info.profilePath, "Preferences"),
		status: "ok",
	}
	var opened notificationOpenedFile
	if profileDir != nil {
		opened = openRegularFileAt(profileDir, "Preferences", prefs.path)
	} else {
		opened = openRegularFile(prefs.path)
	}
	if opened.err != nil {
		log.Debug().Str("path", prefs.path).Err(opened.err).Msg("chrome_notifications: cannot safely open Preferences; profile will emit diagnostic record")
		prefs.status = opened.status
		if opened.link != nil {
			// The probe saw a file that is not a symbolic link. A link now
			// means that the path changed after the probe.
			prefs.status = "opened_file_mismatch"
			opened.integrityIssues = append(opened.integrityIssues, "opened_file_mismatch")
		}
		prefs.errorMessage = opened.err.Error()
		prefs.integrityIssues = opened.integrityIssues
		if opened.info != nil {
			prefs.size = opened.info.Size()
			prefs.mtime = opened.info.ModTime().UTC()
			prefs.info, prefs.infoSource = opened.info, opened.infoSource
		}
		return prefs
	}
	defer func() { _ = opened.file.Close() }()

	fi := opened.info
	prefs.size = fi.Size()
	prefs.mtime = fi.ModTime().UTC()
	prefs.info, prefs.infoSource = fi, opened.infoSource
	prefs.integrityIssues = opened.integrityIssues
	if prefs.size > maxPrefsFileSize {
		log.Debug().Str("path", prefs.path).Int64("size", fi.Size()).Int64("limit", int64(maxPrefsFileSize)).Msg("chrome_notifications: Preferences file exceeds size limit; emitting diagnostic with captured prefix")
		prefs.status = "size_limit_exceeded"
		prefs.errorMessage = "Preferences file exceeds configured size limit"
		prefs.raw, prefs.rawCaptureStatus, prefs.rawCaptureError = readDiagnosticPrefix(opened.file, prefs.path, info.profileName)
		prefs.rawTotalLength = prefs.size
		prefs.rawIncomplete = true
		return prefs
	}

	readLimit := int64(maxPrefsFileSize) + 1
	bufCap := min(prefs.size+1, readLimit)
	buf := bytes.NewBuffer(make([]byte, 0, int(bufCap)))
	_, err := buf.ReadFrom(io.LimitReader(opened.file, readLimit))
	raw := buf.Bytes()
	if err != nil {
		log.Debug().Str("path", prefs.path).Err(err).Msg("chrome_notifications: failed to read Preferences; profile will emit diagnostic record")
		prefs.status = "read_failed"
		prefs.errorMessage = err.Error()
		prefs.raw = clonePrefix(raw, maxPrefsFileSize)
		prefs.rawTotalLength = prefs.size
		if prefs.rawTotalLength < int64(len(raw)) {
			prefs.rawTotalLength = int64(len(raw))
		}
		prefs.rawIncomplete = true
		prefs.rawCaptureStatus = "read_failed"
		prefs.rawCaptureError = err.Error()
		return prefs
	}
	if int64(len(raw)) > maxPrefsFileSize {
		log.Debug().Int64("size", int64(len(raw))).Str("path", prefs.path).Int64("limit", int64(maxPrefsFileSize)).Msg("chrome_notifications: Preferences file grew beyond size limit while reading; emitting diagnostic with captured prefix")
		prefs.status = "size_limit_exceeded"
		prefs.errorMessage = "Preferences file exceeds configured size limit"
		prefs.raw = clonePrefix(raw, maxPrefsFileSize)
		prefs.rawTotalLength = int64(len(raw))
		prefs.rawIncomplete = true
		prefs.rawCaptureStatus = "captured"
		return prefs
	}

	var rawPrefs map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&rawPrefs); err != nil {
		log.Debug().Str("path", prefs.path).Msg("chrome_notifications: failed to parse Preferences; profile will emit diagnostic record")
		prefs.status = "json_parse_failed"
		prefs.errorMessage = err.Error()
		prefs.raw = raw
		return prefs
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("preferences file contains multiple top-level JSON values")
		}
		log.Debug().Str("path", prefs.path).Msg("chrome_notifications: failed to parse Preferences; profile will emit diagnostic record")
		prefs.status = "json_parse_failed"
		prefs.errorMessage = err.Error()
		prefs.raw = raw
		return prefs
	}

	var diag *notificationPrefsDiagnostic
	prefs.contentSettings, diag = notificationNestedMap(rawPrefs, "profile", "content_settings")
	prefs.addDiagnostic(info, diag)
	prefs.permissions, diag = notificationExceptions(rawPrefs)
	prefs.addDiagnostic(info, diag)
	prefs.interactions, diag = notificationInteractions(rawPrefs)
	prefs.addDiagnostic(info, diag)
	prefs.permByOrigin = buildOriginIndex(prefs.permissions)
	prefs.interByOrigin = buildOriginIndex(prefs.interactions)
	prefs.profileDisplayName, prefs.profileEmail, prefs.profileGaiaID = notificationProfileMetadata(rawPrefs)
	log.Debug().Str("path", prefs.path).Int("permissions", len(prefs.permissions)).Int("interactions", len(prefs.interactions)).Int("diagnostics", len(prefs.diagnostics)).Msg("chrome_notifications: parsed Preferences")
	return prefs
}

type notificationPrefsDiagnostic struct {
	jsonPath string
	rawType  string
	raw      any
}

func (prefs *notificationPrefsData) addDiagnostic(info profileInfo, diag *notificationPrefsDiagnostic) {
	if diag == nil {
		return
	}
	for _, existing := range prefs.diagnostics {
		if existing.jsonPath == diag.jsonPath {
			return
		}
	}
	log.Debug().Str("path", prefs.path).Msg("chrome_notifications: Preferences subtree has unexpected JSON type; emitting diagnostic")
	prefs.diagnostics = append(prefs.diagnostics, *diag)
}

func readDiagnosticPrefix(f *os.File, path, profile string) ([]byte, string, string) {
	prefix := make([]byte, maxPrefsFileSize)
	n, err := io.ReadFull(f, prefix)
	switch {
	case err == nil:
		return prefix, "captured", ""
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return bytes.Clone(prefix[:n]), "short_read", err.Error()
	default:
		log.Debug().Str("path", path).Err(err).Msg("chrome_notifications: failed to read Preferences diagnostic prefix")
		return bytes.Clone(prefix[:n]), "read_failed", err.Error()
	}
}

func clonePrefix(raw []byte, maxLen int) []byte {
	if len(raw) > maxLen {
		raw = raw[:maxLen]
	}
	return bytes.Clone(raw)
}

func notificationProfileMetadata(prefs map[string]any) (displayName, email, gaiaID string) {
	if profile, ok := prefs["profile"].(map[string]any); ok {
		if name, ok := profile["name"].(string); ok {
			displayName = name
		}
	}

	accountInfo, ok := prefs["account_info"].([]any)
	if !ok || len(accountInfo) == 0 {
		return displayName, email, gaiaID
	}
	firstAccount, ok := accountInfo[0].(map[string]any)
	if !ok {
		return displayName, email, gaiaID
	}
	if e, ok := firstAccount["email"].(string); ok {
		email = e
	}
	if g, ok := firstAccount["gaia"].(string); ok {
		gaiaID = g
	}
	if displayName == "" {
		if fullName, ok := firstAccount["full_name"].(string); ok {
			displayName = fullName
		}
	}

	return displayName, email, gaiaID
}

type notificationOpenedFile struct {
	file *os.File
	info os.FileInfo
	// infoSource is the stat that gave info, a collection.FileSource
	// value: lstat or fstat.
	infoSource      string
	status          string
	err             error
	integrityIssues []string
	link            *notificationLink
}

type notificationOpenedDir struct {
	file *os.File
	info os.FileInfo
	// infoSource is the stat that gave info, a collection.FileSource
	// value: lstat or fstat.
	infoSource      string
	status          string
	err             error
	integrityIssues []string
	link            *notificationLink
}

// notificationLink is a symbolic link at the final path component that an
// open did not follow. info is the Lstat metadata of the link, and source
// names that stat (lstat for a path, fstatat relative to an open directory).
// target is the link target, or err is the error of Readlink. The open
// status is then non_regular_file.
type notificationLink struct {
	info   os.FileInfo
	source string
	target string
	err    error
}

// observeLink returns the link at path when the Lstat of path shows a
// symbolic link, or nil. The path-based open helpers call it when the open
// refused the final component. A nil link and a nil changed after a
// refused open mean that the path is not a symbolic link now. A link that
// changes between the Lstat and the Readlink (safefile.ReadlinkSame) gives
// changed, which wraps safefile.ErrLinkChanged: the refused open is then an
// opened_file_mismatch, not an excluded link.
func observeLink(path string) (link *notificationLink, changed error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return nil, nil
	}
	return linkOrChanged(path, fi, collection.FileSourceLstat)(safefile.ReadlinkSame(path, fi))
}

// readlinkSameAt is safefile.ReadlinkSameAt. Tests replace it to change a
// link during the Readlink.
var readlinkSameAt = safefile.ReadlinkSameAt

// observeLinkAt is observeLink for the entry name of the open directory
// dir. It runs the Lstat and the Readlink relative to dir, as the open
// did, so the link is the link that the open refused.
func observeLinkAt(dir *os.File, name, displayPath string) (link *notificationLink, changed error) {
	fi, err := safefile.LstatAt(dir, name)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return nil, nil
	}
	return linkOrChanged(displayPath, fi, collection.FileSourceFstatat)(readlinkSameAt(dir, name, fi))
}

// linkOrChanged returns a function that maps a ReadlinkSame result for the
// link fi at path, from the stat source, to the result of observeLink.
func linkOrChanged(path string, fi os.FileInfo, source string) func(string, error, error) (*notificationLink, error) {
	return func(target string, readlinkErr, changed error) (*notificationLink, error) {
		if changed != nil {
			log.Debug().Err(changed).Str("path", path).Msg("chrome_notifications: symbolic link changed after lstat")
			return nil, changed
		}
		return &notificationLink{info: fi, source: source, target: target, err: readlinkErr}, nil
	}
}

// failChangedLink records a path that was a symbolic link at the Lstat but
// is not the same symbolic link after the Readlink (changed wraps
// safefile.ErrLinkChanged). link is the Lstat relative to the open store
// directory (an fstatat). The path is not excluded: it is a failed source
// with the status opened_file_mismatch, which sets partial. It returns only
// a callback error.
func (stats *collectionStats) failChangedLink(info profileInfo, path, stage string, link os.FileInfo, changed error) error {
	issues := []string{"opened_file_mismatch"}
	fields := notificationSourceFieldsWith("opened_file_mismatch", path, link, collection.FileSourceFstatat, issues,
		collection.FileObjectOptions{SymlinkTargetError: collection.SymlinkTargetChangedAfterLstat})
	return stats.failSource(info, path, stage, notificationSourceError("opened_file_mismatch", changed, link, issues), fields)
}

// excludeNotificationLink records the symbolic link at path, which Kangal
// does not follow by design (R6, R18). The excluded_entry record has the
// account and the chrome_profile of info and counts in symlinks_excluded,
// which does not set partial. It returns only a callback error, wrapped in
// errNotificationCallback.
func (stats *collectionStats) excludeNotificationLink(info profileInfo, path string, link *notificationLink) error {
	err := browser.ExcludeSymlink(stats.st, browser.SymlinkExclusion{
		Path: path, Username: info.username, Target: link.target, ReadlinkErr: link.err, Link: link.info, LinkSource: link.source,
		Fields: map[string]any{"chrome_profile": notificationProfileData(info)},
	})
	if err != nil {
		return fmt.Errorf("%w: %w", errNotificationCallback, err)
	}
	return nil
}

// openRegularFile opens only the final path component without following
// symlinks, then compares the opened file descriptor with a pre-open lstat.
// This intentionally does not claim to harden intermediate directories.
func openRegularFile(path string) notificationOpenedFile {
	lfi, err := os.Lstat(path)
	if err != nil {
		return notificationOpenedFile{status: "stat_failed", err: err}
	}
	var lstat unix.Stat_t
	if err := sysretry.Lstat(context.Background(), path, &lstat); err != nil {
		return notificationOpenedFile{info: lfi, infoSource: collection.FileSourceLstat, status: "stat_failed", err: err}
	}
	if !lfi.Mode().IsRegular() {
		link, changed := observeLink(path)
		if changed != nil {
			return notificationOpenedFile{status: "opened_file_mismatch", err: changed, integrityIssues: []string{"opened_file_mismatch"}}
		}
		return notificationOpenedFile{
			info:       lfi,
			infoSource: collection.FileSourceLstat,
			status:     "non_regular_file",
			err:        fmt.Errorf("not a regular file: mode %s", lfi.Mode()),
			link:       link,
		}
	}

	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return notificationOpenedFile{status: "open_failed", err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return notificationOpenedFile{status: "open_failed", err: fmt.Errorf("failed to wrap fd for %s", path)}
	}

	closeOnError := true
	defer func() {
		if closeOnError {
			_ = f.Close()
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return notificationOpenedFile{status: "stat_failed", err: err}
	}
	var fstat unix.Stat_t
	if err := sysretry.Fstat(context.Background(), fd, &fstat); err != nil {
		return notificationOpenedFile{info: fi, infoSource: collection.FileSourceFstat, status: "stat_failed", err: err}
	}
	if !fi.Mode().IsRegular() {
		return notificationOpenedFile{
			info:       fi,
			infoSource: collection.FileSourceFstat,
			status:     "non_regular_file",
			err:        fmt.Errorf("not a regular file: mode %s", fi.Mode()),
		}
	}

	fatalIssues, warnings := fileIntegrityIssues(lfi.Mode(), lstat, fstat, 0)
	if len(fatalIssues) > 0 {
		return notificationOpenedFile{
			info:            fi,
			infoSource:      collection.FileSourceFstat,
			status:          "integrity_mismatch",
			err:             errors.New("file identity changed or final component is unsafe"),
			integrityIssues: fatalIssues,
		}
	}

	closeOnError = false
	return notificationOpenedFile{file: f, info: fi, infoSource: collection.FileSourceFstat, status: "ok", integrityIssues: warnings}
}

// notificationsOpenVariantDir opens a Chrome variant directory. Tests
// replace it.
var notificationsOpenVariantDir = openRegularDir

func openRegularDir(path string) notificationOpenedDir {
	lfi, err := os.Lstat(path)
	if err != nil {
		return notificationOpenedDir{status: "stat_failed", err: err}
	}
	var lstat unix.Stat_t
	if err := sysretry.Lstat(context.Background(), path, &lstat); err != nil {
		return notificationOpenedDir{info: lfi, infoSource: collection.FileSourceLstat, status: "stat_failed", err: err}
	}
	if !lfi.Mode().IsDir() {
		link, changed := observeLink(path)
		if changed != nil {
			return notificationOpenedDir{status: "opened_file_mismatch", err: changed, integrityIssues: []string{"opened_file_mismatch"}}
		}
		return notificationOpenedDir{
			info:       lfi,
			infoSource: collection.FileSourceLstat,
			status:     "non_regular_file",
			err:        fmt.Errorf("not a directory: mode %s", lfi.Mode()),
			link:       link,
		}
	}

	fd, err := sysretry.Open(context.Background(), path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return notificationOpenedDir{info: lfi, infoSource: collection.FileSourceLstat, status: "open_failed", err: err}
	}
	d := os.NewFile(uintptr(fd), path)
	if d == nil {
		_ = unix.Close(fd)
		return notificationOpenedDir{info: lfi, infoSource: collection.FileSourceLstat, status: "open_failed", err: fmt.Errorf("failed to wrap fd for %s", path)}
	}

	closeOnError := true
	defer func() {
		if closeOnError {
			_ = d.Close()
		}
	}()

	fi, err := d.Stat()
	if err != nil {
		return notificationOpenedDir{info: lfi, infoSource: collection.FileSourceLstat, status: "stat_failed", err: err}
	}
	var fstat unix.Stat_t
	if err := sysretry.Fstat(context.Background(), fd, &fstat); err != nil {
		return notificationOpenedDir{info: fi, infoSource: collection.FileSourceFstat, status: "stat_failed", err: err}
	}
	if !fi.Mode().IsDir() {
		return notificationOpenedDir{
			info:       fi,
			infoSource: collection.FileSourceFstat,
			status:     "non_regular_file",
			err:        fmt.Errorf("not a directory: mode %s", fi.Mode()),
		}
	}

	fatalIssues, warnings := fileIntegrityIssues(lfi.Mode(), lstat, fstat, os.ModeDir)
	if len(fatalIssues) > 0 {
		return notificationOpenedDir{
			info:            fi,
			infoSource:      collection.FileSourceFstat,
			status:          "integrity_mismatch",
			err:             errors.New("directory identity changed or final component is unsafe"),
			integrityIssues: fatalIssues,
		}
	}

	closeOnError = false
	return notificationOpenedDir{file: d, info: fi, infoSource: collection.FileSourceFstat, status: "ok", integrityIssues: warnings}
}

func openRegularDirAt(parent *os.File, name, displayPath string) notificationOpenedDir {
	if strings.ContainsRune(name, os.PathSeparator) {
		return notificationOpenedDir{status: "open_failed", err: fmt.Errorf("invalid path component %q", name)}
	}
	fd, err := sysretry.Openat(context.Background(), int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		status := "open_failed"
		switch {
		case errors.Is(err, os.ErrNotExist):
			status = "stat_failed"
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
			link, changed := observeLinkAt(parent, name, displayPath)
			if changed != nil {
				return notificationOpenedDir{status: "opened_file_mismatch", err: changed, integrityIssues: []string{"opened_file_mismatch"}}
			}
			return notificationOpenedDir{status: "non_regular_file", err: err, link: link}
		}
		return notificationOpenedDir{status: status, err: err}
	}
	d := os.NewFile(uintptr(fd), displayPath)
	if d == nil {
		_ = unix.Close(fd)
		return notificationOpenedDir{status: "open_failed", err: fmt.Errorf("failed to wrap fd for %s", displayPath)}
	}

	closeOnError := true
	defer func() {
		if closeOnError {
			_ = d.Close()
		}
	}()

	fi, err := d.Stat()
	if err != nil {
		return notificationOpenedDir{status: "stat_failed", err: err}
	}
	if !fi.Mode().IsDir() {
		return notificationOpenedDir{
			info:       fi,
			infoSource: collection.FileSourceFstat,
			status:     "non_regular_file",
			err:        fmt.Errorf("not a directory: mode %s", fi.Mode()),
		}
	}
	closeOnError = false
	return notificationOpenedDir{file: d, info: fi, infoSource: collection.FileSourceFstat, status: "ok"}
}

func openRegularFileAt(dir *os.File, name, displayPath string) notificationOpenedFile {
	if strings.ContainsRune(name, os.PathSeparator) {
		return notificationOpenedFile{status: "open_failed", err: fmt.Errorf("invalid path component %q", name)}
	}
	fd, err := sysretry.Openat(context.Background(), int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			link, changed := observeLinkAt(dir, name, displayPath)
			if changed != nil {
				return notificationOpenedFile{status: "opened_file_mismatch", err: changed, integrityIssues: []string{"opened_file_mismatch"}}
			}
			return notificationOpenedFile{status: "non_regular_file", err: err, link: link}
		}
		return notificationOpenedFile{status: "open_failed", err: err}
	}
	f := os.NewFile(uintptr(fd), displayPath)
	if f == nil {
		_ = unix.Close(fd)
		return notificationOpenedFile{status: "open_failed", err: fmt.Errorf("failed to wrap fd for %s", displayPath)}
	}

	closeOnError := true
	defer func() {
		if closeOnError {
			_ = f.Close()
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return notificationOpenedFile{status: "stat_failed", err: err}
	}
	if !fi.Mode().IsRegular() {
		return notificationOpenedFile{
			info:       fi,
			infoSource: collection.FileSourceFstat,
			status:     "non_regular_file",
			err:        fmt.Errorf("not a regular file: mode %s", fi.Mode()),
		}
	}
	closeOnError = false
	return notificationOpenedFile{file: f, info: fi, infoSource: collection.FileSourceFstat, status: "ok"}
}

func fileIntegrityIssues(lstatMode os.FileMode, lstatInfo, fstatInfo unix.Stat_t, requiredType os.FileMode) (fatal, warnings []string) {
	if requiredType == os.ModeDir {
		if !lstatMode.IsDir() {
			fatal = append(fatal, "opened_file_type_mismatch")
		}
	} else if !lstatMode.IsRegular() {
		fatal = append(fatal, "opened_file_type_mismatch")
	}
	if lstatInfo.Dev != fstatInfo.Dev {
		fatal = append(fatal, "opened_file_dev_mismatch")
	}
	if lstatInfo.Ino != fstatInfo.Ino {
		fatal = append(fatal, "opened_file_ino_mismatch")
	}
	if lstatInfo.Uid != fstatInfo.Uid {
		warnings = append(warnings, "opened_file_uid_mismatch")
	}
	if lstatInfo.Gid != fstatInfo.Gid {
		warnings = append(warnings, "opened_file_gid_mismatch")
	}
	if lstatInfo.Size != fstatInfo.Size {
		warnings = append(warnings, "opened_file_size_mismatch")
	}
	return fatal, warnings
}

func addIntegrityIssues(data map[string]any, issues []string) {
	if len(issues) > 0 {
		data["integrity_issues"] = slices.Clone(issues)
	}
}

// buildOriginIndex maps a normalized "scheme://host" origin to its content-settings
// entry. Returns nil for an empty input map (a nil map is safe to read from).
func buildOriginIndex(m map[string]any) map[string]map[string]any {
	if len(m) == 0 {
		return nil
	}
	idx := make(map[string]map[string]any, len(m))
	for key, raw := range m {
		entry, ok := raw.(map[string]any)
		if !ok {
			log.Debug().Msg("chrome_notifications: origin index: unexpected entry type; enrichment skipped for this origin")
			continue
		}
		origin := normalizeOrigin(key)
		if origin == "" {
			if strings.HasPrefix(key, "file://") {
				log.Debug().Msg("chrome_notifications: origin index skip: bare file:// origin")
			} else {
				log.Debug().Msg("chrome_notifications: origin index: cannot normalize origin; enrichment skipped")
			}
			continue
		}
		// First writer wins; duplicate normalized origins (e.g. same host on
		// different ports) are not expected for notification permissions.
		if _, exists := idx[origin]; !exists {
			idx[origin] = entry
		} else {
			log.Debug().Msg("chrome_notifications: origin index: duplicate normalized origin; second entry skipped for enrichment lookup")
		}
	}
	return idx
}

// normalizeOrigin reduces a content-settings pattern key (e.g.
// "https://example.com:443,*") or a derived platform-notification origin (e.g.
// "https://example.com") to a common "scheme://host" form for cross-source
// matching. The port and Chrome's ",*" secondary-pattern suffix are dropped.
// Returns "" when the input has no scheme or host (e.g. "file://").
func normalizeOrigin(s string) string {
	if before, _, found := strings.Cut(s, ","); found {
		s = before
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return ""
	}
	host := u.Host
	if p := u.Port(); p != "" && ((u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80")) {
		host = u.Hostname()
	}
	return u.Scheme + "://" + host
}

// streamProfileNotifications emits one record per notification origin found in the
// Chrome Preferences file. Permission entries are merged with interaction counters
// when both exist; origins with only interaction data get their own record.
func streamProfileNotifications(
	ctx context.Context,
	info profileInfo,
	prefs notificationPrefsData,
	stats *collectionStats,
	fn func(types.Record) error,
) (int, error) {
	rb := newRecordBuilder(moduleName)
	var count int

	if prefs.status == prefsLinkStatus {
		// Preferences is a symbolic link, excluded by design. The
		// excluded_entry record is already written.
		return count, nil
	}
	if prefs.status != "ok" {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		if prefs.status == "json_parse_failed" {
			// The record keeps all raw bytes: a neutral count (R4).
			stats.preferencesUnparsed++
		} else {
			// The Preferences file is the whole source (R2).
			if err := stats.failSource(info, prefs.path, "preferences", notificationSourceError(prefs.status, errors.New(prefs.errorMessage), nil, prefs.integrityIssues), prefsFailureFields(&prefs)); err != nil {
				return count, err
			}
			count++
			if !hasRawPreferences(&prefs) {
				return count, nil
			}
		}
		// The parser_diagnostic record keeps the raw bytes that Kangal read.
		rec := prefStatusRecord(rb, info, &prefs)
		if err := emitNotificationRecord(fn, rec); err != nil {
			return count, err
		}
		return count + 1, nil
	}

	for _, diag := range prefs.diagnostics {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		data := map[string]any{
			"source":      "preferences",
			"record_kind": "parser_diagnostic",
			"status":      "unexpected_json_type",
			"json_path":   diag.jsonPath,
			"expected":    "object",
			"raw_type":    diag.rawType,
			"raw":         diag.raw,
		}
		addIntegrityIssues(data, prefs.integrityIssues)
		rec := rb.buildRecord(prefs.path, info.hostname, info.username, info, prefs.mtime, "preferences file mtime", data)
		if err := emitNotificationRecord(fn, rec); err != nil {
			return count, err
		}
		count++
	}

	if err := ctx.Err(); err != nil {
		return count, err
	}
	scopedContentSettings, outOfScopeContentSettings := splitContentSettings(prefs.contentSettings)
	if contentSettingsHasData(scopedContentSettings) || contentSettingsHasData(outOfScopeContentSettings) {
		data := map[string]any{
			"source":      "preferences",
			"record_kind": "content_settings",
		}
		if contentSettingsHasData(scopedContentSettings) {
			data["content_settings"] = scopedContentSettings
		}
		if contentSettingsHasData(outOfScopeContentSettings) {
			data["out_of_scope_content_settings"] = outOfScopeContentSettings
		}
		addIntegrityIssues(data, prefs.integrityIssues)
		rec := rb.buildRecord(prefs.path, info.hostname, info.username, info, prefs.mtime, "preferences file mtime", data)
		if err := emitNotificationRecord(fn, rec); err != nil {
			return count, err
		}
		count++
	}

	if len(prefs.permissions) == 0 && len(prefs.interactions) == 0 {
		log.Debug().Str("path", info.profilePath).Msg("chrome_notifications: no notification data found")
		return count, nil
	}

	processed := make(map[string]struct{}, len(prefs.permissions))

	// Emit one record per permission entry, merging interaction data when available.
	for origin, entryRaw := range prefs.permissions {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		entry, ok := entryRaw.(map[string]any)
		if !ok {
			rawType := fmt.Sprintf("%T", entryRaw)
			log.Debug().Str("path", prefs.path).Msg("chrome_notifications: unexpected type for permission entry; emitting diagnostic")
			data := map[string]any{
				"source":      "preferences",
				"record_kind": "parser_diagnostic",
				"status":      "unexpected_entry_type",
				"origin":      origin,
				"raw_type":    rawType,
				"raw":         entryRaw,
			}
			rec := rb.buildRecord(prefs.path, info.hostname, info.username, info, prefs.mtime, "preferences file mtime", data)
			if err := emitNotificationRecord(fn, rec); err != nil {
				return count, err
			}
			count++
			continue
		}

		micros, eventTime, lastModifiedIssue := parseMicrosIssue(entry["last_modified"])
		eventTimeDesc := "notification permission last modified"
		if eventTime.IsZero() {
			eventTime = prefs.mtime
			eventTimeDesc = "preferences file mtime"
		}
		data := permissionData(origin, entry, prefs.interactions, micros, eventTime)
		addModifiedIssue(data, lastModifiedIssue)
		addIntegrityIssues(data, prefs.integrityIssues)

		rec := rb.buildRecord(prefs.path, info.hostname, info.username, info, eventTime, eventTimeDesc, data)
		if err := emitNotificationRecord(fn, rec); err != nil {
			return count, err
		}
		processed[origin] = struct{}{}
		count++
	}

	// Emit records for origins with only interaction data (no permission entry).
	for origin, entryRaw := range prefs.interactions {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		if _, seen := processed[origin]; seen {
			continue
		}
		entry, ok := entryRaw.(map[string]any)
		if !ok {
			rawType := fmt.Sprintf("%T", entryRaw)
			log.Debug().Str("path", prefs.path).Msg("chrome_notifications: unexpected type for interaction entry; emitting diagnostic")
			data := map[string]any{
				"source":      "preferences",
				"record_kind": "parser_diagnostic",
				"status":      "unexpected_entry_type",
				"origin":      origin,
				"raw_type":    rawType,
				"raw":         entryRaw,
			}
			rec := rb.buildRecord(prefs.path, info.hostname, info.username, info, prefs.mtime, "preferences file mtime", data)
			if err := emitNotificationRecord(fn, rec); err != nil {
				return count, err
			}
			count++
			continue
		}

		// Parse micros once; use the result for both event_time and the last_modified field.

		micros, eventTime, lastModifiedIssue := parseMicrosIssue(entry["last_modified"])
		if eventTime.IsZero() {
			eventTime = prefs.mtime
		}
		eventTimeDesc := "notification interaction last modified"
		if micros == 0 {
			eventTimeDesc = "preferences file mtime"
		}
		data := map[string]any{
			"source":      "preferences",
			"record_kind": "interaction",
			"origin":      origin,
			"raw_entry":   maps.Clone(entry),
		}
		if parsed := parseInteractionsLog(entry); len(parsed) > 0 {
			data["interactions"] = parsed
		}
		addInteractionIssue(data, interactionSettingIssue(entry))
		if micros != 0 {
			data["last_modified"] = map[string]any{
				"value":     micros,
				"formatted": eventTime.Format(time.RFC3339Nano),
			}
		}
		addModifiedIssue(data, lastModifiedIssue)
		addIntegrityIssues(data, prefs.integrityIssues)

		rec := rb.buildRecord(prefs.path, info.hostname, info.username, info, eventTime, eventTimeDesc, data)
		if err := emitNotificationRecord(fn, rec); err != nil {
			return count, err
		}
		count++
	}

	log.Debug().Int("records", count).Msg("chrome_notifications: collected records")
	return count, nil
}

func prefStatusRecord(rb recordBuilder, info profileInfo, prefs *notificationPrefsData) types.Record {
	eventTime := prefs.mtime
	eventTimeDesc := "preferences file mtime"
	if eventTime.IsZero() {
		eventTime = time.Now().UTC()
		eventTimeDesc = "collection time"
	}
	data := map[string]any{
		"source":      "preferences",
		"record_kind": "parser_diagnostic",
		"path":        prefs.path,
		"status":      prefs.status,
		"error":       prefs.errorMessage,
	}
	data["file"] = prefs.fileObject()
	if prefs.status == "size_limit_exceeded" {
		data["max_size_bytes"] = int64(maxPrefsFileSize)
	}
	if hasRawPreferences(prefs) {
		data["raw_preferences"] = formatRawPreferences(prefs)
		if prefs.rawCaptureStatus != "" {
			data["raw_preferences_capture_status"] = prefs.rawCaptureStatus
			data["raw_preferences_capture_bytes"] = len(prefs.raw)
			if prefs.rawCaptureError != "" {
				data["raw_preferences_capture_error"] = prefs.rawCaptureError
			}
		}
	}
	if len(prefs.integrityIssues) > 0 {
		data["integrity_issues"] = prefs.integrityIssues
	}
	return rb.buildRecord(prefs.path, info.hostname, info.username, info, eventTime, eventTimeDesc, data)
}

// fileObject returns the file object of the Preferences file: the stat of
// the open, or a not_observed object when there is no stat.
func (prefs *notificationPrefsData) fileObject() map[string]any {
	return collection.FileObjectFromInfo(prefs.path, prefs.infoSource, prefs.info, collection.FileObjectOptions{})
}

// prefsFailureFields returns the descriptive keys of a Preferences file
// that failed: the status, file (the file object), the size limit for a
// file above it and the integrity issues.
func prefsFailureFields(prefs *notificationPrefsData) map[string]any {
	fields := map[string]any{"status": prefs.status, "file": prefs.fileObject()}
	if prefs.status == "size_limit_exceeded" {
		fields["max_size_bytes"] = int64(maxPrefsFileSize)
	}
	if len(prefs.integrityIssues) > 0 {
		fields["integrity_issues"] = prefs.integrityIssues
	}
	return fields
}

func hasRawPreferences(prefs *notificationPrefsData) bool {
	if prefs.status == "json_parse_failed" {
		return true
	}
	return len(prefs.raw) > 0
}

func formatRawPreferences(prefs *notificationPrefsData) map[string]any {
	totalLength := prefs.size
	if prefs.rawTotalLength > 0 {
		totalLength = prefs.rawTotalLength
	}
	if totalLength < int64(len(prefs.raw)) {
		totalLength = int64(len(prefs.raw))
	}
	if prefs.rawIncomplete || totalLength > int64(len(prefs.raw)) {
		sum := sha1.Sum(prefs.raw)
		return map[string]any{
			"length":                totalLength,
			"base64":                base64.StdEncoding.EncodeToString(prefs.raw),
			"captured_sha1":         fmt.Sprintf("%x", sum[:]),
			"captured_length":       len(prefs.raw),
			"truncated":             true,
			"base64_truncated":      true,
			"exact_bytes_preserved": false,
			"exact_encoding":        "base64_prefix",
			"capture_reason":        prefs.status,
		}
	}
	return formatRecordBinary(prefs.raw)
}

func contentSettingsHasData(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for _, child := range t {
			if contentSettingsHasData(child) {
				return true
			}
		}
		return false
	case []any:
		return len(t) > 0
	case nil:
		return false
	default:
		return true
	}
}

func splitContentSettings(contentSettings map[string]any) (map[string]any, map[string]any) {
	if len(contentSettings) == 0 {
		return nil, nil
	}
	scoped := make(map[string]any)
	outOfScope := make(map[string]any)
	if exceptionsRaw, ok := contentSettings["exceptions"]; ok {
		if exceptions, ok := exceptionsRaw.(map[string]any); ok {
			scopedExceptions := make(map[string]any)
			outOfScopeExceptions := make(map[string]any)
			for key, value := range exceptions {
				if isScopedSettingKey(key) {
					scopedExceptions[key] = cloneAny(value)
				} else {
					outOfScopeExceptions[key] = cloneAny(value)
				}
			}
			if len(scopedExceptions) > 0 {
				scoped["exceptions"] = scopedExceptions
			}
			if len(outOfScopeExceptions) > 0 {
				outOfScope["exceptions"] = outOfScopeExceptions
			}
		} else {
			outOfScope["exceptions"] = cloneAny(exceptionsRaw)
		}
	}
	for key, value := range contentSettings {
		if key == "exceptions" {
			continue
		}
		if isScopedSettingKey(key) {
			scoped[key] = cloneAny(value)
		} else {
			outOfScope[key] = cloneAny(value)
		}
	}
	return scoped, outOfScope
}

func isScopedSettingKey(key string) bool {
	lower := strings.ToLower(key)
	return strings.Contains(lower, "notification") ||
		strings.Contains(lower, "push") ||
		lower == "permission_actions"
}

func emitNotificationRecord(fn func(types.Record) error, rec types.Record) error {
	if err := fn(rec); err != nil {
		return fmt.Errorf("%w: %w", errNotificationCallback, err)
	}
	return nil
}

func shouldAbortStream(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errNotificationCallback)
}

// profileLocationSource returns the source path and the stage of a profile
// location that failed.
func profileLocationSource(loc *notificationProfileLocation) (string, string) {
	switch loc.phase {
	case "":
		return loc.path, "profile_directory_open"
	case "preferences_probe":
		return filepath.Join(loc.path, "Preferences"), loc.phase
	default:
		return loc.path, loc.phase
	}
}

// streamPlatformNotifications collects notification records from the LevelDB store at
// [profilePath]/Platform Notifications/*.log and calls fn for each record.
func streamPlatformNotifications(
	ctx context.Context,
	profileDir *os.File,
	info profileInfo,
	prefs notificationPrefsData,
	parser levelDBParser,
	tableParser levelDBTableParser,
	stats *collectionStats,
	fn func(types.Record) error,
) (count int, retErr error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	storeDir := filepath.Join(info.profilePath, "Platform Notifications")
	rb := newRecordBuilder(moduleName)
	var openedDir notificationOpenedDir
	if profileDir != nil {
		openedDir = openRegularDirAt(profileDir, "Platform Notifications", storeDir)
	} else {
		openedDir = openRegularDir(storeDir)
	}
	if openedDir.err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
		if errors.Is(openedDir.err, os.ErrNotExist) {
			log.Debug().Str("path", storeDir).Msg("chrome_notifications: Platform Notifications dir not found")
			return 0, nil
		}
		if openedDir.link != nil {
			if err := stats.excludeNotificationLink(info, storeDir, openedDir.link); err != nil {
				return 0, err
			}
			return 1, nil
		}
		log.Debug().Str("path", storeDir).Err(openedDir.err).Msg("chrome_notifications: cannot access Platform Notifications dir; recording the failed source")
		if err := stats.failSource(info, storeDir, "platform_directory_open", notificationSourceError(openedDir.status, openedDir.err, openedDir.info, openedDir.integrityIssues), notificationSourceFields(openedDir.status, storeDir, openedDir.info, openedDir.infoSource, openedDir.integrityIssues)); err != nil {
			return 0, err
		}
		return 1, nil
	}
	defer func() {
		if cerr := openedDir.file.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("close platform notifications dir %s: %w", openedDir.file.Name(), cerr)
		}
	}()

	dirEntries, err := openedDir.file.ReadDir(-1)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
		log.Debug().Str("path", storeDir).Err(err).Msg("chrome_notifications: cannot read Platform Notifications dir; recording the failed source")
		if err := stats.failSource(info, storeDir, "platform_directory_read", notificationSourceError("platform_dir_access_failed", err, nil, openedDir.integrityIssues), notificationSourceFields("platform_dir_access_failed", storeDir, openedDir.info, openedDir.infoSource, openedDir.integrityIssues)); err != nil {
			return 0, err
		}
		return 1, nil
	}

	var total int
	var ldbFiles, logFiles []platformArtifact
	for _, ent := range dirEntries {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		name := ent.Name()
		artifact := platformArtifact{name: name, path: filepath.Join(storeDir, name), entry: ent}
		switch {
		case strings.HasSuffix(name, ".ldb"):
			ldbFiles = append(ldbFiles, artifact)
		case strings.HasSuffix(name, ".log"):
			logFiles = append(logFiles, artifact)
		}
	}

	for _, ldbFile := range ldbFiles {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		count, err := processPlatformSSTable(ctx, openedDir.file, ldbFile, info, prefs, rb, tableParser, stats, fn)
		total += count
		if err != nil {
			return total, err
		}
	}

	if len(logFiles) == 0 {
		log.Debug().Str("path", storeDir).Msg("chrome_notifications: no platform notification WAL logs found")
		return total, nil
	}

	for _, logFile := range logFiles {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		count, err := processPlatformLog(ctx, openedDir.file, logFile, info, prefs, rb, parser, stats, fn)
		total += count
		if err != nil {
			if shouldAbortStream(err) {
				return total, err
			}
			log.Debug().Str("path", logFile.path).Int("records_emitted_before_error", count).Msg("chrome_notifications: platform WAL file failed; recording the failed source and continuing")
			fields := platformLogFields("platform_log_parse_aborted", logFile.path, nil, "", logFile.entry, nil)
			if emitErr := stats.platformParseAborted(info, logFile.path, "platform_log", platformFormatWAL, count, err, fields, rb, fn); emitErr != nil {
				return total, emitErr
			}
			total++
			continue
		}
		log.Debug().Int("records", count).Msg("chrome_notifications: platform notifications collected")
	}

	return total, nil
}

// platformFormat names the LevelDB file type of a platform notification
// source: a WAL log (.log) or an SSTable (.ldb).
type platformFormat struct {
	// name is the source_format value of the records.
	name string
	// mtimeDesc is the event_time_desc when the file mtime is the event
	// time.
	mtimeDesc string
}

var (
	platformFormatWAL     = platformFormat{name: "wal", mtimeDesc: "platform notification log mtime"}
	platformFormatSSTable = platformFormat{name: "sstable", mtimeDesc: "platform notification SSTable mtime"}
)

// platformParseAborted records a WAL log or an SSTable whose parse stopped
// with err after count records. label is the stage and the source_errors
// prefix ("platform_log" or "sstable"). fields has the status and the file
// information. It returns only a callback error.
func (stats *collectionStats) platformParseAborted(info profileInfo, path, label string, format platformFormat, count int, err error, fields map[string]any, rb recordBuilder, fn func(types.Record) error) error {
	status, _ := fields["status"].(string)
	cause := fmt.Errorf("%s: %w; %d records written before the error", status, err, count)
	fields["records_emitted_before_error"] = count
	if count > 0 {
		// The file gave records before the error: the source keeps them,
		// and source_errors gets the text (R2). A parser_diagnostic record
		// keeps the count and the file information.
		stats.unreadable++
		stats.st.SourceError(path, label+": "+cause.Error())
		return emitPlatformLogAbort(info, path, err, format, fields, rb, fn)
	}
	return stats.failSource(info, path, label, cause, fields)
}

// emitPlatformLogAbort emits the parser_diagnostic record of a WAL log or an
// SSTable whose parse stopped after it gave records. fields has the status,
// the count of records written before the error and the file information.
// The event time is the file mtime when known. The record has
// evidence_partial true: the rest of the file is not parsed.
func emitPlatformLogAbort(info profileInfo, path string, cause error, format platformFormat, fields map[string]any, rb recordBuilder, fn func(types.Record) error) error {
	data := maps.Clone(fields)
	data["source"] = "platform_notifications"
	data["source_format"] = format.name
	data["record_kind"] = "parser_diagnostic"
	data["path"] = path
	data["error"] = cause.Error()
	data["evidence_partial"] = true
	eventTime, eventTimeDesc := time.Now().UTC(), "collection time"
	file, _ := fields["file"].(map[string]any)
	if text, ok := file["modified_time"].(string); ok {
		if mtime, err := time.Parse(time.RFC3339Nano, text); err == nil {
			eventTime, eventTimeDesc = mtime, format.mtimeDesc
		}
	}
	return emitNotificationRecord(fn, rb.buildRecord(path, info.hostname, info.username, info, eventTime, eventTimeDesc, data))
}

// processPlatformSSTable reads one LevelDB SSTable (.ldb) of the store
// directory dir and emits one record for each entry, with the same decoders
// and record shape as the WAL log entries. Kangal reads the table only
// through the descriptor of the safe open (no symbolic link follow). A
// symbolic link is excluded by design. A table whose footer or index block
// cannot be read is a failed source. It returns the number of records and a
// callback or context error.
func processPlatformSSTable(
	ctx context.Context,
	dir *os.File,
	ldbFile platformArtifact,
	info profileInfo,
	prefs notificationPrefsData,
	rb recordBuilder,
	tableParser levelDBTableParser,
	stats *collectionStats,
	fn func(types.Record) error,
) (_ int, retErr error) {
	// The Lstat and the Readlink use the open store directory, as the open
	// below does.
	fi, err := safefile.LstatAt(dir, ldbFile.name)
	if err != nil {
		log.Debug().Str("path", ldbFile.path).Err(err).Msg("chrome_notifications: failed to stat .ldb SSTable; recording the failed source")
		if err := stats.failSource(info, ldbFile.path, "sstable_stat", notificationSourceError("sstable_stat_failed", err, nil, nil), notificationSourceFields("sstable_stat_failed", ldbFile.path, nil, "", nil)); err != nil {
			return 0, err
		}
		return 1, nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, linkErr, changed := readlinkSameAt(dir, ldbFile.name, fi)
		if changed != nil {
			err = stats.failChangedLink(info, ldbFile.path, "sstable_open", fi, changed)
		} else {
			err = stats.excludeNotificationLink(info, ldbFile.path, &notificationLink{info: fi, source: collection.FileSourceFstatat, target: target, err: linkErr})
		}
		if err != nil {
			return 0, err
		}
		return 1, nil
	}
	if !fi.Mode().IsRegular() {
		log.Debug().Str("path", ldbFile.path).Msg("chrome_notifications: .ldb SSTable path is not a regular file; recording the failed source")
		if err := stats.failSource(info, ldbFile.path, "sstable_open", notificationSourceError("non_regular_file", errors.New("not a regular file"), fi, nil), notificationSourceFields("non_regular_file", ldbFile.path, fi, collection.FileSourceFstatat, nil)); err != nil {
			return 0, err
		}
		return 1, nil
	}
	opened := openRegularFileAt(dir, ldbFile.name, ldbFile.path)
	if opened.link != nil {
		// The Lstat saw a regular file: the path changed after it.
		opened.integrityIssues = append(opened.integrityIssues, "opened_file_mismatch")
	}
	if opened.err != nil {
		log.Debug().Str("path", ldbFile.path).Err(opened.err).Msg("chrome_notifications: failed to safely open .ldb SSTable; recording the failed source")
		if err := stats.failSource(info, ldbFile.path, "sstable_open", notificationSourceError(opened.status, opened.err, opened.info, opened.integrityIssues), notificationSourceFields(opened.status, ldbFile.path, fi, collection.FileSourceFstatat, opened.integrityIssues)); err != nil {
			return 0, err
		}
		return 1, nil
	}
	src := opened.file
	defer func() {
		if cerr := src.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("close platform SSTable %s: %w", ldbFile.path, cerr)
		}
	}()

	// The size comes from the fstat of the open descriptor, so the reader
	// stays in the file that Kangal opened.
	size := opened.info.Size()
	count, err := emitPlatformEntries(ctx, ldbFile.path, platformFormatSSTable, opened, info, prefs, rb, fn, func(cb func(ldbEntry) error) error {
		return tableParser(ctx, src, size, ldbFile.path, cb)
	})
	if err == nil {
		log.Debug().Str("path", ldbFile.path).Int("records", count).Msg("chrome_notifications: platform SSTable records collected")
		return count, nil
	}
	if shouldAbortStream(err) {
		return count, err
	}
	status := "sstable_parse_aborted"
	unreadable := errors.Is(err, errLevelDBTableUnreadable)
	if unreadable {
		status = "sstable_unreadable"
	}
	log.Debug().Str("path", ldbFile.path).Err(err).Int("records_emitted_before_error", count).Msg("chrome_notifications: platform SSTable failed; recording the failed source and continuing")
	fields := notificationSourceFields(status, ldbFile.path, opened.info, opened.infoSource, opened.integrityIssues)
	if unreadable {
		// Kangal cannot find the data blocks without the footer and the
		// index block, so the record keeps all bytes of the table.
		addRawTable(fields, src, size)
	}
	if emitErr := stats.platformParseAborted(info, ldbFile.path, "sstable", platformFormatSSTable, count, err, fields, rb, fn); emitErr != nil {
		return count, emitErr
	}
	return count + 1, nil
}

// addRawTable adds raw_table with all size bytes of the table r to fields.
// It reads only through r. When the read stops with an error, raw_table has
// the bytes read before the error and raw_table_read_error has the error.
func addRawTable(fields map[string]any, r io.ReaderAt, size int64) {
	raw, err := io.ReadAll(io.NewSectionReader(r, 0, size))
	fields["raw_table"] = formatRecordBinary(raw)
	if err != nil {
		fields["raw_table_read_error"] = err.Error()
	}
}

// processPlatformLog opens one LevelDB WAL file, fstats the open fd to
// obtain its mtime without a TOCTOU race, then reads the file directly through
// the fd — eliminating the need for a temp-file copy. Returns the number of
// records emitted and any error from parsing or the record callback.
func processPlatformLog(
	ctx context.Context,
	dir *os.File,
	logFile platformArtifact,
	info profileInfo,
	prefs notificationPrefsData,
	rb recordBuilder,
	parser levelDBParser,
	stats *collectionStats,
	fn func(types.Record) error,
) (_ int, retErr error) {
	logPath := logFile.path
	if logFile.entry != nil && logFile.entry.Type()&os.ModeSymlink != 0 {
		// A WAL log that is a symbolic link is excluded by design (R6, R18).
		// The directory listing can be old, so Kangal runs Lstat again. A
		// path that is not a symbolic link now goes to the open below.
		if link, err := safefile.LstatAt(dir, logFile.name); err == nil && link.Mode()&os.ModeSymlink != 0 {
			target, linkErr, changed := readlinkSameAt(dir, logFile.name, link)
			if changed != nil {
				err = stats.failChangedLink(info, logPath, "platform_log_open", link, changed)
			} else {
				err = stats.excludeNotificationLink(info, logPath, &notificationLink{info: link, source: collection.FileSourceFstatat, target: target, err: linkErr})
			}
			if err != nil {
				return 0, err
			}
			return 1, nil
		}
	}
	opened := openRegularFileAt(dir, logFile.name, logPath)
	if opened.link != nil {
		// The directory listing saw a file that is not a symbolic link:
		// the path changed after it.
		opened.integrityIssues = append(opened.integrityIssues, "opened_file_mismatch")
	}
	if opened.err != nil {
		log.Debug().Str("path", logPath).Err(opened.err).Msg("chrome_notifications: failed to safely open platform log; WAL records will be absent")
		if fnErr := stats.failSource(info, logPath, "platform_log_open", notificationSourceError(opened.status, opened.err, opened.info, opened.integrityIssues), platformLogFields(opened.status, logPath, opened.info, opened.infoSource, logFile.entry, opened.integrityIssues)); fnErr != nil {
			return 0, fnErr
		}
		return 1, nil
	}
	src := opened.file
	defer func() {
		if cerr := src.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("close platform log %s: %w", logPath, cerr)
		}
	}()

	count, parseErr := emitPlatformEntries(ctx, logPath, platformFormatWAL, opened, info, prefs, rb, fn, func(cb func(ldbEntry) error) error {
		return parser(ctx, src, logPath, cb)
	})
	if parseErr != nil {
		if shouldAbortStream(parseErr) {
			log.Debug().Str("path", logPath).Msg("chrome_notifications: failed to parse platform log")
		} else {
			log.Debug().Str("path", logPath).Int("records_emitted_before_error", count).Msg("chrome_notifications: platform WAL parse aborted after partial output")
		}
		return count, fmt.Errorf("parse platform log %s: %w", logPath, parseErr)
	}
	return count, nil
}

// emitPlatformEntries runs parse and emits one record for each LevelDB entry
// of a WAL log or an SSTable at path. The records of both formats have the
// same shape; source_format tells them apart. It returns the number of
// records and the parse or callback error.
func emitPlatformEntries(
	ctx context.Context,
	path string,
	format platformFormat,
	opened notificationOpenedFile,
	info profileInfo,
	prefs notificationPrefsData,
	rb recordBuilder,
	fn func(types.Record) error,
	parse func(func(ldbEntry) error) error,
) (int, error) {
	logPath := path
	// LevelDB entries have no timestamp. Parsed notification values can have
	// their own timestamp; the file mtime is the fallback event time.
	fileMtime := opened.info.ModTime().UTC()

	var count int
	permissionCache := make(map[string]*map[string]any)

	parseErr := parse(func(entry ldbEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.parseStatus != "" {
			formatter := newRecordFormatter()
			data := map[string]any{
				"source":      "platform_notifications",
				"record_kind": "parser_diagnostic",
				"status":      entry.parseStatus,
				"error":       entry.parseError,
				"ldb_op":      entry.opType,
				"ldb_seq":     entry.seq,
			}
			if format != platformFormatSSTable {
				data["batch_offset"] = entry.batchOffset
			}
			if len(entry.raw) > 0 {
				data["raw"] = formatter.formatBinary(entry.raw)
			}
			if len(entry.rawFragment) > 0 {
				data["raw_fragment"] = formatter.formatBinary(entry.rawFragment)
			}
			if len(entry.rawCurrent) > 0 {
				data["raw_current"] = formatter.formatBinary(entry.rawCurrent)
			}
			if len(entry.rawValue) > 0 {
				data["raw_value"] = formatter.formatBinary(entry.rawValue)
			}
			if entry.evidencePartial {
				// The entries of the block are not decoded and no raw
				// block bytes are kept.
				data["evidence_partial"] = true
			}
			addPlatformSourceFields(data, format, entry)
			addIntegrityIssues(data, opened.integrityIssues)
			rec := rb.buildRecord(logPath, info.hostname, info.username, info, fileMtime, format.mtimeDesc, data)
			if err := emitNotificationRecord(fn, rec); err != nil {
				return err
			}
			count++
			return nil
		}

		pn, ok := parseNotificationKey(entry.key)
		if !ok {
			formatter := newRecordFormatter()
			eventTime := fileMtime
			eventTimeDesc := format.mtimeDesc
			data := map[string]any{
				"source":      "platform_notifications",
				"record_kind": "parser_diagnostic",
				"status":      "notification_key_parse_failed",
				"ldb_op":      entry.opType,
				"ldb_seq":     entry.seq,
				"key":         formatter.formatBinary(entry.key),
			}
			if entry.value != nil {
				data["raw_value"] = formatter.formatBinary(entry.value)
				switch keyRecordType(entry.key) {
				case "DATA":
					parsed := formatter.parseNotificationValue(entry.value)
					addNotification(data, &parsed)
					if !parsed.eventTime.IsZero() {
						eventTime = parsed.eventTime
						eventTimeDesc = parsed.eventTimeDesc
					}
				case "RESOURCES":
					parsed := formatter.parseNotificationResources(entry.value)
					addNotificationResources(data, &parsed)
				}
			}
			addPlatformSourceFields(data, format, entry)
			addIntegrityIssues(data, opened.integrityIssues)
			rec := rb.buildRecord(logPath, info.hostname, info.username, info, eventTime, eventTimeDesc, data)
			if err := emitNotificationRecord(fn, rec); err != nil {
				return err
			}
			count++
			return nil
		}

		eventTime := fileMtime
		eventTimeDesc := format.mtimeDesc

		formatter := newRecordFormatter()
		notificationURL := formatter.formatText([]byte(pn.notificationURL))
		notificationID := formatter.formatText([]byte(pn.notificationID))
		originEncoded := formatter.formatText([]byte(pn.originEncoded))
		data := map[string]any{
			"source":           "platform_notifications",
			"record_kind":      pn.recordType,
			"origin":           pn.origin,
			"notification_url": notificationURL,
			"notification_id":  notificationID,
			"ldb_op":           entry.opType,
			"ldb_seq":          entry.seq,
			"key":              formatter.formatBinary(entry.key),
			"key_parts": map[string]any{
				"record_type":           pn.recordType,
				"origin_encoded":        originEncoded,
				"type_byte":             formatter.formatBinary(pn.typeBytes),
				"notification_url":      notificationURL,
				"notification_id":       notificationID,
				"notification_id_parts": formatIDParts(formatter, pn.idParts),
			},
		}
		if pn.originFromKey != "" {
			originFromKey := formatter.formatText([]byte(pn.originFromKey))
			data["origin_from_key"] = originFromKey
			data["key_parts"].(map[string]any)["origin_from_key"] = originFromKey
			if pn.origin != "" && normalizeOrigin(pn.originFromKey) != normalizeOrigin(pn.origin) {
				data["origin_mismatch"] = true
			}
		}

		// Title/body fields are only present for write operations; omit them
		// entirely for deletions to avoid misleading empty-string values.
		if entry.value != nil {
			data["raw_value"] = formatter.formatBinary(entry.value)
			switch pn.recordType {
			case "DATA":
				parsed := formatter.parseNotificationValue(entry.value)
				addNotification(data, &parsed)
				if !parsed.eventTime.IsZero() {
					eventTime = parsed.eventTime
					eventTimeDesc = parsed.eventTimeDesc
				}
			case "RESOURCES":
				parsed := formatter.parseNotificationResources(entry.value)
				addNotificationResources(data, &parsed)
			default:
				data["value_parse_status"] = "unsupported_record_type"
			}
		}

		if cached, ok := permissionCache[pn.origin]; ok {
			if cached != nil {
				data["permission"] = cloneDataMap(*cached)
			}
		} else {
			permBlock := platformPermissionBlock(pn.origin, prefs)
			if permBlock != nil {
				permissionCache[pn.origin] = &permBlock
				data["permission"] = cloneDataMap(permBlock)
			} else {
				permissionCache[pn.origin] = nil // negative cache: avoid repeated lookups for absent origins
			}
		}
		addPlatformSourceFields(data, format, entry)
		addIntegrityIssues(data, opened.integrityIssues)

		rec := rb.buildRecord(logPath, info.hostname, info.username, info, eventTime, eventTimeDesc, data)
		if err := emitNotificationRecord(fn, rec); err != nil {
			return err
		}
		count++
		return nil
	})

	return count, parseErr
}

// addPlatformSourceFields adds source_format and, for an SSTable entry, the
// file offset of the data block and the entry offset in the block.
func addPlatformSourceFields(data map[string]any, format platformFormat, entry ldbEntry) {
	data["source_format"] = format.name
	if format == platformFormatSSTable {
		data["block_offset"] = entry.blockOffset
		data["entry_offset"] = entry.batchOffset
	}
}

// platformNotification holds the key-derived fields from a Chrome Platform Notifications LevelDB record.
// Content fields (title, body, icon_url, tag) are parsed separately from the value proto
// via parsedNotificationValue and are never stored here.
type platformNotification struct {
	recordType      string // "DATA" | "RESOURCES"
	originEncoded   string
	typeBytes       []byte
	origin          string
	notificationURL string
	notificationID  string
	idParts         map[string]any
	originFromKey   string
}

// parseNotificationKey parses a Chrome platform notification LevelDB key.
//
// Key format: "[RECORD_TYPE]:[origin_encoded]\x00[type_byte]#[notification_url]"
// Example:    "DATA:https_calendar.google.com_0\x00p#https://calendar.google.com/#1cal-evt-..."
func parseNotificationKey(key []byte) (pn platformNotification, ok bool) {
	prefix, suffix, ok := bytes.Cut(key, []byte{0x00})
	if !ok {
		return pn, false
	}

	recordTypeBytes, originBytes, ok := bytes.Cut(prefix, []byte{':'})
	if !ok {
		return pn, false
	}
	if len(recordTypeBytes) > maxRecordTypeTextSize ||
		len(originBytes) > maxKeyComponentTextSize {
		return pn, false
	}
	pn.recordType = string(recordTypeBytes)
	pn.originEncoded = string(originBytes)

	// Suffix: [type_byte]#[notification_url] — split on '#'.
	typeBytes, notifURLBytes, ok := bytes.Cut(suffix, []byte{'#'})
	if !ok {
		return pn, false
	}
	if len(typeBytes) > maxKeyTypeBytesSize || len(notifURLBytes) > maxKeyComponentTextSize {
		return pn, false
	}
	pn.typeBytes = typeBytes
	pn.notificationURL = string(notifURLBytes)
	pn.notificationID = string(typeBytes) + "#" + pn.notificationURL
	pn.idParts = parseNotificationID(pn.notificationID)
	if origin, ok := pn.idParts["origin"].(string); ok && origin != "" {
		pn.origin = normalizeOrigin(origin)
	}
	pn.originFromKey = decodeOriginEncoded(pn.originEncoded)

	// Derive scheme://host origin from the suffix when the structured notification
	// ID did not decode. Older fixtures and malformed-but-usable keys may store a
	// bare URL in the suffix.
	if pn.origin == "" {
		if u, err := url.Parse(pn.notificationURL); err == nil && u.Scheme != "" {
			if u.Hostname() != "" {
				pn.origin = normalizeOrigin(pn.notificationURL)
			} else if u.Scheme == "file" {
				pn.origin = "file://"
			}
		}
	}

	return pn, true
}

func parseNotificationID(id string) map[string]any {
	parts := map[string]any{"raw": id}
	prefix, rest, ok := strings.Cut(id, "#")
	if !ok {
		parts["parse_status"] = "missing_origin_separator"
		return parts
	}
	parts["prefix"] = prefix
	switch {
	case strings.HasPrefix(prefix, "p"):
		parts["kind"] = "persistent"
		parts["shown_by_browser"] = strings.Contains(prefix[1:], "b")
		origin, tail, ok := strings.Cut(rest, "#")
		if !ok {
			parts["parse_status"] = "missing_persistent_tail"
			parts["origin"] = rest
			return parts
		}
		parts["origin"] = origin
		if tail == "" {
			parts["parse_status"] = "empty_persistent_tail"
			return parts
		}
		tagFlag := tail[0]
		parts["tail"] = tail
		parts["has_developer_tag"] = tagFlag == '1'
		parts["tag_flag"] = string(tagFlag)
		if tagFlag != '0' && tagFlag != '1' {
			parts["parse_status"] = "unexpected_persistent_tag_flag"
			return parts
		}
		if len(tail) > 1 {
			if tagFlag == '1' {
				parts["developer_tag"] = tail[1:]
			} else {
				parts["persistent_notification_id"] = tail[1:]
			}
		}
	case strings.HasPrefix(prefix, "n"):
		parts["kind"] = "non_persistent"
		origin, token, ok := strings.Cut(rest, "#")
		if !ok {
			parts["parse_status"] = "missing_non_persistent_token"
			parts["origin"] = rest
			return parts
		}
		parts["origin"] = origin
		parts["token"] = token
	default:
		parts["kind"] = "unknown"
		parts["parse_status"] = "unknown_prefix"
		parts["origin"] = rest
	}
	return parts
}

func formatIDParts(formatter *recordFormatter, parts map[string]any) map[string]any {
	if len(parts) == 0 {
		return nil
	}
	formatted := make(map[string]any, len(parts))
	for key, value := range parts {
		if s, ok := value.(string); ok {
			formatted[key] = formatter.formatText([]byte(s))
			continue
		}
		formatted[key] = value
	}
	return formatted
}

func decodeOriginEncoded(originEncoded string) string {
	for _, scheme := range []string{"https", "http", "file"} {
		rest, ok := strings.CutPrefix(originEncoded, scheme+"_")
		if !ok {
			continue
		}
		rest, _ = strings.CutSuffix(rest, "_0")
		if scheme == "file" {
			return "file://"
		}
		if rest == "" {
			return ""
		}
		return scheme + "://" + rest
	}
	return ""
}

func keyRecordType(key []byte) string {
	prefix, _, _ := bytes.Cut(key, []byte{':'})
	if len(prefix) > maxRecordTypeTextSize {
		return ""
	}
	return string(prefix)
}

type parsedNotificationValue struct {
	title          any
	lang           any
	body           any
	iconURL        any
	tag            any
	hasTitle       bool
	hasLang        bool
	hasBody        bool
	hasIconURL     bool
	hasTag         bool
	eventTime      time.Time
	eventTimeDesc  string
	formatter      *recordFormatter
	fields         map[string]any
	unknown        []map[string]any
	unknownOmit    int
	parseErrors    []map[string]any
	parseErrorOmit int
}

type parsedNotificationResources struct {
	fields         map[string]any
	formatter      *recordFormatter
	unknown        []map[string]any
	unknownOmit    int
	parseErrors    []map[string]any
	parseErrorOmit int
}

func (f *recordFormatter) parseNotificationResources(value []byte) parsedNotificationResources {
	parsed := parsedNotificationResources{fields: make(map[string]any), formatter: f}
	rest := value
	parsedFields := 0
	var actionIcons []map[string]any
	for len(rest) > 0 {
		if parsedFields >= maxProtoFields {
			parsed.fields["resource_fields_truncated"] = true
			parsed.fields["max_resource_fields"] = maxProtoFields
			parsed.fields["resource_remaining_bytes"] = len(rest)
			parsed.fields["resource_remaining_raw"] = parsed.formatBinary(rest)
			break
		}
		offset := len(value) - len(rest)
		fieldNum, wireType, data, remaining, ok := protoNextField(rest)
		if !ok {
			parsed.addParseError("notification_resources", offset, rest)
			break
		}
		parsedFields++
		rest = remaining
		if wireType != 2 {
			parsed.addUnknown("notification_resources", fieldNum, wireType, data)
			continue
		}
		switch fieldNum {
		case 1:
			parsed.fields["image"] = parsed.formatBinary(data)
		case 2:
			parsed.fields["notification_icon"] = parsed.formatBinary(data)
		case 3:
			parsed.fields["badge"] = parsed.formatBinary(data)
		case 4:
			if len(actionIcons) < maxProtoActions {
				actionIcons = append(actionIcons, parsed.formatBinary(data))
			} else {
				parsed.fields["action_icons_truncated"] = true
				parsed.fields["max_action_icons"] = maxProtoActions
			}
		default:
			parsed.addUnknown("notification_resources", fieldNum, wireType, data)
		}
	}
	if len(actionIcons) > 0 {
		parsed.fields["action_icons"] = actionIcons
	}
	if parsedFields == 0 && len(value) > 0 && len(parsed.parseErrors) == 0 {
		parsed.addParseError("notification_resources", 0, value)
	}
	return parsed
}

func (parsed *parsedNotificationResources) addUnknown(scope string, fieldNum, wireType int, data []byte) {
	if len(parsed.unknown) >= maxUnknownProtoFields {
		if parsed.unknownOmit == 0 {
			log.Debug().Int("limit", maxUnknownProtoFields).Msg("chrome_notifications: unknown proto field cap reached in notification resources; further unknown fields omitted from record")
		}
		parsed.unknownOmit++
		return
	}
	parsed.unknown = append(parsed.unknown, parsed.formatter.unknownProtoField(scope, fieldNum, wireType, data))
}

func (parsed *parsedNotificationResources) addParseError(scope string, offset int, raw []byte) {
	if len(parsed.parseErrors) >= maxProtoParseErrors {
		parsed.parseErrorOmit++
		return
	}
	parsed.parseErrors = append(parsed.parseErrors, parsed.formatter.protoParseError(scope, offset, raw))
}

func (parsed *parsedNotificationResources) formatBinary(data []byte) map[string]any {
	return parsed.formatter.formatBinary(data)
}

func addNotificationResources(data map[string]any, parsed *parsedNotificationResources) {
	maps.Copy(data, parsed.fields)
	unknown, parseErrors := boundedProtoDiagnostics(data, parsed.unknown, parsed.parseErrors, parsed.unknownOmit, parsed.parseErrorOmit)
	if len(parsed.unknown) > 0 {
		data["unknown_proto_fields"] = unknown
	}
	if len(parsed.parseErrors) > 0 {
		data["proto_parse_errors"] = parseErrors
	}
}

// parseNotificationValue extracts known fields from Chrome's
// NotificationDatabaseDataProto and preserves unknown protobuf fields.
// Best-effort: never errors, returns partial data for malformed values.
func parseNotificationValue(value []byte) parsedNotificationValue {
	return newRecordFormatter().parseNotificationValue(value)
}

func (f *recordFormatter) parseNotificationValue(value []byte) parsedNotificationValue {
	parsed := parsedNotificationValue{
		fields:    make(map[string]any),
		formatter: f,
	}
	rest := value
	parsedFields := 0
	for len(rest) > 0 {
		if parsedFields >= maxProtoFields {
			parsed.fields["proto_fields_truncated"] = true
			parsed.fields["max_proto_fields"] = maxProtoFields
			parsed.fields["remaining_proto_bytes"] = len(rest)
			parsed.fields["remaining_proto_raw"] = parsed.formatBinary(rest)
			break
		}
		offset := len(value) - len(rest)
		fieldNum, wireType, data, remaining, ok := protoNextField(rest)
		if !ok {
			parsed.addParseError("outer", offset, rest)
			break
		}
		parsedFields++
		rest = remaining

		switch fieldNum {
		case 1:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["persistent_notification_id"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 2:
			if wireType == 2 {
				parsed.fields["origin_from_proto"] = parsed.formatText(data)
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 3:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["service_worker_registration_id"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 4:
			if wireType == 2 {
				parseNotificationData(data, &parsed)
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 5:
			if wireType == 2 {
				parsed.fields["notification_id_from_proto"] = parsed.formatText(data)
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 6:
			if v, ok := protoBool(data, wireType); ok {
				parsed.fields["replaced_existing_notification"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 7:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["num_clicks"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 8:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["num_action_button_clicks"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 9:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["creation_time"] = chromeMicrosField(v)
				if v > 0 && parsed.eventTime.IsZero() {
					parsed.eventTime = chromeTimeToUTC(v)
					parsed.eventTimeDesc = "platform notification creation time"
				} else if v <= 0 {
					parsed.fields["creation_time_parse_status"] = "non_positive"
				}
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 10:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["time_until_first_click_millis"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 11:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["time_until_last_click_millis"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 12:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["time_until_close_millis"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 13:
			if v, ok := protoInt64(data, wireType); ok {
				parsed.fields["closed_reason"] = map[string]any{"value": v, "name": closedReasonName(v)}
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 14:
			if v, ok := protoBool(data, wireType); ok {
				parsed.fields["has_triggered"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 15:
			if v, ok := protoBool(data, wireType); ok {
				parsed.fields["is_shown_by_browser"] = v
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		case 16:
			if wireType == 2 {
				addSerializedMetadata(data, &parsed)
			} else {
				parsed.addUnknown("outer", fieldNum, wireType, data)
			}
		default:
			parsed.addUnknown("outer", fieldNum, wireType, data)
		}
	}
	if parsedFields == 0 && len(value) > 0 && len(parsed.parseErrors) == 0 {
		parsed.addParseError("outer", 0, value)
	}
	return parsed
}

func (parsed *parsedNotificationValue) addUnknown(scope string, fieldNum, wireType int, data []byte) {
	if len(parsed.unknown) >= maxUnknownProtoFields {
		if parsed.unknownOmit == 0 {
			log.Debug().Int("limit", maxUnknownProtoFields).Msg("chrome_notifications: unknown proto field cap reached in notification value; further unknown fields omitted from record")
		}
		parsed.unknownOmit++
		return
	}
	parsed.unknown = append(parsed.unknown, parsed.formatter.unknownProtoField(scope, fieldNum, wireType, data))
}

func (parsed *parsedNotificationValue) addParseError(scope string, offset int, raw []byte) {
	if len(parsed.parseErrors) >= maxProtoParseErrors {
		parsed.parseErrorOmit++
		return
	}
	parsed.parseErrors = append(parsed.parseErrors, parsed.formatter.protoParseError(scope, offset, raw))
}

func (parsed *parsedNotificationValue) formatBinary(data []byte) map[string]any {
	return parsed.formatter.formatBinary(data)
}

func (parsed *parsedNotificationValue) formatText(data []byte) any {
	return parsed.formatter.formatText(data)
}

func parseNotificationData(data []byte, parsed *parsedNotificationValue) {
	inner := data
	parsedFields := 0
	var actions []map[string]any
	for len(inner) > 0 {
		if parsedFields >= maxProtoFields {
			parsed.fields["notification_data_fields_truncated"] = true
			parsed.fields["max_notification_data_fields"] = maxProtoFields
			parsed.fields["notification_data_remaining_bytes"] = len(inner)
			parsed.fields["notification_data_remaining_raw"] = parsed.formatBinary(inner)
			break
		}
		offset := len(data) - len(inner)
		fieldNum, wireType, fieldData, remaining, ok := protoNextField(inner)
		if !ok {
			parsed.addParseError("notification_data", offset, inner)
			break
		}
		parsedFields++
		inner = remaining

		switch fieldNum {
		case 1:
			if wireType == 2 {
				parsed.title = parsed.formatText(fieldData)
				parsed.hasTitle = true
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 2:
			if v, ok := protoInt64(fieldData, wireType); ok {
				parsed.fields["direction"] = map[string]any{"value": v, "name": directionName(v)}
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 3:
			if wireType == 2 {
				parsed.lang = parsed.formatText(fieldData)
				parsed.hasLang = true
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 4:
			if wireType == 2 {
				parsed.body = parsed.formatText(fieldData)
				parsed.hasBody = true
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 5:
			if wireType == 2 {
				parsed.tag = parsed.formatText(fieldData)
				parsed.hasTag = true
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 6:
			if wireType == 2 {
				parsed.iconURL = parsed.formatText(fieldData)
				parsed.hasIconURL = true
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 7:
			if v, ok := protoBool(fieldData, wireType); ok {
				parsed.fields["silent"] = v
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 8:
			if wireType == 2 {
				parsed.fields["data_payload"] = parsed.formatBinary(fieldData)
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 9:
			existing, _ := parsed.fields["vibration_pattern"].([]int64)
			if vals, truncated, ok := protoInt64List(fieldData, wireType, maxProtoRepeatedValues-len(existing)); ok {
				combined := append(existing, vals...)
				parsed.fields["vibration_pattern"] = combined
				if truncated {
					parsed.fields["vibration_pattern_truncated"] = true
					parsed.fields["max_vibration_pattern_values"] = maxProtoRepeatedValues
				}
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 10:
			if wireType == 2 {
				if len(actions) < maxProtoActions {
					action := parseNotificationAction(fieldData, parsed)
					actions = append(actions, action)
				} else {
					parsed.fields["actions_truncated"] = true
					parsed.fields["max_actions"] = maxProtoActions
				}
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 11:
			if v, ok := protoBool(fieldData, wireType); ok {
				parsed.fields["require_interaction"] = v
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 12:
			if v, ok := protoInt64(fieldData, wireType); ok {
				parsed.fields["timestamp"] = chromeMicrosField(v)
				if v > 0 {
					parsed.eventTime = chromeTimeToUTC(v)
					parsed.eventTimeDesc = "platform notification timestamp"
				} else {
					parsed.fields["timestamp_parse_status"] = "non_positive"
				}
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 13:
			if v, ok := protoBool(fieldData, wireType); ok {
				parsed.fields["renotify"] = v
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 14:
			if wireType == 2 {
				parsed.fields["badge_url"] = parsed.formatText(fieldData)
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 15:
			if wireType == 2 {
				parsed.fields["image_url"] = parsed.formatText(fieldData)
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		case 16:
			if v, ok := protoInt64(fieldData, wireType); ok {
				parsed.fields["show_trigger_timestamp"] = chromeMicrosField(v)
			} else {
				parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
			}
		default:
			parsed.addUnknown("notification_data", fieldNum, wireType, fieldData)
		}
	}
	if len(actions) > 0 {
		parsed.fields["actions"] = actions
	}
}

func parseNotificationAction(data []byte, parsed *parsedNotificationValue) map[string]any {
	action := make(map[string]any)
	rest := data
	parsedFields := 0
	for len(rest) > 0 {
		if parsedFields >= maxProtoFields {
			action["fields_truncated"] = true
			action["max_fields"] = maxProtoFields
			action["remaining_bytes"] = len(rest)
			action["remaining_raw"] = parsed.formatBinary(rest)
			break
		}
		offset := len(data) - len(rest)
		fieldNum, wireType, fieldData, remaining, ok := protoNextField(rest)
		if !ok {
			parsed.addParseError("notification_action", offset, rest)
			break
		}
		parsedFields++
		rest = remaining

		switch fieldNum {
		case 1:
			if wireType == 2 {
				action["action"] = parsed.formatText(fieldData)
			} else {
				parsed.addUnknown("notification_action", fieldNum, wireType, fieldData)
			}
		case 2:
			if wireType == 2 {
				action["title"] = parsed.formatText(fieldData)
			} else {
				parsed.addUnknown("notification_action", fieldNum, wireType, fieldData)
			}
		case 3:
			if wireType == 2 {
				action["icon_url"] = parsed.formatText(fieldData)
			} else {
				parsed.addUnknown("notification_action", fieldNum, wireType, fieldData)
			}
		case 4:
			if v, ok := protoInt64(fieldData, wireType); ok {
				action["type"] = map[string]any{"value": v, "name": actionTypeName(v)}
			} else {
				parsed.addUnknown("notification_action", fieldNum, wireType, fieldData)
			}
		case 5:
			if wireType == 2 {
				action["placeholder"] = parsed.formatText(fieldData)
			} else {
				parsed.addUnknown("notification_action", fieldNum, wireType, fieldData)
			}
		default:
			parsed.addUnknown("notification_action", fieldNum, wireType, fieldData)
		}
	}
	return action
}

func addSerializedMetadata(data []byte, parsed *parsedNotificationValue) {
	entry := map[string]any{
		"raw": parsed.formatBinary(data),
	}
	rest := data
	parsedFields := 0
	var key string
	var keyValue any
	var value any
	var hasKey, hasValue, keyExact bool
	var unknown []map[string]any
	var unknownOmitted int
	addUnknown := func(fieldNum, wireType int, fieldData []byte) {
		if len(unknown) >= maxUnknownProtoFields {
			if unknownOmitted == 0 {
				log.Debug().Int("limit", maxUnknownProtoFields).Msg("chrome_notifications: unknown proto field cap reached in serialized_metadata; further unknown fields omitted from record")
			}
			unknownOmitted++
			return
		}
		unknown = append(unknown, parsed.formatter.unknownProtoField("serialized_metadata", fieldNum, wireType, fieldData))
	}

	for len(rest) > 0 {
		if parsedFields >= maxProtoFields {
			entry["fields_truncated"] = true
			entry["max_fields"] = maxProtoFields
			entry["remaining_bytes"] = len(rest)
			entry["remaining_raw"] = parsed.formatBinary(rest)
			break
		}
		offset := len(data) - len(rest)
		fieldNum, wireType, fieldData, remaining, ok := protoNextField(rest)
		if !ok {
			parsed.addParseError("serialized_metadata", offset, rest)
			break
		}
		parsedFields++
		rest = remaining

		switch fieldNum {
		case 1:
			if wireType == 2 {
				keyValue = parsed.formatText(fieldData)
				hasKey = true
				if exactKey, ok := keyValue.(string); ok {
					key = exactKey
					keyExact = true
				}
			} else {
				addUnknown(fieldNum, wireType, fieldData)
			}
		case 2:
			if wireType == 2 {
				value = parsed.formatText(fieldData)
				hasValue = true
			} else {
				addUnknown(fieldNum, wireType, fieldData)
			}
		default:
			addUnknown(fieldNum, wireType, fieldData)
		}
	}

	if hasKey {
		entry["key"] = keyValue
	}
	if hasValue {
		entry["value"] = value
	}
	if len(unknown) > 0 {
		entry["unknown_proto_fields"] = unknown
	}
	if unknownOmitted > 0 {
		entry["unknown_proto_fields_truncated"] = true
		entry["max_unknown_proto_fields"] = maxUnknownProtoFields
		entry["unknown_proto_fields_omitted"] = unknownOmitted
	}

	entries, _ := parsed.fields["serialized_metadata_entries"].([]map[string]any)
	entries = append(entries, entry)
	parsed.fields["serialized_metadata_entries"] = entries

	if !hasKey || !keyExact {
		return
	}
	metadata, _ := parsed.fields["serialized_metadata"].(map[string]any)
	if metadata == nil {
		metadata = make(map[string]any)
		parsed.fields["serialized_metadata"] = metadata
	}
	if _, exists := metadata[key]; exists {
		dupes, _ := parsed.fields["serialized_metadata_duplicate_keys"].([]string)
		parsed.fields["serialized_metadata_duplicate_keys"] = append(dupes, key)
	}
	if hasValue {
		metadata[key] = value
	} else {
		metadata[key] = nil
	}
}

func addNotification(data map[string]any, parsed *parsedNotificationValue) {
	if parsed.hasTitle {
		data["title"] = parsed.title
	}
	if parsed.hasLang {
		if lang, ok := parsed.lang.(string); ok {
			if lang != "" {
				data["lang"] = lang
			}
		} else if parsed.lang != nil {
			data["lang"] = parsed.lang
		}
	}
	if parsed.hasBody {
		data["body"] = parsed.body
	}
	if parsed.hasIconURL {
		data["icon_url"] = parsed.iconURL
	}
	if parsed.hasTag {
		data["tag"] = parsed.tag
	}
	maps.Copy(data, parsed.fields)
	unknown, parseErrors := boundedProtoDiagnostics(data, parsed.unknown, parsed.parseErrors, parsed.unknownOmit, parsed.parseErrorOmit)
	if len(parsed.unknown) > 0 {
		data["unknown_proto_fields"] = unknown
	}
	if len(parsed.parseErrors) > 0 {
		data["proto_parse_errors"] = parseErrors
	}
}

func boundedProtoDiagnostics(fields map[string]any, unknown, parseErrors []map[string]any, unknownOmitted, parseErrorsOmitted int) ([]map[string]any, []map[string]any) {
	if len(unknown) > maxUnknownProtoFields {
		unknownOmitted += len(unknown) - maxUnknownProtoFields
		unknown = unknown[:maxUnknownProtoFields]
	}
	if unknownOmitted > 0 {
		fields["unknown_proto_fields_truncated"] = true
		fields["max_unknown_proto_fields"] = maxUnknownProtoFields
		fields["unknown_proto_fields_omitted"] = unknownOmitted
	}
	if len(parseErrors) > maxProtoParseErrors {
		parseErrorsOmitted += len(parseErrors) - maxProtoParseErrors
		parseErrors = parseErrors[:maxProtoParseErrors]
	}
	if parseErrorsOmitted > 0 {
		fields["proto_parse_errors_truncated"] = true
		fields["max_proto_parse_errors"] = maxProtoParseErrors
		fields["proto_parse_errors_omitted"] = parseErrorsOmitted
	}
	return unknown, parseErrors
}

type recordFormatter struct {
	exactRemaining int
}

func newRecordFormatter() *recordFormatter {
	return &recordFormatter{exactRemaining: maxExactRecordDataSize}
}

func (f *recordFormatter) spendExact(n int) bool {
	if f == nil {
		return true
	}
	if n <= f.exactRemaining {
		f.exactRemaining -= n
		return true
	}
	return false
}

func (f *recordFormatter) formatBinary(data []byte) map[string]any {
	if len(data) <= maxExactBinaryDataSize && f.spendExact(exactBinaryOutputSize(len(data))) {
		return browser.FormatBinaryData(data)
	}

	reason := ""
	if len(data) <= maxExactBinaryDataSize {
		reason = "record_exact_output_budget_exhausted"
	}
	return formatBase64Binary(data, reason)
}

func formatRecordText(data []byte) any {
	var formatter *recordFormatter
	return formatter.formatText(data)
}

func (f *recordFormatter) formatText(data []byte) any {
	if len(data) <= maxExactTextDataSize && f.spendExact(len(data)) {
		return string(data)
	}
	formatted := f.formatBinary(data)
	formatted["encoding"] = "utf-8"
	return formatted
}

func formatRecordBinary(data []byte) map[string]any {
	var formatter *recordFormatter
	return formatter.formatBinary(data)
}

func exactBinaryOutputSize(n int) int {
	return n + (n * 2) + base64.StdEncoding.EncodedLen(n)
}

func formatBase64Binary(data []byte, reason string) map[string]any {
	sum := sha1.Sum(data)

	formatted := map[string]any{
		"length":                len(data),
		"sha1":                  fmt.Sprintf("%x", sum[:]),
		"base64":                base64.StdEncoding.EncodeToString(data),
		"exact_bytes_preserved": true,
		"exact_encoding":        "base64",
		"value_omitted_reason":  "large_binary_exact_base64_only",
		"hex_omitted_reason":    "large_binary_exact_base64_only",
	}
	if reason != "" {
		formatted["format_reason"] = reason
		formatted["exact_output_budget_bytes"] = maxExactRecordDataSize
	}
	return formatted
}

func protoInt64(data []byte, wireType int) (int64, bool) {
	if wireType != 0 {
		return 0, false
	}
	v, _, err := readVarint(data)
	if err != nil {
		return 0, false
	}
	return int64(v), true
}

func protoBool(data []byte, wireType int) (bool, bool) {
	v, ok := protoInt64(data, wireType)
	return v != 0, ok
}

func protoInt64List(data []byte, wireType int, maxValues int) ([]int64, bool, bool) {
	if maxValues <= 0 {
		return nil, true, true
	}
	if wireType == 0 {
		v, ok := protoInt64(data, wireType)
		if !ok {
			return nil, false, false
		}
		return []int64{v}, false, true
	}
	if wireType != 2 {
		return nil, false, false
	}
	var values []int64
	rest := data
	for len(rest) > 0 {
		if len(values) >= maxValues {
			return values, true, true
		}
		v, n, err := readVarint(rest)
		if err != nil {
			return values, false, false
		}
		values = append(values, int64(v))
		rest = rest[n:]
	}
	return values, false, true
}

func chromeMicrosField(micros int64) map[string]any {
	field := map[string]any{"value": micros}
	if micros > 0 {
		field["formatted"] = chromeTimeToUTC(micros).Format(time.RFC3339Nano)
	}
	return field
}

func (f *recordFormatter) unknownProtoField(scope string, fieldNum, wireType int, data []byte) map[string]any {
	field := map[string]any{
		"scope":      scope,
		"field":      fieldNum,
		"wire_type":  wireType,
		"raw_length": len(data),
		"raw":        f.formatBinary(data),
	}
	switch wireType {
	case 0:
		if v, _, err := readVarint(data); err == nil {
			field["value"] = v
		}
	case 1:
		if len(data) == 8 {
			field["value"] = binary.LittleEndian.Uint64(data)
		}
	case 5:
		if len(data) == 4 {
			field["value"] = binary.LittleEndian.Uint32(data)
		}
	}
	return field
}

func (f *recordFormatter) protoParseError(scope string, offset int, raw []byte) map[string]any {
	return map[string]any{
		"scope":  scope,
		"offset": offset,
		"raw":    f.formatBinary(raw),
	}
}

func directionName(v int64) string {
	switch v {
	case 0:
		return "left_to_right"
	case 1:
		return "right_to_left"
	case 2:
		return "auto"
	default:
		return "unknown"
	}
}

func actionTypeName(v int64) string {
	switch v {
	case 0:
		return "button"
	case 1:
		return "text"
	default:
		return "unknown"
	}
}

func closedReasonName(v int64) string {
	switch v {
	case 0:
		return "user"
	case 1:
		return "developer"
	case 2:
		return "unknown" // Chrome CLOSED_REASON_UNKNOWN
	default:
		return fmt.Sprintf("unrecognized_%d", v)
	}
}

func cloneDataMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneAny(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return cloneDataMap(typed)
	case []map[string]any:
		out := make([]map[string]any, len(typed))
		for i, elem := range typed {
			out[i] = cloneDataMap(elem)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = cloneAny(elem)
		}
		return out
	default:
		return typed
	}
}

func platformPermissionBlock(origin string, prefs notificationPrefsData) map[string]any {
	var block map[string]any
	if perm, ok := prefs.permByOrigin[origin]; ok {
		block = make(map[string]any, 3)
		if settingVal, settingName, settingOK := parseNotificationSetting(perm); settingOK {
			block["setting"] = map[string]any{"value": settingVal, "name": settingName}
		}
		addSettingIssue(block, notificationSettingIssue(perm))
		micros, t, lastModifiedIssue := parseMicrosIssue(perm["last_modified"])
		if micros != 0 {
			block["last_modified"] = map[string]any{
				"value": micros, "formatted": t.Format(time.RFC3339Nano),
			}
		}
		addModifiedIssue(block, lastModifiedIssue)
	}
	if iact, ok := prefs.interByOrigin[origin]; ok {
		if parsed := parseInteractionsLog(iact); len(parsed) > 0 {
			if block == nil {
				block = make(map[string]any, 1)
			}
			block["interactions"] = parsed
		}
		if issue := interactionSettingIssue(iact); issue != nil {
			if block == nil {
				block = make(map[string]any, len(issue))
			}
			addInteractionIssue(block, issue)
		}
	}
	return block
}

// permissionData constructs the record data for a notification permission entry.
func permissionData(origin string, entry map[string]any, interactions map[string]any, micros int64, modified time.Time) map[string]any {
	data := map[string]any{
		"source":      "preferences",
		"record_kind": "permission",
		"origin":      origin,
	}

	// Emit all raw permission entry fields so no key is silently dropped.
	if len(entry) > 0 {
		data["raw_entry"] = maps.Clone(entry)
	}

	// Decoded overlays for known fields.
	settingVal, settingName, settingOK := parseNotificationSetting(entry)
	if settingOK {
		data["setting"] = map[string]any{"value": settingVal, "name": settingName}
	}
	addSettingIssue(data, notificationSettingIssue(entry))

	if micros != 0 {
		data["last_modified"] = map[string]any{
			"value":     micros,
			"formatted": modified.Format(time.RFC3339Nano),
		}
	}

	if interactionRaw, ok := interactions[origin]; ok {
		if interactionEntry, ok := interactionRaw.(map[string]any); ok {
			data["raw_interaction_entry"] = maps.Clone(interactionEntry)
			if parsed := parseInteractionsLog(interactionEntry); len(parsed) > 0 {
				data["interactions"] = parsed
			}
			addInteractionIssue(data, interactionSettingIssue(interactionEntry))
		} else {
			rawType := fmt.Sprintf("%T", interactionRaw)
			log.Debug().Msg("chrome_notifications: unexpected type for interaction entry in permission merge; interactions omitted from record")
			data["interactions_parse_error"] = fmt.Sprintf("unexpected type %s", rawType)
			data["raw_interaction_entry"] = interactionRaw
			data["raw_interaction_entry_type"] = rawType
		}
	}

	return data
}

// parseNotificationMicros converts a Chrome last_modified value (string or number) to microseconds and time.Time.
// Chrome timestamps are microseconds since 1601-01-01 and are always positive.
// Chrome writes large integer timestamps as JSON strings to avoid float64 precision loss;
// the string case is the primary path for recent timestamps (> 2^53 microseconds since 1601).
func parseNotificationMicros(raw any) (int64, time.Time) {
	return parseMicrosLog(raw)
}

func parseMicrosLog(raw any) (int64, time.Time) {
	micros, t, _ := parseMicrosIssue(raw)
	return micros, t
}

func parseMicrosIssue(raw any) (int64, time.Time, map[string]any) {
	var micros int64
	switch v := raw.(type) {
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			log.Debug().Msg("chrome_notifications: last_modified is a non-numeric string; falling back to file mtime for event_time")
			return 0, time.Time{}, microsParseIssue("non_numeric_string", raw, err, nil)
		}
		micros = n
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			log.Debug().Msg("chrome_notifications: last_modified JSON number is not an int64; falling back to file mtime for event_time")
			return 0, time.Time{}, microsParseIssue("json_number_not_int64", raw, err, nil)
		}
		micros = n
	case float64:
		// json.Unmarshal into any produces float64; only safe for timestamps
		// smaller than 2^53 (pre-2001 in Chrome epoch). Kept for completeness.
		micros = int64(v)
		var issue map[string]any
		if v > float64(1<<53) {
			log.Debug().Msg("chrome_notifications: last_modified is float64 exceeding 2^53; timestamp may have sub-microsecond precision loss")
			issue = microsParseIssue("float64_precision_loss", raw, nil, map[string]any{"as_int64": micros})
		}
		if micros <= 0 {
			return 0, time.Time{}, microsParseIssue("non_positive", raw, nil, nil)
		}
		return micros, chromeTimeToUTC(micros), issue
	case int64:
		// json.Unmarshal never produces int64, but allow it for callers that
		// pass a pre-converted value (e.g. from tests or other non-JSON sources).
		micros = v
	case nil:
		return 0, time.Time{}, nil
	default:
		return 0, time.Time{}, microsParseIssue("unsupported_type", raw, nil, nil)
	}
	if micros <= 0 {
		return 0, time.Time{}, microsParseIssue("non_positive", raw, nil, nil)
	}
	return micros, chromeTimeToUTC(micros), nil
}

func microsParseIssue(status string, raw any, err error, extra map[string]any) map[string]any {
	issue := map[string]any{
		"status":   status,
		"raw_type": fmt.Sprintf("%T", raw),
	}
	if raw != nil {
		issue["raw"] = raw
	}
	if err != nil {
		issue["error"] = err.Error()
	}
	for key, value := range extra {
		issue[key] = value
	}
	return issue
}

func addModifiedIssue(data map[string]any, issue map[string]any) {
	if len(issue) == 0 {
		return
	}
	data["last_modified_parse_status"] = issue["status"]
	data["last_modified_raw_type"] = issue["raw_type"]
	if raw, ok := issue["raw"]; ok {
		data["last_modified_raw"] = raw
	}
	if err, ok := issue["error"]; ok {
		data["last_modified_parse_error"] = err
	}
	if asInt64, ok := issue["as_int64"]; ok {
		data["last_modified_as_int64"] = asInt64
	}
}

func addSettingIssue(data map[string]any, issue map[string]any) {
	if issue == nil {
		return
	}
	data["setting_parse_status"] = issue["status"]
	data["setting_raw_type"] = issue["raw_type"]
	if raw, ok := issue["raw"]; ok {
		data["setting_raw"] = raw
	}
	if err, ok := issue["error"]; ok {
		data["setting_parse_error"] = err
	}
}

// parseNotificationSetting extracts the ContentSetting integer value and its human-readable name.
// ContentSetting values: 0=default, 1=allow, 2=block, 3=ask, 4=session_only.
// Returns ok=false when the "setting" key is absent or malformed, so callers can
// distinguish "absent permission setting" from a real ContentSetting value of any magnitude.
func parseNotificationSetting(entry map[string]any) (val int64, name string, ok bool) {
	val, name, _, ok = parseNotificationSettingDetail(entry)
	return val, name, ok
}

func notificationSettingIssue(entry map[string]any) map[string]any {
	_, _, issue, ok := parseNotificationSettingDetail(entry)
	if ok {
		return nil
	}
	return issue
}

func parseNotificationSettingDetail(entry map[string]any) (val int64, name string, issue map[string]any, ok bool) {
	raw, present := entry["setting"]
	if !present {
		return 0, "", nil, false
	}
	switch v := raw.(type) {
	case float64:
		if math.Trunc(v) != v {
			return 0, "", map[string]any{
				"status":   "non_integer",
				"raw":      v,
				"raw_type": "float64",
			}, false
		}
		val = int64(v)
	case int64:
		val = v
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, "", map[string]any{
				"status":   "non_integer",
				"raw":      v.String(),
				"raw_type": "json.Number",
				"error":    err.Error(),
			}, false
		}
		val = n
	default:
		return 0, "", map[string]any{
			"status":   "unexpected_type",
			"raw":      raw,
			"raw_type": fmt.Sprintf("%T", raw),
		}, false
	}
	switch val {
	case 0:
		return val, "default", nil, true
	case 1:
		return val, "allow", nil, true
	case 2:
		return val, "block", nil, true
	case 3:
		return val, "ask", nil, true
	case 4:
		return val, "session_only", nil, true
	default:
		return val, "unknown", nil, true
	}
}

// parseInteractions converts the notification_interactions "setting" map
// (daily Unix timestamp → {click_count, display_count}) to a sorted slice of maps.
func parseInteractions(entry map[string]any) []map[string]any {
	return parseInteractionsLog(entry)
}

func parseInteractionsLog(entry map[string]any) []map[string]any {
	settingRaw, ok := entry["setting"]
	if !ok {
		return nil
	}
	settingMap, ok := settingRaw.(map[string]any)
	if !ok {
		log.Debug().Msg("chrome_notifications: notification_interactions setting is not a map; interaction data cannot be decoded")
		return nil
	}

	items := make([]map[string]any, 0, len(settingMap))
	for dayStr, countsRaw := range settingMap {
		displayCount, clickCount, countsOK := interactionCounts(countsRaw)
		countsMap, countsIsMap := countsRaw.(map[string]any)
		dayUnix, err := strconv.ParseInt(dayStr, 10, 64)
		statuses := make([]string, 0, 2)
		item := map[string]any{
			"display_count": displayCount,
			"click_count":   clickCount,
		}
		if countsIsMap {
			item["raw_counts"] = maps.Clone(countsMap)
		} else {
			rawType := fmt.Sprintf("%T", countsRaw)
			statuses = append(statuses, "unexpected_counts_type")
			item["raw_counts"] = countsRaw
			item["raw_counts_type"] = rawType
			log.Debug().Msg("chrome_notifications: unexpected counts type in interaction bucket; display/click counts zeroed")
		}
		if !countsOK && countsIsMap {
			statuses = append(statuses, "unexpected_count_value")
			log.Debug().Msg("chrome_notifications: unexpected count value in interaction bucket; invalid counts zeroed")
		}
		if err != nil {
			log.Debug().Msg("chrome_notifications: non-integer day key in interaction bucket; using date_raw, display/click counts preserved")
			item["date_raw"] = dayStr
			statuses = append(statuses, "invalid_day_key")
			addParseStatuses(item, statuses)
			items = append(items, item)
			continue
		}
		item["date"] = time.Unix(dayUnix, 0).UTC().Format("2006-01-02")
		item["date_unix"] = dayUnix
		addParseStatuses(item, statuses)
		items = append(items, item)
	}

	slices.SortFunc(items, func(a, b map[string]any) int {
		da, aOK := a["date_unix"].(int64)
		db, bOK := b["date_unix"].(int64)
		switch {
		case aOK && bOK:
			return cmp.Compare(da, db)
		case aOK:
			return -1
		case bOK:
			return 1
		default:
			ra, _ := a["date_raw"].(string)
			rb, _ := b["date_raw"].(string)
			return cmp.Compare(ra, rb)
		}
	})
	return items
}

func interactionSettingIssue(entry map[string]any) map[string]any {
	settingRaw, ok := entry["setting"]
	if !ok {
		return nil
	}
	if _, ok := settingRaw.(map[string]any); ok {
		return nil
	}
	return map[string]any{
		"status":           "unexpected_setting_type",
		"setting_raw_type": fmt.Sprintf("%T", settingRaw),
		"setting_raw":      settingRaw,
		"error":            "notification_interactions setting is not an object",
	}
}

func addInteractionIssue(data map[string]any, issue map[string]any) {
	if len(issue) == 0 {
		return
	}
	data["interactions_parse_status"] = issue["status"]
	data["interactions_setting_raw_type"] = issue["setting_raw_type"]
	data["interactions_parse_error"] = issue["error"]
	if raw, ok := issue["setting_raw"]; ok {
		data["interactions_setting_raw"] = raw
	}
}

func addParseStatuses(item map[string]any, statuses []string) {
	if len(statuses) == 0 {
		return
	}
	item["parse_status"] = statuses[0]
	if len(statuses) > 1 {
		item["parse_statuses"] = slices.Clone(statuses)
	}
}

func interactionCounts(countsRaw any) (displayCount, clickCount int64, ok bool) {
	counts, isMap := countsRaw.(map[string]any)
	if !isMap {
		return 0, 0, false
	}
	displayRaw, hasDisplay := counts["display_count"]
	clickRaw, hasClick := counts["click_count"]
	displayOK := true
	clickOK := true
	if hasDisplay {
		displayCount, displayOK = notificationCountValue(displayRaw)
	}
	if hasClick {
		clickCount, clickOK = notificationCountValue(clickRaw)
	}
	return displayCount, clickCount, displayOK && clickOK
}

func notificationCountValue(raw any) (int64, bool) {
	switch v := raw.(type) {
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// notificationExceptions navigates to $.profile.content_settings.exceptions.notifications.
func notificationExceptions(prefs map[string]any) (map[string]any, *notificationPrefsDiagnostic) {
	return notificationNestedMap(prefs, "profile", "content_settings", "exceptions", "notifications")
}

// notificationInteractions navigates to $.profile.content_settings.exceptions.notification_interactions.
func notificationInteractions(prefs map[string]any) (map[string]any, *notificationPrefsDiagnostic) {
	return notificationNestedMap(prefs, "profile", "content_settings", "exceptions", "notification_interactions")
}

// notificationNestedMap drills into a chain of object keys. Missing keys
// are absence; present non-object values are evidence and produce diagnostics.
func notificationNestedMap(m map[string]any, keys ...string) (map[string]any, *notificationPrefsDiagnostic) {
	var cur any = m
	pathParts := make([]string, 0, len(keys))
	for _, k := range keys {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, unexpectedPreferenceObject(pathParts, cur)
		}
		next, exists := obj[k]
		if !exists {
			return nil, nil
		}
		pathParts = append(pathParts, k)
		cur = next
	}
	obj, ok := cur.(map[string]any)
	if !ok {
		return nil, unexpectedPreferenceObject(pathParts, cur)
	}
	return obj, nil
}

func unexpectedPreferenceObject(pathParts []string, raw any) *notificationPrefsDiagnostic {
	return &notificationPrefsDiagnostic{
		jsonPath: preferenceJSONPath(pathParts),
		rawType:  fmt.Sprintf("%T", raw),
		raw:      raw,
	}
}

func preferenceJSONPath(pathParts []string) string {
	if len(pathParts) == 0 {
		return "$"
	}
	return "$." + strings.Join(pathParts, ".")
}
