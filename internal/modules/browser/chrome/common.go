// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package chrome implements kangal collection modules for Chrome-family browsers.
package chrome

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/DataDog/kangal/internal/types"
)

// Seconds between Chrome epoch (1601-01-01) and Unix epoch (1970-01-01).
const chromeToUnixEpochOffset int64 = 11644473600

// chromeTimeToUTC converts Chrome timestamp (microseconds since 1601-01-01) to time.Time.
func chromeTimeToUTC(chromeMicros int64) time.Time {
	chromeSecs := chromeMicros / 1_000_000
	remainingMicros := chromeMicros % 1_000_000
	unixSecs := chromeSecs - chromeToUnixEpochOffset
	nanos := remainingMicros * 1000
	return time.Unix(unixSecs, nanos).UTC()
}

// chromeTime converts a Chrome timestamp as chromeTimeToUTC does. ok is
// false when the time is outside the years 0-9999. JSON cannot encode such a
// time, so the caller keeps only the raw value.
func chromeTime(chromeMicros int64) (time.Time, bool) {
	t := chromeTimeToUTC(chromeMicros)
	return t, inJSONTimeRange(t)
}

func inJSONTimeRange(t time.Time) bool {
	return t.Year() >= 0 && t.Year() <= 9999
}

// chromeTimeObject returns {"value": value, "formatted": <RFC 3339 UTC>} for
// the Chrome timestamp micros. value is the raw value from the source. A time
// outside the years 0-9999 has a null formatted and formatted_error.
func chromeTimeObject(value any, micros int64) map[string]any {
	t, ok := chromeTime(micros)
	if !ok {
		return map[string]any{"value": value, "formatted": nil, "formatted_error": "out of range"}
	}
	return map[string]any{"value": value, "formatted": t.Format(time.RFC3339Nano)}
}

// chromeHomesOverride is an unexported seam for tests that need to redirect home
// discovery without touching the process environment. Production code leaves it empty.
var chromeHomesOverride string

// newUserIterator creates a new iterator over user home directories.
func newUserIterator() browser.UserIterator {
	return browser.NewUserIterator(chromeHomesOverride)
}

// profileInfo contains information about a Chrome profile.
type profileInfo struct {
	username           string
	hostname           string
	profilePath        string
	profileName        string // Directory name (e.g., "Default", "Profile 1")
	browserName        string // Browser variant (e.g., "Chrome", "Chrome Canary")
	profileDisplayName string // User-configured display name from Preferences
	profileEmail       string // Google account email if signed in
	profileGaiaID      string // Google account ID if signed in
}

// chromeVariant pairs an Application Support sub-path with a human-readable
// browser name used in the chrome_profile.browser output field.
type chromeVariant struct {
	dir  string // relative to ~/Library/Application Support/
	name string // human-readable browser name
}

// chromeVariants lists all Chrome-family browser installations to probe.
// Each variant stores profiles in the same internal layout.
var chromeVariants = []chromeVariant{
	{"Google/Chrome", "Chrome"},
	{"Google/Chrome Canary", "Chrome Canary"},
	{"Google/Chrome Beta", "Chrome Beta"},
	{"Chromium", "Chromium"},
}

// profileLocation pairs a profile directory path with its browser variant name.
type profileLocation struct {
	path        string
	browserName string
}

// profileFailure is one directory or Preferences file that profile discovery
// could not read, or one profile path that it does not collect by design.
type profileFailure struct {
	path string
	err  error
	// excludedReason is set for a path that is out of scope by design. Then
	// err is nil.
	excludedReason string
	// protected is the excluded_entry of a path that macOS protects
	// (protectedRead), with no username. fields are the fields to add to
	// the failure of another error.
	protected *collection.Exclusion
	fields    map[string]any
}

// Test seams of profile discovery: the listing of a variant directory and
// the Lstat of a Preferences entry.
var (
	profileReadDir = readDirNoFollow
	profileLstat   = os.Lstat
)

// symlinkedProfileReason is the excluded_entry reason of a symlinked profile
// directory.
const symlinkedProfileReason = "symlinked profile directory; Kangal does not follow profile symlinks"

// findProfiles returns all Chrome-family profile directories for a given home.
// Profiles are identified by the presence of a Preferences entry, which every Chrome
// profile contains regardless of browsing history. A symbolic link at
// Preferences also marks a profile, also when its target does not exist. This avoids missing profiles
// whose History file was deleted. Only context errors are returned. A variant
// directory or a Preferences file that cannot be read becomes a profileFailure;
// an absent one does not. A symlinked profile directory becomes a
// profileFailure with an excluded reason. A path that macOS protects
// becomes a profileFailure with its excluded_entry.
func findProfiles(ctx context.Context, home string) ([]profileLocation, []profileFailure, error) {
	appSupportBase := filepath.Join(home, "Library", "Application Support")
	var profiles []profileLocation
	var failures []profileFailure

	for _, variant := range chromeVariants {
		if err := ctx.Err(); err != nil {
			return profiles, failures, err
		}
		chromeDir := filepath.Join(appSupportBase, variant.dir)
		// Verify the resolved path stays within appSupportBase. filepath.Join
		// calls Clean internally, so a dir value containing ".." could escape;
		// this check makes the invariant explicit and satisfies static analysis.
		if !strings.HasPrefix(chromeDir, appSupportBase+string(filepath.Separator)) {
			continue
		}
		entries, err := profileReadDir(ctx, chromeDir)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return profiles, failures, ctxErr
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			log.Debug().Str("path", chromeDir).Err(err).Msg("chrome: failed to read Chrome directory")
			failures = append(failures, newProfileFailure(ctx, home, chromeDir, err))
			continue
		}

		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return profiles, failures, err
			}
			if entry.Type()&os.ModeSymlink != 0 {
				// Do not follow profile symlinks.
				log.Debug().Str("path", chromeDir).Msg("chrome: symlinked profile directory entry skipped; not traversing")
				failures = append(failures, profileFailure{path: filepath.Join(chromeDir, entry.Name()), excludedReason: symlinkedProfileReason})
				continue
			} else if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			profilePath := filepath.Join(chromeDir, name)
			prefsPath := filepath.Join(profilePath, "Preferences")

			// Lstat, not Stat: a symbolic link at Preferences, also one
			// whose target does not exist, marks a profile. The modules
			// exclude the link by design and still collect the profile.
			_, err := profileLstat(prefsPath)
			switch {
			case err == nil:
				profiles = append(profiles, profileLocation{
					path:        profilePath,
					browserName: variant.name,
				})
				log.Debug().Str("path", prefsPath).Msg("chrome: found profile")
			case ctx.Err() != nil:
				return profiles, failures, ctx.Err()
			case !errors.Is(err, os.ErrNotExist):
				log.Debug().Str("path", prefsPath).Err(err).Msg("chrome: failed to stat Preferences")
				failures = append(failures, newProfileFailure(ctx, home, prefsPath, err))
			}
		}
	}
	return profiles, failures, nil
}

// newProfileFailure returns the profileFailure of err, the error of the
// read of path below home, with the macOS protected-path rule applied.
func newProfileFailure(ctx context.Context, home, path string, err error) profileFailure {
	protected, fields := protectedRead(ctx, err, path, home, "", "profile_discovery", nil)
	return profileFailure{path: path, err: err, protected: protected, fields: fields}
}

func readDirNoFollow(ctx context.Context, path string) ([]os.DirEntry, error) {
	fd, err := sysretry.Open(ctx, path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open directory %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("failed to wrap directory fd for %s", path)
	}
	defer func() { _ = f.Close() }()
	return f.ReadDir(-1)
}

// forEachProfileReport calls fn for each Chrome-family profile found in the
// iterator's user homes. It stops at and returns the first context, report or
// fn error. report gets each discovery failure with the user of the home.
// When report is nil, the failures are dropped.
func forEachProfileReport(ctx context.Context, iter browser.UserIterator, report func(info profileInfo, failure profileFailure) error, fn func(info profileInfo) error) error {
	return iter.ForEach(ctx, func(home, username, hostname string) error {
		locations, failures, err := findProfiles(ctx, home)
		if err != nil {
			return err
		}
		if report != nil {
			for _, failure := range failures {
				if err := report(profileInfo{username: username, hostname: hostname}, failure); err != nil {
					return err
				}
			}
		}
		for _, loc := range locations {
			if err := ctx.Err(); err != nil {
				return err
			}
			displayName, email, gaiaID := readProfileMetadata(loc.path)
			info := profileInfo{
				username:           username,
				hostname:           hostname,
				profilePath:        loc.path,
				profileName:        filepath.Base(loc.path),
				browserName:        loc.browserName,
				profileDisplayName: displayName,
				profileEmail:       email,
				profileGaiaID:      gaiaID,
			}
			if err := fn(info); err != nil {
				return err
			}
		}
		return nil
	})
}

// readProfileMetadata reads the Preferences JSON file to extract profile display name and account info.
// It opens the file without following a symbolic link, checks that it is a
// regular file, and reads the whole file (R18). The values only
// add context to records, so a file that Kangal cannot read or parse gives
// empty values. The modules that collect Preferences record that failure.
func readProfileMetadata(profilePath string) (string, string, string) {
	prefsPath := filepath.Join(profilePath, "Preferences")
	data, _, err := browser.ReadRegularNoFollow(prefsPath)
	if err != nil {
		log.Debug().Str("path", prefsPath).Err(err).Msg("chrome: failed to read Preferences")
		return "", "", ""
	}

	var prefs map[string]any
	if err := json.Unmarshal(data, &prefs); err != nil {
		log.Debug().Str("path", prefsPath).Msg("chrome: failed to parse Preferences")
		return "", "", ""
	}

	var displayName, email, gaiaID string

	if profile, ok := prefs["profile"].(map[string]any); ok {
		if name, ok := profile["name"].(string); ok {
			displayName = name
		}
	}

	if accountInfo, ok := prefs["account_info"].([]any); ok && len(accountInfo) > 0 {
		if firstAccount, ok := accountInfo[0].(map[string]any); ok {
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
		}
	}

	log.Debug().Str("path", prefsPath).Msg("chrome: read profile metadata")

	return displayName, email, gaiaID
}

// recordBuilder wraps browser.RecordBuilder with Chrome-specific profile enrichment.
type recordBuilder struct {
	browser.RecordBuilder
}

// newRecordBuilder creates a new record builder for Chrome.
func newRecordBuilder(moduleName string) recordBuilder {
	return recordBuilder{
		RecordBuilder: browser.NewRecordBuilder(moduleName, "browser"),
	}
}

// buildRecord creates a Record with Chrome profile information added.
func (rb recordBuilder) buildRecord(sourcePath, hostname, username string, info profileInfo, eventTime time.Time, eventTimeDesc string, data map[string]any) types.Record {
	// Add Chrome profile information as a nested object
	profileData := map[string]any{
		"directory": info.profileName,
		"browser":   info.browserName,
	}
	if info.profileDisplayName != "" {
		profileData["name"] = info.profileDisplayName
	}
	if info.profileEmail != "" {
		profileData["email"] = info.profileEmail
	}
	if info.profileGaiaID != "" {
		profileData["gaia_id"] = info.profileGaiaID
	}
	data["chrome_profile"] = profileData

	// A forged Chrome timestamp can be after the year 9999. JSON cannot
	// encode it, so the record uses the collection time. The data keeps the
	// raw value.
	if !inJSONTimeRange(eventTime) {
		eventTime = time.Now().UTC()
		eventTimeDesc = "collection time; " + eventTimeDesc + " is outside the years 0-9999"
	}
	return rb.RecordBuilder.BuildRecord(sourcePath, hostname, username, eventTime, eventTimeDesc, data)
}
