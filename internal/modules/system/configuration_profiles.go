// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	configProfilesModuleName = "configuration_profiles"
	configProfilesCategory   = "system"
	configProfilesTimeout    = 10 * time.Second
	configProfilesSource     = "profiles show -all -output stdout-xml"

	recordKindConfigProfile            = "configuration_profile"
	recordKindConfigProfilesStatus     = collection.StatusRecordKind
	recordKindUnparsedOutput           = "unparsed_output"
	recordKindMalformedScope           = "malformed_scope"
	recordKindMalformedProfileEntry    = "malformed_profile_entry"
	maxConfigProfileRecordEncodedBytes = 920 << 10 // 920 KiB, mirrors git_hooks maxHookRecordEncodedBytes.
)

var configProfilesReportedCountRE = regexp.MustCompile(`There (?:are|is) ([0-9]+) configuration profiles? installed`)

// notableProfilePayloadTypes is the set of payload type identifiers that are
// particularly relevant to persistence, MDM control, and privilege escalation
// investigations.
var notableProfilePayloadTypes = map[string]struct{}{
	"com.apple.mdm":                              {},
	"com.apple.security.scep":                    {},
	"com.apple.loginitems":                       {},
	"com.apple.TCC.configuration-profile-policy": {}, // grants/restricts privacy permissions (camera, mic, FDA, etc.)
	"com.apple.system-extension-policy":          {},
	"com.apple.webcontent-filter":                {}, // content filtering proxy — can intercept HTTPS
	"com.apple.proxy.managed":                    {},
}

// standardPayloadKeys maps the documented payload-envelope keys to kangal's
// snake_case schema. Only these top-level payload keys are normalized in
// payload_items; the payload-type-specific configuration nested under
// payload_content keeps its verbatim Apple keys (e.g. AllowedSystemExtensions),
// which analysts cross-reference against Apple's payload reference.
var standardPayloadKeys = map[string]string{
	"PayloadType":         "payload_type",
	"PayloadVersion":      "payload_version",
	"PayloadIdentifier":   "payload_identifier",
	"PayloadUUID":         "payload_uuid",
	"PayloadDisplayName":  "payload_display_name",
	"PayloadDescription":  "payload_description",
	"PayloadOrganization": "payload_organization",
	"PayloadContent":      "payload_content",
	"PayloadEnabled":      "payload_enabled",
}

// configProfilesPath is the profiles binary that profilesRunner starts.
const configProfilesPath = "/usr/bin/profiles"

// profilesRunner is the function used to invoke the profiles CLI. It is a
// package-level var so unit tests can substitute a fake implementation without
// spawning a real subprocess. It returns stdout and stderr in full.
var profilesRunner = func(ctx context.Context, timeout time.Duration) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, configProfilesPath, "show", "-all", "-output", "stdout-xml")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		stderrText := strings.TrimSpace(stderr.String())
		if stderrText != "" {
			return out, stderr.Bytes(), fmt.Errorf("configuration_profiles: %w; stderr: %s", err, stderrText)
		}
		return out, stderr.Bytes(), fmt.Errorf("configuration_profiles: %w", err)
	}
	return out, stderr.Bytes(), nil
}

type configProfilesModule struct{}

func (m configProfilesModule) Name() string { return configProfilesModuleName }
func (m configProfilesModule) Description() string {
	return "Inventory all installed macOS configuration profiles (device-level and per-user) including identifiers, payloads, organisation, and installation date."
}
func (m configProfilesModule) Category() string { return configProfilesCategory }

func (m configProfilesModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

var _ registry.Module = configProfilesModule{}

func init() { registry.Register(configProfilesModule{}) }

type configProfilesStats struct {
	profilesEmitted       int
	malformedScopes       int
	malformedEntries      int
	outputsUnparsed       int
	payloadEntriesSkipped int
	payloadTypesUnparsed  int
	payloadItemsSkipped   int
	profilesReported      *int
}

func (m configProfilesModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	stats := &configProfilesStats{}
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:      configProfilesModuleName,
		Category:    configProfilesCategory,
		Hostname:    cachedHostname(),
		CollectedAt: collectedAt,
		SourcePath:  configProfilesSource,
	}, fn)
	err := m.collect(ctx, st, collectedAt, stats)
	addConfigProfilesStats(st, stats)
	return st.Finish(ctx, err)
}

// collect runs the profiles command and emits one record for each profile.
// It returns a sink error or the context error. A cancellation is never a
// failed source. A command that fails with no output that decodes is a
// failed source (st.SourceFailure); collect then returns nil. A command that
// fails but prints a plist is a source error only, and collect parses the
// plist. Output that does not decode is kept in full in an unparsed_output
// record.
func (m configProfilesModule) collect(ctx context.Context, st *collection.Status, collectedAt time.Time, stats *configProfilesStats) error {
	log.Debug().Msg("configuration_profiles: starting collection")
	if err := ctx.Err(); err != nil {
		return err
	}

	out, stderr, runErr := profilesRunner(ctx, configProfilesTimeout)
	// R17: keep the stderr in full on success and failure.
	if len(stderr) > 0 {
		if utf8.Valid(stderr) {
			st.Set("profiles_stderr", string(stderr))
		} else {
			st.Set("profiles_stderr_base64", base64.StdEncoding.EncodeToString(stderr))
		}
	}
	// A cancellation stops the command. It is not a failed source.
	if err := ctx.Err(); err != nil {
		return err
	}
	if runErr != nil {
		log.Debug().Int("output_bytes", len(out)).Msg("configuration_profiles: profiles command failed")
	} else {
		log.Debug().Int("output_bytes", len(out)).Msg("configuration_profiles: profiles command succeeded")
		// A5: stderr of a command that succeeded loses no evidence.
		for _, line := range strings.Split(string(stderr), "\n") {
			if line = strings.TrimRight(line, "\r"); strings.TrimSpace(line) != "" {
				st.Issue(collection.Issue{Kind: "stderr", Path: configProfilesPath, Error: line})
			}
		}
	}
	stats.profilesReported = reportedConfigProfilesCount(out)

	// The profiles CLI emits a plist whose top-level value is a dict. Device
	// profiles are under the "_computerlevel" key; per-user profiles are under
	// their respective username keys.
	var root map[string]any
	var decodeErr error
	if runErr == nil || len(out) > 0 {
		decodeErr = plist.NewDecoder(bytes.NewReader(out)).Decode(&root)
	}
	switch {
	case runErr != nil && (len(out) == 0 || decodeErr != nil):
		if err := st.SourceFailure("profiles", configProfilesPath, "run", runErr); err != nil {
			return err
		}
		if len(out) == 0 {
			return nil
		}
		// Keep the output in full. It can be an error message from profiles.
		return st.Emit(m.unparsedOutputRecord(out, decodeErr, collectedAt))
	case runErr != nil:
		// The command failed but its output decodes, so the profiles are parsed.
		st.SourceError("profiles", "run: "+runErr.Error())
	case decodeErr != nil:
		log.Debug().Int("raw_bytes", len(out)).Msg("configuration_profiles: failed to decode profiles plist output; keeping the raw output")
		stats.outputsUnparsed++
		return st.Emit(m.unparsedOutputRecord(out, decodeErr, collectedAt))
	}

	hostname := cachedHostname()

	// Iterate all scopes. "_computerlevel" holds device profiles; all other
	// keys are usernames and hold that user's profiles.
	for scope, rawProfiles := range root {
		if err := ctx.Err(); err != nil {
			return err
		}

		profiles, err := anySlice(rawProfiles)
		if err != nil {
			stats.malformedScopes++
			log.Debug().Err(err).Msg("configuration_profiles: scope value is not an array; skipping")
			if err := st.Emit(m.malformedScopeRecord(scope, rawProfiles, err, collectedAt)); err != nil {
				return err
			}
			continue
		}
		if len(profiles) == 0 {
			log.Debug().Msg("configuration_profiles: scope array is empty")
			continue
		}

		// recordScope is "device" for _computerlevel, or the username otherwise.
		// username on the record is empty for device profiles, or the username for user profiles.
		recordScope := scope
		username := scope
		if scope == "_computerlevel" {
			recordScope = "device"
			username = ""
		}

		log.Debug().Int("profile_count", len(profiles)).Msg("configuration_profiles: processing scope")

		for i, raw := range profiles {
			if err := ctx.Err(); err != nil {
				return err
			}

			profile, ok := raw.(map[string]any)
			if !ok {
				stats.malformedEntries++
				log.Debug().Msg("configuration_profiles: profile entry is not a dict; skipping")
				if err := st.Emit(m.malformedProfileEntryRecord(recordScope, username, i, raw, collectedAt)); err != nil {
					return err
				}
				continue
			}

			rec := m.buildRecord(profile, recordScope, hostname, username, collectedAt, stats)

			if err := st.Emit(rec); err != nil {
				return err
			}
			stats.profilesEmitted++
		}
	}

	if stats.profilesReported != nil {
		seen := stats.profilesEmitted + stats.malformedEntries
		if *stats.profilesReported != seen {
			st.Issue(collection.Issue{
				Kind:  "count_mismatch",
				Path:  configProfilesSource,
				Error: fmt.Sprintf("parsed %d profiles but profiles reported %d", seen, *stats.profilesReported),
			})
			log.Debug().Int("parsed_profiles", seen).Msg("configuration_profiles: parsed profile count differs from profiles reported count")
		}
	}

	log.Debug().Int("emitted", stats.profilesEmitted).Msg("configuration_profiles: collection complete")
	return nil
}

// addConfigProfilesStats writes the module counters to the status.
func addConfigProfilesStats(st *collection.Status, stats *configProfilesStats) {
	st.Set("invocation", configProfilesSource)
	st.Add("profiles_emitted", stats.profilesEmitted)
	st.Add("malformed_scopes_emitted", stats.malformedScopes)
	st.Add("malformed_entries_emitted", stats.malformedEntries)
	st.Add("outputs_unparsed_count", stats.outputsUnparsed)
	st.Add("payload_entries_skipped", stats.payloadEntriesSkipped)
	st.Add("payload_types_unparsed_count", stats.payloadTypesUnparsed)
	st.Add("payload_items_skipped", stats.payloadItemsSkipped)
	if stats.profilesReported != nil {
		st.Add("profiles_reported_count", *stats.profilesReported)
	}
}

// buildRecord converts a single profile dict from the profiles plist into a
// types.Record.
func (m configProfilesModule) buildRecord(profile map[string]any, scope, hostname, username string, collectedAt time.Time, stats *configProfilesStats) types.Record {
	identifier, _ := profile["ProfileIdentifier"].(string)
	uuid, _ := profile["ProfileUUID"].(string)
	displayName, _ := profile["ProfileDisplayName"].(string)
	description, _ := profile["ProfileDescription"].(string)
	organization, _ := profile["ProfileOrganization"].(string)
	profileType, _ := profile["ProfileType"].(string)
	profileVersion := profileVersionValue(profile)
	verificationState, _ := profile["ProfileVerificationState"].(string)

	// ProfileRemovalDisallowed=true means MDM-locked (not removable). When the
	// key is absent the profile is user-removable by default. The profiles CLI
	// encodes this as a string ("true"/"false"), not a plist boolean.
	isRemovable := true
	if v, ok := profile["ProfileRemovalDisallowed"]; ok {
		switch t := v.(type) {
		case bool:
			isRemovable = !t
		case string:
			isRemovable = t != "true"
		}
	}

	// Install date — used as event_time.
	var installDate time.Time
	if v, ok := profile["ProfileInstallDate"]; ok {
		switch t := v.(type) {
		case time.Time:
			installDate = t.UTC()
		case string:
			// profiles show emits dates as "2006-01-02 15:04:05 -0700" — not RFC3339.
			// The -0700 reference handles any UTC offset the CLI may emit.
			// Try that format first, fall back to RFC3339 for any future format changes.
			const profilesDateFormat = "2006-01-02 15:04:05 -0700"
			if parsed, err := time.Parse(profilesDateFormat, t); err == nil {
				installDate = parsed.UTC()
			} else if parsed, err := time.Parse(time.RFC3339, t); err == nil {
				installDate = parsed.UTC()
			} else {
				log.Debug().Msg("configuration_profiles: unparseable ProfileInstallDate string; event_time will use collection time")
			}
		default:
			log.Debug().Msg("configuration_profiles: unexpected type for ProfileInstallDate; event_time will use collection time")
		}
	}

	payloadTypes, payloadItems, payloadEntriesLost := extractPayloadItems(profile, stats)
	notable := filterNotablePayloadTypes(payloadTypes)

	// Capture any profile-level keys not explicitly extracted above so that
	// future macOS additions and MDM vendor extensions are never silently dropped.
	knownKeys := map[string]struct{}{
		"ProfileIdentifier": {}, "ProfileUUID": {}, "ProfileDisplayName": {},
		"ProfileDescription": {}, "ProfileOrganization": {}, "ProfileType": {},
		"ProfileVersion": {}, "ProfileVerificationState": {}, "ProfileInstallDate": {},
		"ProfileRemovalDisallowed": {}, "ProfileItems": {},
	}
	extra := map[string]any{}
	for k, v := range profile {
		if _, known := knownKeys[k]; !known {
			extra[k] = v
		}
	}

	eventTime := installDate
	eventTimeDesc := "profile_install_date"
	installDateKnown := !installDate.IsZero()
	if !installDateKnown {
		eventTime = collectedAt
		eventTimeDesc = "collection_time (install date unknown)"
	}

	data := map[string]any{
		"record_kind":           "configuration_profile",
		"profile_identifier":    identifier,
		"profile_uuid":          uuid,
		"profile_display_name":  displayName,
		"profile_description":   description,
		"profile_organization":  organization,
		"profile_type":          profileType,
		"profile_version":       profileVersion,
		"payload_types":         payloadTypes,
		"payload_items":         payloadItems,
		"notable_payload_types": notable,
		"is_removable":          isRemovable,
		"install_date_known":    installDateKnown,
		"signed":                verificationState,
		"scope":                 scope,
	}
	if len(extra) > 0 {
		data["profile_extra_fields"] = extra
	}
	if payloadEntriesLost {
		data["evidence_partial"] = true
	}

	rec := newRecord(
		configProfilesModuleName,
		configProfilesCategory,
		"kangal",
		collectedAt,
		eventTime,
		eventTimeDesc,
		configProfilesSource,
		hostname,
		username,
		data,
	)
	if encoded, err := rec.JSONLine(); err != nil {
		log.Debug().Msg("configuration_profiles: could not size-check profile record")
	} else if len(encoded) > maxConfigProfileRecordEncodedBytes {
		delete(data, "payload_items")
		data["payload_items_omitted"] = true
		data["payload_items_bytes"] = len(encoded)
		data["evidence_partial"] = true
		stats.payloadItemsSkipped++
		rec.Data = data
	}
	return rec
}

// extractPayloadItems walks the ProfileItems array of a profile dict and
// returns the deduplicated PayloadType strings plus each full payload dict. The
// profiles CLI uses ProfileItems (not PayloadContent) as the top-level array
// key in its XML plist output. lost is true when a payload entry is not in
// payloadItems.
func extractPayloadItems(profile map[string]any, stats *configProfilesStats) (payloadTypes []string, payloadItems []any, lost bool) {
	raw, ok := profile["ProfileItems"]
	if !ok {
		return nil, nil, false
	}
	payloads, err := anySlice(raw)
	if err != nil {
		if stats != nil {
			stats.payloadEntriesSkipped++
		}

		log.Debug().Err(err).Msg("configuration_profiles: ProfileItems is not an array; payload_types will be empty")
		return nil, nil, true
	}
	seen := make(map[string]struct{}, len(payloads))
	payloadItems = make([]any, 0, len(payloads))
	for _, p := range payloads {
		entry, ok := p.(map[string]any)
		if !ok {
			if stats != nil {
				stats.payloadEntriesSkipped++
			}
			lost = true

			log.Debug().Msg("configuration_profiles: payload entry is not a dict; skipping")
			continue
		}
		payloadItems = append(payloadItems, normalizePayloadEntry(entry))
		pt, _ := entry["PayloadType"].(string)
		if pt == "" {
			// The entry is in payloadItems, so no evidence is lost.
			if stats != nil {
				stats.payloadTypesUnparsed++
			}

			log.Debug().Msg("configuration_profiles: payload entry has no PayloadType; it is in payload_items only")
			continue
		}
		if _, dup := seen[pt]; !dup {
			seen[pt] = struct{}{}
			payloadTypes = append(payloadTypes, pt)
		}
	}
	return payloadTypes, payloadItems, lost
}

// encodePayloadValue returns a copy of a decoded plist value that JSON can
// carry: bytes become base64 text, and a NaN or infinite real or a date
// outside the years 0-9999 becomes its text, so the record still encodes.
func encodePayloadValue(v any) any {
	switch t := v.(type) {
	case []byte:
		return base64.StdEncoding.EncodeToString(t)
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return strconv.FormatFloat(t, 'g', -1, 64)
		}
		return t
	case float32:
		if f := float64(t); math.IsNaN(f) || math.IsInf(f, 0) {
			return strconv.FormatFloat(f, 'g', -1, 32)
		}
		return t
	case time.Time:
		if year := t.UTC().Year(); year < 0 || year > 9999 {
			return t.UTC().Format(time.RFC3339Nano)
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, v := range t {
			out[k] = encodePayloadValue(v)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = encodePayloadValue(v)
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = encodePayloadValue(v)
		}
		return out
	default:
		return v
	}
}

// normalizePayloadEntry renames the standard payload-envelope keys of one payload
// dict to kangal's snake_case schema (via standardPayloadKeys) while leaving every
// other key — including all keys nested under payload_content — verbatim. Values
// pass through encodePayloadValue so nested []byte stays base64-encoded.
func normalizePayloadEntry(entry map[string]any) map[string]any {
	out := make(map[string]any, len(entry))
	for k, v := range entry {
		key := k
		if mapped, ok := standardPayloadKeys[k]; ok {
			key = mapped
		}
		out[key] = encodePayloadValue(v)
	}
	return out
}

func profileVersionValue(profile map[string]any) any {
	v, ok := profile["ProfileVersion"]
	if !ok || v == nil {
		return uint64(0)
	}
	switch t := v.(type) {
	case uint64, int64, int, string:
		return t
	default:
		log.Debug().Msg("configuration_profiles: unexpected type for ProfileVersion; preserving raw value")
		return v
	}
}

// filterNotablePayloadTypes returns the subset of payloadTypes that appear in
// notableProfilePayloadTypes.
func filterNotablePayloadTypes(payloadTypes []string) []string {
	var out []string
	for _, pt := range payloadTypes {
		if _, notable := notableProfilePayloadTypes[pt]; notable {
			out = append(out, pt)
		}
	}
	return out
}

// unparsedOutputRecord keeps the full output of the profiles command when it
// does not decode. The text is in raw_output when it is valid UTF-8, else the
// bytes are in raw_output_base64.
func (m configProfilesModule) unparsedOutputRecord(out []byte, decodeErr error, collectedAt time.Time) types.Record {
	data := map[string]any{
		"record_kind":      recordKindUnparsedOutput,
		"raw_output_bytes": len(out),
		"raw_output_sha1":  sha1Sum(out),
	}
	if decodeErr != nil {
		data["decode_error"] = decodeErr.Error()
	}
	if utf8.Valid(out) {
		data["raw_output"] = string(out)
	} else {
		data["raw_output_base64"] = base64.StdEncoding.EncodeToString(out)
	}
	return newRecord(
		configProfilesModuleName,
		configProfilesCategory,
		"kangal",
		collectedAt,
		collectedAt,
		"collection_time (unparsed profiles output)",
		configProfilesSource,
		cachedHostname(),
		"",
		data,
	)
}

func (m configProfilesModule) malformedScopeRecord(scope string, raw any, parseErr error, collectedAt time.Time) types.Record {
	return newRecord(
		configProfilesModuleName,
		configProfilesCategory,
		"kangal",
		collectedAt,
		collectedAt,
		"configuration_profiles malformed scope at collection time",
		configProfilesSource,
		cachedHostname(),
		"",
		map[string]any{
			"record_kind": recordKindMalformedScope,
			"scope":       scope,
			"parse_error": parseErr.Error(),
			"got_type":    fmt.Sprintf("%T", raw),
			"raw_value":   encodePayloadValue(raw),
		},
	)
}

func (m configProfilesModule) malformedProfileEntryRecord(scope, username string, index int, raw any, collectedAt time.Time) types.Record {
	return newRecord(
		configProfilesModuleName,
		configProfilesCategory,
		"kangal",
		collectedAt,
		collectedAt,
		"configuration_profiles malformed profile entry at collection time",
		configProfilesSource,
		cachedHostname(),
		username,
		map[string]any{
			"record_kind": recordKindMalformedProfileEntry,
			"scope":       scope,
			"index":       index,
			"parse_error": "profile entry is not a dict",
			"got_type":    fmt.Sprintf("%T", raw),
			"raw_value":   encodePayloadValue(raw),
		},
	)
}

func reportedConfigProfilesCount(out []byte) *int {
	matches := configProfilesReportedCountRE.FindSubmatch(out)
	if len(matches) != 2 {
		return nil
	}
	n, err := strconv.Atoi(string(matches[1]))
	if err != nil {
		return nil
	}
	return &n
}
