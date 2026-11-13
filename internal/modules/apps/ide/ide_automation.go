// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package ide

import (
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is the required forensic evidence contract.
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

type ideAutomation struct{}

const (
	ideAutomationModuleName       = "ide_automation"
	ideAutomationCategory         = "apps"
	ideArtifactRetainedBytes      = 8 << 20
	ideArtifactReadBufferBytes    = 64 << 10
	ideAutomationStatusSourceType = "collection_status"

	idePartialObservationRequiredMetadata = collection.FilesystemMetadataDevice |
		collection.FilesystemMetadataInode
)

// Compile-time interface verification.
var _ registry.Module = ideAutomation{}

func (ia ideAutomation) Name() string     { return ideAutomationModuleName }
func (ia ideAutomation) Category() string { return ideAutomationCategory }

func (ia ideAutomation) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestIDEArtifacts},
	}
}

func (ia ideAutomation) Description() string {
	return "Collect hooks.json and tasks.json files for forensic analysis."
}

func init() { registry.Register(ideAutomation{}) }

type ideAutomationStats struct {
	candidates          int
	evidenceRecords     int
	observationErrors   int
	symlinks            int
	nonRegular          int
	readErrors          int
	parseErrors         int
	truncatedFiles      int
	integrityIssueCount int
}

type ideAutomationCallbackError struct{ err error }

func (e ideAutomationCallbackError) Error() string { return e.err.Error() }
func (e ideAutomationCallbackError) Unwrap() error { return e.err }

// Stream consumes the module's pre-registered IDE candidate route. Discovery
// belongs to the shared Darwin filesystem provider; this module only reads,
// parses, and emits the candidates it receives.
func (ia ideAutomation) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("ide_automation: starting collection")

	stats := &ideAutomationStats{}
	hostname := ""
	if run != nil {
		hostname = run.Snapshot().Hostname()
	}
	handle, err := run.Filesystem(ia.Name())
	if err != nil {
		if statusErr := emitIDEAutomationStatus(fn, hostname, collection.FilesystemSummary{}, stats, err.Error()); statusErr != nil {
			return errors.Join(err, fmt.Errorf("emit collection status after filesystem handle acquisition failed: %w", statusErr))
		}
		return err
	}

	summary, consumeErr := handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(candidate collection.FilesystemCandidate) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		stats.candidates++
		log.Debug().Str("path", candidate.Path()).Msg("ide_automation: processing filesystem candidate")
		outcome, err := buildIDEAutomationCandidateRecord(ctx, candidate, hostname)
		if err != nil {
			return err
		}
		stats.apply(outcome)
		if err := fn(outcome.record); err != nil {
			return ideAutomationCallbackError{err: err}
		}
		stats.evidenceRecords++
		return nil
	}})
	var callbackErr ideAutomationCallbackError
	if errors.As(consumeErr, &callbackErr) || errors.Is(consumeErr, context.Canceled) || errors.Is(consumeErr, context.DeadlineExceeded) {
		return consumeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if consumeErr != nil {
		return consumeErr
	}
	if err := emitIDEAutomationStatus(fn, hostname, summary, stats, ""); err != nil {
		return fmt.Errorf("emit collection status: %w", err)
	}

	log.Debug().
		Int("candidates", stats.candidates).
		Int("evidence_records", stats.evidenceRecords).
		Int("observation_errors", stats.observationErrors).
		Int("symlink_records", stats.symlinks).
		Int("non_regular_records", stats.nonRegular).
		Int("read_errors", stats.readErrors).
		Int("parse_errors", stats.parseErrors).
		Int("truncated_files", stats.truncatedFiles).
		Int("integrity_issue_count", stats.integrityIssueCount).
		Int("source_issue_count", summary.IssueCount).
		Int("backpressure_events", summary.BackpressureEvents).
		Msg("ide_automation: collection complete")
	return nil
}

type ideCandidateOutcome struct {
	record              types.Record
	observationError    bool
	symlink             bool
	nonRegular          bool
	readError           bool
	parseError          bool
	truncated           bool
	integrityIssueCount int
}

func (s *ideAutomationStats) apply(outcome ideCandidateOutcome) {
	if outcome.observationError {
		s.observationErrors++
	}
	if outcome.symlink {
		s.symlinks++
	}
	if outcome.nonRegular {
		s.nonRegular++
	}
	if outcome.readError {
		s.readErrors++
	}
	if outcome.parseError {
		s.parseErrors++
	}
	if outcome.truncated {
		s.truncatedFiles++
	}
	s.integrityIssueCount += outcome.integrityIssueCount
}

func buildIDEAutomationCandidateRecord(ctx context.Context, candidate collection.FilesystemCandidate, hostname string) (ideCandidateOutcome, error) {
	if err := ctx.Err(); err != nil {
		return ideCandidateOutcome{}, err
	}

	path := candidate.Path()
	if candidate.Type()&fs.ModeSymlink != 0 {
		return ideSymlinkOutcome(candidate, hostname), nil
	}
	observationError := candidate.ObservationError()
	if observationError != "" {
		log.Debug().Err(errors.New(observationError)).Str("path", path).Msg("ide_automation: candidate observation was partial")
		if !ideCanReadPartialObservation(candidate) {
			return idePlaceholderOutcome(candidate, hostname, "observation_error", observationError), nil
		}
	}
	if candidate.Type().IsRegular() && !candidate.Metadata().Has(idePartialObservationRequiredMetadata) {
		identityError := ideMissingIdentityError(candidate.Metadata())
		log.Debug().Err(errors.New(identityError)).Str("path", path).Msg("ide_automation: candidate observation lacks stable identity")
		return idePlaceholderOutcome(candidate, hostname, "observation_error", identityError), nil
	}
	if !candidate.Type().IsRegular() {
		log.Debug().Str("path", path).Str("entry_type", candidate.Type().String()).Msg("ide_automation: candidate is not a regular file")
		return ideNonRegularOutcome(candidate, hostname, "candidate is not a regular file"), nil
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("ide_automation: open candidate failed")
		return idePlaceholderOutcome(candidate, hostname, "open_error", err.Error()), nil
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		wrapperErr := errors.New("create file descriptor wrapper")
		if closeErr := unix.Close(fd); closeErr != nil {
			wrapperErr = errors.Join(wrapperErr, fmt.Errorf("close file descriptor: %w", closeErr))
		}
		log.Debug().Err(wrapperErr).Str("path", path).Msg("ide_automation: create candidate file wrapper failed")
		return idePlaceholderOutcome(candidate, hostname, "open_error", wrapperErr.Error()), nil
	}

	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		closeErr := f.Close()
		statErr := error(err)
		if closeErr != nil {
			statErr = errors.Join(err, fmt.Errorf("close candidate after initial stat failure: %w", closeErr))
		}
		log.Debug().Err(statErr).Str("path", path).Msg("ide_automation: initial candidate stat failed")
		return idePlaceholderOutcome(candidate, hostname, "stat_error", statErr.Error()), nil
	}
	beforeIdentity := ideFileIdentityFromStat(before)
	if uint32(before.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFREG) {
		closeErr := f.Close()
		outcome := ideNonRegularOutcome(candidate, hostname, "opened path is not a regular file")
		outcome.record.Data["opened_identity"] = ideIdentityMap(beforeIdentity)
		if closeErr != nil {
			outcome.record.Data["close_error"] = closeErr.Error()
			outcome.readError = true
			log.Debug().Err(closeErr).Str("path", path).Msg("ide_automation: close non-regular candidate failed")
		}
		log.Debug().Str("path", path).Uint32("opened_mode", beforeIdentity.Mode).Msg("ide_automation: opened candidate is not a regular file")
		return outcome, nil
	}
	if candidate.Metadata().HasFields() {
		discoveryIssues := ideFilesystemMetadataIssues(candidate.Metadata(), beforeIdentity)
		if len(discoveryIssues) > 0 {
			closeErr := f.Close()
			issues := make([]string, 0, len(discoveryIssues))
			for _, issue := range discoveryIssues {
				issues = append(issues, "discovery_"+issue)
			}
			outcome := idePlaceholderOutcome(candidate, hostname, "integrity_error", "candidate identity changed before read")
			outcome.readError = closeErr != nil
			outcome.integrityIssueCount = len(issues)
			outcome.record.Data["integrity_issues"] = issues
			outcome.record.Data["discovery_identity"] = candidate.Metadata().Evidence()
			outcome.record.Data["opened_identity"] = ideIdentityMap(beforeIdentity)
			if closeErr != nil {
				outcome.record.Data["close_error"] = closeErr.Error()
				log.Debug().Err(closeErr).Str("path", path).Msg("ide_automation: close changed candidate failed")
			}
			log.Debug().Str("path", path).Strs("integrity_issues", issues).Msg("ide_automation: candidate identity changed before read")
			return outcome, nil
		}
	}

	readResult, readErr := readIDEArtifact(ctx, f)
	if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
		if closeErr := f.Close(); closeErr != nil {
			log.Debug().Err(closeErr).Str("path", path).Msg("ide_automation: close candidate after canceled read failed")
			return ideCandidateOutcome{}, errors.Join(readErr, fmt.Errorf("close %q after canceled read: %w", path, closeErr))
		}
		return ideCandidateOutcome{}, readErr
	}
	if readErr != nil {
		log.Debug().Err(readErr).Str("path", path).Msg("ide_automation: read candidate failed")
	}

	var after unix.Stat_t
	postStatErr := unix.Fstat(fd, &after)
	closeErr := f.Close()
	if postStatErr != nil {
		log.Debug().Err(postStatErr).Str("path", path).Msg("ide_automation: post-read candidate stat failed")
	}
	if closeErr != nil {
		log.Debug().Err(closeErr).Str("path", path).Msg("ide_automation: close candidate failed")
	}
	afterIdentity := collection.FileIdentity{}
	if postStatErr == nil {
		afterIdentity = ideFileIdentityFromStat(after)
	}

	issues := make([]string, 0, 12)
	if postStatErr != nil {
		issues = append(issues, "post_read_stat_failed")
	} else {
		for _, issue := range ideFileIdentityIssues(beforeIdentity, afterIdentity) {
			issues = append(issues, "read_"+issue)
		}
	}
	if readErr == nil && readResult.bytesRead != beforeIdentity.Size {
		issues = append(issues, "read_length_mismatch")
	}

	data, owner := ideRegularFileData(candidate, beforeIdentity, readResult)
	outcome := ideCandidateOutcome{
		observationError:    observationError != "",
		readError:           readErr != nil || closeErr != nil,
		truncated:           readResult.truncated,
		integrityIssueCount: len(issues),
	}
	if observationError != "" {
		data["observation_error"] = observationError
		data["evidence_partial"] = true
	}
	if readErr != nil {
		data["read_error"] = readErr.Error()
	}
	if postStatErr != nil {
		data["post_read_stat_error"] = postStatErr.Error()
	}
	if closeErr != nil {
		data["close_error"] = closeErr.Error()
	}
	if len(issues) > 0 {
		log.Debug().Str("path", path).Strs("integrity_issues", issues).Msg("ide_automation: candidate integrity checks failed")
		data["integrity_issues"] = issues
		data["discovery_identity"] = candidate.Metadata().Evidence()
		data["opened_identity"] = ideIdentityMap(beforeIdentity)
		if !afterIdentity.IsZero() {
			data["post_read_identity"] = ideIdentityMap(afterIdentity)
		}
	}
	if readErr != nil || closeErr != nil || readResult.truncated || len(issues) > 0 {
		data["evidence_partial"] = true
	}

	if readErr == nil {
		data["sha1"] = readResult.sha1
		if readResult.truncated {
			data["content_original_length"] = readResult.bytesRead
			data["content_parse_skipped"] = fmt.Sprintf("content exceeds retained prefix limit of %d bytes", ideArtifactRetainedBytes)
		} else {
			outcome.parseError = addIDEParsedContent(path, data, readResult.retained)
		}
	}

	outcome.record = ideCandidateRecord(candidate, hostname, owner.OwnerUser, beforeIdentity, data)
	return outcome, nil
}

type ideArtifactReadResult struct {
	retained  []byte
	bytesRead int64
	sha1      string
	truncated bool
}

func readIDEArtifact(ctx context.Context, f *os.File) (ideArtifactReadResult, error) {
	result := ideArtifactReadResult{retained: make([]byte, 0, ideArtifactReadBufferBytes)}
	hasher := sha1.New() // #nosec G401,G505 -- SHA-1 is the required forensic correlation digest.
	buffer := make([]byte, ideArtifactReadBufferBytes)
	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		count, readErr := f.Read(buffer)
		if count > 0 {
			chunk := buffer[:count]
			_, _ = hasher.Write(chunk)
			result.bytesRead += int64(count)
			remaining := ideArtifactRetainedBytes - len(result.retained)
			if remaining > 0 {
				if count < remaining {
					remaining = count
				}
				result.retained = append(result.retained, chunk[:remaining]...)
			}
			if result.bytesRead > int64(ideArtifactRetainedBytes) {
				result.truncated = true
			}
		}
		if readErr == nil {
			continue
		}
		if errors.Is(readErr, io.EOF) {
			result.sha1 = hex.EncodeToString(hasher.Sum(nil))
			return result, nil
		}
		return result, readErr
	}
}

func idePlaceholderOutcome(candidate collection.FilesystemCandidate, hostname, field, message string) ideCandidateOutcome {
	identity := candidate.Identity()
	data, owner := ideDiscoveryCandidateMetadata(candidate)
	data[field] = message
	data["evidence_partial"] = true
	if observationError := candidate.ObservationError(); observationError != "" {
		data["observation_error"] = observationError
	}

	outcome := ideCandidateOutcome{
		observationError: field == "observation_error" || candidate.ObservationError() != "",
		readError:        field != "observation_error",
	}
	outcome.record = ideCandidateRecord(candidate, hostname, owner.OwnerUser, identity, data)
	return outcome
}

func ideSymlinkOutcome(candidate collection.FilesystemCandidate, hostname string) ideCandidateOutcome {
	identity := candidate.Identity()
	data, owner := ideDiscoveryCandidateMetadata(candidate)
	data["symlink"] = true
	data["symlink_target"] = candidate.SymlinkTarget()
	data["symlink_not_followed"] = true
	data["target_followed"] = false
	data["evidence_partial"] = true
	if candidate.ObservationError() != "" {
		data["observation_error"] = candidate.ObservationError()
	}
	return ideCandidateOutcome{
		record:           ideCandidateRecord(candidate, hostname, owner.OwnerUser, identity, data),
		observationError: candidate.ObservationError() != "",
		symlink:          true,
	}
}

func ideNonRegularOutcome(candidate collection.FilesystemCandidate, hostname, reason string) ideCandidateOutcome {
	identity := candidate.Identity()
	data, owner := ideDiscoveryCandidateMetadata(candidate)
	data["non_regular"] = true
	data["non_regular_reason"] = reason
	data["evidence_partial"] = true
	if observationError := candidate.ObservationError(); observationError != "" {
		data["observation_error"] = observationError
	}
	return ideCandidateOutcome{
		record:           ideCandidateRecord(candidate, hostname, owner.OwnerUser, identity, data),
		observationError: candidate.ObservationError() != "",
		nonRegular:       true,
	}
}

// ideCanReadPartialObservation reports whether discovery supplied the stable
// object identity needed to compare the candidate with the opened descriptor.
// The descriptor confirms that the object is a regular file. Other available
// stat-compatible fields add comparisons but are not read prerequisites.
func ideCanReadPartialObservation(candidate collection.FilesystemCandidate) bool {
	return candidate.Type().IsRegular() && candidate.Metadata().Has(idePartialObservationRequiredMetadata)
}

func ideMissingIdentityError(metadata collection.FilesystemMetadata) string {
	missing := make([]string, 0, 2)
	if !metadata.Has(collection.FilesystemMetadataDevice) {
		missing = append(missing, collection.FilesystemMetadataDevice.String())
	}
	if !metadata.Has(collection.FilesystemMetadataInode) {
		missing = append(missing, collection.FilesystemMetadataInode.String())
	}
	return "filesystem observation is missing required identity metadata: " + strings.Join(missing, ", ")
}

func ideRegularFileData(candidate collection.FilesystemCandidate, identity collection.FileIdentity, readResult ideArtifactReadResult) (map[string]any, FileOwnership) {
	data, owner := ideOpenedCandidateMetadata(candidate, identity)
	data["content_raw"] = string(readResult.retained)
	data["bytes_read"] = readResult.bytesRead
	if readResult.truncated {
		data["content_truncated"] = true
		data["content_retained_length"] = len(readResult.retained)
	}
	return data, owner
}

func ideDiscoveryCandidateMetadata(candidate collection.FilesystemCandidate) (map[string]any, FileOwnership) {
	metadata := candidate.Metadata()
	return ideCandidateMetadata(candidate, metadata.Identity(), &metadata)
}

func ideOpenedCandidateMetadata(candidate collection.FilesystemCandidate, identity collection.FileIdentity) (map[string]any, FileOwnership) {
	return ideCandidateMetadata(candidate, identity, nil)
}

func ideCandidateMetadata(
	candidate collection.FilesystemCandidate,
	identity collection.FileIdentity,
	discoveryMetadata *collection.FilesystemMetadata,
) (map[string]any, FileOwnership) {
	data := make(map[string]any, 20)
	data["file_type"] = candidate.Name()
	data["file_path"] = candidate.Path()
	data["filesystem_observation"] = candidate.ObservationData()

	fieldAvailable := func(field collection.FilesystemMetadataField) bool {
		if discoveryMetadata != nil {
			return discoveryMetadata.Has(field)
		}
		return !identity.IsZero()
	}
	if (discoveryMetadata != nil && !discoveryMetadata.HasFields()) ||
		(discoveryMetadata == nil && identity.IsZero()) {
		data["identity_unavailable"] = true
		return data, FileOwnership{}
	}

	owner := FileOwnership{}
	if fieldAvailable(collection.FilesystemMetadataLogicalSize) {
		data["file_size"] = identity.Size
	}
	if fieldAvailable(collection.FilesystemMetadataMode) {
		data["file_mode"] = ideFileMode(identity.Mode).String()
	}
	if fieldAvailable(collection.FilesystemMetadataUID) {
		owner.UID = uint64(identity.UID)
		data["uid"] = owner.UID
		if userEntry, err := user.LookupId(strconv.FormatUint(owner.UID, 10)); err == nil {
			owner.OwnerUser = userEntry.Username
			data["owner_user"] = owner.OwnerUser
		}
	}
	if fieldAvailable(collection.FilesystemMetadataGID) {
		owner.GID = uint64(identity.GID)
		data["gid"] = owner.GID
		if groupEntry, err := user.LookupGroupId(strconv.FormatUint(owner.GID, 10)); err == nil {
			owner.OwnerGroup = groupEntry.Name
			data["owner_group"] = owner.OwnerGroup
		}
	}
	if fieldAvailable(collection.FilesystemMetadataBirthTime) {
		data["created"] = ideTime(identity.BTimeSec, identity.BTimeNsec).UTC().Format(time.RFC3339Nano)
	}
	if fieldAvailable(collection.FilesystemMetadataModificationTime) {
		data["modified"] = ideTime(identity.MTimeSec, identity.MTimeNsec).UTC().Format(time.RFC3339Nano)
	}
	return data, owner
}

func ideCandidateRecord(candidate collection.FilesystemCandidate, hostname, username string, identity collection.FileIdentity, data map[string]any) types.Record {
	collected := time.Now().UTC()
	eventTime := collected
	eventDesc := "collection time (file modification time unavailable)"
	if _, ok := data["modified"]; ok {
		eventTime = ideTime(identity.MTimeSec, identity.MTimeNsec)
		eventDesc = "file modification time"
	}
	return types.Record{
		Module:        ideAutomationModuleName,
		Category:      ideAutomationCategory,
		Hostname:      hostname,
		Username:      username,
		Collected:     collected,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    candidate.Path(),
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// addIDEParsedContent preserves the original JSON/JSONC behavior. It returns
// true only when neither parser can decode the complete retained content.
func addIDEParsedContent(path string, data map[string]any, content []byte) bool {
	var parsed any
	jsonErr := json.Unmarshal(content, &parsed)
	if jsonErr == nil {
		log.Debug().Str("path", path).Msg("ide_automation: parsed valid JSON")
		data["content"] = parsed
		return false
	}
	if stripped := stripJSONCComments(content); json.Unmarshal(stripped, &parsed) == nil {
		log.Debug().Str("path", path).Msg("ide_automation: parsed JSONC content (comments stripped)")
		data["content"] = parsed
		data["content_format"] = "jsonc"
		return false
	}
	log.Debug().Err(jsonErr).Str("path", path).Msg("ide_automation: invalid JSON")
	data["content_error"] = jsonErr.Error()
	return true
}

func ideTime(sec, nsec int64) time.Time {
	return time.Unix(sec, nsec).UTC()
}

func ideFileMode(mode uint32) os.FileMode {
	result := os.FileMode(mode & 0o777)
	switch mode & uint32(unix.S_IFMT) {
	case uint32(unix.S_IFDIR):
		result |= os.ModeDir
	case uint32(unix.S_IFLNK):
		result |= os.ModeSymlink
	case uint32(unix.S_IFIFO):
		result |= os.ModeNamedPipe
	case uint32(unix.S_IFSOCK):
		result |= os.ModeSocket
	case uint32(unix.S_IFBLK):
		result |= os.ModeDevice
	case uint32(unix.S_IFCHR):
		result |= os.ModeDevice | os.ModeCharDevice
	}
	if mode&uint32(unix.S_ISUID) != 0 {
		result |= os.ModeSetuid
	}
	if mode&uint32(unix.S_ISGID) != 0 {
		result |= os.ModeSetgid
	}
	if mode&uint32(unix.S_ISVTX) != 0 {
		result |= os.ModeSticky
	}
	return result
}

func ideFileIdentityFromStat(stat unix.Stat_t) collection.FileIdentity {
	return collection.FileIdentity{
		Device:     uint64(stat.Dev),
		Inode:      stat.Ino,
		Generation: stat.Gen,
		Mode:       uint32(stat.Mode),
		LinkCount:  uint64(stat.Nlink),
		UID:        stat.Uid,
		GID:        stat.Gid,
		Size:       stat.Size,
		Flags:      stat.Flags,
		ATimeSec:   stat.Atim.Sec,
		ATimeNsec:  stat.Atim.Nsec,
		MTimeSec:   stat.Mtim.Sec,
		MTimeNsec:  stat.Mtim.Nsec,
		CTimeSec:   stat.Ctim.Sec,
		CTimeNsec:  stat.Ctim.Nsec,
		BTimeSec:   stat.Btim.Sec,
		BTimeNsec:  stat.Btim.Nsec,
	}
}

func ideFileIdentityIssues(expected, observed collection.FileIdentity) []string {
	checks := []struct {
		changed bool
		issue   string
	}{
		{expected.Device != observed.Device, "device_changed"},
		{expected.Inode != observed.Inode, "inode_changed"},
		{expected.Generation != observed.Generation, "generation_changed"},
		{expected.Mode != observed.Mode, "mode_changed"},
		{expected.LinkCount != observed.LinkCount, "link_count_changed"},
		{expected.UID != observed.UID, "uid_changed"},
		{expected.GID != observed.GID, "gid_changed"},
		{expected.Size != observed.Size, "size_changed"},
		{expected.Flags != observed.Flags, "flags_changed"},
		{expected.MTimeSec != observed.MTimeSec || expected.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{expected.CTimeSec != observed.CTimeSec || expected.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{expected.BTimeSec != observed.BTimeSec || expected.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	issues := make([]string, 0, len(checks))
	for _, check := range checks {
		if check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func ideFilesystemMetadataIssues(expected collection.FilesystemMetadata, observed collection.FileIdentity) []string {
	identity := expected.Identity()
	accessMask, _ := expected.AccessMask()
	checks := []struct {
		field   collection.FilesystemMetadataField
		changed bool
		issue   string
	}{
		{collection.FilesystemMetadataDevice, identity.Device != observed.Device, "device_changed"},
		{collection.FilesystemMetadataInode, identity.Inode != observed.Inode, "inode_changed"},
		{collection.FilesystemMetadataStatGeneration, identity.Generation != observed.Generation, "generation_changed"},
		{collection.FilesystemMetadataAccessMask, accessMask != observed.Mode&^uint32(unix.S_IFMT), "access_mask_changed"},
		{collection.FilesystemMetadataMode, identity.Mode != observed.Mode, "mode_changed"},
		{collection.FilesystemMetadataLinkCount, identity.LinkCount != observed.LinkCount, "link_count_changed"},
		{collection.FilesystemMetadataUID, identity.UID != observed.UID, "uid_changed"},
		{collection.FilesystemMetadataGID, identity.GID != observed.GID, "gid_changed"},
		{collection.FilesystemMetadataLogicalSize, identity.Size != observed.Size, "size_changed"},
		{collection.FilesystemMetadataFlags, identity.Flags != observed.Flags, "flags_changed"},
		{collection.FilesystemMetadataModificationTime, identity.MTimeSec != observed.MTimeSec || identity.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{collection.FilesystemMetadataChangeTime, identity.CTimeSec != observed.CTimeSec || identity.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{collection.FilesystemMetadataBirthTime, identity.BTimeSec != observed.BTimeSec || identity.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	issues := make([]string, 0, len(checks))
	for _, check := range checks {
		if expected.Has(check.field) && check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func ideIdentityMap(identity collection.FileIdentity) map[string]any {
	return map[string]any{
		"device": identity.Device, "inode": identity.Inode, "generation": identity.Generation,
		"mode": identity.Mode, "link_count": identity.LinkCount, "uid": identity.UID, "gid": identity.GID,
		"size": identity.Size, "flags": identity.Flags,
		"atime_sec": identity.ATimeSec, "atime_nsec": identity.ATimeNsec,
		"mtime_sec": identity.MTimeSec, "mtime_nsec": identity.MTimeNsec,
		"ctime_sec": identity.CTimeSec, "ctime_nsec": identity.CTimeNsec,
		"btime_sec": identity.BTimeSec, "btime_nsec": identity.BTimeNsec,
	}
}

func filesystemSummaryHasSourceFailure(summary collection.FilesystemSummary) bool {
	return summary.PrepareError != "" || summary.WalkError != ""
}

func filesystemSummaryIsPartial(summary collection.FilesystemSummary) bool {
	if filesystemSummaryHasSourceFailure(summary) || summary.IssueCount > summary.SymlinksNotFollowed {
		return true
	}
	for _, issue := range summary.Issues {
		if issue.Kind != collection.FilesystemIssueSymlinkNotFollowed {
			return true
		}
	}
	return false
}

func emitIDEAutomationStatus(fn func(types.Record) error, hostname string, summary collection.FilesystemSummary, stats *ideAutomationStats, acquisitionError string) error {
	now := time.Now().UTC()
	issues := make([]map[string]any, 0, len(summary.Issues))
	for _, issue := range summary.Issues {
		issues = append(issues, map[string]any{
			"kind":  issue.Kind,
			"path":  issue.Path,
			"error": issue.Error,
		})
	}
	data := map[string]any{
		"record_kind":              ideAutomationStatusSourceType,
		"source_type":              ideAutomationStatusSourceType,
		"source_roots":             summary.Roots,
		"source_entries":           summary.SourceEntries,
		"source_directories":       summary.SourceDirectories,
		"routed_candidates":        summary.RoutedCandidates,
		"pruned_directories":       summary.PrunedDirectories,
		"symlinks_not_followed":    summary.SymlinksNotFollowed,
		"source_issue_count":       summary.IssueCount,
		"source_issues":            issues,
		"source_issues_truncated":  summary.IssuesTruncated,
		"queue_capacity":           summary.QueueCapacity,
		"backpressure_events":      summary.BackpressureEvents,
		"backpressure_duration_ms": summary.BackpressureDuration.Milliseconds(),
		"prepare_error":            summary.PrepareError,
		"walk_error":               summary.WalkError,
		"acquisition_error":        acquisitionError,
		"candidates_processed":     stats.candidates,
		"evidence_records":         stats.evidenceRecords,
		"observation_errors":       stats.observationErrors,
		"symlink_records":          stats.symlinks,
		"non_regular_records":      stats.nonRegular,
		"read_errors":              stats.readErrors,
		"parse_errors":             stats.parseErrors,
		"truncated_files":          stats.truncatedFiles,
		"integrity_issue_count":    stats.integrityIssueCount,
		"partial": acquisitionError != "" || summary.PrepareError != "" || summary.WalkError != "" ||
			filesystemSummaryIsPartial(summary) || stats.observationErrors > 0 || stats.nonRegular > 0 || stats.readErrors > 0 ||
			stats.parseErrors > 0 || stats.truncatedFiles > 0 || stats.integrityIssueCount > 0,
	}
	return fn(types.Record{
		Module:        ideAutomationModuleName,
		Category:      ideAutomationCategory,
		Hostname:      hostname,
		Collected:     now,
		EventTime:     now,
		EventTimeDesc: "collection time (status record)",
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	})
}

// stripJSONCComments returns a copy of b with JavaScript-style comments
// removed. It handles // line comments (to end of line) and /* */ block
// comments while correctly ignoring comment-like sequences inside string
// literals, including escaped quotes. The output is valid JSON if the only
// reason the input failed to parse was comment syntax.
//
// JSONC (JSON with Comments) is the format used by VS Code, Cursor, and
// Windsurf for user-facing config files such as tasks.json and hooks.json.
// It is not a formally standardised format, but its comment rules are
// consistent across all editors that support it.
func stripJSONCComments(b []byte) []byte {
	// Pass 1: strip // line comments and /* */ block comments.
	out := make([]byte, 0, len(b))
	inString := false
	i := 0
	for i < len(b) {
		c := b[i]
		if inString {
			out = append(out, c)
			if c == '\\' && i+1 < len(b) {
				// Escaped character — include next byte verbatim to avoid
				// misinterpreting \" as the end of the string.
				i++
				out = append(out, b[i])
			} else if c == '"' {
				inString = false
			}
			i++
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			i++
			continue
		}
		if c == '/' && i+1 < len(b) {
			switch b[i+1] {
			case '/':
				// Line comment: discard everything up to (but not including) the newline.
				i += 2
				for i < len(b) && b[i] != '\n' {
					i++
				}
				continue
			case '*':
				// Block comment: discard everything up to and including the closing */.
				i += 2
				for i+1 < len(b) {
					if b[i] == '*' && b[i+1] == '/' {
						i += 2
						break
					}
					i++
				}
				continue
			}
		}
		out = append(out, c)
		i++
	}

	// Pass 2: strip trailing commas before } or ].
	b2 := out
	out = make([]byte, 0, len(b2))
	inString = false
	i = 0
	for i < len(b2) {
		c := b2[i]
		if inString {
			out = append(out, c)
			if c == '\\' && i+1 < len(b2) {
				i++
				out = append(out, b2[i])
			} else if c == '"' {
				inString = false
			}
			i++
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			i++
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(b2) && (b2[j] == ' ' || b2[j] == '\t' || b2[j] == '\n' || b2[j] == '\r') {
				j++
			}
			if j < len(b2) && (b2[j] == '}' || b2[j] == ']') {
				i++
				continue
			}
		}
		out = append(out, c)
		i++
	}
	return out
}
