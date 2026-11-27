// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/DataDog/kangal/internal/collection"
)

// signedInfo and notarizationInfo keep the existing module output contract
// separate from the shared collection service types.
type signedInfo struct {
	Signed      bool
	Authorities []string
	Identifier  string
	TeamID      string
	Source      string
	Error       string
}

func signedInfoFromResult(result collection.CodeSignResult, err error) signedInfo {
	info := signedInfo{
		Signed:      result.Signed,
		Authorities: append([]string(nil), result.Authorities...),
		Identifier:  result.Identifier,
		TeamID:      result.TeamID,
		Source:      result.Source,
		Error:       result.Error,
	}
	if err != nil && info.Error == "" {
		info.Error = err.Error()
	}
	return info
}

func (s signedInfo) toMap() map[string]any {
	out := map[string]any{"signed": s.Signed}
	if len(s.Authorities) > 0 {
		out["authorities"] = append([]string(nil), s.Authorities...)
	}
	if s.Identifier != "" {
		out["identifier"] = s.Identifier
	}
	if s.TeamID != "" {
		out["team_id"] = s.TeamID
	}
	if s.Source != "" {
		out["source"] = s.Source
	}
	if s.Error != "" {
		out["error"] = s.Error
	}
	return out
}

type notarizationInfo struct {
	Notarized        bool
	AssessmentStatus string
	AssessmentTarget string
	Source           string
	Error            string
	// Output is the raw spctl output. Only a kext assessment keeps it.
	Output string
}

func notarizationInfoFromResult(result collection.NotarizationResult, err error) notarizationInfo {
	info := notarizationInfo{
		Notarized:        result.Notarized,
		AssessmentStatus: result.AssessmentStatus,
		AssessmentTarget: result.AssessmentTarget,
		Source:           result.Source,
		Error:            result.Error,
		Output:           result.Output,
	}
	if err != nil && info.Error == "" {
		info.Error = err.Error()
	}
	if err != nil && info.AssessmentStatus == "" {
		if info.Notarized {
			info.AssessmentStatus = "notarized"
		} else {
			info.AssessmentStatus = "assessment_error"
		}
	}
	return info
}

func (n notarizationInfo) toMap() map[string]any {
	out := make(map[string]any)
	if n.AssessmentStatus == "" || n.AssessmentStatus == "notarized" || n.AssessmentStatus == "not_notarized" {
		out["notarized"] = n.Notarized
	}
	if n.AssessmentStatus != "" {
		out["assessment_status"] = n.AssessmentStatus
	}
	if n.AssessmentTarget != "" {
		out["assessment_target"] = n.AssessmentTarget
	}
	if n.Source != "" {
		out["source"] = n.Source
	}
	if n.Error != "" {
		out["error"] = n.Error
	}
	if n.Output != "" {
		out["output"] = n.Output
	}
	return out
}

// toLegacyMap is the kext form: notarized is always present, and the
// assessment target is the record path.
func (n notarizationInfo) toLegacyMap() map[string]any {
	out := n.toMap()
	out["notarized"] = n.Notarized
	delete(out, "assessment_target")
	return out
}

func (n notarizationInfo) confirmedNotNotarized() bool {
	return n.AssessmentStatus == "not_notarized" || (n.AssessmentStatus == "" && !n.Notarized)
}

type binaryInfo struct {
	Path string
	// Identity is the fstat of the descriptor that the shared SHA-1 service
	// opened. Observed is false when the observation failed.
	Identity      collection.FileIdentity
	Observed      bool
	SHA1          string
	Notarization  notarizationInfo
	Signing       signedInfo
	StatError     string
	ChecksumError string
}

// toMap returns the binary fields that are not file metadata: path,
// signing, notarization and errors. fileObject returns the file metadata.
func (b binaryInfo) toMap() map[string]any {
	out := map[string]any{
		"path":         b.Path,
		"notarization": b.Notarization.toMap(),
		"signing":      b.Signing.toMap(),
	}
	if b.StatError != "" {
		out["stat_error"] = b.StatError
	}
	if b.ChecksumError != "" {
		out["checksum_error"] = b.ChecksumError
	}
	return out
}

// fileObject returns the file metadata object of the binary (the
// binary_file role): the fstat of the SHA-1 service descriptor and the
// SHA-1. A binary that the service could not observe gives a not_observed
// object.
func (b binaryInfo) fileObject() map[string]any {
	if !b.Observed {
		return collection.FileObjectNotObserved(b.Path)
	}
	return fileObjectFromIdentity(b.Path, collection.FileSourceFstat, b.Identity, b.SHA1)
}

// fileIdentityStatFields are the metadata fields that a stat gives. A stat
// gives no Darwin write generation and no vnode type.
const fileIdentityStatFields = collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode |
	collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask |
	collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount |
	collection.FilesystemMetadataUID | collection.FilesystemMetadataGID |
	collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags |
	collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime |
	collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime

// fileObjectFromIdentity returns the file metadata object of a stat that
// the shared SHA-1 service recorded as a collection.FileIdentity.
func fileObjectFromIdentity(path, source string, identity collection.FileIdentity, sha1 string) map[string]any {
	metadata, err := collection.NewFilesystemMetadata(source, identity, 0, 0, fileIdentityStatFields)
	if err != nil {
		return collection.FileObjectNotObserved(path)
	}
	return collection.FileObject(path, source, metadata, collection.FileObjectOptions{SHA1: sha1})
}

func buildBinaryInfo(
	ctx context.Context,
	path string,
	sha1Handle collection.SHA1Handle,
	codeSignHandle collection.CodeSignHandle,
	notarizationHandle collection.NotarizationHandle,
	notarize bool,
) (binaryInfo, error) {
	if path == "" {
		return binaryInfo{}, nil
	}

	path = canonicalPath(path)
	info := binaryInfo{Path: path}
	reference, err := sha1Handle.Observe(ctx, path)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return info, ctxErr
		}
		info.StatError = err.Error()
		if notarize {
			info.Notarization = notarizationInfo{
				AssessmentStatus: "assessment_error",
				AssessmentTarget: path,
				Error:            "file observation failed; notarization assessment skipped: " + err.Error(),
			}
		}
		return info, nil
	}
	return buildBinaryInfoFromReference(ctx, reference, sha1Handle, codeSignHandle, notarizationHandle, notarize)
}

func buildBinaryInfoFromReference(
	ctx context.Context,
	reference collection.FileReference,
	sha1Handle collection.SHA1Handle,
	codeSignHandle collection.CodeSignHandle,
	notarizationHandle collection.NotarizationHandle,
	notarize bool,
) (binaryInfo, error) {
	info := binaryInfo{
		Path:     reference.Path,
		Identity: reference.Identity,
		Observed: true,
	}

	digest, digestErr := sha1Handle.Digest(ctx, reference)
	if digestErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return info, ctxErr
		}
		info.ChecksumError = digestErr.Error()
	} else {
		info.SHA1 = digest.Digest
	}

	signing, signingErr := codeSignHandle.Inspect(ctx, reference)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return info, ctxErr
	}
	info.Signing = signedInfoFromResult(signing, signingErr)

	if notarize {
		assessmentTarget, isBundle := notarizationAssessmentTarget(reference.Path)
		var notarization collection.NotarizationResult
		var notarizationErr error
		if isBundle {
			notarization, notarizationErr = notarizationHandle.AssessBundle(
				ctx,
				assessmentTarget,
				collection.NotarizationAssessmentExecute,
			)
		} else {
			notarization, notarizationErr = notarizationHandle.Assess(
				ctx,
				reference,
				collection.NotarizationAssessmentExecute,
			)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return info, ctxErr
		}
		if notarization.AssessmentTarget == "" {
			notarization.AssessmentTarget = assessmentTarget
		}
		info.Notarization = notarizationInfoFromResult(notarization, notarizationErr)
	}

	return info, nil
}

func notarizationAssessmentTarget(path string) (string, bool) {
	path = filepath.Clean(path)
	for current := filepath.Dir(path); ; current = filepath.Dir(current) {
		if isAssessableBundle(current) {
			return current, true
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	return path, false
}

func isAssessableBundle(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".app", ".appex", ".bundle", ".framework", ".mdimporter", ".plugin", ".prefpane", ".qlgenerator", ".saver", ".systemextension", ".xpc":
		return true
	default:
		return false
	}
}

func acquireSHA1CodeSignNotarization(
	run *collection.Run,
	moduleName string,
) (collection.SHA1Handle, collection.CodeSignHandle, collection.NotarizationHandle, error) {
	sha1Handle, err := run.SHA1(moduleName)
	if err != nil {
		return nil, nil, nil, err
	}
	codeSignHandle, err := run.CodeSign(moduleName)
	if err != nil {
		return nil, nil, nil, err
	}
	notarizationHandle, err := run.Notarization(moduleName)
	if err != nil {
		return nil, nil, nil, err
	}
	return sha1Handle, codeSignHandle, notarizationHandle, nil
}

func serviceResultError(err error, resultError string) error {
	if err != nil {
		return err
	}
	if resultError != "" {
		return errors.New(resultError)
	}
	return nil
}
