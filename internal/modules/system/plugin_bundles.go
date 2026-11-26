// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
	"howett.net/plist"
)

const pluginPlistLimit = 8 << 20

// openPluginPath rejects symlinks in every component and pins the final object.
// It performs narrow source acquisition, not recursive filesystem discovery.
func openPluginPath(ctx context.Context, path string, directory bool) (*os.File, error) {
	return openPathUsing(ctx, path, directory, pluginReadlinkAt)
}

// The private reader seam lets tests reproduce a link disappearing after stat.
func openPathUsing(ctx context.Context, path string, directory bool, readlink func(int, string) (string, error)) (*os.File, error) {
	return openPathWalk(ctx, path, directory, false, readlink)
}

// openPathWalk opens "/" and every intermediate folder search-only
// (unix.O_SEARCH = O_EXEC|O_DIRECTORY, sys/fcntl.h): some protected service
// homes, for example /var/db/lockdown, refuse a read-open with EPERM even for
// root while a search-open succeeds, and the walk only needs to look names up.
// The final component is read-opened so callers can list a final folder;
// searchOnlyFinal (directories only) opens it search-only too, for callers
// that only use *at calls beneath it.
func openPathWalk(ctx context.Context, path string, directory, searchOnlyFinal bool, readlink func(int, string) (string, error)) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("plugin path must be absolute and clean: %q", path)
	}
	fd, err := sysretry.Open(ctx, "/", unix.O_SEARCH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	components := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, component := range components {
		if err := ctx.Err(); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		if component == "" {
			continue
		}
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		switch {
		case index < len(components)-1 || (directory && searchOnlyFinal):
			flags = unix.O_SEARCH | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		case directory:
			flags |= unix.O_DIRECTORY
		}
		next, openErr := sysretry.Openat(ctx, fd, component, flags, 0)
		if openErr != nil {
			var stat unix.Stat_t
			if sysretry.Fstatat(ctx, fd, component, &stat, unix.AT_SYMLINK_NOFOLLOW) == nil && uint32(stat.Mode)&unix.S_IFMT == unix.S_IFLNK {
				target, linkErr := readlink(fd, component)
				_ = unix.Close(fd)
				observedLink := &collection.FileSymlinkError{Path: path, Component: filepath.Join("/", filepath.Join(components[:index+1]...)), Target: target, Identity: pluginIdentity(stat), ReadlinkError: linkErr}
				if linkErr != nil {
					return nil, errors.Join(observedLink, openErr, linkErr)
				}
				return nil, observedLink
			}
			_ = unix.Close(fd)
			return nil, fmt.Errorf("open plugin path component %q: %w", component, openErr)
		}
		_ = unix.Close(fd)
		fd = next
	}
	file := os.NewFile(uintptr(fd), path)
	identity, err := pluginDescriptorIdentity(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	expected := uint32(unix.S_IFREG)
	if directory {
		expected = unix.S_IFDIR
	}
	if identity.Mode&unix.S_IFMT != expected {
		_ = file.Close()
		return nil, fmt.Errorf("unexpected plugin source type at %q", path)
	}
	return file, nil
}
func pluginDescriptorIdentity(file *os.File) (collection.FileIdentity, error) {
	var s unix.Stat_t
	if err := sysretry.Fstat(context.Background(), int(file.Fd()), &s); err != nil {
		return collection.FileIdentity{}, err
	}
	return pluginIdentity(s), nil
}
func pluginIdentity(s unix.Stat_t) collection.FileIdentity {
	return collection.FileIdentity{Device: uint64(s.Dev), Inode: s.Ino, Generation: s.Gen, Mode: uint32(s.Mode), LinkCount: uint64(s.Nlink), UID: s.Uid, GID: s.Gid, Size: s.Size, Flags: s.Flags, ATimeSec: s.Atim.Sec, ATimeNsec: s.Atim.Nsec, MTimeSec: s.Mtim.Sec, MTimeNsec: s.Mtim.Nsec, CTimeSec: s.Ctim.Sec, CTimeNsec: s.Ctim.Nsec, BTimeSec: s.Btim.Sec, BTimeNsec: s.Btim.Nsec}
}
func samePluginIdentity(a, b collection.FileIdentity) bool {
	a.ATimeSec = 0
	a.ATimeNsec = 0
	b.ATimeSec = 0
	b.ATimeNsec = 0
	return a == b
}
func verifyPluginPath(ctx context.Context, path string, expected collection.FileIdentity, directory bool) error {
	file, err := openPluginPath(ctx, path, directory)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	actual, err := pluginDescriptorIdentity(file)
	if err != nil {
		return err
	}
	if !samePluginIdentity(expected, actual) {
		return fmt.Errorf("plugin source integrity mismatch: %q", path)
	}
	return nil
}

// pluginStatFields are the fields that a plugin stat (FileIdentity) gives.
// A Darwin stat has no write generation.
const pluginStatFields = collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode | collection.FilesystemMetadataStatGeneration | collection.FilesystemMetadataAccessMask | collection.FilesystemMetadataMode | collection.FilesystemMetadataLinkCount | collection.FilesystemMetadataUID | collection.FilesystemMetadataGID | collection.FilesystemMetadataLogicalSize | collection.FilesystemMetadataFlags | collection.FilesystemMetadataAccessTime | collection.FilesystemMetadataModificationTime | collection.FilesystemMetadataChangeTime | collection.FilesystemMetadataBirthTime

// pluginFileObject returns the shared file object of one plugin stat. source
// is the stat that gave identity (collection.FileSource*). target and
// targetErr are the readlink result of a symlink; the object keeps them only
// when identity is a symlink. A symlink with no link text and no readlink
// error gets "not read": no readlink was tried, such as a final link that
// the open refused with ELOOP.
func pluginFileObject(path, source string, identity collection.FileIdentity, target string, targetErr error) map[string]any {
	metadata, _ := collection.NewFilesystemMetadata(source, identity, 0, 0, pluginStatFields)
	options := collection.FileObjectOptions{SymlinkTarget: target}
	if targetErr != nil {
		options.SymlinkTargetError = targetErr.Error()
	} else if target == "" {
		options.SymlinkTargetError = collection.SymlinkTargetNotRead
	}
	return collection.FileObject(path, source, metadata, options)
}

// pluginRefusedFile returns the file object of a refused symlink: the
// fstatat of the link itself, with its link text or its readlink error.
func pluginRefusedFile(link *collection.FileSymlinkError) map[string]any {
	return pluginFileObject(link.Component, collection.FileSourceFstatat, link.Identity, link.Target, link.ReadlinkError)
}

// pluginRefusedObservation records a requested path that Kangal did not open
// because of a refused symlink in it.
func pluginRefusedObservation(path string, link *collection.FileSymlinkError) map[string]any {
	return map[string]any{"path": path, "refused_component_file": pluginRefusedFile(link)}
}
func pluginEntryType(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFREG:
		return "regular"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFSOCK:
		return "socket"
	default:
		return "other"
	}
}
func pluginReadlinkAt(fd int, name string) (string, error) {
	for size := 256; size <= 1<<20; size *= 2 {
		buffer := make([]byte, size)
		n, err := sysretry.Readlinkat(context.Background(), fd, name, buffer)
		if err != nil {
			return "", err
		}
		if n < len(buffer) {
			return string(buffer[:n]), nil
		}
	}
	return "", errors.New("symlink text exceeds 1 MiB")
}

// errPluginEvidenceLogged is the constant error logged for partial plugin
// evidence; the real error text is kept in the record.
var errPluginEvidenceLogged = errors.New("plugin evidence is incomplete: the record errors list holds the details")

func pluginEvidenceError(module string, data map[string]any, err error) {
	if err == nil {
		return
	}
	data["evidence_partial"] = true
	addPluginError(data, err.Error())
	// The error text can quote plist or tool output (ACQ-9): it stays in the
	// record's errors list, and the log gets a constant error.
	log.Debug().Err(errPluginEvidenceLogged).Str("source_path", fmt.Sprint(data["bundle_path"])).Msg(module + ": plugin evidence is partial")
}

// pluginComponentMissing reports whether err says that a bundle component
// (Contents, Info.plist, MacOS or the executable) does not exist on disk. A
// symlink refusal, or a file that existed at the pre-open stat and then
// disappeared, is not a missing component.
func pluginComponentMissing(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	var link *collection.FileSymlinkError
	if errors.As(err, &link) {
		return false
	}
	var integrity *collection.FileIntegrityError
	return !errors.As(err, &integrity) || integrity.Stage != "open"
}

// pluginComponentError records an error on a bundle component. A missing
// component is an observed fact, not lost evidence: the record keeps the
// error text and bundle_incomplete, without evidence_partial. Any other error
// sets evidence_partial.
func pluginComponentError(module string, data map[string]any, err error) {
	if !pluginComponentMissing(err) {
		pluginEvidenceError(module, data, err)
		return
	}
	data["bundle_incomplete"] = true
	addPluginError(data, err.Error())
	log.Debug().Str("source_path", fmt.Sprint(data["bundle_path"])).Msg(module + ": plugin bundle component does not exist")
}

// pluginEnrichmentError keeps the text of a failed enrichment step (code
// signing, Apple signature verification, notarization) in the record errors
// list. Enrichment only adds context to a bundle that Kangal collected, so
// it does not set evidence_partial (R20). Each error of a joined error is
// one entry. It reports whether err is not nil.
func pluginEnrichmentError(module string, data map[string]any, err error) bool {
	if err == nil {
		return false
	}
	errs := []error{err}
	// errors.As also finds a joined error that another error wraps.
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		errs = joined.Unwrap()
	}
	for _, e := range errs {
		if e != nil {
			addPluginError(data, e.Error())
		}
	}
	log.Debug().Err(errPluginEnrichmentLogged).Str("source_path", fmt.Sprint(data["bundle_path"])).Msg(module + ": plugin enrichment failed")
	return true
}

// addPluginError adds text to the record errors list once. An assess
// callback gets the same map, so the list can have another type: the old
// value is then kept as the first entry, and the module does not panic.
func addPluginError(data map[string]any, text string) {
	var list []string
	switch v := data["errors"].(type) {
	case []string:
		list = v
	case nil:
	default:
		list = []string{fmt.Sprint(v)}
	}
	if !slices.Contains(list, text) {
		list = append(list, text)
	}
	data["errors"] = list
}

// errPluginEnrichmentLogged is the constant error logged for a failed
// enrichment step; the real error text is kept in the record.
var errPluginEnrichmentLogged = errors.New("plugin enrichment failed: the record errors list holds the details")

// verifyPluginSources re-checks the bundle directory and every already-observed
// plist and executable source after external work. It reports each check
// separately so callers can stop at a failing checkpoint or combine the
// results into enrichment_integrity_valid.
func verifyPluginSources(ctx context.Context, path string, identity collection.FileIdentity, plistPath string, plistIdentity collection.FileIdentity, executableReference collection.FileReference, executableVerified bool) (bundleErr, plistErr, executableErr error) {
	bundleErr = verifyPluginPath(ctx, path, identity, true)
	if !plistIdentity.IsZero() {
		plistErr = verifyPluginPath(ctx, plistPath, plistIdentity, false)
	}
	if executableVerified {
		executableErr = verifyPluginPath(ctx, executableReference.Path, executableReference.Identity, false)
	}
	return bundleErr, plistErr, executableErr
}

// inspectPluginBundle keeps the full plist as primary evidence. The canonical
// full-plist exception avoids a duplicate shared Bundle.Metadata read.
// assess runs only after source generation checks. Its conclusions remain usable
// only when enrichment_integrity_valid is true after final checks. Code
// signing, assess and the executable SHA-1 are enrichment (R20): their errors
// go to the errors list without evidence_partial, and enrichmentFailed
// reports them. A missing bundle component sets bundle_incomplete, not
// evidence_partial.
func inspectPluginBundle(ctx context.Context, module, path string, identity collection.FileIdentity, sha collection.SHA1Handle, signing collection.CodeSignHandle, assess func(context.Context, string, map[string]any) error) (data map[string]any, enrichmentFailed bool) {
	data = map[string]any{"bundle_path": path, "evidence_partial": false, "errors": []string{}, "info_plist": nil, "info_plist_file": nil, "info_plist_sha1": nil, "binary_file": nil, "executable_sha1": nil, "code_signing": nil, "enrichment_integrity_valid": false}
	if err := verifyPluginPath(ctx, path, identity, true); err != nil {
		pluginEvidenceError(module, data, err)
		return data, enrichmentFailed
	}
	plistPath := filepath.Join(path, "Contents", "Info.plist")
	file, err := openPluginPath(ctx, plistPath, false)
	var plistIdentity collection.FileIdentity
	var executableReference collection.FileReference
	var executableVerified bool
	var plistVerified bool
	if err != nil {
		pluginComponentError(module, data, err)
		var link *collection.FileSymlinkError
		if errors.As(err, &link) {
			data["info_plist_observation"] = pluginRefusedObservation(plistPath, link)
		}
	} else {
		plistIdentity, err = pluginDescriptorIdentity(file)
		if err != nil {
			pluginEvidenceError(module, data, err)
		} else {
			data["info_plist_file"] = pluginFileObject(plistPath, collection.FileSourceFstat, plistIdentity, "", nil)
			raw, digest, oversized, readErr := readPluginPlist(ctx, file)
			if oversized {
				data["info_plist_truncated"] = true
			}
			finalIdentity, statErr := pluginDescriptorIdentity(file)
			validationErr := verifyPluginPath(ctx, plistPath, plistIdentity, false)
			if !samePluginIdentity(plistIdentity, finalIdentity) {
				validationErr = errors.Join(validationErr, errors.New("Info.plist changed during read"))
			}
			if readErr != nil || statErr != nil || validationErr != nil {
				pluginEvidenceError(module, data, errors.Join(readErr, statErr, validationErr))
				data["info_plist_raw"] = pluginRawData(raw)
			} else {
				data["info_plist_sha1"] = digest
				// readPluginPlist hashes the whole stream, also past the
				// retention limit.
				setFileObjectSHA1(data, "info_plist_file", digest)
				if oversized {
					pluginEvidenceError(module, data, fmt.Errorf("Info.plist exceeds %d-byte retention limit; full stream hashed but parsing incomplete", pluginPlistLimit))
					data["info_plist_raw"] = pluginRawData(raw)
					data["info_plist_truncated"] = true
				} else {
					object, decodeMode, decodeErr := decodePluginPlist(raw)
					if decodeErr != nil {
						pluginEvidenceError(module, data, decodeErr)
						data["info_plist_raw"] = pluginRawData(raw)
					} else {
						if decodeMode != "" {
							data["info_plist_decode_mode"] = decodeMode
						}
						object = normalizePluginPlist(object)
						data["info_plist"] = object
						if values, ok := object.(map[string]any); ok {
							plistVerified = true
							executableReference, executableVerified, enrichmentFailed = inspectPluginExecutable(ctx, module, path, values, sha, data)
						} else {
							pluginEvidenceError(module, data, errors.New("Info.plist root is not a dictionary"))
						}
					}
				}
			}
		}
		if err := file.Close(); err != nil {
			pluginEvidenceError(module, data, err)
		}
	}
	if err := ctx.Err(); err != nil {
		pluginEvidenceError(module, data, err)
		return data, enrichmentFailed
	}
	bundleErr, plistErr, executableErr := verifyPluginSources(ctx, path, identity, plistPath, plistIdentity, executableReference, executableVerified)
	if err := errors.Join(bundleErr, plistErr, executableErr); err != nil {
		pluginEvidenceError(module, data, err)
		return data, enrichmentFailed
	}
	if !plistVerified || !executableVerified {
		data["enrichment_skipped"] = "incomplete_primary_evidence"
		return data, enrichmentFailed
	}
	result, signErr := signing.InspectBundle(ctx, path)
	data["code_signing"] = map[string]any{"authority_chain_present": result.Signed, "authorities": result.Authorities, "identifier": result.Identifier, "team_id": result.TeamID, "source": result.Source}
	if collection.CancelledFailure(ctx, signErr) {
		// A cancellation is not a failed enrichment (R12): the run
		// stopped, so the record is partial.
		pluginEvidenceError(module, data, signErr)
		return data, enrichmentFailed
	}
	enrichmentFailed = pluginEnrichmentError(module, data, signErr) || enrichmentFailed
	if result.Error != "" && (signErr == nil || result.Error != signErr.Error()) {
		enrichmentFailed = pluginEnrichmentError(module, data, errors.New(result.Error)) || enrichmentFailed
	}

	bundleErr, plistErr, executableErr = verifyPluginSources(ctx, path, identity, plistPath, plistIdentity, executableReference, executableVerified)
	if err := errors.Join(bundleErr, plistErr, executableErr); err != nil {
		pluginEvidenceError(module, data, err)
		return data, enrichmentFailed
	}
	if assess != nil {
		assessErr := assess(ctx, path, data)
		if collection.CancelledFailure(ctx, assessErr) {
			pluginEvidenceError(module, data, assessErr)
			return data, enrichmentFailed
		}
		enrichmentFailed = pluginEnrichmentError(module, data, assessErr) || enrichmentFailed
	}
	finalBundleErr, finalPlistErr, finalExecutableErr := verifyPluginSources(ctx, path, identity, plistPath, plistIdentity, executableReference, executableVerified)
	pluginEvidenceError(module, data, finalBundleErr)
	pluginEvidenceError(module, data, finalPlistErr)
	pluginEvidenceError(module, data, finalExecutableErr)
	data["enrichment_integrity_valid"] = finalBundleErr == nil && finalPlistErr == nil && finalExecutableErr == nil && !plistIdentity.IsZero() && executableVerified
	return data, enrichmentFailed
}

// pluginRawData retains one reversible encoding of the acquired bytes.
func pluginRawData(raw []byte) map[string]any {
	return map[string]any{"length": len(raw), "sha1": sha1Sum(raw), "base64": base64.StdEncoding.EncodeToString(raw)}
}

// inspectPluginExecutable observes the bundle executable and hashes it. It
// reports whether Kangal observed the executable and whether the hash
// (enrichment, R20) failed.
func inspectPluginExecutable(ctx context.Context, module, path string, values map[string]any, sha collection.SHA1Handle, data map[string]any) (reference collection.FileReference, observed, hashFailed bool) {
	name, ok := values["CFBundleExecutable"].(string)
	if !ok || name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00\r\n") {
		pluginEvidenceError(module, data, errors.New("CFBundleExecutable is missing or is not a safe basename"))
		return collection.FileReference{}, false, false
	}
	executable := filepath.Join(path, "Contents", "MacOS", name)
	reference, err := sha.Observe(ctx, executable)
	data["binary_file"] = pluginReferenceFile(executable, reference, err)
	data["executable_integrity_issues"] = reference.IntegrityIssues
	if reference.OriginalPath != reference.Path {
		data["executable_original_path"] = reference.OriginalPath
	}
	if err != nil {
		pluginComponentError(module, data, err)
		// A refused ancestor link, such as a linked Contents/MacOS, leaves the
		// reference empty. Keep the link's identity as a diagnostic
		// observation, separate from the unobserved executable.
		var link *collection.FileSymlinkError
		if errors.As(err, &link) && link.Component != link.Path {
			data["executable_observation"] = pluginRefusedObservation(executable, link)
		}
		return reference, false, false
	}
	digest, err := sha.Digest(ctx, reference)
	if err != nil {
		if collection.CancelledFailure(ctx, err) {
			pluginEvidenceError(module, data, err)
			return reference, false, false
		}
		// The SHA-1 only adds context to the observed executable: a failure
		// is enrichment (R20). The source re-checks after this step still
		// find an executable that changed.
		return reference, true, pluginEnrichmentError(module, data, err)
	}
	data["executable_sha1"] = digest.Digest
	setFileObjectSHA1(data, "binary_file", digest.Digest)
	return reference, true, false
}

// pluginReferenceFile returns the file object of a SHA-1 service reference.
// An observed reference has the fstat of the descriptor that the service
// opened. So has a reference whose check after the open failed (stage
// observation or observation-path). Any other failed observation keeps the
// fstatat that the service made before it refused the path or failed the
// open, for example the lstat of a final symlink. A reference with no
// identity is not_observed at the requested path.
func pluginReferenceFile(requested string, reference collection.FileReference, observeErr error) map[string]any {
	path := reference.Path
	if path == "" {
		path = requested
	}
	if reference.Identity.IsZero() {
		return collection.FileObjectNotObserved(path)
	}
	source := collection.FileSourceFstat
	if observeErr != nil && !pluginObservedDescriptor(observeErr) {
		source = collection.FileSourceFstatat
	}
	// A refused final link keeps the readlink error of the service, when it
	// tried one.
	var readlinkErr error
	var link *collection.FileSymlinkError
	if errors.As(observeErr, &link) && link.Component == path {
		readlinkErr = link.ReadlinkError
	}
	return pluginFileObject(path, source, reference.Identity, reference.SymlinkTarget, readlinkErr)
}

// pluginObservedDescriptor reports whether the SHA-1 service failed in the
// check after the open, when the reference identity is already the fstat of
// the opened descriptor.
func pluginObservedDescriptor(err error) bool {
	var integrity *collection.FileIntegrityError
	return errors.As(err, &integrity) && strings.HasPrefix(integrity.Stage, "observation")
}

type pluginContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r pluginContextReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

// pluginSourceObservation records a fixed root entry without following its final
// symlink. A refused ancestor remains an observation error rather than a target read.
func pluginSourceObservation(ctx context.Context, path string, causes ...error) map[string]any {
	out := map[string]any{"name": filepath.Base(path), "observation_error": nil, "file": collection.FileObjectNotObserved(path)}
	for _, cause := range causes {
		var link *collection.FileSymlinkError
		if errors.As(cause, &link) {
			out["observation_error"] = cause.Error()
			if link.Component == path {
				out["file"] = pluginRefusedFile(link)
			} else {
				out["refused_component_file"] = pluginRefusedFile(link)
			}
			return out
		}
	}
	parent, err := openPluginPath(ctx, filepath.Dir(path), true)
	if err != nil {
		out["observation_error"] = err.Error()
		var link *collection.FileSymlinkError
		if errors.As(err, &link) {
			out["refused_component_file"] = pluginRefusedFile(link)
		}
		return out
	}
	defer func() { _ = parent.Close() }()
	var stat unix.Stat_t
	if err := sysretry.Fstatat(ctx, int(parent.Fd()), filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		out["observation_error"] = err.Error()
		return out
	}
	identity := pluginIdentity(stat)
	var target string
	var linkErr error
	if identity.Mode&unix.S_IFMT == unix.S_IFLNK {
		target, linkErr = pluginReadlinkAt(int(parent.Fd()), filepath.Base(path))
		if linkErr != nil {
			out["observation_error"] = linkErr.Error()
		}
	}
	out["file"] = pluginFileObject(path, collection.FileSourceFstatat, identity, target, linkErr)
	return out
}

// pluginEntryObservation returns the source_entry of a directory entry that
// Kangal has not yet observed: its name, a null observation error and a
// not_observed file object.
func pluginEntryObservation(path, name string) map[string]any {
	return map[string]any{"name": name, "observation_error": nil, "file": collection.FileObjectNotObserved(path)}
}

// pluginOwnerName returns the account name of uid from the shared cached
// lookup, or "" when the lookup fails.
func pluginOwnerName(uid uint32) string {
	name, _ := collection.OwnerUserName(uid)
	return name
}

// readPluginPlist retains a bounded prefix and hashes the whole readable stream.
// The prefix flag remains valid even if the tail read or later validation fails.
func readPluginPlist(ctx context.Context, source io.Reader) ([]byte, string, bool, error) {
	// SHA-1 identifies acquired bytes for forensic correlation, not authentication.
	// no-dd-sa:datadog/go-weakhash
	hash := sha1.New() // #nosec G401 -- Required forensic correlation SHA-1 over owned bytes.
	reader := pluginContextReader{ctx: ctx, reader: source}
	raw, err := io.ReadAll(io.LimitReader(io.TeeReader(reader, hash), pluginPlistLimit+1))
	oversized := len(raw) > pluginPlistLimit
	if oversized {
		_, tailErr := io.Copy(hash, reader)
		err = errors.Join(err, tailErr)
		raw = raw[:pluginPlistLimit]
	}
	if err != nil {
		return raw, "", oversized, err
	}
	return raw, hex.EncodeToString(hash.Sum(nil)), oversized, nil
}

// normalizePluginPlist preserves non-finite reals in a JSON-safe tagged value.
// Bit strings retain the decoded IEEE-754 representation, including NaN payloads.
func normalizePluginPlist(value any) any {
	switch item := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(item))
		for key, child := range item {
			out[key] = normalizePluginPlist(child)
		}
		return out
	case []any:
		out := make([]any, len(item))
		for index, child := range item {
			out[index] = normalizePluginPlist(child)
		}
		return out
	case time.Time:
		// JSON encoding rejects years outside 0000-9999; tag those dates as
		// formatted text so the record still serializes.
		if item.Year() < 0 || item.Year() > 9999 {
			return map[string]any{"type": "plist_date", "value": item.Format(time.RFC3339Nano)}
		}
	case float64:
		if math.IsNaN(item) || math.IsInf(item, 0) {
			return map[string]any{"type": "plist_real", "value": strconv.FormatFloat(item, 'g', -1, 64), "ieee754_binary64": fmt.Sprintf("%016x", math.Float64bits(item))}
		}
	case float32:
		if math.IsNaN(float64(item)) || math.IsInf(float64(item), 0) {
			return map[string]any{"type": "plist_real", "value": strconv.FormatFloat(float64(item), 'g', -1, 32), "ieee754_binary32": fmt.Sprintf("%08x", math.Float32bits(item))}
		}
	}
	return value
}

// decodePluginPlist retries supported relaxed headers on owned bytes only.
// The caller retains the original stream digest and original bytes on failure.
// The pinned plist decoder re-panics with a runtime slice error on some
// malformed binary plists (for example a data object declaring an overflowing
// extended length); a panic would terminate the whole collector, so panics
// are contained as errors and flow into the retained raw-evidence path.
func decodePluginPlist(raw []byte) (object any, decodeMode string, decodeErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			object, decodeMode = nil, ""
			decodeErr = fmt.Errorf("plist decoder panic: %v", recovered)
		}
	}()
	_, err := plist.Unmarshal(raw, &object)
	if err == nil {
		return object, "", nil
	}
	normalized, changed := normalizeXMLHeader(raw)
	if !changed {
		return nil, "", err
	}
	object = nil
	if _, fallbackErr := plist.Unmarshal(normalized, &object); fallbackErr != nil {
		return nil, "", fmt.Errorf("original plist decoder: %w; relaxed Apple XML decoder: %w", err, fallbackErr)
	}
	return object, "relaxed_apple_xml", nil
}

// Header recovery must not rewrite matching literal text in the plist body.
func normalizeXMLHeader(raw []byte) ([]byte, bool) {
	probe, changed := normalizeRelaxedAppleXMLPlist(raw)
	if !changed {
		return raw, false
	}
	decoder := xml.NewDecoder(bytes.NewReader(probe))
	for {
		token, err := decoder.Token()
		if err != nil {
			return raw, false
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local != "plist" {
			return raw, false
		}
		// The supported repairs insert quotes only. Map the probe header back
		// to its original byte boundary; never use the repaired body as evidence.
		end := 0
		for _, value := range probe[:int(decoder.InputOffset())] {
			if end < len(raw) && value == raw[end] {
				end++
			} else if value != '"' {
				return raw, false
			}
		}
		header, changed := normalizeRelaxedAppleXMLPlist(raw[:end])
		if !changed {
			return raw, false
		}
		return append(header, raw[end:]...), true
	}
}
