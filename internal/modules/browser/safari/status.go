// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package safari

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/modules/browser"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

// safariRun holds the state of one Safari module run. All records go
// through st.Emit.
//
// ctx is the context of the run. The flags lookup of the macOS
// protected-path rule uses it (protectedFailure).
type safariRun struct {
	ctx      context.Context
	module   string
	hostname string
	st       *collection.Status
}

// Test seams of the macOS protected-path rule. safariLstat and
// safariLstatAt stat an artifact path. safariEntryFlags and
// safariRootWithFullDiskAccess run only after an EPERM
// (collection.MacOSProtectionAt).
var (
	safariLstat                  = os.Lstat
	safariLstatAt                = safefile.LstatAt
	safariEntryFlags             = collection.EntryFlags
	safariRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// newSafariRun starts the status of one Safari module run. The status
// record uses the time at which the run starts (the NewStatus default).
// The status has the two counters of the protected-path rule at 0.
func newSafariRun(ctx context.Context, run *collection.Run, module, hostname string, fn func(types.Record) error) *safariRun {
	env := collection.StatusEnvelope{
		Module:   module,
		Category: "browser",
		Hostname: hostname,
	}
	if run != nil {
		env.CollectionID = run.Snapshot().CollectionID()
	}
	st := collection.NewStatus(env, fn)
	st.Add(collection.DataVaultCounter, 0)
	st.Add(collection.ProtectedByMacOSCounter, 0)
	return &safariRun{ctx: ctx, module: module, hostname: hostname, st: st}
}

// emitCounted sends one record and adds 1 to counter.
func (r *safariRun) emitCounted(counter string, rec types.Record) error {
	if err := r.st.Emit(rec); err != nil {
		return err
	}
	r.st.Add(counter, 1)
	return nil
}

// counted returns a record callback that counts each record in counter.
func (r *safariRun) counted(counter string) func(types.Record) error {
	r.st.Add(counter, 0)
	return func(rec types.Record) error { return r.emitCounted(counter, rec) }
}

// statArtifact reports whether path exists and is not a symbolic link. It
// does not follow a symbolic link at path (R18). A symbolic link is excluded
// by design, also when its target does not exist: it becomes an
// excluded_entry record with the link target, counts in symlinks_excluded
// and does not set partial. A link that changes after the Lstat is a failed
// source marked opened_file_mismatch. An absent path adds 1 to artifacts_excluded. A
// path that macOS protects is an excluded_entry (protectedFailure). Any
// other Lstat error is a failed source. ok is false for an absent path, a
// symbolic link and a failed Lstat; err is then only a sink error. home is
// the account home of path.
func (r *safariRun) statArtifact(home, path, username string) (fi os.FileInfo, ok bool, err error) {
	fi, err = safariLstat(path)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, false, browser.ExcludeSymlinkPath(r.st, path, username, fi, nil, func(err error) error {
				return r.sourceFailed(path, "stat", err)
			})
		}
		return fi, true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		r.st.Add("artifacts_excluded", 1)
		return nil, false, nil
	}
	return nil, false, r.protectedFailure(home, path, username, "stat", err)
}

// statArtifactAt is statArtifact for the entry name of the open directory
// dir. It runs the Lstat and reads a link target relative to dir.
func (r *safariRun) statArtifactAt(home string, dir *os.File, name, username string) (fi os.FileInfo, ok bool, err error) {
	path := filepath.Join(dir.Name(), name)
	fi, err = safariLstatAt(dir, name)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, false, browser.ExcludeSymlinkAt(r.st, dir, name, username, fi, nil, func(err error) error {
				return r.sourceFailed(path, "stat", err)
			})
		}
		return fi, true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		r.st.Add("artifacts_excluded", 1)
		return nil, false, nil
	}
	return nil, false, r.protectedFailure(home, path, username, "stat", err)
}

// protectedFailure records err, the error of a read of path below home at
// stage. A path that macOS protects (collection.MacOSProtectionAt) is an
// excluded_entry with the username: not partial, no collection_error. Any
// other error is a failed source (sourceFailed), with uf_datavault_error
// when Kangal could not read the flags. Never give it an error of Kangal's
// own staging. It returns only a sink error.
func (r *safariRun) protectedFailure(home, path, username, stage string, err error) error {
	protection, denied, ok := collection.MacOSProtectionAt(r.ctx, err, path, home, safariEntryFlags, safariRootWithFullDiskAccess)
	if ok {
		return r.st.Exclude(protection.Exclusion(collection.ProtectedRead{Path: denied, Username: username, Stage: stage, Error: err.Error()}))
	}
	err = browser.ChangedAfterLstat(err)
	log.Debug().Err(err).Str("path", path).Str("stage", stage).Msg(r.module + ": source failed")
	return r.st.SourceFailureWith(path, path, stage, err, protection.FailureFields())
}

// sourceFailed records a failed source (R1). The source is the path.
// st.SourceFailure writes the error to source_errors and emits a
// collection_error record. A path that statArtifact saw as a file that is
// not a symbolic link, but that the open saw as a symbolic link or as
// another file, gives an opened_file_mismatch error text. It returns only a
// sink error.
func (r *safariRun) sourceFailed(path, stage string, err error) error {
	err = browser.ChangedAfterLstat(err)
	log.Debug().Err(err).Str("path", path).Str("stage", stage).Msg(r.module + ": source failed")
	return r.st.SourceFailure(path, path, stage, err)
}

// plistStage returns the stage of a decodePlist error: decode for bytes
// that did not decode, read for a read error or a file that is larger than
// the read limit, else open.
func plistStage(err error) string {
	var unparsed *browser.UnparsedError
	if errors.As(err, &unparsed) {
		return "decode"
	}
	var truncated *browser.TruncatedError
	if errors.As(err, &truncated) {
		return "read"
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr.Op != "read" {
		return "open"
	}
	return "read"
}

// plistKeepsBytes reports whether a decodePlist error keeps the bytes that
// Kangal read: a decode failure or a file that is larger than the read
// limit.
func plistKeepsBytes(err error) bool {
	var unparsed *browser.UnparsedError
	var truncated *browser.TruncatedError
	return errors.As(err, &unparsed) || errors.As(err, &truncated)
}

// plistFailure handles a decodePlist error for path. keep emits the record
// of the file, and calls add on its data to keep the bytes read (R16).
// When the bytes did not decode, the file counts in plist_unparsed_count
// (R4). When the file is larger than the read limit, the record keeps the
// bytes read with plist_truncated and evidence_partial (R11), so the status
// is partial. Any other error is a failed source. It returns only a sink
// error.
func (r *safariRun) plistFailure(path string, err error, keep func(add func(data map[string]any)) error) error {
	var unparsed *browser.UnparsedError
	if errors.As(err, &unparsed) {
		log.Debug().Err(err).Str("path", path).Msg(r.module + ": plist did not decode; keeping the bytes")
		r.st.Add(unparsedPlistCounter, 1)
		return keep(func(data map[string]any) { browser.AddUnparsedBytes(data, "plist", unparsed.Raw, unparsed.Err) })
	}
	var truncated *browser.TruncatedError
	if errors.As(err, &truncated) {
		log.Debug().Err(err).Str("path", path).Msg(r.module + ": plist is larger than the read limit; keeping the bytes read")
		return keep(func(data map[string]any) { browser.AddTruncatedBytes(data, "plist", truncated) })
	}
	return r.sourceFailed(path, plistStage(err), err)
}

// unsupportedSchema adds an unsupported_schema issue for path.
func (r *safariRun) unsupportedSchema(path, text string) {
	r.st.Issue(collection.Issue{Kind: "unsupported_schema", Path: path, Error: text})
}

// stopErr returns the error that ends the run: a sink error or the context
// error. It returns nil for every other error.
func stopErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var sinkErr *collection.SinkError
	if errors.As(err, &sinkErr) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return nil
}
