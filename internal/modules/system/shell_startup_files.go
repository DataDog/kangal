// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	shellStartupModuleName = "shell_startup_files"
	shellStartupCategory   = "system"

	// maxShellStartupFileBytes caps how much of a startup file's content we
	// capture; larger files are captured up to the cap and flagged
	// content_truncated so evidence is never silently lost. Sized at 640 KiB so
	// a record stays under Datadog's ~1 MiB per-log limit even for binary
	// content, which is emitted as base64 (×4/3 → ~853 KiB) plus the JSON
	// envelope. Shell startup files are kilobytes in practice; this all but
	// eliminates truncation while remaining ingest-safe.
	maxShellStartupFileBytes = 640 * 1024

	// maxShellStartupWalkDepth bounds recursion under the system startup
	// directories (/etc/profile.d, /etc/paths.d), which are flat in practice;
	// the bound defends against deep or symlink-looping layouts.
	maxShellStartupWalkDepth = 16

	// maxShellStartupRefDepth bounds how deep source/. directive following
	// recurses (file A sources B sources C …). Real startup chains are shallow.
	maxShellStartupRefDepth = 8

	// maxShellStartupRefFiles caps the number of source-followed targets
	// *dequeued* per run (the lstat/read work), a backstop against a pathological
	// web of source directives. Combined with enqueue-time dedup, this hard-bounds
	// the work the follower performs regardless of how many references exist.
	maxShellStartupRefFiles = 512

	// maxZDotDirResolveBytes bounds the best-effort read used only to find a
	// ZDOTDIR= assignment. Larger than the content cap so a payload padded past
	// 64 KiB cannot hide the assignment (and thus relocate where we look for the
	// zsh dotfiles); these bytes are never stored in a record.
	maxZDotDirResolveBytes = 512 * 1024
)

type shellStartupSourceType string

const (
	shellStartupSourceUserFile   shellStartupSourceType = "user_startup_file"
	shellStartupSourceSystemFile shellStartupSourceType = "system_startup_file"
	shellStartupSourceReferenced shellStartupSourceType = "referenced_file"
)

const shellStartupKindFile = "file"

// Load phases name where in a shell's startup sequence a file is read, so an
// analyst can reason about when a payload would fire (env files run for every
// invocation including scripts; rc only interactive; login/logout only login
// shells). MITRE T1546.004.
const (
	phaseEnv      = "env"
	phaseProfile  = "profile"
	phaseRC       = "rc"
	phaseLogin    = "login"
	phaseLogout   = "logout"
	phasePathList = "path_list"
	phaseSourced  = "sourced"
)

// shellFileSpec describes one well-known startup file: its name (relative to a
// home, ZDOTDIR, or system root), the shell family that reads it, and the load
// phase in which it is read.
type shellFileSpec struct {
	name   string
	family string
	phase  string
}

// userZshAfterEnvSpecs are the per-user zsh startup files read after .zshenv;
// they live under $ZDOTDIR (which defaults to the home directory), so an
// attacker (or a non-default setup) relocating $ZDOTDIR cannot hide them.
// .zshenv itself is handled separately: zsh reads it from the default $HOME
// location first (before any $ZDOTDIR set in it takes effect for later files).
var userZshAfterEnvSpecs = []shellFileSpec{
	{".zprofile", "zsh", phaseProfile},
	{".zshrc", "zsh", phaseRC},
	{".zlogin", "zsh", phaseLogin},
	{".zlogout", "zsh", phaseLogout},
}

// userZshAllSpecs is the full per-user zsh set (.zshenv plus the after-env
// files), used when a ZDOTDIR relocation is followed and every zsh dotfile under
// the relocated directory must be enumerated. Built once at init.
var userZshAllSpecs = append([]shellFileSpec{{".zshenv", "zsh", phaseEnv}}, userZshAfterEnvSpecs...)

// userHomeSpecs are the per-user bash/sh/csh startup files, which live directly
// under the home directory.
var userHomeSpecs = []shellFileSpec{
	{".bash_profile", "bash", phaseProfile},
	{".bash_login", "bash", phaseLogin},
	{".profile", "sh", phaseProfile},
	{".bashrc", "bash", phaseRC},
	{".bash_logout", "bash", phaseLogout},
	{".cshrc", "csh", phaseRC},
	{".tcshrc", "csh", phaseRC},
	{".login", "csh", phaseLogin},
	{".logout", "csh", phaseLogout},
	{".kshrc", "ksh", phaseRC},
}

// userFishConfig is the fish per-user entrypoint, and userFishConfDir its
// fragment directory (every *.fish under it is sourced at startup). fish is not
// a macOS default but appears via Homebrew; paths are relative to the home.
var (
	userFishConfig  = filepath.Join(".config", "fish", "config.fish")
	userFishConfDir = filepath.Join(".config", "fish", "conf.d")
)

// systemSpecs are the system-wide startup files relative to each system root
// (default /etc), read before the per-user files. `paths` is consumed by
// path_helper (with paths.d) to build the default PATH.
var systemSpecs = []shellFileSpec{
	{"zshenv", "zsh", phaseEnv},
	{"zprofile", "zsh", phaseProfile},
	{"zshrc", "zsh", phaseRC},
	{"zlogin", "zsh", phaseLogin},
	{"zlogout", "zsh", phaseLogout},
	{"bashrc", "bash", phaseRC},
	{"profile", "sh", phaseProfile},
	{"csh.cshrc", "csh", phaseRC},
	{"csh.login", "csh", phaseLogin},
	{"csh.logout", "csh", phaseLogout},
	{"paths", "sh", phasePathList},
}

// systemGlobSpecs are the bases for the per-terminal-program variants Apple
// ships: /etc/zshrc and /etc/bashrc source "/etc/<base>_$TERM_PROGRAM" (e.g.
// /etc/zshrc_Apple_Terminal). The suffix is a runtime value we cannot know at
// rest, so each base is globbed (<base>_*) to capture every present variant.
var systemGlobSpecs = []shellFileSpec{
	{"zshenv", "zsh", phaseEnv},
	{"zprofile", "zsh", phaseProfile},
	{"zshrc", "zsh", phaseRC},
	{"zlogin", "zsh", phaseLogin},
	{"bashrc", "bash", phaseRC},
	{"profile", "sh", phaseProfile},
}

// systemShellStartupDirs are directories under each system root whose entries
// are all sourced (profile.d) or consumed by path_helper (paths.d).
var systemShellStartupDirs = []struct {
	name  string
	phase string
}{
	{"profile.d", phaseProfile},
	{"paths.d", phasePathList},
}

type shellStartupModule struct {
	// targetsResolver overrides target discovery when non-nil. nil means use
	// the real system (dscl + /etc).
	targetsResolver func(context.Context) shellStartupTargets
}

func (m shellStartupModule) Name() string { return shellStartupModuleName }

func (m shellStartupModule) Description() string {
	return "Enumerate macOS shell startup files (zsh/bash/sh/csh/ksh/fish), per-user and system-wide."
}

func (m shellStartupModule) Category() string { return shellStartupCategory }

func (m shellStartupModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

func init() { registry.Register(shellStartupModule{}) }

// Compile-time verification that shellStartupModule satisfies registry.Module.
var _ registry.Module = shellStartupModule{}

// shellHome pairs a user home directory with the account name it belongs to.
type shellHome struct {
	Home     string
	Username string
}

// shellStartupTargets holds the homes and system roots to enumerate, and the
// home-discovery issues the status record reports.
type shellStartupTargets struct {
	Homes       []shellHome
	SystemRoots []string
	HomeIssues  []dsclDiscoveryIssue
	// ReportDiscovery is true when the status record reports this run's
	// home discovery outcome. A caller that reports it itself (dyld) leaves
	// it false, so the status record has no unmeasured counters.
	ReportDiscovery bool
}

// shellTarget is one file to collect, carrying the context needed both to label
// its record and to resolve any source/. directives it contains.
type shellTarget struct {
	path         string
	scope        string // "user" | "system"
	family       string // zsh|bash|sh|csh, or "" when unknown (e.g. a profile.d entry)
	phase        string
	home         string // user/zdotdir resolution context ("" for system files)
	username     string
	zdotdir      string
	sourceType   shellStartupSourceType
	variant      bool   // term-program variant (/etc/<rc>_$TERM_PROGRAM)
	referencedBy string // sourcing file, for referenced_file records
	directive    string // the raw source/env directive that referenced this file
	refKind      string // how it was referenced: source|bash_env|env|zdotdir|symlink_target
	refDepth     int
}

// resolveTargets returns the homes and system roots to scan. When
// m.targetsResolver is set (tests), it delegates to that; otherwise it
// discovers users via dscl and defaults system roots to /etc.
func (m shellStartupModule) resolveTargets(ctx context.Context) shellStartupTargets {
	if m.targetsResolver != nil {
		return m.targetsResolver(ctx)
	}
	return shellStartupTargetsFor(userHomes(ctx))
}

// shellStartupTargetsFor returns the discovered homes, named by the
// directory service's account name only ("" for a home it does not list,
// ACQ-6), and the /etc system root.
func shellStartupTargetsFor(homes []userHome, issues []dsclDiscoveryIssue) shellStartupTargets {
	t := shellStartupTargets{SystemRoots: []string{"/etc"}, HomeIssues: issues, ReportDiscovery: true}
	for _, uh := range homes {
		t.Homes = append(t.Homes, shellHome{Home: uh.Home, Username: uh.Username})
	}
	return t
}

// shellStartupStats holds the counters of the status record, so an empty or
// partial result is still documented evidence.
type shellStartupStats struct {
	homesScanned         int
	homesUnreadable      int
	systemRootsScanned   int
	userFiles            int
	systemFiles          int
	referencedFiles      int
	referencedMissing    int
	unresolvedReferences int
	referencesSkipped    int
	dirsScanned          int
	dirsAbsent           int
	subdirsRecursed      int
	filesAbsent          int
	unreadableFiles      int
	symlinks             int
	symlinkDirsFollowed  int
	nonRegularFiles      int
	truncatedFiles       int
	readlinkErrors       int
	depthSkipped         int
	errorRecords         int
	refCapReached        bool
}

// addTo writes the counters to the status. A read error, a truncated file,
// a skipped reference and a directory below the depth limit set partial
// (U6). The issues of the run also set partial.
func (s *shellStartupStats) addTo(st *collection.Status) {
	st.Add("homes_scanned_count", s.homesScanned)
	st.Add("home_read_errors", s.homesUnreadable)
	st.Add("system_roots_scanned_count", s.systemRootsScanned)
	st.Add("user_files_emitted", s.userFiles)
	st.Add("system_files_emitted", s.systemFiles)
	st.Add("referenced_files_emitted", s.referencedFiles)
	st.Add("referenced_files_excluded", s.referencedMissing)
	st.Add("unresolved_references_count", s.unresolvedReferences)
	st.Add("references_skipped", s.referencesSkipped)
	st.Add("dirs_scanned_count", s.dirsScanned)
	st.Add("dirs_excluded", s.dirsAbsent)
	st.Add("subdirs_recursed_count", s.subdirsRecursed)
	st.Add("files_excluded", s.filesAbsent)
	st.Add("read_errors", s.unreadableFiles)
	st.Add("symlinks_count", s.symlinks)
	st.Add("symlink_dirs_followed_count", s.symlinkDirsFollowed)
	st.Add("non_regular_files_count", s.nonRegularFiles)
	st.Add("truncated_files_skipped", s.truncatedFiles)
	st.Add("readlink_errors", s.readlinkErrors)
	st.Add("depth_limit_skipped", s.depthSkipped)
	st.Add("symlink_dirs_excluded", 0)
	// The two counters of the macOS protected-path rule are present also
	// when this run does not report its home discovery (OUT-4).
	st.Add(collection.DataVaultCounter, 0)
	st.Add(collection.ProtectedByMacOSCounter, 0)
	st.Add("error_records_emitted", s.errorRecords)
	st.Set("ref_cap_reached", s.refCapReached)
}

// shellStartupWalk carries state invariant across a single collection run so
// every record from one Stream call shares the same collectedAt timestamp and
// dedupe set. refQueue holds files discovered via source/. directives, drained
// after the primary candidates so primaries keep their proper labels.
type shellStartupWalk struct {
	collectedAt time.Time
	systemRoots []string
	seen        map[string]struct{}
	enqueued    map[string]struct{}
	stats       *shellStartupStats
	refQueue    []shellTarget
	st          *collection.Status
}

func (m shellStartupModule) Stream(ctx context.Context, _ *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	w := &shellStartupWalk{
		collectedAt: collectedAt,
		seen:        map[string]struct{}{},
		enqueued:    map[string]struct{}{},
		stats:       &shellStartupStats{},
		st: collection.NewStatus(collection.StatusEnvelope{
			Module:      shellStartupModuleName,
			Category:    shellStartupCategory,
			Hostname:    cachedHostname(),
			CollectedAt: collectedAt,
		}, fn),
	}
	log.Debug().Msg("shell_startup_files: starting collection")

	targets := m.resolveTargets(ctx)
	w.systemRoots = targets.SystemRoots
	w.setTargets(ctx, targets)
	err := w.collect(ctx, targets)
	w.stats.addTo(w.st)
	log.Debug().Int("homes_scanned", w.stats.homesScanned).Int("homes_unreadable", w.stats.homesUnreadable).Int("system_roots_scanned", w.stats.systemRootsScanned).Int("user_files", w.stats.userFiles).Int("system_files", w.stats.systemFiles).Int("referenced_files", w.stats.referencedFiles).Int("referenced_missing", w.stats.referencedMissing).Int("unresolved_references", w.stats.unresolvedReferences).Int("dirs_scanned", w.stats.dirsScanned).Int("dirs_absent", w.stats.dirsAbsent).Int("subdirs_recursed", w.stats.subdirsRecursed).Int("files_absent", w.stats.filesAbsent).Int("unreadable_files", w.stats.unreadableFiles).Int("symlinks", w.stats.symlinks).Int("symlink_dirs_followed", w.stats.symlinkDirsFollowed).Int("non_regular_files", w.stats.nonRegularFiles).Int("truncated_files", w.stats.truncatedFiles).Msg("shell_startup_files: finished collection")
	return w.st.Finish(ctx, err)
}

// collect emits the home discovery failures, then walks the homes, the
// system roots and the referenced files. It stops on cancellation or a sink
// failure.
func (w *shellStartupWalk) collect(ctx context.Context, targets shellStartupTargets) error {
	if err := emitHomeDiscoveryFailures(ctx, w.st, targets.HomeIssues); err != nil {
		return err
	}
	log.Debug().Int("homes", len(targets.Homes)).Msg("shell_startup_files: resolved targets")

	for _, h := range targets.Homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		w.stats.homesScanned++
		if err := w.processHome(ctx, h); err != nil {
			return err
		}
	}

	for _, root := range targets.SystemRoots {
		if err := ctx.Err(); err != nil {
			return err
		}
		w.stats.systemRootsScanned++
		if err := w.processSystemRoot(ctx, root); err != nil {
			return err
		}
	}

	if err := w.drainReferences(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

// processHome checks each well-known startup file for a user (zsh files under
// the resolved $ZDOTDIR, bash/sh/csh files under the home). A permission-denied
// lstat means the directory is not searchable for us, so every candidate there
// would fail identically; that is collapsed into a single home-level record (so
// an inaccessible home is surfaced once, not multiplied into one misleading
// record per filename). Without root or Full Disk Access, this is the common
// signal that the collection needs them for another user's home. A home that
// macOS protects is one excluded_entry instead (homeFailure).
func (w *shellStartupWalk) processHome(ctx context.Context, h shellHome) error {
	zdotdir, zshenvDenied, err := w.resolveZDotDir(ctx, h.Home)
	if err != nil {
		return err
	}
	log.Debug().Msg("shell_startup_files: checking home directory")

	candidates := w.userCandidates(h, zdotdir)
	for i, t := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		fi, err := shellStartupLstat(t.path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				w.stats.filesAbsent++
				log.Debug().Str("path", t.path).Msg("shell_startup_files: candidate not present; skipping")
				continue
			}
			// A permission error means the *directory holding this candidate* is
			// not searchable. Collapse to one record only when that directory is
			// the home itself (every home-rooted candidate would then fail
			// identically). A candidate under a relocated, unsearchable $ZDOTDIR —
			// or a subdirectory like ~/.config/fish — must NOT mark the whole home
			// unreadable; it falls through to a per-file partial record so the
			// readable files directly under the home are still collected.
			if errors.Is(err, fs.ErrPermission) && filepath.Dir(t.path) == filepath.Clean(h.Home) {
				log.Debug().Str("path", t.path).Err(err).Msg("shell_startup_files: home directory not searchable; surfacing once and skipping its candidates")
				// The home is a whole source (R2). The record keeps the
				// account and the candidate paths that the run did not
				// check (R10).
				return w.homeFailure(ctx, h, err, candidates[i:], zshenvDenied)
			}
			w.stats.unreadableFiles++
			w.readIssue(t, err.Error())
			log.Debug().Str("path", t.path).Err(err).Msg("shell_startup_files: candidate unreadable; emitting partial record")
			if emitErr := w.emitUnreadable(t, err.Error()); emitErr != nil {
				return emitErr
			}
			continue
		}
		if err := w.emitFileRecord(ctx, t, fi); err != nil {
			return err
		}
	}
	if err := w.zdotdirReadDenied(ctx, h, zshenvDenied); err != nil {
		return err
	}

	// fish sources every *.fish under ~/.config/fish/conf.d at startup.
	fishTmpl := shellTarget{
		scope:      "user",
		family:     "fish",
		phase:      phaseRC,
		home:       h.Home,
		username:   h.Username,
		zdotdir:    zdotdir,
		sourceType: shellStartupSourceUserFile,
	}
	if err := w.walkDir(ctx, filepath.Join(h.Home, userFishConfDir), fishTmpl, 0); err != nil {
		return err
	}
	return nil
}

// userCandidates builds the per-user candidate list. zsh's .zshenv is read from
// the default $HOME location first; the remaining zsh files come from the
// resolved $ZDOTDIR (also checking $ZDOTDIR/.zshenv when relocated, since a
// system-set ZDOTDIR moves .zshenv too). bash/sh/csh files live under the home.
func (w *shellStartupWalk) userCandidates(h shellHome, zdotdir string) []shellTarget {
	ts := make([]shellTarget, 0, 2+len(userZshAfterEnvSpecs)+len(userHomeSpecs))
	add := func(path, family, phase string) {
		ts = append(ts, shellTarget{
			path:       path,
			scope:      "user",
			family:     family,
			phase:      phase,
			home:       h.Home,
			username:   h.Username,
			zdotdir:    zdotdir,
			sourceType: shellStartupSourceUserFile,
		})
	}
	add(filepath.Join(h.Home, ".zshenv"), "zsh", phaseEnv)
	if zdotdir != h.Home {
		add(filepath.Join(zdotdir, ".zshenv"), "zsh", phaseEnv)
	}
	for _, s := range userZshAfterEnvSpecs {
		add(filepath.Join(zdotdir, s.name), s.family, s.phase)
	}
	for _, s := range userHomeSpecs {
		add(filepath.Join(h.Home, s.name), s.family, s.phase)
	}
	add(filepath.Join(h.Home, userFishConfig), "fish", phaseRC)
	return ts
}

// processSystemRoot enumerates the system-wide startup files under a root
// (default /etc): the well-known files, the per-terminal-program glob variants,
// and the profile.d / paths.d directories.
func (w *shellStartupWalk) processSystemRoot(ctx context.Context, root string) error {
	for _, s := range systemSpecs {
		t := shellTarget{
			path:       filepath.Join(root, s.name),
			scope:      "system",
			family:     s.family,
			phase:      s.phase,
			sourceType: shellStartupSourceSystemFile,
		}
		if err := w.processTarget(ctx, t); err != nil {
			return err
		}
	}
	for _, s := range systemGlobSpecs {
		pattern := filepath.Join(root, s.name+"_*")
		matches, err := filepath.Glob(pattern)
		if err != nil {
			log.Debug().Err(err).Msg("shell_startup_files: glob failed; surfacing in status")
			if err := w.sourceFailure(ctx, pattern, "glob", err); err != nil {
				return err
			}
			continue
		}
		for _, m := range matches {
			t := shellTarget{
				path:       m,
				scope:      "system",
				family:     s.family,
				phase:      s.phase,
				sourceType: shellStartupSourceSystemFile,
				variant:    true,
			}
			if err := w.processTarget(ctx, t); err != nil {
				return err
			}
		}
	}
	for _, d := range systemShellStartupDirs {
		tmpl := shellTarget{scope: "system", phase: d.phase, sourceType: shellStartupSourceSystemFile}
		if err := w.walkDir(ctx, filepath.Join(root, d.name), tmpl, 0); err != nil {
			return err
		}
	}
	return nil
}

// processTarget lstats a system or referenced candidate and routes it: a missing
// candidate is the common legitimately-absent case (Debug); any other lstat
// failure is surfaced at Warn with a partial record so the path is never lost.
func (w *shellStartupWalk) processTarget(ctx context.Context, t shellTarget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fi, err := os.Lstat(t.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if t.sourceType == shellStartupSourceReferenced {
				// A sourced file that does not exist is recorded on the parent's
				// sourced_references; count it but do not emit an empty record.
				w.stats.referencedMissing++
				log.Debug().Str("path", t.path).Msg("shell_startup_files: referenced file not present; skipping")
				return nil
			}
			w.stats.filesAbsent++
			log.Debug().Str("path", t.path).Msg("shell_startup_files: candidate not present; skipping")
			return nil
		}
		w.stats.unreadableFiles++
		w.readIssue(t, err.Error())
		log.Debug().Str("path", t.path).Err(err).Msg("shell_startup_files: candidate unreadable; emitting partial record")
		return w.emitUnreadable(t, err.Error())
	}
	return w.emitFileRecord(ctx, t, fi)
}

// enqueueRef adds a discovered reference to the drain queue, deduplicated by
// path so the same target is never queued twice — whether referenced repeatedly
// within one file, by several files, or in a cycle. This bounds the queue (and
// thus the lstat/read work) by the number of distinct referenced paths.
func (w *shellStartupWalk) enqueueRef(t shellTarget) {
	key := filepath.Clean(t.path)
	if _, ok := w.enqueued[key]; ok {
		return
	}
	w.enqueued[key] = struct{}{}
	w.refQueue = append(w.refQueue, t)
}

// drainReferences processes the files discovered via source/. directives. The
// queue grows as referenced files themselves source further files; w.enqueued
// deduplicates so a path is queued at most once (cycles and duplicate/missing-
// path spam can't inflate the queue), and the cap bounds the number of targets
// *dequeued* — i.e. the actual lstat/read work, not just the files emitted —
// since missing/unreadable/duplicate targets do not increment referencedFiles.
func (w *shellStartupWalk) drainReferences(ctx context.Context) error {
	// Index loop (not range): processTarget → emitFileRecord appends newly
	// discovered references to w.refQueue mid-drain, and re-evaluating
	// len(w.refQueue) each iteration visits them. A range loop would snapshot the
	// slice header at entry and miss the deeper references.
	for i := 0; i < len(w.refQueue); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i >= maxShellStartupRefFiles {
			w.stats.refCapReached = true
			log.Debug().Int("cap", maxShellStartupRefFiles).Int("skipped", len(w.refQueue)-i).Msg("shell_startup_files: referenced-file cap reached; not following further source directives")
			// Surface every remaining queued path individually so an analyst can
			// see exactly which referenced files were not collected, rather than
			// inferring it from a parent's sourced_references list.
			for _, skipped := range w.refQueue[i:] {
				w.stats.referencesSkipped++
				msg := fmt.Sprintf("not collected: referenced-file cap (%d) reached; referenced_by=%s", maxShellStartupRefFiles, skipped.referencedBy)
				w.st.Issue(collection.Issue{Kind: "reference_cap", Path: skipped.path, Error: msg, Account: skipped.username})
				if err := w.emitUncollected(skipped, "skip_reason", msg); err != nil {
					return err
				}
			}
			break
		}
		if err := w.processTarget(ctx, w.refQueue[i]); err != nil {
			return err
		}
	}
	return nil
}

// walkDir enumerates a startup directory (system profile.d/paths.d, or a
// per-user fish conf.d), emitting one record per regular file. tmpl carries the
// scope/family/phase/home labels applied to each entry (its path is filled in
// per entry). Real subdirectories are recursed into. Symlinked directory roots
// are followed — the target is what the shell actually reads on a compromised
// host — and logged at Warn so the analyst sees the redirection. Symlinked
// entries within the walk (detected via Lstat) are handed to emitFileRecord,
// which emits a metadata-only record and enqueues the target as a referenced file.
func (w *shellStartupWalk) walkDir(ctx context.Context, dir string, tmpl shellTarget, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxShellStartupWalkDepth {
		log.Debug().Str("path", dir).Int("depth", depth).Msg("shell_startup_files: max directory recursion depth reached; not descending further")
		// A limit leaves the directory out (U5): partial, no collection_error.
		// The directory has its own item record with skip_reason (R11).
		w.stats.depthSkipped++
		msg := fmt.Sprintf("max recursion depth %d reached; directory not read", maxShellStartupWalkDepth)
		w.st.Issue(collection.Issue{Kind: "max_depth", Path: dir, Error: msg, Account: tmpl.username})
		skipped := tmpl
		skipped.path = dir
		return w.emitUncollected(skipped, "skip_reason", msg)
	}

	// Lstat (no-follow) before reading so we can detect symlinked directories
	// and follow them deliberately (the target is what actually runs on the
	// host). This also closes a TOCTOU window where a subdirectory is swapped
	// for a symlink between its entry-Lstat and the recursive read.
	di, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if depth == 0 {
				w.stats.dirsAbsent++
				log.Debug().Str("path", dir).Msg("shell_startup_files: directory not present; skipping")
				return nil
			}
			log.Debug().Int("depth", depth).Str("path", dir).Err(err).Msg("shell_startup_files: subdirectory disappeared mid-walk (TOCTOU); contents not collected")
			return w.sourceFailure(ctx, dir, "lstat", fmt.Errorf("subdirectory vanished during walk (TOCTOU): %w", err))
		}
		log.Debug().Int("depth", depth).Str("path", dir).Err(err).Msg("shell_startup_files: directory unreadable; surfacing in status and skipping")
		return w.sourceFailure(ctx, dir, "lstat", err)
	}
	if di.Mode()&os.ModeSymlink != 0 {
		target, readlinkErr := os.Readlink(dir)
		if readlinkErr != nil {
			log.Debug().Str("path", dir).Int("depth", depth).Err(readlinkErr).Msg("shell_startup_files: directory is a symbolic link; target unreadable, not followed")
			return w.sourceFailure(ctx, dir, "readlink", readlinkErr)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(dir), target)
		}
		target = filepath.Clean(target)
		// Stat through the link to confirm the target is a directory and get its mode.
		realDi, statErr := os.Stat(dir)
		if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
			log.Debug().Str("path", dir).Int("depth", depth).Err(statErr).Msg("shell_startup_files: directory is a symbolic link; target unreadable, not followed")
			return w.sourceFailure(ctx, dir, "stat", statErr)
		}
		if statErr != nil || !realDi.IsDir() {
			log.Debug().Str("path", dir).Int("depth", depth).Msg("shell_startup_files: directory is a symbolic link to a non-directory; not followed")
			// A link to a file or to no file is not a directory that a shell
			// reads, so the walk leaves it out by design (R6).
			if err := ctx.Err(); err != nil {
				return err
			}
			return w.st.Excluded("symlink_dirs_excluded", dir, fmt.Sprintf("directory is a symbolic link to %q; target is not a directory; not followed", target))
		}
		w.stats.symlinkDirsFollowed++
		log.Debug().Str("path", dir).Int("depth", depth).Msg("shell_startup_files: directory is a symbolic link; following into target")
		di = realDi
	}
	if !di.IsDir() {
		log.Debug().Str("path", dir).Int("depth", depth).Msg("shell_startup_files: configured path is not a directory; skipping")
		return w.sourceFailure(ctx, dir, "lstat", errors.New("configured path is not a directory"))
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		log.Debug().Int("depth", depth).Str("path", dir).Err(err).Msg("shell_startup_files: directory unreadable; surfacing in status and skipping")
		return w.sourceFailure(ctx, dir, "read_dir", err)
	}
	if depth == 0 {
		w.stats.dirsScanned++
	}
	log.Debug().Str("path", dir).Int("entries", len(entries)).Int("depth", depth).Msg("shell_startup_files: read directory")

	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir, ent.Name())
		t := tmpl
		t.path = path
		fi, err := os.Lstat(path)
		if err != nil {
			w.stats.unreadableFiles++
			w.readIssue(t, err.Error())
			log.Debug().Str("path", path).Err(err).Msg("shell_startup_files: entry unreadable; emitting partial record")
			if emitErr := w.emitUnreadable(t, err.Error()); emitErr != nil {
				return emitErr
			}
			continue
		}
		if fi.IsDir() {
			w.stats.subdirsRecursed++
			log.Debug().Str("path", path).Msg("shell_startup_files: descending into subdirectory")
			if err := w.walkDir(ctx, path, tmpl, depth+1); err != nil {
				return err
			}
			continue
		}
		if err := w.emitFileRecord(ctx, t, fi); err != nil {
			return err
		}
	}
	return nil
}

// emitFileRecord builds and emits the record for a present startup file. The
// file is captured read-only without following symlinks; symlinks and
// non-regular files are recorded metadata-only. After a successful content read,
// source/. directives are resolved: the referenced paths are recorded on this
// record and enqueued for collection (the dynamic part — it discovers fragments
// like ~/.privilegesalias and attacker-added `source /tmp/evil`).
func (w *shellStartupWalk) emitFileRecord(ctx context.Context, t shellTarget, fi os.FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dedupeKey := shellStartupDedupeKey(t.path, fi)
	if _, ok := w.seen[dedupeKey]; ok {
		log.Debug().Str("path", t.path).Msg("shell_startup_files: path already collected; skipping duplicate")
		return nil
	}
	w.seen[dedupeKey] = struct{}{}

	meta := buildFileMetadata(t.path, fi)
	eventTime, eventDesc := meta.eventTime()

	switch t.sourceType {
	case shellStartupSourceUserFile:
		w.stats.userFiles++
	case shellStartupSourceSystemFile:
		w.stats.systemFiles++
	case shellStartupSourceReferenced:
		w.stats.referencedFiles++
	}

	data := w.baseData(t, meta, dedupeKey)

	if fi.Mode()&os.ModeSymlink != 0 {
		w.stats.symlinks++
		data["integrity_issues"] = []string{"symbolic_link"}
		data["read_error"] = "entry is a symbolic link; content not read"
		// The symlink's own content is not read (no-follow, anti-redirect), but
		// the target's content is the code that actually runs — capture it as a
		// referenced file. We resolve one hop and lstat the target fresh, never
		// opening through the link; a target that is itself a symlink recurses
		// (bounded by refDepth + the dedupe set). Whether the target is captured,
		// unresolvable, or depth-capped is always surfaced, never implied.
		var child *shellTarget
		switch meta.Symlink {
		case "":
			// Readlink failed: the target (the code that runs) is unknown. Surface
			// it rather than silently implying a metadata-only-symlink with no target.
			data["read_error"] = "entry is a symbolic link; readlink failed — target unresolved and not captured"
			data["evidence_partial"] = true
			w.stats.readlinkErrors++
			w.st.Issue(collection.Issue{Kind: "readlink", Path: t.path, Error: "symlink target unresolved (readlink failed); not captured", Account: t.username})
		default:
			target := meta.Symlink
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(t.path), target)
			}
			target = filepath.Clean(target)
			data["symlink_target_resolved"] = target
			if t.refDepth < maxShellStartupRefDepth {
				child = &shellTarget{
					path: target, scope: t.scope, family: t.family, phase: phaseSourced,
					home: t.home, username: t.username, zdotdir: t.zdotdir,
					sourceType: shellStartupSourceReferenced, referencedBy: t.path,
					directive: meta.Symlink, refKind: "symlink_target", refDepth: t.refDepth + 1,
				}
			} else {
				// Consistent with directive following: surface the depth-capped
				// target as unresolved rather than dropping it silently.
				data["unresolved_references"] = []map[string]any{{
					"directive": meta.Symlink, "reason": "max source-follow depth reached", "kind": "symlink_target",
				}}
				w.stats.unresolvedReferences++
				w.stats.referencesSkipped++
			}
		}

		if child != nil {
			log.Debug().Str("path", t.path).Msg("shell_startup_files: entry is a symlink; emitting metadata-only record and capturing its target")
		} else {
			log.Debug().Str("path", t.path).Msg("shell_startup_files: entry is a symlink; emitting metadata-only record (target not captured)")
		}
		if err := w.st.Emit(w.record(meta, eventTime, eventDesc, t, data)); err != nil {
			return err
		}
		if child != nil {
			w.enqueueRef(*child)
		}
		return nil
	}

	if !fi.Mode().IsRegular() {
		w.stats.nonRegularFiles++
		data["integrity_issues"] = []string{"non_regular_file"}
		data["read_error"] = "entry is not a regular file; content not read"
		log.Debug().Str("path", t.path).Msg("shell_startup_files: entry is not a regular file; emitting metadata-only record")
		return w.st.Emit(w.record(meta, eventTime, eventDesc, t, data))
	}

	content, truncated, openIssues, readErr := readAtOutputSpoolFileNoFollow(t.path, fi, maxShellStartupFileBytes)
	if len(openIssues) > 0 {
		data["integrity_issues"] = openIssues
	}
	if readErr != nil {
		w.stats.unreadableFiles++
		w.readIssue(t, readErr.Error())
		data["read_error"] = readErr.Error()
		data["evidence_partial"] = true
		log.Debug().Str("path", t.path).Err(readErr).Msg("shell_startup_files: file content unreadable; emitting partial record")
		return w.st.Emit(w.record(meta, eventTime, eventDesc, t, data))
	}

	setShellStartupContent(data, content, truncated)
	if !truncated && len(openIssues) == 0 {
		// The whole content of the file that the object describes.
		setFileObjectSHA1(data, "file", data["content_sha1"].(string))
	}
	if truncated {
		w.stats.truncatedFiles++
		// The record keeps only a prefix of the file (R5).
		data["evidence_partial"] = true
		w.st.Issue(collection.Issue{Kind: "file_truncated", Path: t.path, Error: fmt.Sprintf("content truncated at %d bytes of %d; source directives may be incomplete", maxShellStartupFileBytes, fi.Size()), Account: t.username})
		// A directive (or env assignment) past the cap cannot be seen, so mark
		// the reference set as possibly incomplete rather than implying it is whole.
		data["directives_possibly_incomplete"] = true
		log.Debug().Str("path", t.path).Int("cap", maxShellStartupFileBytes).Int64("file_size", fi.Size()).Msg("shell_startup_files: file exceeded read cap; captured truncated content (source directives may be incomplete)")
	}

	// Resolve source/. directives and attach them to this record before emitting,
	// then enqueue the resolved files for collection. Truncated content may have
	// cut a directive mid-line, so resolution is best-effort on the captured bytes.
	children, unresolved := w.resolveReferences(t, content)
	if len(children) > 0 {
		refs := make([]string, len(children))
		for i, c := range children {
			refs[i] = c.path
		}
		data["sourced_references"] = refs
	}
	if len(unresolved) > 0 {
		data["unresolved_references"] = unresolved
		w.stats.unresolvedReferences += len(unresolved)
	}
	if !truncated {
		log.Debug().Str("path", t.path).Int("content_size", len(content)).Int("sourced_refs", len(children)).Msg("shell_startup_files: read file content; emitting record")
	}

	if err := w.st.Emit(w.record(meta, eventTime, eventDesc, t, data)); err != nil {
		return err
	}
	for _, c := range children {
		w.enqueueRef(c)
	}
	return nil
}

// baseData builds the common Data fields shared by every file record.
func (w *shellStartupWalk) baseData(t shellTarget, meta fileMetadata, dedupeKey string) map[string]any {
	data := make(map[string]any, 16)
	data["source_type"] = string(t.sourceType)
	data["record_kind"] = shellStartupKindFile
	data["scope"] = t.scope
	data["path"] = t.path
	data["canonical_source_path"] = dedupeKey
	data["filename"] = filepath.Base(t.path)
	data["file"] = meta.toMap()
	if t.phase != "" {
		data["load_phase"] = t.phase
	}
	family := t.family
	if family == "" {
		family = shellFamilyForFile(filepath.Base(t.path))
	}
	if family != "" {
		data["shell_family"] = family
	}
	if t.variant {
		data["term_program_variant"] = true
	}
	if t.scope == "user" {
		if t.home != "" {
			data["home"] = t.home
		}
		if t.username != "" {
			data["home_user"] = t.username
		}
	}
	if t.sourceType == shellStartupSourceReferenced {
		data["referenced_by"] = t.referencedBy
		data["reference_directive"] = t.directive
		data["ref_depth"] = t.refDepth
		if t.refKind != "" {
			data["reference_kind"] = t.refKind
		}
	}
	return data
}

// resolveReferences resolves everything a file pulls in: explicit source/.
// directives, and env-var indirection (BASH_ENV/ENV name a file sourced for
// non-interactive bash/sh; ZDOTDIR relocates the zsh dotfiles). Each resolved
// target becomes a child to collect; unresolvable ones (command substitution,
// unknown variables, depth limit) are returned as surfaced descriptors, never
// silently dropped. Recursion is bounded by refDepth.
func (w *shellStartupWalk) resolveReferences(parent shellTarget, content []byte) (children []shellTarget, unresolved []map[string]any) {
	directives := parseShellSourceDirectives(content)
	assignments := parseShellEnvAssignments(content)
	if len(directives) == 0 && len(assignments) == 0 {
		return nil, nil
	}
	if parent.refDepth >= maxShellStartupRefDepth {
		// Surface that this file pulls in further files we will not follow,
		// rather than silently stopping at the depth limit.
		for _, d := range directives {
			unresolved = append(unresolved, map[string]any{"directive": d, "reason": "max source-follow depth reached", "kind": "source"})
		}
		for _, a := range assignments {
			unresolved = append(unresolved, map[string]any{"directive": a.raw, "reason": "max source-follow depth reached", "kind": a.kind})
		}
		w.stats.referencesSkipped += len(unresolved)
		return nil, unresolved
	}
	sourcingDir := filepath.Dir(parent.path)

	addTarget := func(p, directive, kind string) {
		children = append(children, shellTarget{
			path: p, scope: parent.scope, family: parent.family, phase: phaseSourced,
			home: parent.home, username: parent.username, zdotdir: parent.zdotdir,
			sourceType: shellStartupSourceReferenced, referencedBy: parent.path,
			directive: directive, refKind: kind, refDepth: parent.refDepth + 1,
		})
	}

	for _, d := range directives {
		paths, reason := resolveShellReference(d, sourcingDir, parent.home, parent.zdotdir)
		if reason != "" {
			unresolved = append(unresolved, map[string]any{"directive": d, "reason": reason, "kind": "source"})
			continue
		}
		for _, p := range paths {
			addTarget(p, d, "source")
		}
	}

	// Env-var indirection. BASH_ENV/ENV name a single file to source; ZDOTDIR
	// names a directory whose zsh dotfiles become candidates.
	for _, a := range assignments {
		paths, reason := resolveShellReference(a.value, sourcingDir, parent.home, parent.zdotdir)
		if reason != "" {
			unresolved = append(unresolved, map[string]any{"directive": a.raw, "reason": reason, "kind": a.kind})
			continue
		}
		for _, p := range paths {
			if a.kind == "zdotdir" {
				// Treat the relocated directory's zsh dotfiles as referenced files.
				for _, s := range userZshAllSpecs {
					addTarget(filepath.Join(p, s.name), a.raw, "zdotdir")
				}
				continue
			}
			addTarget(p, a.raw, a.kind)
		}
	}
	return children, unresolved
}

// resolveZDotDir determines the effective $ZDOTDIR for a home by statically
// parsing the system zshenv files and the home's .zshenv for a ZDOTDIR
// assignment (zsh reads its per-user dotfiles from $ZDOTDIR, defaulting to the
// home). This catches the evasion where dotfiles are relocated outside $HOME.
// Best-effort: any read/parse failure falls back to the home directory.
//
// A read failure other than an absent file is a collection_error record. An
// EPERM on the .zshenv of the home is returned as denied instead: the
// candidate checks of processHome tell if the whole home is denied
// (homeFailure), else zdotdirReadDenied records it. The returned error is
// non-nil only on cancellation or a sink failure.
func (w *shellStartupWalk) resolveZDotDir(ctx context.Context, home string) (string, *shellDeniedRead, error) {
	zdotdir := home
	var denied *shellDeniedRead
	probe := func(path string, inHome bool) error {
		content, err := shellStartupReadZDotDirFile(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if inHome && errors.Is(err, syscall.EPERM) {
				denied = &shellDeniedRead{path: path, err: err}
				return nil
			}
			return w.sourceFailure(ctx, path, "zdotdir_lookup", err)
		}
		if v, ok := parseZDotDirAssignment(content, home); ok {
			zdotdir = v
		}
		return nil
	}
	for _, root := range w.systemRoots {
		if err := probe(filepath.Join(root, "zshenv"), false); err != nil {
			return home, nil, err
		}
	}
	if err := probe(filepath.Join(home, ".zshenv"), true); err != nil {
		return home, nil, err
	}
	return zdotdir, denied, nil
}

// shellDeniedRead is the EPERM of the ZDOTDIR lookup read of the .zshenv of
// a home.
type shellDeniedRead struct {
	path string
	err  error
}

// Test seams of the home reads and of the macOS protected-path rule.
// shellStartupEntryFlags and shellStartupRootWithFullDiskAccess run only
// after an EPERM (collection.MacOSProtectionFor).
var (
	shellStartupLstat                  = os.Lstat
	shellStartupReadZDotDirFile        = readShellFileBestEffort
	shellStartupEntryFlags             = collection.EntryFlags
	shellStartupRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// zdotdirReadDenied records the EPERM of the ZDOTDIR lookup read of the
// .zshenv of h, when there is one. A path that macOS protects
// (macOSProtectionBelow) is one excluded_entry and does not set partial
// (R6). Otherwise it is a collection_error at the zdotdir_lookup stage, with
// the FailureFields of the rule. It runs only on the failure path.
func (w *shellStartupWalk) zdotdirReadDenied(ctx context.Context, h shellHome, denied *shellDeniedRead) error {
	if denied == nil {
		return nil
	}
	protection, path, ok := macOSProtectionBelow(ctx, denied.err, denied.path, h.Home, shellStartupEntryFlags, shellStartupRootWithFullDiskAccess)
	if ok {
		return w.st.Exclude(protection.Exclusion(collection.ProtectedRead{Path: path, Username: h.Username, Stage: "zdotdir_lookup", Error: denied.err.Error()}))
	}
	return w.sourceFailureWith(ctx, denied.path, "zdotdir_lookup", denied.err, protection.FailureFields())
}

// shellStartupDedupeKey resolves real files to a canonical path so the same
// artifact reachable via two roots (or via both a candidate and a source
// directive) is not emitted twice, while keeping symlink paths distinct from
// their targets (symlinks are recorded, never followed).
func shellStartupDedupeKey(path string, fi os.FileInfo) string {
	if fi.Mode()&os.ModeSymlink != 0 {
		return filepath.Clean(path)
	}
	return canonicalPath(path)
}

// setShellStartupContent records file content faithfully: SHA1 and size always,
// the raw text when the bytes are valid UTF-8 (the normal case for shell
// scripts), or base64 for binary content so nothing is lost. The content is
// captured as-is and never executed or interpreted.
func setShellStartupContent(data map[string]any, content []byte, truncated bool) {
	data["content_size"] = len(content)
	data["content_sha1"] = sha1Sum(content)
	if truncated {
		data["content_truncated"] = true
	}
	if utf8.Valid(content) {
		data["content_raw"] = string(content)
		return
	}
	data["content_binary"] = true
	data["content_base64"] = base64.StdEncoding.EncodeToString(content)
}

// shellFamilyForFile reports the shell a startup file belongs to as a triage
// convenience when the candidate spec did not already classify it (e.g. a
// profile.d entry). Non-authoritative; full content is captured regardless.
func shellFamilyForFile(name string) string {
	switch name {
	case ".zshenv", ".zshrc", ".zprofile", ".zlogin", ".zlogout",
		"zshenv", "zshrc", "zprofile", "zlogin", "zlogout":
		return "zsh"
	case ".bash_profile", ".bashrc", ".bash_login", ".bash_logout", "bashrc":
		return "bash"
	case ".profile", "profile":
		return "sh"
	case ".cshrc", ".tcshrc", ".login", ".logout", "csh.cshrc", "csh.login", "csh.logout":
		return "csh"
	default:
		return ""
	}
}

// record builds a file record stamped with the run's shared collectedAt so all
// records from one Stream call correlate on the Collected timestamp. Username is
// the associated account for per-user/referenced files. A file outside any
// home falls back to its owner; a home with no account names no user (ACQ-6).
func (w *shellStartupWalk) record(meta fileMetadata, eventTime time.Time, eventDesc string, t shellTarget, data map[string]any) types.Record {
	username := t.username
	if username == "" && t.home == "" {
		username = meta.OwnerUser
	}
	return types.Record{
		Module:        shellStartupModuleName,
		Category:      shellStartupCategory,
		Hostname:      meta.Hostname,
		Username:      username,
		Collected:     w.collectedAt,
		EventTime:     eventTime.UTC(),
		EventTimeDesc: eventDesc,
		SourcePath:    t.path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// emitUnreadable emits a partial record for a candidate/entry that could not be
// lstat'd, so the path is preserved even without metadata. No event time exists,
// and the path is audit evidence.
func (w *shellStartupWalk) emitUnreadable(t shellTarget, errMsg string) error {
	return w.emitUncollected(t, "read_error", errMsg)
}

// emitUncollected emits a partial record for one item that the run does not
// collect: field (read_error or skip_reason) holds the cause, and
// evidence_partial is true (R2). The record keeps the path and the labels of
// t.
func (w *shellStartupWalk) emitUncollected(t shellTarget, field, msg string) error {
	data := map[string]any{
		"source_type":      string(t.sourceType),
		"record_kind":      shellStartupKindFile,
		"scope":            t.scope,
		"path":             t.path,
		"filename":         filepath.Base(t.path),
		field:              msg,
		"evidence_partial": true,
	}
	if t.phase != "" {
		data["load_phase"] = t.phase
	}
	if t.scope == "user" {
		if t.home != "" {
			data["home"] = t.home
		}
		if t.username != "" {
			data["home_user"] = t.username
		}
	}
	if t.sourceType == shellStartupSourceReferenced {
		data["referenced_by"] = t.referencedBy
		data["reference_directive"] = t.directive
		data["ref_depth"] = t.refDepth
		if t.refKind != "" {
			data["reference_kind"] = t.refKind
		}
	}
	return w.st.Emit(types.Record{
		Module:        shellStartupModuleName,
		Category:      shellStartupCategory,
		Hostname:      cachedHostname(),
		Username:      t.username,
		Collected:     w.collectedAt,
		EventTime:     w.collectedAt,
		EventTimeDesc: "collection time (entry metadata unavailable)",
		SourcePath:    t.path,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	})
}

// setTargets writes the scanned homes, system roots and candidate sets to
// the status, and the home discovery outcome when this run reports it. A
// negative result is then recorded evidence. A discovery that the context
// stopped is not a source failure, so its outcome is not written.
func (w *shellStartupWalk) setTargets(ctx context.Context, targets shellStartupTargets) {
	homePaths := make([]string, 0, len(targets.Homes))
	for _, h := range targets.Homes {
		homePaths = append(homePaths, h.Home)
	}
	systemDirNames := make([]string, len(systemShellStartupDirs))
	for i, d := range systemShellStartupDirs {
		systemDirNames[i] = d.name
	}
	systemRoots := targets.SystemRoots
	if systemRoots == nil {
		systemRoots = []string{}
	}
	w.st.Set("homes", homePaths)
	w.st.Set("system_roots", systemRoots)
	w.st.Set("shell_families", []string{"zsh", "bash", "sh", "csh", "ksh", "fish"})
	w.st.Set("user_startup_files", userCandidateNames())
	w.st.Set("system_startup_files", specNames(systemSpecs))
	w.st.Set("system_startup_dirs", systemDirNames)
	w.st.Set("follows_source_directives", true)
	if targets.ReportDiscovery && ctx.Err() == nil {
		addHomeDiscovery(w.st, targets.HomeIssues)
	}
}

// readIssue adds an issue for a file that the run could not read. The file
// has its own record with read_error, so no collection_error record is
// needed (A10).
func (w *shellStartupWalk) readIssue(t shellTarget, errMsg string) {
	w.st.Issue(collection.Issue{Kind: "read", Path: t.path, Error: errMsg, Account: t.username})
}

// sourceFailure records a whole source (a home, a directory or a glob
// pattern) that the run cannot read. st.SourceFailure writes
// source_errors[path] and one collection_error record (R1, R2).
func (w *shellStartupWalk) sourceFailure(ctx context.Context, path, stage string, err error) error {
	return w.sourceFailureWith(ctx, path, stage, err, nil)
}

// sourceFailureWith is sourceFailure with fields on the collection_error
// record. fields can be nil.
func (w *shellStartupWalk) sourceFailureWith(ctx context.Context, path, stage string, err error, fields map[string]any) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if emitErr := w.st.SourceFailureWith(path, path, stage, err, fields); emitErr != nil {
		return emitErr
	}
	w.stats.errorRecords++
	return nil
}

// homeFailure records a home that is not searchable as a whole source
// (R1, R2). The collection_error record has the home owner as its username
// and keeps home_user and unchecked_files: the candidate paths (also the
// $ZDOTDIR paths) that the run did not check (R10).
//
// A home that macOS protects (collection.MacOSProtectionFor, with the flags
// of the home) is one excluded_entry with the same fields instead. It does
// not set partial (R6). The EPERM of the ZDOTDIR lookup read of the
// .zshenv of the home, zshenvDenied, then goes in zdotdir_lookup_error.
// Otherwise zshenvDenied gets its own record (zdotdirReadDenied).
func (w *shellStartupWalk) homeFailure(ctx context.Context, h shellHome, err error, unchecked []shellTarget, zshenvDenied *shellDeniedRead) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	paths := make([]string, len(unchecked))
	for i, c := range unchecked {
		paths[i] = c.path
	}
	fields := map[string]any{"unchecked_files": paths}
	if h.Username != "" {
		fields["home_user"] = h.Username
	}
	// The flags lookup runs only on this failure path, and never after a
	// cancellation (the check above).
	protection, protected := collection.MacOSProtectionFor(err, func() (uint32, error) {
		return shellStartupEntryFlags(ctx, h.Home)
	}, shellStartupRootWithFullDiskAccess)
	if protected {
		exclusion := protection.Exclusion(collection.ProtectedRead{Path: h.Home, Username: h.Username, Stage: "lstat", Error: err.Error()})
		maps.Copy(exclusion.Fields, fields)
		if zshenvDenied != nil {
			exclusion.Fields["zdotdir_lookup_error"] = zshenvDenied.err.Error()
		}
		return w.st.Exclude(exclusion)
	}
	if emitErr := w.zdotdirReadDenied(ctx, h, zshenvDenied); emitErr != nil {
		return emitErr
	}
	w.stats.homesUnreadable++
	maps.Copy(fields, protection.FailureFields())
	if emitErr := w.st.Fail(collection.Failure{Source: h.Home, Path: h.Home, Stage: "lstat", Err: err, Username: h.Username, Fields: fields}); emitErr != nil {
		return emitErr
	}
	w.stats.errorRecords++
	return nil
}

// specNames returns the name of each spec, used to populate the status record's
// candidate-filename lists.
func specNames(specs []shellFileSpec) []string {
	out := make([]string, 0, len(specs))
	for _, s := range specs {
		out = append(out, s.name)
	}
	return out
}

// userCandidateNames lists every per-user candidate basename (zsh + home specs),
// used for the status record.
func userCandidateNames() []string {
	out := make([]string, 0, 2+len(userZshAfterEnvSpecs)+len(userHomeSpecs))
	out = append(out, ".zshenv")
	for _, s := range userZshAfterEnvSpecs {
		out = append(out, s.name)
	}
	for _, s := range userHomeSpecs {
		out = append(out, s.name)
	}
	out = append(out, userFishConfig)
	return out
}

// =============================================================================
// Source/. directive parsing and resolution (pure helpers, unit-tested)
// =============================================================================

// shellSourceDirectiveRe matches a `source X` or `. X` command at a command
// position (line start, or after ;, &&, ||, then, do, else — covering the common
// guarded form `[ -r X ] && . X`). The captured target may be single/double
// quoted or an unquoted token terminated by whitespace or a shell metacharacter.
// The optional command/builtin prefix matches `command source X` / `builtin . X`,
// the idiom that bypasses function/alias interposition (and would otherwise hide
// a sourced payload from this parser).
var shellSourceDirectiveRe = regexp.MustCompile(`(?m)(?:^|;|&&|\|\||\bthen\b|\bdo\b|\belse\b)[[:space:]]*(?:(?:command|builtin)[[:space:]]+)?(?:source|\.)[[:space:]]+("[^"]*"|'[^']*'|[^[:space:];&|<>()]+)`)

func parseShellSourceDirectives(content []byte) []string {
	// Match on the raw []byte to avoid copying the whole (up to 640 KiB) file
	// into a string; only the small captured targets are converted.
	matches := shellSourceDirectiveRe.FindAllSubmatch(content, -1)
	if matches == nil {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, string(m[1]))
	}
	return out
}

// shellEnvAssignment is a BASH_ENV/ENV/ZDOTDIR assignment found in a startup
// file. BASH_ENV/ENV name a file that bash/sh/ksh source for non-interactive
// invocations (a script-time persistence vector); ZDOTDIR relocates where zsh
// reads its per-user dotfiles.
type shellEnvAssignment struct {
	kind  string // bash_env | env | zdotdir
	value string // RHS (may be quoted / contain vars; resolved by caller)
	raw   string // "VAR=value", recorded as the directive
}

var (
	shellEnvAssignRe = regexp.MustCompile(`(?m)^[[:space:]]*(?:export[[:space:]]+)?(BASH_ENV|ENV|ZDOTDIR)=("[^"]*"|'[^']*'|[^[:space:];&|<>()]*)`)
	shellEnvKinds    = map[string]string{"BASH_ENV": "bash_env", "ENV": "env", "ZDOTDIR": "zdotdir"}
)

func parseShellEnvAssignments(content []byte) []shellEnvAssignment {
	matches := shellEnvAssignRe.FindAllSubmatch(content, -1)
	if matches == nil {
		return nil
	}
	out := make([]shellEnvAssignment, 0, len(matches))
	for _, m := range matches {
		varName, value := string(m[1]), string(m[2])
		if stripMatchingQuotes(strings.TrimSpace(value)) == "" {
			continue // empty assignment (e.g. `ENV=` to clear) names no file
		}
		out = append(out, shellEnvAssignment{kind: shellEnvKinds[varName], value: value, raw: varName + "=" + value})
	}
	return out
}

var (
	zdotdirBraceRe   = regexp.MustCompile(`\$\{ZDOTDIR(?::-[^}]*)?\}`)
	zdotdirAssignRe  = regexp.MustCompile(`(?m)^[[:space:]]*(?:export[[:space:]]+)?ZDOTDIR=(.+?)[[:space:]]*$`)
	trailingShellVar = regexp.MustCompile(`^(.*?)\$\{?[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}?$`)
)

// resolveShellReference resolves a raw source/. target to concrete absolute
// path(s). It expands ~, $HOME, and $ZDOTDIR (defaulting to home); globs a
// trailing $VAR (e.g. /etc/zshrc_$TERM_PROGRAM → /etc/zshrc_*) and explicit glob
// metacharacters; and resolves relative targets against the sourcing file's dir.
// A non-empty reason means the target could not be resolved (and must be
// surfaced, never dropped).
func resolveShellReference(raw, sourcingDir, home, zdotdir string) (paths []string, reason string) {
	t := stripMatchingQuotes(strings.TrimSpace(raw))
	if t == "" {
		return nil, "empty source target"
	}
	if strings.Contains(t, "$(") || strings.Contains(t, "`") {
		return nil, "command substitution in source target"
	}
	if zdotdir == "" {
		zdotdir = home
	}
	if zdotdir != "" {
		t = zdotdirBraceRe.ReplaceAllString(t, zdotdir)
		t = strings.ReplaceAll(t, "$ZDOTDIR", zdotdir)
	}
	if home != "" {
		t = strings.ReplaceAll(t, "${HOME}", home)
		t = strings.ReplaceAll(t, "$HOME", home)
		if t == "~" {
			t = home
		} else if strings.HasPrefix(t, "~/") {
			t = home + t[1:]
		}
	}

	if strings.Contains(t, "$") {
		// A single trailing variable (e.g. /etc/zshrc_$TERM_PROGRAM) is resolved
		// by globbing its prefix; anything else is genuinely unresolvable at rest.
		m := trailingShellVar.FindStringSubmatch(t)
		if m == nil || m[1] == "" || strings.Contains(m[1], "$") {
			return nil, "unresolved variable in source target"
		}
		prefix := m[1]
		if !filepath.IsAbs(prefix) {
			if sourcingDir == "" {
				return nil, "unresolved variable in relative source target"
			}
			prefix = filepath.Join(sourcingDir, prefix)
		}
		matches, err := filepath.Glob(prefix + "*")
		if err != nil {
			return nil, fmt.Sprintf("glob error for variable-suffixed source target (%s*): %v", filepath.Base(prefix), err)
		}
		if len(matches) == 0 {
			return nil, fmt.Sprintf("unresolved variable (no match for %s*)", filepath.Base(prefix))
		}
		return cleanPaths(matches), ""
	}

	if !filepath.IsAbs(t) {
		if sourcingDir == "" {
			return nil, "relative source target with unknown base directory"
		}
		t = filepath.Join(sourcingDir, t)
	}
	if strings.ContainsAny(t, "*?[") {
		matches, err := filepath.Glob(t)
		if err != nil {
			return nil, fmt.Sprintf("glob source target pattern error: %v", err)
		}
		if len(matches) == 0 {
			return nil, "glob source target matched nothing"
		}
		return cleanPaths(matches), ""
	}
	return []string{filepath.Clean(t)}, ""
}

// parseZDotDirAssignment extracts the last ZDOTDIR=... assignment from zshenv
// content, expanding $HOME/~ against home. Returns ok=false when no resolvable
// absolute assignment is found.
func parseZDotDirAssignment(content []byte, home string) (string, bool) {
	matches := zdotdirAssignRe.FindAllSubmatch(content, -1)
	if matches == nil {
		return "", false
	}
	val := strings.TrimSpace(string(matches[len(matches)-1][1]))
	// Unquoted assignments cannot contain whitespace in shell; trim at the first
	// space/tab so a trailing comment (e.g. ZDOTDIR=/opt/zsh # comment) is not
	// included in the path. Quoted values are handled by stripMatchingQuotes below.
	if len(val) < 2 || (val[0] != '"' && val[0] != '\'') {
		if i := strings.IndexAny(val, " \t"); i > 0 {
			val = val[:i]
		}
	}
	val = stripMatchingQuotes(val)
	if val == "" {
		return "", false
	}
	if home != "" {
		val = strings.ReplaceAll(val, "${HOME}", home)
		val = strings.ReplaceAll(val, "$HOME", home)
		if val == "~" {
			val = home
		} else if strings.HasPrefix(val, "~/") {
			val = home + val[1:]
		}
	}
	if strings.Contains(val, "$") || !filepath.IsAbs(val) {
		return "", false
	}
	return filepath.Clean(val), true
}

func cleanPaths(in []string) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = filepath.Clean(p)
	}
	return out
}

// readShellFileBestEffort reads up to the byte limit for ZDOTDIR lookup.
// It follows dotfile symlinks that point to regular files.
// A device or a target above the limit causes an error.
// The caller reports the error and keeps the previous directory.
func readShellFileBestEffort(path string) ([]byte, error) {
	return readRegularFile(path, maxZDotDirResolveBytes)
}
