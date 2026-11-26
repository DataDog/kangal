// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

// Package execution collects developer workflow artifacts such as Git hook scripts.
package execution

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	gitHooksModuleName = "git_hooks"
	gitHooksCategory   = "execution"

	// The three core.hooksPath scopes, in Git's precedence order (highest wins): repo-local config
	// (the repository's own $GIT_DIR/config + $GIT_COMMON_DIR/config) > the work-tree owner's global
	// config (~/.config/git/config then ~/.gitconfig) > system config (each Git installation's own
	// files, see gitHooksSystemInstalls; a missing file is skipped).
	coreHooksPathScopeRepoLocal = "repo_local"
	coreHooksPathScopeGlobal    = "global"
	coreHooksPathScopeSystem    = "system"

	// activeByGitUncertainConfigUnevaluated marks the residual uncertainty that remains even after
	// reading system + global + repo-local config on disk: the module still cannot see environment
	// overrides (GIT_CONFIG_*, `-c core.hooksPath=`), include / includeIf directives, or per-worktree
	// config.worktree, any of which could change the effective core.hooksPath. It is attached to every
	// recognized executable hook row (the old per-row "repo_local_config_only" reason it replaces).
	activeByGitUncertainConfigUnevaluated = "config_includes_env_not_evaluated"
	activeByGitUncertainConfigTruncated   = "core_hooks_path_config_truncated"
	activeByGitUncertainConfigError       = "core_hooks_path_config_error"
	activeByGitUncertainHookCaseMismatch  = "hook_name_case_mismatch"
	activeByGitUncertainHookStatFailed    = "hook_stat_failed"
	activeByGitUncertainExecutableUnknown = "hook_executable_unknown"
	activeByGitUncertainSystemDiffers     = "system_config_differs_by_git_install"

	// hook_source values classifying a hook directory by its relationship to the repository layout
	// (see hookSourceForDirectory): the repository's default $GIT_DIR/hooks, an active core.hooksPath
	// target, or a submodule's hooks dir under modules/. These are emitted verbatim as the hook_source
	// field value.
	hookSourceDefault       = "default_hooks"
	hookSourceCoreHooksPath = "core_hooks_path"
	hookSourceSubmodule     = "submodule_hooks"

	// maxHookPreviewBytes is how many leading bytes are read and kept for shebang / content_preview /
	// is_binary detection (separate from hashing, which always streams the FULL file). It is the read
	// window for the captured hook body: a hook record carries its full body up to this many bytes
	// (each hook is its own JSONL entry with its own ~1 MiB budget), not a tiny snippet. Larger files
	// are flagged with preview_truncated; the sha1 still covers the whole file.
	maxHookPreviewBytes = 256 << 10 // 256 KiB

	// maxHookRecordEncodedBytes is the encoded-size guard for a per-hook record. JSON escaping inflates
	// bytes (newlines/quotes ~2x, control chars up to 6x), so a 256 KiB raw body could in the worst case
	// exceed Datadog's 1 MiB (1048576 bytes) per-entry hard limit once escaped and combined with metadata.
	// When an assembled per-hook record's JSONLine() exceeds this cap, its content_preview is shrunk
	// (rune-wise) until the record fits, leaving margin below 1 MiB. The sha1 is always full regardless,
	// so evidence integrity is preserved even when the preview is capped.
	maxHookRecordEncodedBytes = 920 << 10 // 920 KiB

	// maxConfigLineBytes is the per-line ceiling for the streaming config scanner. A single config
	// line longer than this is malformed; the scanner returns bufio.ErrTooLong, which the parser
	// treats as truncation (configTruncated) rather than silently dropping the rest of the file.
	maxConfigLineBytes = 1 << 20 // 1 MiB

	// maxCommondirBytes caps the bounded read of a .git/commondir file: commondir holds a single
	// path, so 4 KiB ≫ PATH_MAX. An adversarial huge commondir (during a full-filesystem sweep)
	// would otherwise require reading the whole file into memory; an oversized file is surfaced as
	// commondirErr rather than using a truncated path.
	maxCommondirBytes = 4096
)

// maxConfigScanBytes is the total-bytes DoS backstop when streaming a repository config file looking
// for core.hooksPath. Git config files are small; a file larger than this is pathological (or an
// adversarial pad to hide a late hooksPath), so the scan stops and reports configTruncated rather
// than reading unbounded. It is a var, not a const, so tests can lower it (save/restore) to exercise
// the truncation path without writing a multi-hundred-MiB fixture.
var maxConfigScanBytes = 256 << 20 // 256 MiB

// Buffers for io.CopyBuffer into SHA-1 (reused via sync.Pool to reduce per-hook heap churn).
// Pointers to slices are pooled (not slices) so Put does not allocate (staticcheck SA6002).
// Put does not modify the slice; pooled buffers stay at their original 256 KiB capacity only
// because callers use buf purely as CopyBuffer scratch and never reslice or grow it.
var hashBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 256*1024)
		return &b
	},
}

// gitHooksModule has no state; behavior is fixed (no runtime configuration).
type gitHooksModule struct{}

// testHomeDirForUID is set only by tests to override per-UID home-dir resolution for the GLOBAL
// core.hooksPath scope, so tests are deterministic regardless of the real invoking user's ~/.gitconfig.
// When set it fully replaces the user.LookupId path: a returned ok==false makes the global scope
// "not consulted" (omitted from scopes_searched). nil in production (real owner home is resolved).
var testHomeDirForUID func(uid uint64) (string, bool)

// Git installations whose system config Kangal evaluates separately. Each installation reads its own
// system config files, so one installation's core.hooksPath does not hide another's.
const (
	gitHooksInstallAppleXcode    = "apple_xcode"
	gitHooksInstallAppleCLT      = "apple_clt"
	gitHooksInstallHomebrewArm64 = "homebrew_arm64"
	gitHooksInstallHomebrewX8664 = "homebrew_x86_64"
)

// gitHooksShareConfigRelPath is the Apple Git configuration file under a developer directory. Apple Git
// reads it before /etc/gitconfig; git config --show-scope reports it as scope "unknown".
const gitHooksShareConfigRelPath = "usr/share/git-core/gitconfig"

// gitHooksSystemPaths holds the fixed host paths that define each Git installation's system config
// and the default Apple developer directory. Production uses gitHooksDefaultSystemPaths.
type gitHooksSystemPaths struct {
	xcodeSelectLink        string
	xcodeDeveloperDir      string
	cltDeveloperDir        string
	etcGitconfig           string
	homebrewArm64Gitconfig string
	homebrewX8664Gitconfig string
	// homebrewArm64Git and homebrewX8664Git are the Homebrew git binaries. Kangal only Lstats them
	// to decide whether the installation is present; it never runs them.
	homebrewArm64Git string
	homebrewX8664Git string
}

var gitHooksDefaultSystemPaths = gitHooksSystemPaths{
	xcodeSelectLink:        "/var/db/xcode_select_link",
	xcodeDeveloperDir:      "/Applications/Xcode.app/Contents/Developer",
	cltDeveloperDir:        "/Library/Developer/CommandLineTools",
	etcGitconfig:           "/etc/gitconfig",
	homebrewArm64Gitconfig: "/opt/homebrew/etc/gitconfig",
	homebrewX8664Gitconfig: "/usr/local/etc/gitconfig",
	homebrewArm64Git:       "/opt/homebrew/bin/git",
	homebrewX8664Git:       "/usr/local/bin/git",
}

// Tests set testGitHooksSystemPaths to replace the system paths. Production leaves it nil, so Kangal
// reads the fixed system paths. The environment (for example GIT_CONFIG_SYSTEM or DEVELOPER_DIR) never
// changes which files Kangal reads: the analyst's environment is not evidence about the host.
var testGitHooksSystemPaths *gitHooksSystemPaths

// Tests set testGitHooksWrapConfigReader to wrap the config file reader, for example to inject a read
// error. Production leaves it nil.
var testGitHooksWrapConfigReader func(io.Reader) io.Reader

// Tests set testGitHooksReadlink to make os.Readlink of a config symlink fail. Production leaves it nil.
var testGitHooksReadlink func(string) (string, error)

func currentGitHooksSystemPaths() gitHooksSystemPaths {
	if testGitHooksSystemPaths != nil {
		return *testGitHooksSystemPaths
	}
	return gitHooksDefaultSystemPaths
}

// gitHooksInstallSystemConfig is one Git installation and its system config files, in last-defined-wins
// order.
type gitHooksInstallSystemConfig struct {
	install string
	files   []string
	// present is true when the installation is known to exist on the host: a listed Apple
	// installation, or a Homebrew installation whose git binary or gitconfig path exists. A presence
	// check that fails other than with "not exist" counts as present, with an entry in issues.
	present bool
	// issues are the presence-check failures for this installation.
	issues []gitHooksConfigFileIssue
}

// gitHooksSystemInstalls returns the Git installations whose system config Kangal evaluates, and the
// index of the default Apple Git installation (the one /usr/bin/git runs). An Apple installation is
// listed when its developer directory exists or when it is the default. Homebrew installations are
// always listed: a missing gitconfig is "not defined". linkErr is the xcode_select_link read failure,
// other than "not exist".
func gitHooksSystemInstalls(p gitHooksSystemPaths) (installs []gitHooksInstallSystemConfig, defaultIndex int, linkErr error) {
	appleFiles := func(developerDir string) []string {
		return []string{filepath.Join(developerDir, gitHooksShareConfigRelPath), p.etcGitconfig}
	}
	// Stat each Apple developer directory once: the selection and the listing use the same result.
	xcodeExists, xcodeIssues := gitHooksPathPresence(p.xcodeDeveloperDir, os.Stat)
	cltExists, cltIssues := gitHooksPathPresence(p.cltDeveloperDir, os.Stat)
	selected, selectedInstall, linkErr := gitHooksSelectedAppleDeveloperDir(p, xcodeExists)
	defaultIndex = -1
	for _, apple := range []struct {
		install, dir string
		exists       bool
		issues       []gitHooksConfigFileIssue
	}{
		{gitHooksInstallAppleXcode, p.xcodeDeveloperDir, xcodeExists, xcodeIssues},
		{gitHooksInstallAppleCLT, p.cltDeveloperDir, cltExists, cltIssues},
	} {
		isDefault := filepath.Clean(apple.dir) == selected
		if !isDefault && !apple.exists {
			continue
		}
		if isDefault {
			defaultIndex = len(installs)
		}
		installs = append(installs, gitHooksInstallSystemConfig{
			install: apple.install, files: appleFiles(apple.dir), present: true, issues: apple.issues,
		})
	}
	if defaultIndex < 0 {
		// xcode_select_link names another Xcode (for example Xcode-beta.app).
		defaultIndex = len(installs)
		installs = append(installs, gitHooksInstallSystemConfig{install: selectedInstall, files: appleFiles(selected), present: true})
	}
	for _, brew := range []struct{ install, file, binary string }{
		{gitHooksInstallHomebrewArm64, p.homebrewArm64Gitconfig, p.homebrewArm64Git},
		{gitHooksInstallHomebrewX8664, p.homebrewX8664Gitconfig, p.homebrewX8664Git},
	} {
		// Present when the git binary or the gitconfig path exists. Lstat only: never run the binary.
		binExists, binIssues := gitHooksPathPresence(brew.binary, os.Lstat)
		cfgExists, cfgIssues := gitHooksPathPresence(brew.file, os.Lstat)
		installs = append(installs, gitHooksInstallSystemConfig{
			install: brew.install, files: []string{brew.file}, present: binExists || cfgExists,
			issues: mergeGitHooksConfigFileIssues(nil, binIssues, cfgIssues),
		})
	}
	return installs, defaultIndex, linkErr
}

// gitHooksSelectedAppleDeveloperDir returns the developer directory that /usr/bin/git uses, and its
// installation name. The xcode_select_link target wins; it is read with os.Readlink and not followed
// further. Without the link, Xcode wins when xcodeExists is true, else the Command Line Tools. The
// error is a link read failure other than "not exist"; the rule then ignores the link.
func gitHooksSelectedAppleDeveloperDir(p gitHooksSystemPaths, xcodeExists bool) (string, string, error) {
	clt := filepath.Clean(p.cltDeveloperDir)
	target, err := os.Readlink(p.xcodeSelectLink)
	switch {
	case err == nil && target != "":
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p.xcodeSelectLink), target)
		}
		target = filepath.Clean(target)
		if target == clt {
			return clt, gitHooksInstallAppleCLT, nil
		}
		return target, gitHooksInstallAppleXcode, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		log.Debug().Str("path", p.xcodeSelectLink).Err(err).Msg("git_hooks: cannot read xcode_select_link; the default developer directory rule applies")
	default:
		err = nil
	}
	if xcodeExists {
		return filepath.Clean(p.xcodeDeveloperDir), gitHooksInstallAppleXcode, err
	}
	return clt, gitHooksInstallAppleCLT, err
}

// gitHooksPathPresence reports whether path exists, using stat (os.Stat or os.Lstat). Only "not exist"
// (ENOENT or ENOTDIR) means absent. Any other failure counts as present, because the path can exist,
// and returns one issue with the Go error text so the failure is not silent.
func gitHooksPathPresence(path string, stat func(string) (os.FileInfo, error)) (bool, []gitHooksConfigFileIssue) {
	_, err := stat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR):
		return false, nil
	default:
		log.Debug().Str("path", path).Err(err).Msg("git_hooks: cannot check Git installation path")
		return true, []gitHooksConfigFileIssue{{path: path, err: err.Error()}}
	}
}

// hooksPathConfig captures the last core.hooksPath assignment from scanned config file(s).
type hooksPathConfig struct {
	raw      string
	resolved string
	defined  bool
	disabled bool   // true when hooksPath points at /dev/null (Git disables default hooks path)
	origin   string // config file path that supplied the winning value, when defined
	// scope is the configuration scope that supplied the winning core.hooksPath value: one of
	// coreHooksPathScopeRepoLocal, coreHooksPathScopeGlobal, coreHooksPathScopeSystem. It is set only
	// when defined is true (a higher-precedence scope's value wins over a lower one).
	scope string
	// scopesSearched lists, in precedence order, the scopes actually consulted for this repo
	// ("system", "global", "repo_local"). "global" is omitted when the work-tree owner's home dir
	// could not be resolved, so the omission is auditable in the repository record.
	scopesSearched []string
	// configTruncated is true when a scanned config file was not read to EOF before the streaming
	// parser hit a byte/line backstop, so a core.hooksPath defined past the cut would be invisible.
	// It is tracked even when !defined: when no hooksPath was seen in the read portion, a truncated
	// scan means "we cannot be sure hooksPath is unset", which drives active_by_git_uncertain.
	configTruncated bool
	// configError is true when a consulted config file had a malformed core.hooksPath assignment or
	// could not be read as a regular file. The malformed value is not decoded into raw/resolved, but a
	// value from another file stays; active_by_git is marked uncertain.
	configError bool
	// originSymlinkTarget is the os.Readlink text when origin is a symlink.
	originSymlinkTarget string
	// configFileIssues lists the issues of every consulted config file and Git installation path, in
	// every scope, with the Go error text. See coreHooksPathFileResult.fileIssues for the issue kinds.
	configFileIssues []gitHooksConfigFileIssue
	// systemCandidates lists, per Git installation, the system-scope core.hooksPath value, for every
	// installation that defines one, is truncated or invalid, or has an issue. It is set whatever
	// scope wins.
	systemCandidates []gitHooksSystemCandidate
	// systemDiffers is true when the system scope decides core.hooksPath and the present Git
	// installations do not agree on the value, or one installation is truncated or invalid.
	systemDiffers bool
}

// gitHooksSystemCandidate is one Git installation's system-scope core.hooksPath value for a
// repository. resolved is empty when the value is empty or /dev/null.
type gitHooksSystemCandidate struct {
	install             string
	defined             bool
	origin              string
	originSymlinkTarget string
	raw                 string
	resolved            string
	disabled            bool
	truncated           bool
	configError         bool
	configFileIssues    []gitHooksConfigFileIssue
}

func (m gitHooksModule) Name() string     { return gitHooksModuleName }
func (m gitHooksModule) Category() string { return gitHooksCategory }

func (m gitHooksModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{
		Filesystem: []collection.FilesystemInterest{collection.FilesystemInterestGitHooks},
	}
}

func (m gitHooksModule) Description() string {
	return "Inventory Git hooks across all repositories on the host: $GIT_DIR/hooks, core.hooksPath targets, and submodule hooks, each hashed with SHA-1."
}

var _ registry.Module = gitHooksModule{}

func init() { registry.Register(gitHooksModule{}) }

type gitHooksStats struct {
	candidates                  int
	repositories                int
	hooks                       int
	resolveErrors               int
	observationErrors           int
	evidenceRecords             int
	hookReadErrors              int
	hookDirectoryErrors         int
	modulesWalkErrors           int
	configTruncatedRepositories int
	configErrorRepositories     int
	commondirErrors             int
	sharedHookReadErrors        int
	hookSymlinkReadErrors       int
	// configFileIssueRepositories counts repository records with config_file_issues.
	configFileIssueRepositories int
	// defaultGitInstall and xcodeSelectLinkError record the default Apple Git selection of the run.
	defaultGitInstall    string
	xcodeSelectLinkError string
	// systemConfigFileIssues are the system config issues of every Git installation, so they are in
	// the status record also when no repository record carries them.
	systemConfigFileIssues []gitHooksConfigFileIssue
}

// recordSystemConfigState copies the default Apple Git selection and the system config issues of the
// run into the status counters. Call rc.systemConfig() or rc.selectDefaultGitInstall() first. This
// method reads no file.
func (s *gitHooksStats) recordSystemConfigState(rc *runConfigCache) {
	s.defaultGitInstall = rc.defaultInstall
	s.xcodeSelectLinkError = rc.xcodeSelectLinkErr
	s.systemConfigFileIssues = slices.Clone(rc.systemConfigFileIssues)
}

func (s *gitHooksStats) observeEmittedRecord(record types.Record) {
	s.evidenceRecords++
	recordType, _ := record.Data["record_kind"].(string)
	switch recordType {
	case "repository":
		s.repositories++
		s.hookReadErrors += gitHooksDataInt(record.Data, "hooks_read_error_count")
		s.hookDirectoryErrors += gitHooksDataInt(record.Data, "hooks_dir_read_error_count")
		s.modulesWalkErrors += gitHooksDataInt(record.Data, "modules_walk_error_count")
		if truncated, _ := record.Data["core_hooks_path_config_truncated"].(bool); truncated {
			s.configTruncatedRepositories++
		}
		if invalid, _ := record.Data["core_hooks_path_config_error"].(bool); invalid {
			s.configErrorRepositories++
		}
		if _, ok := record.Data["config_file_issues"]; ok {
			s.configFileIssueRepositories++
		}
		if _, exists := record.Data["commondir_error"]; exists {
			s.commondirErrors++
		}
	case "hook":
		// Per-repository hook failures are counted exactly on their repository
		// record. Shared global or system hooks have no repository_path, so
		// count their read and not-directory failures from the hook placeholder
		// itself. Both fields on one placeholder still describe one failure.
		if _, perRepository := record.Data["repository_path"]; !perRepository {
			_, readFailed := record.Data["read_error"]
			_, notDirectory := record.Data["not_directory"]
			if readFailed || notDirectory {
				s.sharedHookReadErrors++
			}
		}
		if entryFile, ok := record.Data["entry_file"].(map[string]any); ok {
			if _, failed := entryFile["symlink_target_error"]; failed {
				s.hookSymlinkReadErrors++
			}
		}
		s.hooks++
	case "repo_resolve_error":
		s.resolveErrors++
	}
}

func (s *gitHooksStats) parserErrorCount() int {
	return s.hookReadErrors + s.hookDirectoryErrors + s.modulesWalkErrors +
		s.configTruncatedRepositories + s.configErrorRepositories + s.commondirErrors +
		s.sharedHookReadErrors + s.hookSymlinkReadErrors
}

func gitHooksDataInt(data map[string]any, key string) int {
	value, _ := data[key].(int)
	return value
}

const gitEntryRequiredMetadata = collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode

// gitEntryAccess pins the routed .git seed that was observed by the shared
// walker. Git-specific paths below the seed remain module-owned, but records
// must not join an old walker observation to a replacement seed.
type gitEntryAccess struct {
	file       *os.File
	path       string
	openedPath string
	before     collection.FileIdentity
	directory  bool
	symlink    bool
}

// gitHooksInterrupt is a test seam for the git_hooks system calls on evidence paths. Go sends SIGURG
// to preempt goroutines, and Darwin can then end one of these calls with EINTR. Each call repeats
// after EINTR (sysretry). A test can set gitHooksInterrupt. If it returns true for a call name and
// its path argument, that call returns EINTR and the system call does not run. The call names are
// "open", "fstat", "fstatat" and "lstat". For fstat, the path argument is "". The seam is nil in
// production, and it never changes the repeat.
var gitHooksInterrupt func(call, path string) bool

func gitHooksInterrupted(call, path string) bool {
	return gitHooksInterrupt != nil && gitHooksInterrupt(call, path)
}

// gitHooksOpen opens path with flags and repeats after EINTR.
func gitHooksOpen(ctx context.Context, path string, flags int) (int, error) {
	open := func() (int, error) {
		if gitHooksInterrupted("open", path) {
			return -1, unix.EINTR
		}
		return unix.Open(path, flags, 0)
	}
	fd, err := open()
	if err == unix.EINTR {
		return sysretry.AgainValue(ctx, open)
	}
	return fd, err
}

// gitHooksFstat is fstat that repeats after EINTR.
func gitHooksFstat(ctx context.Context, fd int, stat *unix.Stat_t) error {
	fstat := func() error {
		if gitHooksInterrupted("fstat", "") {
			return unix.EINTR
		}
		return unix.Fstat(fd, stat)
	}
	err := fstat()
	if err == unix.EINTR {
		return sysretry.Again(ctx, fstat)
	}
	return err
}

// gitHooksFstatat is fstatat that repeats after EINTR.
func gitHooksFstatat(ctx context.Context, dirfd int, path string, stat *unix.Stat_t, flags int) error {
	fstatat := func() error {
		if gitHooksInterrupted("fstatat", path) {
			return unix.EINTR
		}
		return unix.Fstatat(dirfd, path, stat, flags)
	}
	err := fstatat()
	if err == unix.EINTR {
		return sysretry.Again(ctx, fstatat)
	}
	return err
}

// gitHooksLstat is lstat that repeats after EINTR.
func gitHooksLstat(ctx context.Context, path string, stat *unix.Stat_t) error {
	lstat := func() error {
		if gitHooksInterrupted("lstat", path) {
			return unix.EINTR
		}
		return unix.Lstat(path, stat)
	}
	err := lstat()
	if err == unix.EINTR {
		return sysretry.Again(ctx, lstat)
	}
	return err
}

func openGitEntryCandidate(ctx context.Context, candidate collection.FilesystemCandidate) (*gitEntryAccess, error) {
	metadata := candidate.Metadata()
	if !metadata.Has(gitEntryRequiredMetadata) {
		var issues []string
		if !metadata.Has(collection.FilesystemMetadataDevice) {
			issues = append(issues, "missing_device")
		}
		if !metadata.Has(collection.FilesystemMetadataInode) {
			issues = append(issues, "missing_inode")
		}
		return nil, &collection.FileIntegrityError{
			Path: candidate.Path(), Stage: "git-entry-observation", Expected: candidate.Identity(), Issues: issues,
		}
	}

	path := candidate.Path()
	openedPath := path
	symlink := candidate.Type()&fs.ModeSymlink != 0
	if symlink {
		if err := validateGitEntrySymlink(ctx, candidate, "git-entry-pre-open"); err != nil {
			return nil, err
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			err = fmt.Errorf("git_hooks: resolve .git symlink %q: %w", path, err)
			if errors.Is(err, fs.ErrNotExist) {
				// The link itself can go away after the pre-open check: that
				// is a changed entry, not a missing target.
				if validationErr := validateGitEntrySymlink(ctx, candidate, "git-entry-dangling"); validationErr != nil {
					return nil, errors.Join(validationErr, err)
				}
				return nil, &gitEntryDanglingLinkError{err: err}
			}
			return nil, err
		}
		openedPath = filepath.Clean(resolved)
	}

	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if !symlink && candidate.Type().IsDir() {
		flags |= unix.O_DIRECTORY
	}
	fd, err := gitHooksOpen(ctx, openedPath, flags)
	if err != nil {
		var validationErr error
		if symlink {
			validationErr = validateGitEntrySymlink(ctx, candidate, "git-entry-open-failed")
		} else {
			validationErr = validateGitEntryPath(ctx, candidate, "git-entry-open-failed")
		}
		if validationErr != nil {
			return nil, errors.Join(validationErr, fmt.Errorf("git_hooks: open .git entry %q: %w", openedPath, err))
		}
		return nil, fmt.Errorf("git_hooks: open .git entry %q: %w", openedPath, err)
	}
	file := os.NewFile(uintptr(fd), openedPath)
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("git_hooks: create descriptor wrapper for .git entry %q", openedPath)
	}
	var stat unix.Stat_t
	if err := gitHooksFstat(ctx, fd, &stat); err != nil {
		return nil, errors.Join(
			fmt.Errorf("git_hooks: stat opened .git entry %q: %w", openedPath, err),
			file.Close(),
		)
	}
	identity := fileIdentityFromUnixStat(stat)
	modeType := uint32(stat.Mode) & uint32(unix.S_IFMT)
	directory := modeType == uint32(unix.S_IFDIR)
	if !directory && modeType != uint32(unix.S_IFREG) {
		return nil, errors.Join(
			fmt.Errorf("git_hooks: opened .git entry %q has unsupported mode %#o", openedPath, stat.Mode),
			file.Close(),
		)
	}
	if !symlink {
		issues := gitHooksFilesystemMetadataIssues(metadata, identity, directory)
		if candidate.Type().IsDir() != directory || !candidate.Type().IsDir() && !candidate.Type().IsRegular() {
			issues = append(issues, "entry_type_changed")
		}
		if len(issues) > 0 {
			return nil, errors.Join(
				&collection.FileIntegrityError{Path: path, Stage: "git-entry-open", Expected: candidate.Identity(), Observed: identity, Issues: issues},
				file.Close(),
			)
		}
	} else if err := validateGitEntrySymlink(ctx, candidate, "git-entry-post-open"); err != nil {
		return nil, errors.Join(err, file.Close())
	}

	return &gitEntryAccess{
		file: file, path: path, openedPath: openedPath, before: identity, directory: directory, symlink: symlink,
	}, nil
}

func (a *gitEntryAccess) probe(ctx context.Context) (gitEntryProbe, error) {
	if a.directory {
		var head unix.Stat_t
		headErr := gitHooksFstatat(ctx, int(a.file.Fd()), "HEAD", &head, 0)
		if headErr == nil {
			return gitEntryLikely, nil
		}
		var config unix.Stat_t
		configErr := gitHooksFstatat(ctx, int(a.file.Fd()), "config", &config, 0)
		if configErr == nil {
			return gitEntryLikely, nil
		}
		if !errors.Is(headErr, fs.ErrNotExist) {
			return gitEntryUnreadable, fmt.Errorf("git_hooks: stat .git HEAD in %q: %w", a.path, headErr)
		}
		if !errors.Is(configErr, fs.ErrNotExist) {
			return gitEntryUnreadable, fmt.Errorf("git_hooks: stat .git config in %q: %w", a.path, configErr)
		}
		return gitEntryNotGit, nil
	}
	var buf [64]byte
	n, err := a.file.ReadAt(buf[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return gitEntryUnreadable, fmt.Errorf("git_hooks: read .git entry %q: %w", a.path, err)
	}
	if bytes.Contains(buf[:n], []byte("gitdir:")) {
		return gitEntryLikely, nil
	}
	return gitEntryNotGit, nil
}

func (a *gitEntryAccess) resolveGitDirectory() (string, error) {
	if a.directory {
		return a.path, nil
	}
	return parseOpenedGitDirPointer(a.file, a.path)
}

func (a *gitEntryAccess) validateAndClose(ctx context.Context, candidate collection.FilesystemCandidate, stage string) error {
	if a == nil {
		return nil
	}
	var validationErr error
	var descriptor unix.Stat_t
	if err := gitHooksFstat(ctx, int(a.file.Fd()), &descriptor); err != nil {
		validationErr = gitEntryStatIntegrityError(candidate, stage, collection.FileIdentity{}, "descriptor_stat_failed", err)
	} else {
		observed := fileIdentityFromUnixStat(descriptor)
		if issues := gitHooksIdentityIssues(a.before, observed, a.directory); len(issues) > 0 {
			validationErr = &collection.FileIntegrityError{
				Path: candidate.Path(), Stage: stage, Expected: a.before, Observed: observed, Issues: issues,
			}
		}
	}

	if a.symlink {
		validationErr = errors.Join(validationErr, validateGitEntrySymlink(ctx, candidate, stage+"-symlink"))
		var target unix.Stat_t
		if err := gitHooksLstat(ctx, a.openedPath, &target); err != nil {
			validationErr = errors.Join(validationErr,
				gitEntryStatIntegrityError(candidate, stage+"-target-path", collection.FileIdentity{}, "target_path_stat_failed", err))
		} else {
			observed := fileIdentityFromUnixStat(target)
			issues := gitHooksIdentityIssues(a.before, observed, a.directory)
			if uint32(target.Mode)&uint32(unix.S_IFMT) == uint32(unix.S_IFLNK) {
				issues = append(issues, "target_path_became_symlink")
			}
			if len(issues) > 0 {
				validationErr = errors.Join(validationErr, &collection.FileIntegrityError{
					Path: a.openedPath, Stage: stage + "-target-path", Expected: a.before, Observed: observed, Issues: issues,
				})
			}
		}
	} else {
		var pathStat unix.Stat_t
		if err := gitHooksLstat(ctx, candidate.Path(), &pathStat); err != nil {
			validationErr = errors.Join(validationErr,
				gitEntryStatIntegrityError(candidate, stage+"-path", collection.FileIdentity{}, "path_stat_failed", err))
		} else {
			observed := fileIdentityFromUnixStat(pathStat)
			issues := gitHooksFilesystemMetadataIssues(candidate.Metadata(), observed, a.directory)
			issues = gitHooksAppendUniqueIssues(issues, gitHooksIdentityIssues(a.before, observed, a.directory))
			if len(issues) > 0 {
				validationErr = errors.Join(validationErr, &collection.FileIntegrityError{
					Path: candidate.Path(), Stage: stage + "-path", Expected: candidate.Identity(), Observed: observed,
					Issues: issues,
				})
			}
		}
	}
	if closeErr := a.file.Close(); closeErr != nil {
		validationErr = errors.Join(validationErr,
			gitEntryStatIntegrityError(candidate, stage, collection.FileIdentity{}, "close_failed", closeErr))
	}
	return validationErr
}

func validateGitEntrySymlink(ctx context.Context, candidate collection.FilesystemCandidate, stage string) error {
	var stat unix.Stat_t
	if err := gitHooksLstat(ctx, candidate.Path(), &stat); err != nil {
		return gitEntryStatIntegrityError(candidate, stage, collection.FileIdentity{}, "symlink_lstat_failed", err)
	}
	observed := fileIdentityFromUnixStat(stat)
	issues := gitHooksFilesystemMetadataIssues(candidate.Metadata(), observed, false)
	if uint32(stat.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFLNK) {
		issues = append(issues, "entry_type_changed")
	}
	target, err := os.Readlink(candidate.Path())
	if err != nil {
		return &collection.FileIntegrityError{
			Path: candidate.Path(), Stage: stage, Expected: candidate.Identity(), Observed: observed,
			Issues: append(issues, "symlink_read_failed"), Err: err,
		}
	}
	if candidate.SymlinkTarget() == "" {
		issues = append(issues, "missing_observed_symlink_target")
	} else if target != candidate.SymlinkTarget() {
		issues = append(issues, "symlink_target_changed")
	}
	if len(issues) > 0 {
		return &collection.FileIntegrityError{
			Path: candidate.Path(), Stage: stage, Expected: candidate.Identity(), Observed: observed, Issues: issues,
		}
	}
	return nil
}

func validateGitEntryPath(ctx context.Context, candidate collection.FilesystemCandidate, stage string) error {
	var stat unix.Stat_t
	if err := gitHooksLstat(ctx, candidate.Path(), &stat); err != nil {
		return gitEntryStatIntegrityError(candidate, stage, collection.FileIdentity{}, "path_stat_failed", err)
	}
	observed := fileIdentityFromUnixStat(stat)
	directory := uint32(stat.Mode)&uint32(unix.S_IFMT) == uint32(unix.S_IFDIR)
	issues := gitHooksFilesystemMetadataIssues(candidate.Metadata(), observed, directory)
	if candidate.Type().IsDir() != directory || !candidate.Type().IsDir() && !candidate.Type().IsRegular() {
		issues = append(issues, "entry_type_changed")
	}
	if len(issues) == 0 {
		return nil
	}
	return &collection.FileIntegrityError{
		Path: candidate.Path(), Stage: stage, Expected: candidate.Identity(), Observed: observed, Issues: issues,
	}
}

func gitEntryStatIntegrityError(
	candidate collection.FilesystemCandidate,
	stage string,
	observed collection.FileIdentity,
	issue string,
	err error,
) error {
	return &collection.FileIntegrityError{
		Path: candidate.Path(), Stage: stage, Expected: candidate.Identity(), Observed: observed, Issues: []string{issue}, Err: err,
	}
}

func gitHooksFilesystemMetadataIssues(
	expected collection.FilesystemMetadata,
	observed collection.FileIdentity,
	directory bool,
) []string {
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
		{collection.FilesystemMetadataUID, identity.UID != observed.UID, "uid_changed"},
		{collection.FilesystemMetadataGID, identity.GID != observed.GID, "gid_changed"},
		{collection.FilesystemMetadataLogicalSize, identity.Size != observed.Size, "size_changed"},
		{collection.FilesystemMetadataFlags, identity.Flags != observed.Flags, "flags_changed"},
		{collection.FilesystemMetadataModificationTime, identity.MTimeSec != observed.MTimeSec || identity.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{collection.FilesystemMetadataChangeTime, identity.CTimeSec != observed.CTimeSec || identity.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{collection.FilesystemMetadataBirthTime, identity.BTimeSec != observed.BTimeSec || identity.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	if !directory {
		checks = append(checks, struct {
			field   collection.FilesystemMetadataField
			changed bool
			issue   string
		}{collection.FilesystemMetadataLinkCount, identity.LinkCount != observed.LinkCount, "link_count_changed"})
	}
	var issues []string
	for _, check := range checks {
		if expected.Has(check.field) && check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func gitHooksIdentityIssues(expected, observed collection.FileIdentity, directory bool) []string {
	checks := []struct {
		changed bool
		issue   string
	}{
		{expected.Device != observed.Device, "device_changed"},
		{expected.Inode != observed.Inode, "inode_changed"},
		{expected.Generation != observed.Generation, "generation_changed"},
		{expected.Mode != observed.Mode, "mode_changed"},
		{expected.UID != observed.UID, "uid_changed"},
		{expected.GID != observed.GID, "gid_changed"},
		{expected.Size != observed.Size, "size_changed"},
		{expected.Flags != observed.Flags, "flags_changed"},
		{expected.MTimeSec != observed.MTimeSec || expected.MTimeNsec != observed.MTimeNsec, "mtime_changed"},
		{expected.CTimeSec != observed.CTimeSec || expected.CTimeNsec != observed.CTimeNsec, "ctime_changed"},
		{expected.BTimeSec != observed.BTimeSec || expected.BTimeNsec != observed.BTimeNsec, "birth_time_changed"},
	}
	if !directory {
		checks = append(checks, struct {
			changed bool
			issue   string
		}{expected.LinkCount != observed.LinkCount, "link_count_changed"})
	}
	var issues []string
	for _, check := range checks {
		if check.changed {
			issues = append(issues, check.issue)
		}
	}
	return issues
}

func gitHooksAppendUniqueIssues(issues, added []string) []string {
	for _, issue := range added {
		if !slices.Contains(issues, issue) {
			issues = append(issues, issue)
		}
	}
	return issues
}

// Stream consumes .git repository anchors from the shared Darwin filesystem
// provider. Git-specific config, worktree, submodule, and hook parsing remains
// local because those paths depend on the content of each routed anchor.
func (m gitHooksModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	log.Debug().Msg("git_hooks: starting collection")
	snapshot := collection.Snapshot{}
	if run != nil {
		snapshot = run.Snapshot()
	}
	hostname := snapshot.Hostname()
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:       gitHooksModuleName,
		Category:     gitHooksCategory,
		Hostname:     hostname,
		CollectionID: snapshot.CollectionID(),
	}, fn)
	stats := &gitHooksStats{}
	if ctx.Err() != nil {
		return finishGitHooks(ctx, st, stats, nil)
	}
	handle, err := run.Filesystem(m.Name())
	if err != nil {
		// No walk runs. Read the system config files for the default
		// installation and their issues.
		rc := newRunConfigCache()
		rc.systemConfig()
		stats.recordSystemConfigState(rc)
		return gitHooksSourceFailure(ctx, st, stats, "acquire", err)
	}

	seenWorkTrees := make(map[string]struct{})
	// runCfg holds run-level state shared across all repos: the system-config core.hooksPath (parsed
	// once), per-UID global-config results, and the dedup set of shared (global/system) hooksPath dirs
	// already emitted as shared hook records, so a fleet-wide hooks dir is inventoried only once.
	runCfg := newRunConfigCache()
	// Read every Git installation's system config once, before the walk, so the repository records
	// and default_git_install in the status record use the same read.
	runCfg.systemConfig()
	summary, consumeErr := handle.Consume(ctx, collection.FilesystemCallbacks{Candidate: func(candidate collection.FilesystemCandidate) error {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		stats.candidates++
		if candidate.ObservationError() != "" {
			stats.observationErrors++
		}

		workTree := filepath.Clean(filepath.Dir(candidate.Path()))
		gitEntryPath := candidate.Path()
		discoveryRoot := candidate.Root()
		emitCandidate := func(record types.Record) error {
			recordType, _ := record.Data["record_kind"].(string)
			if recordType == "repository" || recordType == "repo_resolve_error" {
				record.Data["filesystem_observation"] = candidate.ObservationData()
			}
			if err := st.Emit(record); err != nil {
				return err
			}
			stats.observeEmittedRecord(record)
			return nil
		}

		// absWT is the best-effort absolute work tree path used both for dedup and as the
		// repository_path on placeholder records when resolution fails partway through.
		absWT, err := filepath.Abs(workTree)
		if err != nil {
			log.Debug().Str("path", workTree).Err(err).Msg("git_hooks: cannot absolutize work tree")
			return emitResolvePlaceholder(ctx, emitCandidate, hostname, discoveryRoot, workTree, gitEntryPath, "abs_work_tree", err)
		}
		absWT = filepath.Clean(absWT)
		if ev, symErr := filepath.EvalSymlinks(absWT); symErr == nil {
			absWT = filepath.Clean(ev)
		}

		access, accessErr := openGitEntryCandidate(ctx, candidate)
		var danglingErr *gitEntryDanglingLinkError
		if errors.As(accessErr, &danglingErr) {
			// The target was not on the host at collection time: Kangal
			// describes the link and collects no repository for it (not
			// partial).
			log.Debug().Str("path", gitEntryPath).Err(accessErr).Msg("git_hooks: .git symlink target does not exist; excluded")
			return st.Exclude(danglingGitLinkExclusion(candidate, absWT, accessErr))
		}
		if accessErr != nil {
			resolveStage := "git_entry_unreadable"
			message := "git_hooks: cannot open routed .git entry"
			var integrityErr *collection.FileIntegrityError
			if errors.As(accessErr, &integrityErr) {
				resolveStage = "git_entry_integrity"
				message = "git_hooks: routed .git entry failed integrity validation"
			}
			log.Debug().Str("path", gitEntryPath).Err(accessErr).Msg(message)
			return emitResolvePlaceholder(ctx, emitCandidate, hostname, discoveryRoot, absWT, gitEntryPath, resolveStage, accessErr)
		}
		emitAccessFailure := func(resolveStage string, resolveErr error) error {
			if validationErr := access.validateAndClose(ctx, candidate, "git-entry-post-parse"); validationErr != nil {
				resolveStage = "git_entry_integrity"
				resolveErr = errors.Join(resolveErr, validationErr)
			}
			var integrityErr *collection.FileIntegrityError
			if errors.As(resolveErr, &integrityErr) {
				resolveStage = "git_entry_integrity"
			}
			return emitResolvePlaceholder(ctx, emitCandidate, hostname, discoveryRoot, absWT, gitEntryPath, resolveStage, resolveErr)
		}

		probe, probeErr := access.probe(ctx)
		switch probe {
		case gitEntryNotGit:
			if validationErr := access.validateAndClose(ctx, candidate, "git-entry-post-probe"); validationErr != nil {
				return emitResolvePlaceholder(ctx, emitCandidate, hostname, discoveryRoot, absWT, gitEntryPath, "git_entry_integrity", validationErr)
			}
			log.Debug().Str("path", gitEntryPath).Msg("git_hooks: skipping non-git path matching .git name")
			return nil
		case gitEntryUnreadable:
			log.Debug().Str("path", gitEntryPath).Err(probeErr).Msg("git_hooks: cannot read .git entry probe")
			return emitAccessFailure("git_entry_unreadable", probeErr)
		case gitEntryLikely:
			// Continue to the work-tree deduplication below.
		default:
			probeErr = fmt.Errorf("git_hooks: unexpected .git entry probe result %d", probe)
			log.Debug().Str("path", gitEntryPath).Err(probeErr).Msg("git_hooks: unexpected .git entry probe result")
			return emitAccessFailure("git_entry_unreadable", probeErr)
		}

		if _, duplicate := seenWorkTrees[absWT]; duplicate {
			if validationErr := access.validateAndClose(ctx, candidate, "git-entry-duplicate"); validationErr != nil {
				return emitResolvePlaceholder(ctx, emitCandidate, hostname, discoveryRoot, absWT, gitEntryPath, "git_entry_integrity", validationErr)
			}
			return st.Excluded("duplicate_repositories_excluded", gitEntryPath,
				"the .git entry resolves to the work tree of a repository that is already collected")
		}

		gitDir, err := access.resolveGitDirectory()
		if err != nil {
			log.Debug().Str("path", gitEntryPath).Msg("git_hooks: cannot resolve git directory")
			return emitAccessFailure("git_dir", err)
		}
		gitDir = canonicalOutputPath(commonGitDir(gitDir))
		if !gitDirLooksLikeRepo(gitDir) {
			resolveErr := fmt.Errorf("git_hooks: resolved git_dir %q has neither HEAD nor config", gitDir)
			log.Debug().Str("path", gitEntryPath).Err(resolveErr).Msg("git_hooks: resolved git_dir missing HEAD/config")
			return emitAccessFailure("looks_like_repo", resolveErr)
		}

		owners := newOwnerCache()
		candidateRunCfg := runCfg.clone()
		records, buildErr := buildRepoRecord(ctx, absWT, gitDir, discoveryRoot, hostname, owners, candidateRunCfg)
		if buildErr != nil {
			log.Debug().Err(buildErr).Msg("git_hooks: building record failed")
			return emitAccessFailure("build_record", buildErr)
		}
		if validationErr := access.validateAndClose(ctx, candidate, "git-entry-post-parse"); validationErr != nil {
			log.Debug().Str("path", gitEntryPath).Err(validationErr).Msg("git_hooks: routed .git entry changed during parsing")
			return emitResolvePlaceholder(ctx, emitCandidate, hostname, discoveryRoot, absWT, gitEntryPath, "git_entry_integrity", validationErr)
		}
		runCfg = candidateRunCfg

		// Mark the work tree before emission so a duplicate candidate cannot repeat
		// records after a callback failure.
		seenWorkTrees[absWT] = struct{}{}
		for _, record := range records {
			if err := emitCandidate(record); err != nil {
				return fmt.Errorf("git_hooks: emit record for %s: %w", absWT, err)
			}
		}
		return nil
	},
		// A path that the walker excluded by design, for example a
		// directory that macOS protects (collection.FilesystemIssueExclusion).
		Exclusion: func(exclusion collection.Exclusion) error {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			return st.Exclude(exclusion)
		},
	})
	stats.recordSystemConfigState(runCfg)

	// A walker prepare or walk failure goes only to
	// source_errors["filesystem"]. The provider owns it, so this module
	// writes no collection_error record for it.
	st.AddFilesystemSummary(summary)
	var sinkErr *collection.SinkError
	if errors.As(consumeErr, &sinkErr) || ctx.Err() != nil {
		return finishGitHooks(ctx, st, stats, consumeErr)
	}
	if consumeErr != nil {
		return gitHooksSourceFailure(ctx, st, stats, "consume", consumeErr)
	}

	log.Debug().Int("candidates_count", stats.candidates).Int("repositories_emitted", stats.repositories).Int("hooks_emitted", stats.hooks).Msg("git_hooks: collection complete")
	return finishGitHooks(ctx, st, stats, nil)
}

// gitHooksSourceFailure records a failed stage of the shared filesystem
// source. st.SourceFailure writes "<stage>: <err>" to
// source_errors["filesystem"] and emits one collection_error record. Then
// the status record follows. The module result is sourceErr.
func gitHooksSourceFailure(ctx context.Context, st *collection.Status, stats *gitHooksStats, stage string, sourceErr error) error {
	log.Debug().Err(sourceErr).Str("stage", stage).Msg("git_hooks: filesystem source failed")
	if err := st.SourceFailure("filesystem", "", stage, sourceErr); err != nil {
		return finishGitHooks(ctx, st, stats, err)
	}
	return finishGitHooks(ctx, st, stats, sourceErr)
}

// finishGitHooks writes the xcode-select failure, adds the module fields and
// writes the status record. st.SourceFailure emits the collection_error
// record of the xcode-select failure only while the context is live. After
// a cancel, the failure goes only to source_errors.
func finishGitHooks(ctx context.Context, st *collection.Status, stats *gitHooksStats, err error) error {
	if text := stats.xcodeSelectLinkError; text != "" {
		if ctx.Err() == nil {
			link := currentGitHooksSystemPaths().xcodeSelectLink
			if emitErr := st.SourceFailure("xcode-select", link, "readlink", errors.New(text)); emitErr != nil {
				err = emitErr
			}
		} else {
			st.SourceError("xcode-select", "readlink: "+text)
		}
	}
	addGitHooksStatus(st, stats)
	return st.Finish(ctx, err)
}

// gitHooksDanglingLinksCounter counts the routed .git symlinks whose target,
// or a component of the target, does not exist.
const gitHooksDanglingLinksCounter = "dangling_git_links_excluded"

// gitHooksDanglingLinkReason is the excluded_entry reason of such a link.
const gitHooksDanglingLinkReason = "the target of the .git symbolic link does not exist"

// gitEntryDanglingLinkError is the resolve error of a routed .git symlink
// whose target, or a component of the target, does not exist (ENOENT).
type gitEntryDanglingLinkError struct{ err error }

func (e *gitEntryDanglingLinkError) Error() string { return e.err.Error() }
func (e *gitEntryDanglingLinkError) Unwrap() error { return e.err }

// danglingGitLinkExclusion returns the excluded_entry of a routed .git
// symlink whose target does not exist. It keeps the link text, the target
// joined to the directory of the link (one lexical step), target_exists
// false (after Kangal followed every link of the chain), the
// error text, the file object of the link from the walker and the walker
// observation, and repository_path, the absolute work tree path, as a
// repo_resolve_error record has it.
func danglingGitLinkExclusion(candidate collection.FilesystemCandidate, repoPath string, resolveErr error) collection.Exclusion {
	path := candidate.Path()
	// The pre-open check (validateGitEntrySymlink) makes sure the link text
	// is present.
	target := candidate.SymlinkTarget()
	resolved := target
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(filepath.Dir(path), resolved)
	}
	fields := map[string]any{
		"repository_path":         repoPath,
		"symlink_target":          target,
		"symlink_target_resolved": filepath.Clean(resolved),
		"target_exists":           false,
		"target_error":            resolveErr.Error(),
		"file":                    collection.FileObject(path, collection.FileSourceWalker, candidate.Metadata(), collection.FileObjectOptions{SymlinkTarget: target}),
		"filesystem_observation":  candidate.ObservationData(),
	}
	return collection.Exclusion{Counter: gitHooksDanglingLinksCounter, Path: path, Reason: gitHooksDanglingLinkReason, Fields: fields}
}

// addGitHooksStatus adds the module counters, the default Git installation
// and the system config issues to the status record.
func addGitHooksStatus(st *collection.Status, stats *gitHooksStats) {
	for _, counter := range []struct {
		name  string
		value int
	}{
		{"candidates_count", stats.candidates},
		{"evidence_emitted", stats.evidenceRecords},
		{"repositories_emitted", stats.repositories},
		{"hooks_emitted", stats.hooks},
		{"resolve_errors", stats.resolveErrors},
		{"observation_errors", stats.observationErrors},
		// st.Excluded adds each duplicate; 0 creates the key.
		{"duplicate_repositories_excluded", 0},
		{gitHooksDanglingLinksCounter, 0},
		{"parser_errors", stats.parserErrorCount()},
		{"hook_read_errors", stats.hookReadErrors},
		{"hook_directory_errors", stats.hookDirectoryErrors},
		{"modules_walk_errors", stats.modulesWalkErrors},
		{"config_truncated_skipped", stats.configTruncatedRepositories},
		{"config_errors", stats.configErrorRepositories},
		{"config_file_errors", stats.configFileIssueRepositories},
		{"commondir_errors", stats.commondirErrors},
		{"shared_hook_read_errors", stats.sharedHookReadErrors},
		{"hook_symlink_read_errors", stats.hookSymlinkReadErrors},
	} {
		st.Add(counter.name, counter.value)
	}
	if stats.defaultGitInstall != "" {
		st.Set("default_git_install", stats.defaultGitInstall)
	}
	for _, issue := range stats.systemConfigFileIssues {
		st.Issue(collection.Issue{Kind: "system_config", Path: issue.path, Error: issue.err})
	}
}

// newGitHooksRecord builds a types.Record envelope with the module's six constant fields (Module,
// Category, Tool, ToolVersion) plus Collected (time.Now().UTC(), evaluated once per record here),
// leaving the caller to supply the per-record Hostname, SourcePath, EventTime, EventTimeDesc, Username,
// and Data. EventTime is the zero value for records with no logical event time (placeholders/diagnostics);
// Username is "" when not applicable.
func newGitHooksRecord(hostname, sourcePath string, eventTime time.Time, eventTimeDesc, username string, data map[string]any) types.Record {
	return types.Record{
		Module:        gitHooksModuleName,
		Category:      gitHooksCategory,
		Hostname:      hostname,
		Username:      username,
		Collected:     time.Now().UTC(),
		EventTime:     eventTime,
		EventTimeDesc: eventTimeDesc,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

// emitResolvePlaceholder emits a minimal placeholder repository record when a repo cannot be
// fully resolved, so the failure is recorded in the output JSONL rather than dropped silently.
// resolveStage is one of, in pipeline order, "abs_work_tree",
// "git_entry_integrity", "git_entry_unreadable", "git_dir",
// "looks_like_repo", "build_record". It honours context cancellation by
// returning ctx.Err() before calling fn.
func emitResolvePlaceholder(ctx context.Context, fn func(types.Record) error, hostname, discoveryRoot, repoPath, gitEntryPath, resolveStage string, resolveErr error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Defensive: every current caller passes a non-nil error, but guard so a future caller that
	// passes nil cannot panic here and abort the whole module walk.
	resolveErrStr := ""
	if resolveErr != nil {
		resolveErrStr = resolveErr.Error()
	}
	data := map[string]any{
		"record_kind":     "repo_resolve_error",
		"repository_path": repoPath,
		"git_entry_path":  gitEntryPath,
		"discovery_root":  discoveryRoot,
		"resolve_stage":   resolveStage,
		"resolve_error":   resolveErrStr,
	}
	var integrityErr *collection.FileIntegrityError
	if errors.As(resolveErr, &integrityErr) {
		data["integrity_error"] = true
		data["integrity_issues"] = slices.Clone(integrityErr.Issues)
		if !integrityErr.Observed.IsZero() {
			data["observed_file"] = fileObjectFromIdentity(integrityErr.Path, gitEntryObservedSource(integrityErr.Stage),
				integrityErr.Observed, collection.FileObjectOptions{})
		}
	}
	return fn(newGitHooksRecord(hostname, repoPath, time.Time{},
		"git_hooks: repository resolution failed; no event time available", "", data))
}

// gitEntryObservedSource returns the file object source of the observed
// identity of a .git integrity failure. The stages below compare the fstat of
// the opened descriptor; every other stage compares an lstat of a path.
func gitEntryObservedSource(stage string) string {
	switch stage {
	case "git-entry-open", "git-entry-post-parse", "git-entry-post-probe", "git-entry-duplicate":
		return collection.FileSourceFstat
	default:
		return collection.FileSourceLstat
	}
}

// gitEntryProbe classifies a case-folded ".git" path (APFS is often case-insensitive) into one of
// three outcomes — gitEntryLikely (looks like Git metadata), gitEntryNotGit (genuinely not Git),
// gitEntryUnreadable (Git metadata we could not read) — so the caller can distinguish "nothing
// there" from a read failure, the latter of which must not be dropped silently. gitEntryUnreadable
// is possible for both .git FILES (open/read failure) and .git DIRECTORIES (a HEAD/config child
// stat failed with something other than fs.ErrNotExist, e.g. EACCES); see probeGitEntry.
type gitEntryProbe int

const (
	gitEntryNotGit     gitEntryProbe = iota // not Git metadata → skip silently (Debug log)
	gitEntryLikely                          // looks like a repo → proceed
	gitEntryUnreadable                      // exists but open/read failed → emit placeholder
)

// probeGitEntry classifies a case-folded ".git" path. For a .git file (!isDir) it distinguishes an
// open/read failure (gitEntryUnreadable, with the underlying error) from a readable file that is or
// is not a "gitdir:" pointer. For a .git directory it stats HEAD then config: if either stats OK it
// is gitEntryLikely; if either stat fails with something other than fs.ErrNotExist (e.g. EACCES on
// a mode-000 .git directory) it is gitEntryUnreadable with the underlying error, so an unreadable
// .git directory is never silently dropped; only when BOTH HEAD and config are
// fs.ErrNotExist is it gitEntryNotGit. This compatibility helper uses the same
// no-follow descriptor probe as the streamed candidate path.
func probeGitEntry(ctx context.Context, gitEntryPath string, isDir bool) (gitEntryProbe, error) {
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if isDir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := gitHooksOpen(ctx, gitEntryPath, flags)
	if err != nil {
		return gitEntryUnreadable, fmt.Errorf("git_hooks: open .git entry %q: %w", gitEntryPath, err)
	}
	f := os.NewFile(uintptr(fd), gitEntryPath)
	if f == nil {
		_ = unix.Close(fd)
		return gitEntryUnreadable, fmt.Errorf("git_hooks: create descriptor wrapper for .git entry %q", gitEntryPath)
	}
	probe, probeErr := (&gitEntryAccess{file: f, path: gitEntryPath, directory: isDir}).probe(ctx)
	if closeErr := f.Close(); closeErr != nil {
		probeErr = errors.Join(probeErr, fmt.Errorf("git_hooks: close .git entry %q: %w", gitEntryPath, closeErr))
		if probe == gitEntryNotGit {
			probe = gitEntryUnreadable
		}
	}
	return probe, probeErr
}

// Path normalization helpers — two variants with distinct contracts:
//   absCleanPath:        absolute + clean, no symlink resolution; preserves the original name used to reach the file.
//   canonicalOutputPath: absolute + clean + symlink-resolved; use for stable record field values (git_dir, hook_path, etc.).

// absCleanPath returns an absolute cleaned path (best effort). Unlike canonicalOutputPath it does
// not resolve symlinks, so the returned path preserves the original name used to reach the file.
func absCleanPath(p string) string {
	p = filepath.Clean(p)
	if filepath.IsAbs(p) {
		return p
	}
	if a, err := filepath.Abs(p); err == nil {
		return filepath.Clean(a)
	}
	return p
}

// canonicalOutputPath resolves symlinks for stable record paths (git_dir, hook_path, etc.).
func canonicalOutputPath(p string) string {
	p = absCleanPath(p)
	if ev, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(ev)
	}
	return p
}

func gitDirLooksLikeRepo(gitDir string) bool {
	gitDir = filepath.Clean(gitDir)
	if headFi, err := os.Stat(filepath.Join(gitDir, "HEAD")); err == nil && !headFi.IsDir() {
		return true
	}
	if cfgFi, err := os.Stat(filepath.Join(gitDir, "config")); err == nil && cfgFi.Mode().IsRegular() {
		return true
	}
	return false
}

func parseGitDirPointer(ctx context.Context, gitFile string) (string, error) {
	fd, err := gitHooksOpen(ctx, gitFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return "", fmt.Errorf("git_hooks: open .git pointer %q: %w", gitFile, err)
	}
	f := os.NewFile(uintptr(fd), gitFile)
	if f == nil {
		_ = unix.Close(fd)
		return "", fmt.Errorf("git_hooks: create descriptor wrapper for .git pointer %q", gitFile)
	}
	defer func() { _ = f.Close() }()
	return parseOpenedGitDirPointer(f, gitFile)
}

func parseOpenedGitDirPointer(f *os.File, gitFile string) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("git_hooks: seek .git pointer %q: %w", gitFile, err)
	}
	// bufio.Scanner's default MaxScanTokenSize is 64 KiB; a .git file with a longer
	// first line is malformed and returns bufio.ErrTooLong.
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", fmt.Errorf("git_hooks: read .git pointer %q: %w", gitFile, err)
		}
		return "", fmt.Errorf("git_hooks: empty .git file %q", gitFile)
	}
	line := strings.TrimSpace(sc.Text())
	const prefix = "gitdir:"
	if !strings.HasPrefix(line, prefix) {
		return "", fmt.Errorf("git_hooks: unexpected .git file first line in %q: %q", gitFile, line)
	}
	ref := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	if ref == "" {
		return "", fmt.Errorf("git_hooks: empty gitdir in .git file %q", gitFile)
	}
	if filepath.IsAbs(ref) {
		return filepath.Clean(ref), nil
	}
	base := filepath.Dir(gitFile)
	p := filepath.Join(base, ref)
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("git_hooks: absolutize gitdir target %q: %w", p, err)
	}
	return filepath.Clean(abs), nil
}

// commonGitDir maps linked worktree administrative dirs (.../.git/worktrees/<id>)
// to the shared repository directory .../.git so hooks and modules/**/hooks match
// Git's layout (hooks live in the common dir, not under worktrees/<id>).
func commonGitDir(gitDir string) string {
	gitDir = filepath.Clean(gitDir)
	parent := filepath.Dir(gitDir)
	grandparent := filepath.Dir(parent)
	if strings.EqualFold(filepath.Base(parent), "worktrees") && strings.EqualFold(filepath.Base(grandparent), ".git") {
		return filepath.Clean(filepath.Join(gitDir, "..", ".."))
	}
	return gitDir
}

// hooksBaseResolution is the result of resolveHooksBaseDir. base is always set: it is the hooks base
// directory to use. commondirErr is set when the commondir file is unreadable, empty, a symlink, a
// FIFO or another non-regular file. It is also set when the commondir target has no hooks/, modules/
// or config that validates. commonPath is the parsed target, set only in that last case, so the
// caller can report it.
type hooksBaseResolution struct {
	base         string
	commondirErr error
	commonPath   string
}

// resolveHooksBaseDir applies commondir (GIT_COMMON_DIR) when present, so hooks and modules paths
// match gitrepository-layout. The cases are:
//   - No commondir file: base is gitDir, with no error.
//   - The commondir file is unreadable, non-regular (symlink, FIFO), oversized or empty: base is
//     gitDir, and commondirErr records the failure.
//   - The target has no hooks/, modules/ or config that validates: base is the target, because the
//     redirect was requested. commondirErr and commonPath record the failure.
//   - The target validates: base is the target, with no error.
func resolveHooksBaseDir(ctx context.Context, gitDir string) hooksBaseResolution {
	gitDir = filepath.Clean(gitDir)
	commondirPath := filepath.Join(gitDir, "commondir")
	f, err := openGitHooksCommondir(ctx, commondirPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return hooksBaseResolution{base: gitDir}
		}
		log.Debug().Str("path", commondirPath).Err(err).Msg("git_hooks: read commondir failed")
		return hooksBaseResolution{
			base:         gitDir,
			commondirErr: fmt.Errorf("git_hooks: read commondir in %q: %w", gitDir, err),
		}
	}
	defer func() { _ = f.Close() }()
	// Bounded read mirroring probeGitEntry's pointer read: read at most one byte past the cap so an
	// oversized file is detectable (n > maxCommondirBytes) without using a truncated path. ReadFull
	// returns ErrUnexpectedEOF for a normal short file (< len(buf)) — that is success, not an error.
	var buf [maxCommondirBytes + 1]byte
	n, rerr := io.ReadFull(f, buf[:])
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		log.Debug().Str("path", commondirPath).Err(rerr).Msg("git_hooks: read commondir failed")
		return hooksBaseResolution{
			base:         gitDir,
			commondirErr: fmt.Errorf("git_hooks: read commondir in %q: %w", gitDir, rerr),
		}
	}
	if n > maxCommondirBytes {
		log.Debug().Int("max_bytes", maxCommondirBytes).Msg("git_hooks: commondir file exceeds byte cap")
		return hooksBaseResolution{
			base:         gitDir,
			commondirErr: fmt.Errorf("git_hooks: commondir file in %q exceeds %d bytes", gitDir, maxCommondirBytes),
		}
	}
	ref := strings.TrimSpace(string(buf[:n]))
	if ref == "" {
		return hooksBaseResolution{
			base:         gitDir,
			commondirErr: fmt.Errorf("git_hooks: commondir file in %q is empty", gitDir),
		}
	}
	var common string
	if filepath.IsAbs(ref) {
		common = filepath.Clean(ref)
	} else {
		common = filepath.Clean(filepath.Join(gitDir, ref))
	}
	if fi, err := os.Stat(filepath.Join(common, "hooks")); err == nil && fi.IsDir() {
		return hooksBaseResolution{base: common}
	}
	if fi, err := os.Stat(filepath.Join(common, "modules")); err == nil && fi.IsDir() {
		return hooksBaseResolution{base: common}
	}
	if fi, err := os.Stat(filepath.Join(common, "config")); err == nil && fi.Mode().IsRegular() {
		return hooksBaseResolution{base: common}
	}
	// The commondir target exists as a string but none of its expected layout entries
	// (hooks/, modules/, config) validate — e.g. an unreadable (EACCES) common dir. Use the
	// target as requested but surface that it could not be validated rather than silently
	// falling back to the local .git, which would hide hooks living under the common dir.
	return hooksBaseResolution{
		base:         common,
		commonPath:   common,
		commondirErr: fmt.Errorf("git_hooks: commondir target %q has no readable hooks/, modules/, or config", common),
	}
}

// openGitHooksCommondir opens a commondir file without following a final symlink and without blocking
// on a FIFO, then confirms that the descriptor is a regular file. Kangal only reads it. A missing file returns an
// error that matches fs.ErrNotExist.
func openGitHooksCommondir(ctx context.Context, commondirPath string) (*os.File, error) {
	fd, err := gitHooksOpen(ctx, commondirPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("git_hooks: open commondir %q: %w", commondirPath, err)
	}
	f := os.NewFile(uintptr(fd), commondirPath)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("git_hooks: create descriptor wrapper for commondir %q", commondirPath)
	}
	var stat unix.Stat_t
	if err := gitHooksFstat(ctx, fd, &stat); err != nil {
		return nil, errors.Join(fmt.Errorf("git_hooks: stat opened commondir %q: %w", commondirPath, err), f.Close())
	}
	if uint32(stat.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFREG) {
		return nil, errors.Join(fmt.Errorf("git_hooks: commondir %q is not a regular file (mode %#o)", commondirPath, stat.Mode), f.Close())
	}
	return f, nil
}

// coreHooksPathFileResult is the parsed core.hooksPath from a single config FILE, returned by
// parseLastCoreHooksPathFromFile. It aligns with the raw/defined/truncated/configError fields of
// scopeConfigResult (which accumulates these across a scope's files). truncated is set when the file
// was not consumed to EOF (a backstop tripped, or the file exists but could not be opened or read);
// configError when a parsed value was malformed or the target is not a regular file. fileIssues
// carries the error text of each of these cases, and of a failed readlink or a dangling symlink.
type coreHooksPathFileResult struct {
	raw         string
	defined     bool
	truncated   bool
	configError bool
	// fileIssues are the error texts for this file: an open or read failure, a non-regular target, a
	// failed readlink, a dangling symlink, or a byte or line limit that cut the scan. A text for a
	// symlinked file includes the symlink target. It is empty for a missing file that is not a symlink.
	fileIssues []string
	// symlinkTarget is the os.Readlink text when the config path is a symlink (one level, not
	// re-validated).
	symlinkTarget string
}

// gitHooksConfigFileIssue is one issue with a config file or a Git installation path: the path and the
// error text.
type gitHooksConfigFileIssue struct {
	path string
	err  string
}

// gitHooksConfigFileIssueRows converts issues to config_file_issues entries.
func gitHooksConfigFileIssueRows(issues []gitHooksConfigFileIssue) []map[string]any {
	rows := make([]map[string]any, 0, len(issues))
	for _, issue := range issues {
		rows = append(rows, map[string]any{"path": issue.path, "error": issue.err})
	}
	return rows
}

// appendGitHooksConfigFileIssue appends one issue per text for path, unless the same path and text
// are already listed.
func appendGitHooksConfigFileIssue(issues []gitHooksConfigFileIssue, path string, texts []string) []gitHooksConfigFileIssue {
	for _, text := range texts {
		issue := gitHooksConfigFileIssue{path: path, err: text}
		if !slices.Contains(issues, issue) {
			issues = append(issues, issue)
		}
	}
	return issues
}

// mergeGitHooksConfigFileIssues appends every entry of add that is not already listed.
func mergeGitHooksConfigFileIssues(issues []gitHooksConfigFileIssue, add ...[]gitHooksConfigFileIssue) []gitHooksConfigFileIssue {
	for _, list := range add {
		for _, issue := range list {
			if !slices.Contains(issues, issue) {
				issues = append(issues, issue)
			}
		}
	}
	return issues
}

// parseLastCoreHooksPathFromFile streams the whole config file line by line. It folds Git's
// backslash-newline continuations into logical lines, then applies the shared
// coreHooksPathParseState: the last hooksPath in [core] wins.
//
// truncated is set when the scan stops before EOF. The causes are: the total bytes exceed
// maxConfigScanBytes, a physical line exceeds maxConfigLineBytes (bufio.ErrTooLong), a continued
// logical line exceeds maxConfigLineBytes, or an open or read fails. A value past the cut is not
// visible, so the caller must report the uncertainty and not trust !defined.
//
// configError is set when a core.hooksPath value is malformed (for example an invalid escape). It is
// also set when the config path is a FIFO, directory or other non-regular file. Kangal follows
// symlinks, as Git does, but does not read a non-regular target.
func parseLastCoreHooksPathFromFile(cfgPath string) coreHooksPathFileResult {
	symlinkTarget, linkIssue := gitHooksConfigSymlinkTarget(cfgPath)
	var fileIssues []string
	if linkIssue != "" {
		fileIssues = append(fileIssues, linkIssue)
	}
	// withLink adds the symlink target to an issue text. config_symlink_target is set only for the
	// origin file, so the issue text carries the target for every other case.
	withLink := func(text string) string {
		if symlinkTarget == "" {
			return text
		}
		return text + fmt.Sprintf(" (symlink target %q)", symlinkTarget)
	}
	f, err := openGitHooksConfigFile(cfgPath)
	if err != nil {
		// A missing file, or a path with a non-directory parent, is "not defined here", as in Git.
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
			// A dangling symlink: keep the link evidence. ENOENT means the target is missing;
			// ENOTDIR means a component of the target path is not a directory.
			switch {
			case symlinkTarget == "":
			case errors.Is(err, fs.ErrNotExist):
				fileIssues = append(fileIssues, fmt.Sprintf("git_hooks: config symlink %q points to a missing target %q: %v", cfgPath, symlinkTarget, err))
			default:
				fileIssues = append(fileIssues, fmt.Sprintf("git_hooks: config symlink %q points to target %q, and a component of that path is not a directory: %v", cfgPath, symlinkTarget, err))
			}
			return coreHooksPathFileResult{fileIssues: fileIssues, symlinkTarget: symlinkTarget}
		}
		log.Debug().Str("path", cfgPath).Err(err).Msg("git_hooks: open config file failed")
		fileIssues = append(fileIssues, withLink(err.Error()))
		if errors.Is(err, errGitHooksConfigNotRegular) {
			// A non-regular target is not read: the value Git would read stays unknown.
			return coreHooksPathFileResult{configError: true, fileIssues: fileIssues, symlinkTarget: symlinkTarget}
		}
		// The file exists but is unreadable: a hooksPath in it may be hidden.
		return coreHooksPathFileResult{truncated: true, fileIssues: fileIssues, symlinkTarget: symlinkTarget}
	}
	defer func() { _ = f.Close() }()
	lineLimitIssue := withLink(fmt.Sprintf("git_hooks: config file %q has a line over the %d-byte line limit; the scan stopped there", cfgPath, maxConfigLineBytes))

	var src io.Reader = f
	if testGitHooksWrapConfigReader != nil {
		src = testGitHooksWrapConfigReader(src)
	}
	r := bufio.NewReaderSize(src, 64<<10)
	var st coreHooksPathParseState
	var consumed int64
	var logical []byte
	var inContinuation bool
	var truncated bool
	for {
		lineBytes, hasNewline, physicalBytes, readErr := readConfigPhysicalLine(r)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			// Any mid-scan error means the file was not read to EOF, so a core.hooksPath past the
			// failure point is invisible: mark truncated for ALL such errors, not only ErrTooLong.
			// A line longer than maxConfigLineBytes is malformed; keep the distinct Warn message.
			if errors.Is(readErr, bufio.ErrTooLong) {
				log.Debug().Str("path", cfgPath).Int("max_line_bytes", maxConfigLineBytes).Msg("git_hooks: config line exceeded length backstop; truncated")
				fileIssues = append(fileIssues, lineLimitIssue)
			} else {
				log.Debug().Str("path", cfgPath).Err(readErr).Msg("git_hooks: read config file failed")
				fileIssues = append(fileIssues, withLink(fmt.Errorf("git_hooks: read config file %q: %w", cfgPath, readErr).Error()))
			}
			truncated = true
			break
		}
		// Count the physical bytes read from the file against the total budget. Stop before
		// processing further once the DoS backstop is exceeded, marking the scan truncated.
		consumed += int64(physicalBytes)
		if consumed > int64(maxConfigScanBytes) {
			log.Debug().Str("path", cfgPath).Int("max_bytes", maxConfigScanBytes).Msg("git_hooks: config scan exceeded byte backstop; truncated")
			fileIssues = append(fileIssues, withLink(fmt.Sprintf("git_hooks: config file %q exceeds the %d-byte scan limit; the scan stopped there", cfgPath, maxConfigScanBytes)))
			truncated = true
			break
		}

		part, continued := splitConfigContinuation(lineBytes, hasNewline, inContinuation)
		if len(logical)+len(part) > maxConfigLineBytes {
			log.Debug().Str("path", cfgPath).Int("max_line_bytes", maxConfigLineBytes).Msg("git_hooks: logical config line exceeded length backstop; truncated")
			fileIssues = append(fileIssues, lineLimitIssue)
			truncated = true
			break
		}
		if inContinuation || continued {
			logical = append(logical, part...)
			if continued {
				inContinuation = true
				continue
			}
			st.consume(logical, cfgPath)
			logical = logical[:0]
			inContinuation = false
			continue
		}
		st.consume(part, cfgPath)
	}
	if !truncated && inContinuation {
		st.consume(logical, cfgPath)
	}
	for _, issue := range st.issues {
		fileIssues = append(fileIssues, withLink(issue))
	}
	return coreHooksPathFileResult{
		raw:           st.raw,
		defined:       st.defined,
		truncated:     truncated,
		configError:   st.configError,
		fileIssues:    fileIssues,
		symlinkTarget: symlinkTarget,
	}
}

// gitHooksConfigSymlinkTarget returns the os.Readlink text when cfgPath is a symlink, else "". The
// text is recorded as evidence only; the open that follows the link is what Kangal reads. A failed
// readlink returns an empty target and the Go error text as the issue.
func gitHooksConfigSymlinkTarget(cfgPath string) (target, issue string) {
	fi, err := os.Lstat(cfgPath)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return "", ""
	}
	readlink := os.Readlink
	if testGitHooksReadlink != nil {
		readlink = testGitHooksReadlink
	}
	target, err = readlink(cfgPath)
	if err != nil {
		log.Debug().Str("path", cfgPath).Err(err).Msg("git_hooks: cannot read config symlink target")
		return "", fmt.Errorf("git_hooks: read config symlink %q: %w", cfgPath, err).Error()
	}
	return target, ""
}

// errGitHooksConfigNotRegular marks a config path whose target is a FIFO, directory or other non-regular
// file. Kangal does not read it, and reports it as a config error.
var errGitHooksConfigNotRegular = errors.New("git_hooks: config path is not a regular file")

// openGitHooksConfigFile opens a Git config file without blocking on a FIFO, then confirms that the
// descriptor is a regular file. It follows a symlink, as Git does (for example a dotfile manager's
// ~/.gitconfig link); the post-open Fstat checks the target. A missing file returns an error that
// matches fs.ErrNotExist; a non-regular target returns an error that matches errGitHooksConfigNotRegular.
// The config parser has no module context, so the EINTR repeat uses context.Background() and stops
// after sysretry.Limit repeats.
func openGitHooksConfigFile(cfgPath string) (*os.File, error) {
	ctx := context.Background()
	fd, err := gitHooksOpen(ctx, cfgPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("git_hooks: open config file %q: %w", cfgPath, err)
	}
	f := os.NewFile(uintptr(fd), cfgPath)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("git_hooks: create descriptor wrapper for config file %q", cfgPath)
	}
	var stat unix.Stat_t
	if err := gitHooksFstat(ctx, fd, &stat); err != nil {
		return nil, errors.Join(fmt.Errorf("git_hooks: stat opened config file %q: %w", cfgPath, err), f.Close())
	}
	if uint32(stat.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFREG) {
		return nil, errors.Join(
			fmt.Errorf("%w: %q has mode %#o", errGitHooksConfigNotRegular, cfgPath, stat.Mode),
			f.Close(),
		)
	}
	return f, nil
}

func readConfigPhysicalLine(r *bufio.Reader) (line []byte, hasNewline bool, bytesRead int, err error) {
	for {
		frag, readErr := r.ReadSlice('\n')
		bytesRead += len(frag)
		if len(frag) > 0 {
			line = append(line, frag...)
		}
		switch {
		case readErr == nil:
			contentBytes := bytesRead - 1
			if contentBytes > 0 && line[len(line)-2] == '\r' {
				contentBytes--
			}
			if contentBytes > maxConfigLineBytes {
				return nil, false, bytesRead, bufio.ErrTooLong
			}
			hasNewline = true
			line = line[:len(line)-1]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			return line, hasNewline, bytesRead, nil
		case errors.Is(readErr, bufio.ErrBufferFull):
			if bytesRead > maxConfigLineBytes {
				return nil, false, bytesRead, bufio.ErrTooLong
			}
			continue
		case errors.Is(readErr, io.EOF):
			if bytesRead == 0 {
				return nil, false, 0, io.EOF
			}
			if bytesRead > maxConfigLineBytes {
				return nil, false, bytesRead, bufio.ErrTooLong
			}
			return line, false, bytesRead, nil
		default:
			return nil, false, bytesRead, readErr
		}
	}
}

func splitConfigContinuation(line []byte, hasNewline bool, inContinuation bool) (part []byte, continued bool) {
	continued = hasNewline && len(line) > 0 && line[len(line)-1] == '\\'
	if continued && !inContinuation && configLineStartsComment(line) {
		return line, false
	}
	if continued {
		line = line[:len(line)-1]
	}
	return line, continued
}

func configLineStartsComment(line []byte) bool {
	line = bytes.TrimSpace(line)
	return len(line) > 0 && (line[0] == '#' || line[0] == ';')
}

type coreHooksPathParseState struct {
	inCore      bool
	raw         string
	defined     bool
	configError bool
	// issues names each malformed core.hooksPath line, so a record can show which file has it.
	issues []string
}

func (st *coreHooksPathParseState) markConfigError() {
	st.raw = ""
	st.defined = false
	st.configError = true
}

func (st *coreHooksPathParseState) consume(line []byte, cfgPath string) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	if line[0] == '#' || line[0] == ';' {
		return
	}
	if line[0] == '[' {
		st.inCore = isCoreSectionHeader(line)
		return
	}
	if !st.inCore {
		return
	}
	k, rawVal, ok, malformedBareHooksPath := splitConfigKVLine(line)
	if malformedBareHooksPath {
		if cfgPath != "" {
			log.Debug().Str("path", cfgPath).Msg("git_hooks: parse core.hooksPath bare config line failed")
		}
		st.issues = append(st.issues, fmt.Sprintf("git_hooks: config file %q has a core.hooksPath line with extra text after the key", cfgPath))
		st.markConfigError()
		return
	}
	if !ok || !strings.EqualFold(k, "hookspath") {
		return
	}
	v, err := parseHooksPathAssignmentValue(rawVal)
	if err != nil {
		if cfgPath != "" {
			log.Debug().Str("path", cfgPath).Err(err).Msg("git_hooks: parse core.hooksPath config value failed")
		}
		st.issues = append(st.issues, fmt.Sprintf("git_hooks: config file %q has a malformed core.hooksPath value: %v", cfgPath, err))
		st.markConfigError()
		return
	}
	if st.configError {
		return
	}
	st.raw = v
	st.defined = true
}

func isCoreSectionHeader(line []byte) bool {
	const minCoreSectionLen = len("[core]")
	if len(line) < minCoreSectionLen || line[0] != '[' || line[len(line)-1] != ']' {
		return false
	}
	// No TrimSpace: git rejects "[ core ]" as a bad config line (config.c get_base_var
	// does not skip whitespace inside the brackets), so we must not treat it as "[core]".
	inner := string(line[1 : len(line)-1])
	return strings.EqualFold(inner, "core")
}

func splitConfigKVLine(line []byte) (key string, val string, ok bool, malformedBareHooksPath bool) {
	i := bytes.IndexByte(line, '=')
	if i < 0 {
		key = strings.TrimSpace(string(line))
		if strings.EqualFold(key, "hookspath") {
			return key, "", true, false
		}
		if bareHooksPathLineHasTrailingJunk(key) {
			return "hooksPath", "", false, true
		}
		return key, "", key != "", false
	}
	key = strings.TrimSpace(string(line[:i]))
	val = string(line[i+1:])
	return key, val, true, false
}

func bareHooksPathLineHasTrailingJunk(line string) bool {
	const key = "hookspath"
	if len(line) <= len(key) || !strings.EqualFold(line[:len(key)], key) {
		return false
	}
	switch line[len(key)] {
	case ' ', '\t', '#', ';':
		return true
	default:
		return false
	}
}

func parseHooksPathAssignmentValue(val string) (string, error) {
	val = strings.TrimSpace(val)
	if val == "" {
		return "", nil
	}
	return parseGitConfigValue(val)
}

func parseGitConfigValue(s string) (string, error) {
	out := make([]byte, 0, len(s))
	inQuote := false
	esc := false
	outsidePadding := 0
	appendQuoted := func(c byte) {
		out = append(out, c)
		outsidePadding = 0
	}
	appendUnquoted := func(c byte) {
		out = append(out, c)
		if c == ' ' || c == '\t' {
			outsidePadding++
			return
		}
		outsidePadding = 0
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			switch c {
			case 'n':
				if inQuote {
					appendQuoted('\n')
				} else {
					appendUnquoted('\n')
				}
			case 't':
				if inQuote {
					appendQuoted('\t')
				} else {
					appendUnquoted('\t')
				}
			case 'b':
				if inQuote {
					appendQuoted('\b')
				} else {
					appendUnquoted('\b')
				}
			case '\\':
				if inQuote {
					appendQuoted(c)
				} else {
					appendUnquoted(c)
				}
			case '"':
				if inQuote {
					appendQuoted(c)
				} else {
					appendUnquoted(c)
				}
			default:
				return "", fmt.Errorf("git config: invalid escape \\%c in value", c)
			}
			esc = false
			continue
		}
		switch {
		case c == '\\':
			esc = true
		case c == '"':
			inQuote = !inQuote
			if inQuote {
				outsidePadding = 0
			}
		case !inQuote && (c == '#' || c == ';'):
			if outsidePadding > 0 {
				out = out[:len(out)-outsidePadding]
				outsidePadding = 0
			}
			i = len(s)
		case inQuote:
			appendQuoted(c)
		default:
			appendUnquoted(c)
		}
	}
	if esc {
		return "", fmt.Errorf("git config: trailing backslash in value")
	}
	if inQuote {
		return "", fmt.Errorf("git config: unterminated double-quoted value")
	}
	if outsidePadding > 0 {
		out = out[:len(out)-outsidePadding]
	}
	return string(out), nil
}

// mergeCoreHooksPath reads [core] hooksPath from repository config. When hooks_base_dir differs from
// git_dir, hookBase/config ($GIT_COMMON_DIR) is read first; git_dir/config wins if it also defines hooksPath.
// Relative hooksPath values are resolved against workTree, matching Git's own resolution behaviour.
// Includes directive (include.path / includeIf) are not followed; only the named config files are read.
func mergeCoreHooksPath(gitDir, hookBase, workTree string) hooksPathConfig {
	var out hooksPathConfig
	cfgGit := filepath.Join(gitDir, "config")
	cfgBase := filepath.Join(hookBase, "config")
	var raw string
	var defined bool
	var origin string
	var truncated bool
	var configError bool
	var originLink string
	var fileIssues []gitHooksConfigFileIssue
	if filepath.Clean(cfgGit) == filepath.Clean(cfgBase) {
		g := parseLastCoreHooksPathFromFile(cfgGit)
		raw, defined, truncated, configError = g.raw, g.defined, g.truncated, g.configError
		fileIssues = appendGitHooksConfigFileIssue(fileIssues, cfgGit, g.fileIssues)
		if defined {
			origin, originLink = cfgGit, g.symlinkTarget
		}
	} else {
		base := parseLastCoreHooksPathFromFile(cfgBase)
		git := parseLastCoreHooksPathFromFile(cfgGit)
		truncated = base.truncated || git.truncated
		configError = base.configError || git.configError
		fileIssues = appendGitHooksConfigFileIssue(fileIssues, cfgBase, base.fileIssues)
		fileIssues = appendGitHooksConfigFileIssue(fileIssues, cfgGit, git.fileIssues)
		switch {
		case git.defined:
			raw, defined, origin, originLink = git.raw, true, cfgGit, git.symlinkTarget
		case base.defined:
			raw, defined, origin, originLink = base.raw, true, cfgBase, base.symlinkTarget
		}
	}
	// A config error in one file does not remove a value parsed from the other file: keep the value
	// and mark the error, so active_by_git is uncertain but the directory is still inventoried.
	if !defined {
		// Preserve the truncation signal even when no hooksPath was seen in the read portion:
		// a hooksPath defined past the cut would be invisible, so the caller must not treat
		// !defined as a definitive "hooksPath unset".
		return hooksPathConfig{configTruncated: truncated, configError: configError, configFileIssues: fileIssues}
	}
	out.raw = raw
	out.defined = true
	out.origin = origin
	out.originSymlinkTarget = originLink
	out.configTruncated = truncated
	out.configError = configError
	out.configFileIssues = fileIssues
	cooked := out.raw
	if cooked == "" {
		// An empty hooksPath value (e.g. "hooksPath = ") is treated as unset:
		// Git falls back to the default hooks dir. Return zero to preserve this semantic
		// (but keep the truncation signal, as with the !defined path above).
		return hooksPathConfig{configTruncated: truncated, configError: configError, configFileIssues: fileIssues}
	}
	if isDevNullHooksPath(cooked) {
		out.disabled = true
		return out
	}
	if filepath.IsAbs(cooked) {
		out.resolved = filepath.Clean(cooked)
	} else {
		out.resolved = filepath.Clean(filepath.Join(workTree, cooked))
	}
	if out.resolved != "" {
		out.resolved = canonicalOutputPath(out.resolved)
	}
	return out
}

func isDevNullHooksPath(s string) bool {
	return filepath.Clean(s) == filepath.Clean(os.DevNull)
}

// scopeConfigResult is the parsed core.hooksPath from a single configuration scope (system or a
// per-UID global), computed once and cached on runConfigCache. raw/defined/truncated/configError
// mirror parseLastCoreHooksPathFromFile's return for the winning file within that scope (last-defined
// wins among a scope's candidate files). consulted is false only for a global scope whose owner home
// dir could not be resolved, so that scope is reported as "not searched" rather than "searched, empty".
type scopeConfigResult struct {
	raw         string
	defined     bool
	truncated   bool
	configError bool
	consulted   bool
	origin      string // config file that supplied the winning (last-defined-wins) value
	// originSymlinkTarget is the os.Readlink text when origin is a symlink.
	originSymlinkTarget string
	// configFileIssues lists the issues of the scope's files and, for a system scope, of the Git
	// installation paths.
	configFileIssues []gitHooksConfigFileIssue
}

// runConfigCache holds run-level state that every repository in one Stream shares. It holds the
// system config of each Git installation (parsed once per run), and the global config and home dir
// of each owner UID (resolved once per UID). It also holds the dedup set of shared (global or
// system) hooksPath directories that are already emitted as shared hook records. A shared hooksPath dir (e.g. a fleet-wide
// /usr/local/dd/global_hooks) is inventoried exactly once across the whole run rather than re-scanned
// and re-hashed per repo. The walk is single-goroutine sequential (Stream walks roots sequentially and
// invokes the per-.git callback inline; ownerCache is per repo with no concurrency), so no mutex is
// needed.
type runConfigCache struct {
	systemComputed bool
	system         scopeConfigResult
	// systemInstalls holds each Git installation's parsed system scope, in gitHooksSystemInstalls
	// order. system is the entry for the default Apple Git installation.
	systemInstalls []gitHooksSystemInstallResult
	// otherSystemTruncated and otherSystemError are true when a non-default installation's system
	// config was truncated or had a config error.
	otherSystemTruncated bool
	otherSystemError     bool
	// systemDiffers is true when the present Git installations do not agree on the system-scope
	// core.hooksPath value, or one installation is truncated or invalid.
	systemDiffers bool
	// defaultInstall and xcodeSelectLinkErr record the default Apple Git selection for the status
	// record.
	defaultInstall     string
	xcodeSelectLinkErr string
	// systemConfigFileIssues merges the issues of every installation, once per run.
	systemConfigFileIssues []gitHooksConfigFileIssue
	globalByUID            map[uint64]scopeConfigResult
	homeByUID              map[uint64]string // resolved home dir per owner UID; "" when unresolved (cached)
	homeResolved           map[uint64]bool   // whether homeByUID[uid] has been computed (distinguishes "" from "not yet")
	emittedShared          map[string]struct{}
}

func newRunConfigCache() *runConfigCache {
	return &runConfigCache{
		globalByUID:   make(map[uint64]scopeConfigResult),
		homeByUID:     make(map[uint64]string),
		homeResolved:  make(map[uint64]bool),
		emittedShared: make(map[string]struct{}),
	}
}

func (rc *runConfigCache) clone() *runConfigCache {
	return &runConfigCache{
		systemComputed:         rc.systemComputed,
		system:                 rc.system,
		systemInstalls:         slices.Clone(rc.systemInstalls),
		otherSystemTruncated:   rc.otherSystemTruncated,
		otherSystemError:       rc.otherSystemError,
		systemDiffers:          rc.systemDiffers,
		defaultInstall:         rc.defaultInstall,
		xcodeSelectLinkErr:     rc.xcodeSelectLinkErr,
		systemConfigFileIssues: slices.Clone(rc.systemConfigFileIssues),
		globalByUID:            maps.Clone(rc.globalByUID),
		homeByUID:              maps.Clone(rc.homeByUID),
		homeResolved:           maps.Clone(rc.homeResolved),
		emittedShared:          maps.Clone(rc.emittedShared),
	}
}

// gitHooksSystemInstallResult is one Git installation's parsed system scope.
type gitHooksSystemInstallResult struct {
	install string
	present bool
	result  scopeConfigResult
}

// selectDefaultGitInstall sets the default Apple Git selection without reading any config file.
// It keeps the issues of the installation path checks.
func (rc *runConfigCache) selectDefaultGitInstall() {
	installs, _ := rc.applyGitInstallSelection()
	for _, install := range installs {
		rc.systemConfigFileIssues = mergeGitHooksConfigFileIssues(rc.systemConfigFileIssues, install.issues)
	}
}

// applyGitInstallSelection runs the installation path checks and records the default Apple Git
// selection. It returns the installations and the index of the default one.
func (rc *runConfigCache) applyGitInstallSelection() ([]gitHooksInstallSystemConfig, int) {
	installs, defaultIndex, linkErr := gitHooksSystemInstalls(currentGitHooksSystemPaths())
	rc.defaultInstall = installs[defaultIndex].install
	if linkErr != nil {
		rc.xcodeSelectLinkErr = linkErr.Error()
	}
	return installs, defaultIndex
}

// systemConfig returns the default Apple Git installation's parsed system-scope core.hooksPath. It
// parses every installation's system config once per run.
func (rc *runConfigCache) systemConfig() scopeConfigResult {
	if rc.systemComputed {
		return rc.system
	}
	installs, defaultIndex := rc.applyGitInstallSelection()
	// Several installations read the same file (both Apple installations read /etc/gitconfig):
	// parse each path once per run, so every installation sees the same content.
	parsed := make(map[string]coreHooksPathFileResult)
	parseOnce := func(path string) coreHooksPathFileResult {
		if fr, ok := parsed[path]; ok {
			return fr
		}
		fr := parseLastCoreHooksPathFromFile(path)
		parsed[path] = fr
		return fr
	}
	rc.systemInstalls = make([]gitHooksSystemInstallResult, 0, len(installs))
	for i, install := range installs {
		res := parseGitHooksScopeConfigFiles(install.files, parseOnce)
		res.consulted = true
		if len(install.issues) > 0 {
			// The installation state is unknown: report it like a broken system file.
			res.configError = true
			// Build a new slice: do not append into the backing array of install.issues.
			res.configFileIssues = mergeGitHooksConfigFileIssues(nil, install.issues, res.configFileIssues)
		}
		rc.systemInstalls = append(rc.systemInstalls, gitHooksSystemInstallResult{install: install.install, present: install.present, result: res})
		if i == defaultIndex {
			rc.system = res
			continue
		}
		rc.otherSystemTruncated = rc.otherSystemTruncated || res.truncated
		rc.otherSystemError = rc.otherSystemError || res.configError
	}
	rc.systemDiffers = gitHooksSystemValuesDiffer(rc.systemInstalls)
	// Merge the system issues once per run: every repository record and the status record use them.
	rc.systemConfigFileIssues = nil
	for _, install := range rc.systemInstalls {
		rc.systemConfigFileIssues = mergeGitHooksConfigFileIssues(rc.systemConfigFileIssues, install.result.configFileIssues)
	}
	rc.systemComputed = true
	return rc.system
}

// gitHooksSystemValuesDiffer reports whether the present Git installations have different system-scope
// core.hooksPath values. An unset or empty value counts as one value. An installation with a truncated
// or invalid file also counts as different: its value is unknown.
func gitHooksSystemValuesDiffer(installs []gitHooksSystemInstallResult) bool {
	seen := make(map[string]struct{})
	for _, install := range installs {
		res := install.result
		if res.truncated || res.configError {
			return true
		}
		if !install.present {
			continue
		}
		value := ""
		if res.defined {
			value = res.raw
			if isDevNullHooksPath(value) {
				value = os.DevNull
			}
		}
		seen[value] = struct{}{}
	}
	return len(seen) > 1
}

// homeDir returns the work-tree owner's home dir, resolved once per UID. The bool is false when the
// owner's home could not be resolved (the user record is absent or has an empty home), in which case
// the global scope is reported as "not consulted" for that repo.
func (rc *runConfigCache) homeDir(uid uint64) (string, bool) {
	if rc.homeResolved[uid] {
		home := rc.homeByUID[uid]
		return home, home != ""
	}
	rc.homeResolved[uid] = true
	if testHomeDirForUID != nil {
		home, ok := testHomeDirForUID(uid)
		if !ok || home == "" {
			rc.homeByUID[uid] = ""
			return "", false
		}
		rc.homeByUID[uid] = home
		return home, true
	}
	u, err := user.LookupId(strconv.FormatUint(uid, 10))
	if err != nil || u.HomeDir == "" {
		// Surface at Warn: when the owner's home can't be resolved, global-scope core.hooksPath is
		// not consulted for any repo owned by this UID (and "global" is dropped from
		// core_hooks_path_scopes_searched), so the omission must be visible, not silent.
		if err != nil {
			log.Debug().Err(err).Msg("git_hooks: cannot resolve owner home; global core.hooksPath scope not consulted")
		} else {
			log.Debug().Msg("git_hooks: owner has no home directory; global core.hooksPath scope not consulted")
		}
		rc.homeByUID[uid] = ""
		return "", false
	}
	rc.homeByUID[uid] = u.HomeDir
	return u.HomeDir, true
}

// globalConfig returns the parsed global-scope core.hooksPath for the work-tree owner's UID, computed
// once per UID. When the owner's home cannot be resolved the result has consulted=false (the caller
// then omits "global" from scopes_searched).
func (rc *runConfigCache) globalConfig(uid uint64) scopeConfigResult {
	if r, ok := rc.globalByUID[uid]; ok {
		return r
	}
	var res scopeConfigResult
	home, ok := rc.homeDir(uid)
	if !ok {
		res.consulted = false
		rc.globalByUID[uid] = res
		return res
	}
	// Git reads $XDG_CONFIG_HOME/git/config then ~/.gitconfig, with ~/.gitconfig winning; we mirror
	// that order (last-defined-wins) anchored at the resolved home dir.
	res = parseScopeConfigFiles([]string{
		filepath.Join(home, ".config", "git", "config"),
		filepath.Join(home, ".gitconfig"),
	})
	res.consulted = true
	rc.globalByUID[uid] = res
	return res
}

// parseScopeConfigFiles parses the given config files in order, applying last-defined-wins so a later
// file's core.hooksPath overrides an earlier one (matching Git's within-scope precedence). truncated
// and configError accumulate across all consulted files. A missing file is simply "not defined here".
func parseScopeConfigFiles(files []string) scopeConfigResult {
	return parseGitHooksScopeConfigFiles(files, parseLastCoreHooksPathFromFile)
}

// parseGitHooksScopeConfigFiles is parseScopeConfigFiles with the per-file parser as a parameter, so
// the system scope can reuse one parse of a file that several Git installations read.
func parseGitHooksScopeConfigFiles(files []string, parse func(string) coreHooksPathFileResult) scopeConfigResult {
	var res scopeConfigResult
	for _, f := range files {
		fr := parse(f)
		if fr.truncated {
			res.truncated = true
		}
		if fr.configError {
			res.configError = true
		}
		res.configFileIssues = appendGitHooksConfigFileIssue(res.configFileIssues, f, fr.fileIssues)
		if fr.defined {
			// Capture the winning origin during this single pass: re-parsing later to recover it
			// would be a TOCTOU hazard (the file could change between parses, misattributing origin).
			res.raw = fr.raw
			res.defined = true
			res.origin = f
			res.originSymlinkTarget = fr.symlinkTarget
		}
	}
	return res
}

// resolveEffectiveHooksPath merges system, global and repo-local config in Git's precedence order
// (repo-local > global > system; the highest scope that defines a value wins). The system scope is
// the default Apple Git installation. It returns the effective hooksPathConfig for a repository:
//   - raw, resolved, defined, disabled, origin and scope describe the winning value.
//   - scopesSearched lists the consulted scopes in precedence order. "global" is absent when the
//     owner's home cannot be resolved.
//   - configTruncated and configError are set when the winning file or a higher-precedence file is
//     truncated or has an error. When no repo-local or global value wins, the files of the other Git
//     installations count too. With no winner, any consulted file counts.
//   - An error in one file does not remove a value from another file of the same scope.
//   - systemCandidates and configFileIssues are set whatever scope wins. systemDiffers is set only
//     when no repo-local or global value wins.
//
// Relative paths resolve against workTree, and /dev/null disables the default hooks path.
func resolveEffectiveHooksPath(gitDir, hookBase, workTree string, ownerUID uint64, rc *runConfigCache) hooksPathConfig {
	system := rc.systemConfig()
	global := rc.globalConfig(ownerUID)
	repoLocal := mergeCoreHooksPath(gitDir, hookBase, workTree)

	// scopes_searched, in precedence order. "global" is omitted when the owner's home dir could not
	// be resolved (global.consulted == false), so the omission is auditable.
	scopesSearched := []string{coreHooksPathScopeSystem}
	if global.consulted {
		scopesSearched = append(scopesSearched, coreHooksPathScopeGlobal)
	}
	scopesSearched = append(scopesSearched, coreHooksPathScopeRepoLocal)

	// Pick the winning scope (highest precedence that defines hooksPath). repoLocal.defined already
	// reflects mergeCoreHooksPath's "empty value / configError → not defined" semantics; system and
	// global use scopeConfigResult.defined (an empty raw is still "defined" at scope level, handled
	// below by the cooked == "" fallback, matching mergeCoreHooksPath's empty-value-is-unset rule).
	var out hooksPathConfig
	out.scopesSearched = scopesSearched
	candidates := gitHooksSystemCandidates(rc.systemInstalls, workTree)
	// config_file_issues lists the issues of every scope and every Git installation, whatever scope
	// wins.
	configFileIssues := mergeGitHooksConfigFileIssues(nil, rc.systemConfigFileIssues, global.configFileIssues, repoLocal.configFileIssues)

	switch {
	case repoLocal.defined:
		// repoLocal already carries a fully-resolved hooksPathConfig (raw/resolved/disabled/origin
		// plus its own truncated/error). Adopt it and tag the scope.
		out = repoLocal
		out.scope = coreHooksPathScopeRepoLocal
		out.scopesSearched = scopesSearched
		out.systemCandidates = candidates
		out.configFileIssues = configFileIssues
		// Conservative truncation/error: only the winning scope's own file is higher-or-equal here
		// (repo-local is the top scope), so repoLocal's own flags already capture the right answer.
		return out
	case global.consulted && global.defined:
		out = resolveScopeHooksPath(global.raw, workTree, global.origin, coreHooksPathScopeGlobal)
		out.originSymlinkTarget = global.originSymlinkTarget
		// configTruncated/error: winning file (global) OR any higher-precedence file (repo-local).
		out.configTruncated = global.truncated || repoLocal.configTruncated
		out.configError = global.configError || repoLocal.configError
	case system.defined:
		out = resolveScopeHooksPath(system.raw, workTree, system.origin, coreHooksPathScopeSystem)
		out.originSymlinkTarget = system.originSymlinkTarget
		// Winning file (system) OR any higher-precedence file (global, repo-local). A truncated or
		// invalid system config of another Git installation also makes the result uncertain.
		out.configTruncated = system.truncated || rc.otherSystemTruncated || global.truncated || repoLocal.configTruncated
		out.configError = system.configError || rc.otherSystemError || global.configError || repoLocal.configError
	default:
		// Nothing usable defined at any scope. Surface uncertainty if ANY consulted file was truncated
		// or malformed (a hooksPath defined past the cut / a malformed assignment could change this).
		out.configTruncated = system.truncated || rc.otherSystemTruncated || global.truncated || repoLocal.configTruncated
		out.configError = system.configError || rc.otherSystemError || global.configError || repoLocal.configError
	}
	out.scopesSearched = scopesSearched
	out.systemCandidates = candidates
	out.configFileIssues = configFileIssues
	if out.gitHooksSystemCandidatesApply() {
		// Each Git installation uses its own system value. When they disagree, the default
		// installation's result does not describe every git binary on the host.
		out.systemDiffers = rc.systemDiffers
	}
	return out
}

// gitHooksSystemCandidates returns, in installation order, each Git installation's system-scope
// core.hooksPath for a repository, for every installation that defines one, is truncated or invalid,
// or has an issue. A relative value resolves against workTree, as for the winning value.
func gitHooksSystemCandidates(installs []gitHooksSystemInstallResult, workTree string) []gitHooksSystemCandidate {
	var out []gitHooksSystemCandidate
	for _, install := range installs {
		res := install.result
		if !res.defined && !res.truncated && !res.configError && len(res.configFileIssues) == 0 {
			continue
		}
		c := gitHooksSystemCandidate{
			install:          install.install,
			truncated:        res.truncated,
			configError:      res.configError,
			configFileIssues: res.configFileIssues,
		}
		if res.defined {
			cooked := resolveScopeHooksPath(res.raw, workTree, res.origin, coreHooksPathScopeSystem)
			c.defined = true
			c.origin = res.origin
			c.originSymlinkTarget = res.originSymlinkTarget
			c.raw = res.raw
			c.resolved = cooked.resolved
			c.disabled = cooked.disabled
		}
		out = append(out, c)
	}
	return out
}

// gitHooksSystemCandidatesApply reports whether the system scope decides core.hooksPath for this repository:
// no repo-local or global value wins, so each installation uses its own system value.
func (hpc hooksPathConfig) gitHooksSystemCandidatesApply() bool {
	return hpc.scope != coreHooksPathScopeRepoLocal && hpc.scope != coreHooksPathScopeGlobal
}

// gitHooksCandidateHooksPathConfig returns the hooksPathConfig that a Git installation's system candidate gives
// for a repository. It keeps the repository's uncertainty flags, which already include every system,
// global and repo-local truncation or config error.
func gitHooksCandidateHooksPathConfig(c gitHooksSystemCandidate, hpc hooksPathConfig) hooksPathConfig {
	return hooksPathConfig{
		raw:                 c.raw,
		resolved:            c.resolved,
		defined:             c.defined && c.raw != "",
		disabled:            c.disabled,
		origin:              c.origin,
		originSymlinkTarget: c.originSymlinkTarget,
		scope:               coreHooksPathScopeSystem,
		scopesSearched:      hpc.scopesSearched,
		configTruncated:     hpc.configTruncated || c.truncated,
		configError:         hpc.configError || c.configError,
		systemDiffers:       hpc.systemDiffers,
	}
}

// resolveScopeHooksPath cooks a raw core.hooksPath value from a shared (system/global) scope into a
// hooksPathConfig: empty value → undefined (Git falls back to default hooks), /dev/null → disabled,
// relative → resolved against workTree, absolute → cleaned; the resolved path is symlink-canonicalized.
// origin and scope tag where the value came from.
func resolveScopeHooksPath(raw, workTree, origin, scope string) hooksPathConfig {
	if raw == "" {
		// Empty value is treated as unset (Git falls back to the default hooks dir). Not defined.
		return hooksPathConfig{}
	}
	out := hooksPathConfig{
		raw:     raw,
		defined: true,
		origin:  origin,
		scope:   scope,
	}
	if isDevNullHooksPath(raw) {
		out.disabled = true
		return out
	}
	if filepath.IsAbs(raw) {
		out.resolved = filepath.Clean(raw)
	} else {
		out.resolved = filepath.Clean(filepath.Join(workTree, raw))
	}
	if out.resolved != "" {
		out.resolved = canonicalOutputPath(out.resolved)
	}
	return out
}

// dedupeDirs removes duplicate directory paths using symlink-resolved canonical keys.
// The returned paths are the canonical (symlink-resolved) forms of the inputs; callers
// that need the original un-resolved names should normalise before calling.
func dedupeDirs(dirs []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, d := range dirs {
		d = filepath.Clean(d)
		if d == "" {
			continue
		}
		key := canonicalOutputPath(d)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

// hookReadOpts bundles per-hook classification fields passed from buildRepoRecord into hookFileToMap.
type hookReadOpts struct {
	entryName          string // directory entry basename — the name Git dispatches on (hook_name)
	entryPath          string // directory entry path before symlink resolution
	hookSource         string
	activeIfExecutable bool // name ∧ path factors of active_by_git, sans the execute bit (combined with fd-observed exec)
}

// fileOwnership holds resolved owner metadata for a file (used for hook and work tree rows).
type fileOwnership struct {
	uid        uint64
	gid        uint64
	ownerUser  string
	ownerGroup string
}

// ownerCache memoizes passwd/group lookups while scanning one repository (same UID/GID across many hooks).
type ownerCache struct {
	users  map[uint64]string
	groups map[uint64]string
}

func newOwnerCache() *ownerCache {
	return &ownerCache{
		users:  make(map[uint64]string),
		groups: make(map[uint64]string),
	}
}

// ownership returns the file's owner metadata. The bool is false when the underlying
// syscall.Stat_t is unavailable (should not happen on darwin); callers must then omit
// uid/gid/owner fields rather than emit a misleading uid:0/gid:0 (root) attribution.
func (c *ownerCache) ownership(fi os.FileInfo) (fileOwnership, bool) {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		log.Debug().Msg("git_hooks: Stat_t unavailable; ownership unknown")
		return fileOwnership{}, false
	}
	own := fileOwnership{
		uid: uint64(stat.Uid),
		gid: uint64(stat.Gid),
	}
	if s, ok := c.users[own.uid]; ok {
		own.ownerUser = s
	} else if u, err := user.LookupId(strconv.FormatUint(own.uid, 10)); err == nil {
		own.ownerUser = u.Username
		c.users[own.uid] = own.ownerUser
	}
	if s, ok := c.groups[own.gid]; ok {
		own.ownerGroup = s
	} else if g, err := user.LookupGroupId(strconv.FormatUint(own.gid, 10)); err == nil {
		own.ownerGroup = g.Name
		c.groups[own.gid] = own.ownerGroup
	}
	return own, true
}

// hookSourceForDirectory classifies a hook directory by its relationship to the repository layout.
// Priority: if core.hooksPath is active and dir matches its resolved path → "core_hooks_path";
// if dir matches the default hooks dir → "default_hooks"; otherwise → "submodule_hooks".
func hookSourceForDirectory(dir string, hpc hooksPathConfig, defaultHooksDir string) string {
	d := filepath.Clean(dir)
	def := filepath.Clean(defaultHooksDir)
	var resolved string
	if hpc.resolved != "" {
		resolved = filepath.Clean(hpc.resolved)
	}
	if hpc.defined && !hpc.disabled && resolved != "" && d == resolved && d == def {
		return hookSourceCoreHooksPath
	}
	if d == def {
		return hookSourceDefault
	}
	if resolved != "" && d == resolved {
		return hookSourceCoreHooksPath
	}
	return hookSourceSubmodule
}

// recognizedGitHookNames is the set of hook names Git itself invokes, per githooks(5).
// Git only runs a file whose basename is in this set; an executable file with any other
// name living in a hooks directory is inert (never executed by Git), so it is inventoried
// but reported with active_by_git=false. Names are the canonical lowercase forms; lookups
// lowercase the candidate to stay correct on case-insensitive APFS volumes.
var recognizedGitHookNames = map[string]struct{}{
	"applypatch-msg":        {},
	"pre-applypatch":        {},
	"post-applypatch":       {},
	"pre-commit":            {},
	"pre-merge-commit":      {},
	"prepare-commit-msg":    {},
	"commit-msg":            {},
	"post-commit":           {},
	"pre-rebase":            {},
	"post-checkout":         {},
	"post-merge":            {},
	"pre-push":              {},
	"pre-receive":           {},
	"update":                {},
	"proc-receive":          {},
	"post-receive":          {},
	"post-update":           {},
	"reference-transaction": {},
	"push-to-checkout":      {},
	"pre-auto-gc":           {},
	"post-rewrite":          {},
	"sendemail-validate":    {},
	"fsmonitor-watchman":    {},
	"p4-changelist":         {},
	"p4-prepare-changelist": {},
	"p4-post-changelist":    {},
	"p4-pre-submit":         {},
	"post-index-change":     {},
}

// isRecognizedGitHookName reports whether name is a hook Git would actually invoke (githooks(5)).
func isRecognizedGitHookName(name string) bool {
	_, ok := recognizedGitHookNames[strings.ToLower(name)]
	return ok
}

func isCanonicalGitHookName(name string) bool {
	_, ok := recognizedGitHookNames[name]
	return ok
}

// hookDirIsActive reports whether Git uses hooks from a directory of the given source for this
// repository layout, independent of the individual file name. The per-hook active_by_git value
// is this AND isRecognizedGitHookName(name): Git only runs files whose basename is a defined hook.
func hookDirIsActive(source string, hpc hooksPathConfig, defaultHooksDir string) bool {
	def := filepath.Clean(defaultHooksDir)
	switch source {
	case hookSourceSubmodule:
		return true
	case hookSourceCoreHooksPath:
		return hpc.defined && !hpc.disabled && hpc.resolved != ""
	case hookSourceDefault:
		if hpc.disabled {
			return false
		}
		if !hpc.defined || hpc.resolved == "" {
			return true
		}
		return filepath.Clean(hpc.resolved) == def
	default:
		// Unknown source: conservatively inactive so new sources added in the
		// future are not silently marked active without explicit classification.
		return false
	}
}

type hookDirIssue struct {
	path         string
	hookSource   string
	activeByGit  bool
	eventTime    time.Time
	readErr      error
	walkErr      error
	notDirectory bool
	notDescended bool
	skipReason   string
}

// hookRecord carries one hook's data map plus the per-hook envelope fields needed to emit it as its
// own types.Record (header+detail schema): each hook becomes a separate JSONL entry with record_kind
// "hook". eventTime is the hook's own logical time (the value also folded into repoScanResult.maxEvent
// for the repo summary aggregate); sourcePath is hook_path for real hooks or hook_dir for issue rows;
// username is the hook owner_user when known, else "" (the caller falls back to the work tree owner).
type hookRecord struct {
	data       map[string]any
	eventTime  time.Time
	sourcePath string
	username   string
	// eventTimeDesc describes what eventTime actually measures. It differs between a real hook
	// (the file's logical time) and a placeholder row (the hook directory or entry mtime, because
	// no per-file time is available). Empty means "use the default real-hook description".
	eventTimeDesc string
}

const (
	hookEventDescReal       = "hook logical time (max of mtime and birth time)"
	hookEventDescDir        = "hook directory mtime (hook directory unreadable; no per-file time available)"
	hookEventDescReadErr    = "best-effort lstat time of hook entry (file unreadable)"
	hookEventDescNonRegular = "hook entry logical time (non-regular entry; max of mtime and birth time)"
	hookEventDescWalkErr    = "hook directory or entry mtime (submodule hook tree walk failed; no per-file time available)"
)

// repoScanResult holds the output of scanHookDirectories.
type repoScanResult struct {
	hooks         []hookRecord
	readErrCount  int
	dirErrCount   int       // hook directory candidates that yielded placeholder rows
	execReadCount int       // successfully read rows with at least one execute bit (drives hooks_executable_count)
	sampleCount   int       // *.sample templates inventoried (is_sample:true; Git never executes them)
	maxEvent      time.Time // zero when no hook or hook-directory issue had usable metadata
	// modulesWalkErrPaths are paths under modules/ whose subtree could not be walked or validated
	// during submodule hook discovery. Surfaced as modules_walk_error_count plus a placeholder hook
	// entry, mirroring dirErrCount.
	modulesWalkErrPaths []hookDirIssue
}

func addActiveByGitUncertainty(row map[string]any, reasons ...string) {
	if len(reasons) == 0 {
		return
	}
	row["active_by_git_uncertain"] = true
	existing, _ := row["active_by_git_uncertain_reasons"].([]string)
	seen := make(map[string]struct{}, len(existing)+len(reasons))
	out := make([]string, 0, len(existing)+len(reasons))
	for _, reason := range existing {
		if reason == "" {
			continue
		}
		if _, ok := seen[reason]; ok {
			continue
		}
		seen[reason] = struct{}{}
		out = append(out, reason)
	}
	for _, reason := range reasons {
		if reason == "" {
			continue
		}
		if _, ok := seen[reason]; ok {
			continue
		}
		seen[reason] = struct{}{}
		out = append(out, reason)
	}
	if len(out) > 0 {
		row["active_by_git_uncertain_reasons"] = out
	}
}

// addConfigUnevaluatedUncertainty marks a recognized executable hook row with the residual uncertainty
// that remains after reading system + global + repo-local config: env overrides (GIT_CONFIG_*,
// `-c core.hooksPath=`), include / includeIf directives, and per-worktree config.worktree are still
// not evaluated, any of which could change the effective core.hooksPath.
func addConfigUnevaluatedUncertainty(row map[string]any) {
	addActiveByGitUncertainty(row, activeByGitUncertainConfigUnevaluated)
}

// addScopeOriginFields adds the core_hooks_path_scope and core_hooks_path_config_origin fields to a
// record data map when the winning scope / origin are known. Both are omitted when empty (a hooksPath
// not defined at any scope), matching the hand-written conditionals it replaces.
func addScopeOriginFields(data map[string]any, hpc hooksPathConfig) {
	if hpc.scope != "" {
		data["core_hooks_path_scope"] = hpc.scope
	}
	if hpc.origin != "" {
		data["core_hooks_path_config_origin"] = hpc.origin
	}
	if hpc.originSymlinkTarget != "" {
		data["core_hooks_path_config_symlink_target"] = hpc.originSymlinkTarget
	}
}

func coreHooksPathConfigUncertainReasons(hpc hooksPathConfig, hookSource string) []string {
	if hookSource == hookSourceSubmodule {
		return nil
	}
	var reasons []string
	if hpc.configTruncated {
		reasons = append(reasons, activeByGitUncertainConfigTruncated)
	}
	if hpc.configError {
		reasons = append(reasons, activeByGitUncertainConfigError)
	}
	if hpc.systemDiffers {
		reasons = append(reasons, activeByGitUncertainSystemDiffers)
	}
	return reasons
}

// uncertainReasonSet selects which active_by_git_uncertain reasons apply to a recognized-executable
// hook row. recognizedHookUncertainReasons emits the selected reasons in a single fixed canonical order
// so every row kind (success path, stat-error placeholder, ...) produces the same ordering for the same
// set. configTruncated/configError mirror coreHooksPathConfigUncertainReasons (set when the config scan
// was incomplete/malformed for a non-submodule source).
type uncertainReasonSet struct {
	configTruncated   bool
	configError       bool
	systemDiffers     bool
	configUnevaluated bool
	caseMismatch      bool
	statFailed        bool
	executableUnknown bool
}

// recognizedHookUncertainReasons returns the selected reasons in the canonical order:
// config_truncated, config_error, system_differs, config_unevaluated, case_mismatch, stat_failed,
// executable_unknown.
// Only reasons whose flag is set are emitted. addActiveByGitUncertainty dedups preserving first-seen
// order, so feeding the result in this order yields canonical output.
func recognizedHookUncertainReasons(s uncertainReasonSet) []string {
	var reasons []string
	if s.configTruncated {
		reasons = append(reasons, activeByGitUncertainConfigTruncated)
	}
	if s.configError {
		reasons = append(reasons, activeByGitUncertainConfigError)
	}
	if s.systemDiffers {
		reasons = append(reasons, activeByGitUncertainSystemDiffers)
	}
	if s.configUnevaluated {
		reasons = append(reasons, activeByGitUncertainConfigUnevaluated)
	}
	if s.caseMismatch {
		reasons = append(reasons, activeByGitUncertainHookCaseMismatch)
	}
	if s.statFailed {
		reasons = append(reasons, activeByGitUncertainHookStatFailed)
	}
	if s.executableUnknown {
		reasons = append(reasons, activeByGitUncertainExecutableUnknown)
	}
	return reasons
}

// uncertainReasonSetFromConfig converts the config-level uncertainty of a recognised hook row into the
// set: config truncated, config error and system config differs by Git installation. It also sets
// config_includes_env_not_evaluated, which every recognised executable or stat-error row carries.
// The caller then sets the per-row case, stat and executable flags.
func uncertainReasonSetFromConfig(hpc hooksPathConfig, hookSource string) uncertainReasonSet {
	return uncertainReasonSet{
		configTruncated:   hpc.configTruncated && hookSource != hookSourceSubmodule,
		configError:       hpc.configError && hookSource != hookSourceSubmodule,
		systemDiffers:     hpc.systemDiffers && hookSource != hookSourceSubmodule,
		configUnevaluated: true,
	}
}

func hookDirIssueRow(issue hookDirIssue) map[string]any {
	hookDir := absCleanPath(issue.path)
	if issue.skipReason != "symlinked_modules_intermediate_dir" {
		hookDir = canonicalOutputPath(issue.path)
	}
	row := map[string]any{
		"hook_dir":      hookDir,
		"hook_source":   issue.hookSource,
		"active_by_git": issue.activeByGit,
	}
	if issue.readErr != nil {
		row["read_error"] = issue.readErr.Error()
	}
	if issue.walkErr != nil {
		row["walk_error"] = issue.walkErr.Error()
	}
	if issue.notDirectory {
		row["not_directory"] = true
		if issue.skipReason != "" {
			row["skip_reason"] = issue.skipReason
		} else {
			row["skip_reason"] = "hook_dir_not_directory"
		}
	} else if issue.skipReason != "" {
		row["skip_reason"] = issue.skipReason
	}
	if issue.notDescended {
		row["not_descended"] = true
	}
	if target, err := os.Readlink(issue.path); err == nil {
		row["symlink_target"] = target
	}
	return row
}

func hookDirIssueEventTime(path string) time.Time {
	fi, err := os.Lstat(path)
	if err != nil {
		return time.Time{}
	}
	return logicalHookTimeFromInfo(fi)
}

func lstatPathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func appendHookDirIssues(res *repoScanResult, issues []hookDirIssue, hpc hooksPathConfig) {
	for _, issue := range issues {
		row := hookDirIssueRow(issue)
		if reasons := coreHooksPathConfigUncertainReasons(hpc, issue.hookSource); len(reasons) > 0 {
			addActiveByGitUncertainty(row, reasons...)
		}
		addConfigUnevaluatedUncertainty(row)
		res.hooks = append(res.hooks, hookRecord{
			data:          row,
			eventTime:     issue.eventTime,
			sourcePath:    hookIssueRowSourcePath(row),
			eventTimeDesc: hookEventDescDir,
		})
		res.dirErrCount++
		res.maxEvent = updateMaxEvent(res.maxEvent, issue.eventTime)
	}
}

// hookIssueRowSourcePath returns the SourcePath for an issue/placeholder hook row: hook_path when the
// row names a concrete hook file (stat-error / non-regular rows), else hook_dir for directory-level
// placeholder rows. Empty when neither is present (should not happen for emitted rows).
func hookIssueRowSourcePath(row map[string]any) string {
	if p, _ := row["hook_path"].(string); p != "" {
		return p
	}
	if p, _ := row["hook_dir"].(string); p != "" {
		return p
	}
	return ""
}

// hookOwnerUser returns the owner_user of a real hook row's "file" object, else "" (also when the
// owner-name lookup failed and owner_user is null).
func hookOwnerUser(row map[string]any) string {
	fileMap, _ := row["file"].(map[string]any)
	if fileMap == nil {
		return ""
	}
	u, _ := fileMap["owner_user"].(string)
	return u
}

func updateMaxEvent(cur time.Time, candidates ...time.Time) time.Time {
	for _, t := range candidates {
		if t.After(cur) {
			cur = t
		}
	}
	return cur
}

// scanHookDirectories iterates hook directories and collects executable hook maps.
func scanHookDirectories(ctx context.Context, hookDirs []string, workTree string, hpc hooksPathConfig, defaultHooksDir string) (repoScanResult, error) {
	res := repoScanResult{hooks: make([]hookRecord, 0)}
	for _, dir := range hookDirs {
		if err := ctx.Err(); err != nil {
			return repoScanResult{}, err
		}
		hookSource := hookSourceForDirectory(dir, hpc, defaultHooksDir)
		dirActive := hookDirIsActive(hookSource, hpc, defaultHooksDir)
		// Config uncertainty marks rows as active_by_git_uncertain. The causes are: a consulted config
		// file was truncated or had an error, or the Git installations have different system values.
		// Git config is last-value-wins, so a truncated scan makes the effective path unknown.
		// submodule_hooks do not depend on the parent repository's core.hooksPath uncertainty.
		configUncertainReasons := coreHooksPathConfigUncertainReasons(hpc, hookSource)

		entries, err := os.ReadDir(dir)
		if err != nil {
			log.Debug().Str("path", dir).Err(err).Msg("git_hooks: cannot read hooks directory")
			// Surface the unreadable hooks directory as a placeholder hook entry so the
			// hooks it may contain are not silently dropped from the inventory.
			dirPlaceholder := map[string]any{
				"hook_dir":      canonicalOutputPath(dir),
				"hook_source":   hookSource,
				"active_by_git": dirActive,
				"read_error":    err.Error(),
			}
			// Mirror the per-file uncertainty decoration: a truncated config makes the effective
			// core.hooksPath unknown, a malformed value makes it unreliable, and even a complete
			// merge of system+global+repo-local cannot see env / include / worktree overrides.
			if len(configUncertainReasons) > 0 {
				addActiveByGitUncertainty(dirPlaceholder, configUncertainReasons...)
			}
			addConfigUnevaluatedUncertainty(dirPlaceholder)
			dirEvent := hookDirIssueEventTime(dir)
			res.hooks = append(res.hooks, hookRecord{
				data:          dirPlaceholder,
				eventTime:     dirEvent,
				sourcePath:    hookIssueRowSourcePath(dirPlaceholder),
				eventTimeDesc: hookEventDescDir,
			})
			res.dirErrCount++
			res.maxEvent = updateMaxEvent(res.maxEvent, dirEvent)
			continue
		}

		for _, e := range entries {
			name := e.Name()
			hookPath := filepath.Join(dir, name)
			entryPath := absCleanPath(hookPath)
			fi, err := os.Stat(hookPath)
			if err != nil {
				// A hook entry we cannot stat must not be dropped silently: emit a placeholder
				// row mirroring the hookFileToMap read_error path so the directory's contents are
				// not reported as incomplete (more reachable now that dependency trees are walked).
				log.Debug().Str("path", hookPath).Err(err).Msg("git_hooks: stat hook failed")
				hookMap := map[string]any{
					"hook_name":          name,
					"hook_entry_path":    entryPath,
					"hook_path":          canonicalOutputPath(hookPath),
					"hook_source":        hookSource,
					"active_by_git":      false,
					"executable_unknown": true,
					"read_error":         err.Error(),
				}
				if isRecognizedGitHookName(name) {
					set := uncertainReasonSetFromConfig(hpc, hookSource)
					set.caseMismatch = !isCanonicalGitHookName(name)
					set.statFailed = true
					set.executableUnknown = true
					addActiveByGitUncertainty(hookMap, recognizedHookUncertainReasons(set)...)
				}
				// maxEvent is intentionally NOT updated here, preserving the repo aggregate exactly
				// as before this row carried a per-hook eventTime. The per-hook record still gets a
				// best-effort logical time from the path so it is not zero-valued.
				res.hooks = append(res.hooks, hookRecord{
					data:          hookMap,
					eventTime:     hookDirIssueEventTime(hookPath),
					sourcePath:    hookIssueRowSourcePath(hookMap),
					eventTimeDesc: hookEventDescReadErr,
				})
				res.readErrCount++
				continue
			}
			if strings.EqualFold(filepath.Ext(name), ".sample") {
				res.sampleCount++
				// Inventory the *.sample template rather than dropping it: a sample whose body differs
				// from the stock git-init template, or a non-standard *.sample name, is evidence. Git
				// NEVER executes a *.sample file regardless of name or exec bit, so active_by_git is
				// unconditionally false (activeIfExecutable stays false) and the row carries no
				// recognized-hook config uncertainty. is_sample marks it so consumers can filter the
				// ~13 stock noise templates; it is not counted toward hooks_executable_count.
				sopts := hookReadOpts{entryName: name, entryPath: entryPath, hookSource: hookSource}
				hookMap, _, ht, hookErr := hookFileToMap(ctx, hookPath, sopts)
				etDesc := hookEventDescReal
				if hookErr != nil {
					log.Debug().Str("path", hookPath).Err(hookErr).Msg("git_hooks: cannot read sample hook file")
					hookMap = map[string]any{
						"hook_name":       name,
						"hook_entry_path": entryPath,
						"hook_path":       canonicalOutputPath(hookPath),
						"hook_source":     hookSource,
						"active_by_git":   false,
						"read_error":      hookErr.Error(),
					}
					res.readErrCount++
					ht = updateMaxEvent(time.Time{}, logicalHookTimeFromInfo(fi))
					etDesc = hookEventDescReadErr
				}
				hookMap["is_sample"] = true
				res.maxEvent = updateMaxEvent(res.maxEvent, ht)
				res.hooks = append(res.hooks, hookRecord{
					data:          hookMap,
					eventTime:     ht,
					sourcePath:    hookIssueRowSourcePath(hookMap),
					username:      hookOwnerUser(hookMap),
					eventTimeDesc: etDesc,
				})
				continue
			}
			// Inventory every non-sample regular file in a hook directory regardless of execute
			// bit, so a hooks directory's contents are never silently empty: a mode-0644 staged
			// payload is hashed and surfaced. Git itself only runs an executable file whose
			// basename is a defined hook, so non-executable rows are still emitted but with
			// active_by_git=false. *.sample templates are inventoried above with is_sample:true and
			// active_by_git=false (Git never runs them).
			if !fi.Mode().IsRegular() {
				hookMap := map[string]any{
					"hook_name":         name,
					"hook_entry_path":   entryPath,
					"hook_path":         canonicalOutputPath(hookPath),
					"hook_source":       hookSource,
					"active_by_git":     false,
					"non_regular_entry": true,
					"skip_reason":       "non_regular_hook_entry",
					// fi is the os.Stat of the entry, which follows a link.
					"file": collection.FileObjectFromInfo(canonicalOutputPath(hookPath), collection.FileSourceStat, fi, collection.FileObjectOptions{}),
				}
				// A link entry gets entry_file, the lstat of the link with its
				// link text, as on the regular-hook path.
				if entryInfo, err := os.Lstat(hookPath); err == nil && entryInfo.Mode()&os.ModeSymlink != 0 {
					linkOptions := collection.FileObjectOptions{}
					if target, err := os.Readlink(hookPath); err == nil {
						linkOptions.SymlinkTarget = target
					} else {
						linkOptions.SymlinkTargetError = err.Error()
					}
					hookMap["entry_file"] = collection.FileObjectFromInfo(entryPath, collection.FileSourceLstat, entryInfo, linkOptions)
				}
				nonRegEvent := logicalHookTimeFromInfo(fi)
				res.hooks = append(res.hooks, hookRecord{
					data:          hookMap,
					eventTime:     nonRegEvent,
					sourcePath:    hookIssueRowSourcePath(hookMap),
					eventTimeDesc: hookEventDescNonRegular,
				})
				res.maxEvent = updateMaxEvent(res.maxEvent, nonRegEvent)
				continue
			}
			// executable is the caller's pre-open stat exec bit; it is only used for the read-error
			// placeholder fallback below (which has no fd). The emitted executable field / active_by_git
			// on the success path come from the fd-observed exec bit returned by hookFileToMap.
			executable := fi.Mode().Perm()&0111 != 0

			// activeIfExecutable encodes the name ∧ path factors of active_by_git, sans the execute
			// bit: Git uses this directory (dirActive) and the name is a hook Git actually invokes
			// (githooks(5)). buildHookFileMap ANDs this with the fd-observed exec bit.
			activeIfExecutable := dirActive && isRecognizedGitHookName(name)
			ropts := hookReadOpts{
				entryName:          name,
				entryPath:          entryPath,
				hookSource:         hookSource,
				activeIfExecutable: activeIfExecutable,
			}
			hookMap, fdExec, ht, hookErr := hookFileToMap(ctx, hookPath, ropts)
			// hookEvent is this hook's own logical time, retained for the per-hook record EventTime.
			// On the read-error path (no fd) it is the max of the pre-open stat time and ht, matching
			// the value folded into res.maxEvent below; on success it is ht (the per-hook logical time
			// returned by hookFileToMap).
			var hookEvent time.Time
			if hookErr != nil {
				log.Debug().Str("path", hookPath).Err(hookErr).Msg("git_hooks: cannot read hook file")
				// No fd is available on the error path, so fall back to the caller's pre-open exec
				// bit (semantically identical to the pre-rename activeByGit && executable).
				hookMap = map[string]any{
					"hook_name":       ropts.entryName,
					"hook_entry_path": ropts.entryPath,
					"hook_path":       canonicalOutputPath(hookPath),
					"executable":      executable,
					"read_error":      hookErr.Error(),
					"hook_source":     ropts.hookSource,
					"active_by_git":   ropts.activeIfExecutable && executable,
				}
				res.readErrCount++
				hookEvent = updateMaxEvent(time.Time{}, logicalHookTimeFromInfo(fi), ht)
				res.maxEvent = updateMaxEvent(res.maxEvent, hookEvent)
			} else {
				// hooks_executable_count counts successfully read rows that carry an execute bit,
				// using the fd-observed exec bit so it agrees with the emitted executable field.
				if fdExec {
					res.execReadCount++
				}
				hookEvent = ht
				res.maxEvent = updateMaxEvent(res.maxEvent, ht)
			}
			// Post-hoc decoration: recognized executable rows carry residual config uncertainty. The
			// effective core.hooksPath is resolved by merging system + global + repo-local config on
			// disk, but env overrides (GIT_CONFIG_*, `-c core.hooksPath=`), include / includeIf, and
			// per-worktree config.worktree are still not evaluated, any of which could redirect Git
			// toward this dir (flipping false to true) or away from it (flipping true to false). A
			// truncated/malformed config adds further uncertainty (configUncertainReasons). Non-hook or
			// non-executable files are not flagged because Git never runs them. active_by_git stays a
			// clean bool.
			if isRecognizedGitHookName(name) {
				if exec, _ := hookMap["executable"].(bool); exec {
					set := uncertainReasonSetFromConfig(hpc, hookSource)
					set.caseMismatch = !isCanonicalGitHookName(name)
					addActiveByGitUncertainty(hookMap, recognizedHookUncertainReasons(set)...)
				}
			}
			res.hooks = append(res.hooks, hookRecord{
				data:       hookMap,
				eventTime:  hookEvent,
				sourcePath: hookIssueRowSourcePath(hookMap),
				username:   hookOwnerUser(hookMap),
			})
		}
	}
	return res, nil
}

// repoRecordContext groups the per-repository values that flow together from buildRepoRecord into
// assembleRepoRecord and the hook-record builders (the work tree / git dir paths, the discovery root,
// the hostname, the resolved core.hooksPath config, and the work-tree owner). Grouping them keeps the
// record builders to a small signature instead of a long positional parameter list.
type repoRecordContext struct {
	workTree      string
	gitDir        string
	hookBase      string
	discoveryRoot string
	hostname      string
	hpc           hooksPathConfig
	ownWT         fileOwnership
}

// assembleRepoRecord builds the header+detail records for one work tree: a single "repository"
// summary record FIRST, followed by one "hook" record per inventoried hook (real hooks and
// placeholder/issue rows alike), each emitted as its own JSONL entry with its own ~1 MiB budget so a
// hook's full body fits. hb carries the commondir resolution diagnostic from resolveHooksBaseDir: when
// hb.commondirErr is non-nil the commondir file was unreadable/empty or its target could not be
// validated, and is surfaced as commondir_error (with commondir_common_path when hb.commonPath names the
// parsed target). eventTime is the repo aggregate (res.maxEvent, else a fallback).
func assembleRepoRecord(rc repoRecordContext, res repoScanResult, eventTime time.Time, hb hooksBaseResolution) []types.Record {
	workTree := rc.workTree
	gitDir := rc.gitDir
	hookBase := rc.hookBase
	discoveryRoot := rc.discoveryRoot
	hostname := rc.hostname
	hpc := rc.hpc
	ownWT := rc.ownWT
	// Surface paths under modules/ whose subtree could not be walked as placeholder hook
	// entries (walk_error marker) so a submodule hook hidden behind an unreadable directory
	// is greppable in the JSONL, mirroring the per-directory read_error placeholders. These
	// rows are tracked via modulesWalkErrPaths and excluded from hooks_executable_count below.
	for _, issue := range res.modulesWalkErrPaths {
		row := hookDirIssueRow(issue)
		res.hooks = append(res.hooks, hookRecord{
			data:          row,
			eventTime:     issue.eventTime,
			sourcePath:    hookIssueRowSourcePath(row),
			eventTimeDesc: hookEventDescWalkErr,
		})
	}
	// hooks_executable_count counts only successfully read rows that carry an execute bit
	// (res.execReadCount). Rows that failed to read (read_error / dir read_error / submodule
	// walk_error placeholders) and successfully read but non-executable rows (mode-0644 staged
	// payloads) are still emitted as hook records but are not counted here.
	repoData := map[string]any{
		"record_kind":     "repository",
		"repository_name": filepath.Base(workTree),
		"repository_path": workTree,
		"git_dir":         gitDir,
		"hooks_base_dir":  hookBase,
		"discovery_root":  discoveryRoot,
		// core_hooks_path_scopes_searched is always emitted: the scopes actually consulted for this
		// repo in precedence order (["system","global","repo_local"]), with "global" omitted when the
		// owner's home dir could not be resolved. core_hooks_path_scope (the WINNING scope) is added
		// below only when core.hooksPath is defined at some scope.
		"core_hooks_path_scopes_searched": hpc.scopesSearched,
		// hook_count is the exact number of "hook" records emitted for this repo and so the join
		// target for a consumer reassembling the repo. It counts every emitted row: real hooks,
		// read-error / dir-error / non-regular placeholders, AND modules-walk-error placeholders
		// (also surfaced in modules_walk_error_count) — not just successfully read hook files.
		"hook_count":             len(res.hooks),
		"hooks_executable_count": res.execReadCount,
	}
	if res.readErrCount > 0 {
		repoData["hooks_read_error_count"] = res.readErrCount
	}
	if res.dirErrCount > 0 {
		repoData["hooks_dir_read_error_count"] = res.dirErrCount
	}
	if len(res.modulesWalkErrPaths) > 0 {
		repoData["modules_walk_error_count"] = len(res.modulesWalkErrPaths)
	}
	if res.sampleCount > 0 {
		repoData["hooks_sample_count"] = res.sampleCount
	}
	discAbs := absCleanPath(discoveryRoot)
	if discCanon := canonicalOutputPath(discoveryRoot); discCanon != discAbs {
		repoData["discovery_root_canonical"] = discCanon
	}
	if hpc.defined {
		repoData["core_hooks_path_defined"] = true
		addScopeOriginFields(repoData, hpc)
	}
	if hpc.disabled {
		repoData["hooks_disabled_by_core_hooks_path"] = true
	}
	if hpc.raw != "" {
		repoData["core_hooks_path_raw"] = hpc.raw
	}
	if hpc.resolved != "" {
		repoData["core_hooks_path_resolved"] = canonicalOutputPath(hpc.resolved)
	}
	if hpc.configTruncated {
		repoData["core_hooks_path_config_truncated"] = true
	}
	if hpc.configError {
		repoData["core_hooks_path_config_error"] = true
	}
	if len(hpc.configFileIssues) > 0 {
		repoData["config_file_issues"] = gitHooksConfigFileIssueRows(hpc.configFileIssues)
	}
	if len(hpc.systemCandidates) > 0 {
		candidates := make([]map[string]any, 0, len(hpc.systemCandidates))
		for _, c := range hpc.systemCandidates {
			entry := map[string]any{"git_install": c.install}
			if c.defined {
				entry["config_origin"] = c.origin
				entry["raw"] = c.raw
			}
			if c.originSymlinkTarget != "" {
				entry["config_symlink_target"] = c.originSymlinkTarget
			}
			if c.resolved != "" {
				entry["resolved"] = c.resolved
			}
			if c.truncated {
				entry["config_truncated"] = true
			}
			if c.configError {
				entry["config_error"] = true
			}
			if len(c.configFileIssues) > 0 {
				entry["config_file_issues"] = gitHooksConfigFileIssueRows(c.configFileIssues)
			}
			candidates = append(candidates, entry)
		}
		repoData["core_hooks_path_system_candidates"] = candidates
	}
	if hb.commondirErr != nil {
		repoData["commondir_error"] = hb.commondirErr.Error()
		if hb.commonPath != "" {
			repoData["commondir_common_path"] = canonicalOutputPath(hb.commonPath)
		}
	}

	out := make([]types.Record, 0, len(res.hooks)+1)
	out = append(out, newGitHooksRecord(hostname, workTree, eventTime,
		"latest hook logical time (max of mtime and birth time), else git directory or work tree mtime",
		ownWT.ownerUser, repoData))

	for _, hr := range res.hooks {
		out = append(out, buildHookRecord(workTree, gitDir, discoveryRoot, hostname, hr, ownWT))
	}
	return out
}

// buildHookRecordCommon assembles one per-hook types.Record (record_kind "hook") shared by the per-repo
// and shared (global/system) hook builders. It clones the hookRecord's data map, sets the record_kind
// discriminator and discovery_root, merges the caller-supplied extra keys (repo-correlation fields for a
// per-repo hook; scope/origin for a shared hook), builds the envelope (SourcePath = the hook path,
// EventTime = the hook's own logical time, Username = the caller-resolved username), and applies the
// encoded-size guard so the entry stays well under Datadog's 1 MiB per-entry limit.
func buildHookRecordCommon(hostname, discoveryRoot string, hr hookRecord, extra map[string]any, username string) types.Record {
	data := maps.Clone(hr.data)
	data["record_kind"] = "hook"
	data["discovery_root"] = discoveryRoot
	maps.Copy(data, extra)

	eventTimeDesc := hr.eventTimeDesc
	if eventTimeDesc == "" {
		eventTimeDesc = hookEventDescReal
	}
	rec := newGitHooksRecord(hostname, hr.sourcePath, hr.eventTime, eventTimeDesc, username, data)
	capHookRecordEncodedSize(&rec)
	return rec
}

// buildHookRecord assembles one per-repo per-hook types.Record (record_kind "hook") from a hookRecord.
// It adds the repo-correlation fields (repository_path/_name, git_dir) and falls the Username back to the
// work tree owner when the hook's own owner is unknown.
func buildHookRecord(workTree, gitDir, discoveryRoot, hostname string, hr hookRecord, ownWT fileOwnership) types.Record {
	username := hr.username
	if username == "" {
		username = ownWT.ownerUser
	}
	extra := map[string]any{
		"repository_path": workTree,
		"repository_name": filepath.Base(workTree),
		"git_dir":         gitDir,
	}
	return buildHookRecordCommon(hostname, discoveryRoot, hr, extra, username)
}

// capHookRecordEncodedSize shrinks a per-hook record's content_preview (a hook record key) so
// the record's JSONLine() encoding stays at or below maxHookRecordEncodedBytes — provably under
// Datadog's 1 MiB per-entry hard limit even after JSON escaping inflates the body. It estimates the
// overflow, trims the preview proportionally (rune-wise, re-using the "…" ellipsis), and verifies in a
// few iterations rather than a 1-rune-at-a-time loop. When trimmed, preview_truncated is set and
// content_preview_size_capped marks that the cut was due to the entry-size limit (distinct from
// the 256 KiB read-window truncation). If removing the entire preview is still not enough (should not
// happen for real hooks), content_preview is dropped and the flags are still set. The sha1 stays
// full regardless, so evidence integrity is preserved.
func capHookRecordEncodedSize(rec *types.Record) {
	encodedLen := func() int {
		b, err := rec.JSONLine()
		if err != nil {
			// A record that cannot be encoded cannot be sized; leave it unmodified and let the
			// downstream writer surface the marshal error. Log at Warn so the unsizable record is
			// not a silent gap — the downstream failure would otherwise be the only signal.
			log.Debug().Str("path", rec.SourcePath).Msg("git_hooks: cannot encode hook record for size check; left untrimmed")
			return -1
		}
		return len(b)
	}

	n := encodedLen()
	if n < 0 || n <= maxHookRecordEncodedBytes {
		return
	}
	fileMap := rec.Data
	preview, _ := fileMap["content_preview"].(string)
	if preview == "" {
		return
	}

	// A hook whose record would exceed the encoded-entry cap has its content_preview trimmed so the
	// record stays under Datadog's per-entry limit. This is an expected, benign action recorded durably
	// by the content_preview_size_capped flag on the record, so it is logged at Debug (not Warn). The
	// full-body sha1 is always retained regardless.
	log.Debug().Str("path", rec.SourcePath).Int("encoded_bytes", n).Int("cap_bytes", maxHookRecordEncodedBytes).Msg("git_hooks: hook record exceeded encoded-size cap; content_preview trimmed")

	markCapped := func() {
		fileMap["preview_truncated"] = true
		fileMap["content_preview_size_capped"] = true
	}

	runeCount := utf8.RuneCountInString(preview)
	// Iterate a few times: each pass estimates how many runes must go to absorb the byte overflow
	// (overflow bytes ≈ runes to drop, an under-estimate since multibyte runes free more than one
	// byte, so convergence is from above), trims, then re-measures. Bounded to a handful of passes.
	for range 8 {
		overflow := n - maxHookRecordEncodedBytes
		if overflow <= 0 {
			break
		}
		// Drop at least the overflow in runes, plus a small margin for the ellipsis/escaping, but
		// never more than what remains.
		drop := overflow + 64
		keep := max(runeCount-drop, 0)
		if keep == 0 {
			// Removing the whole preview: drop the key entirely and mark the cap.
			delete(fileMap, "content_preview")
			markCapped()
			return
		}
		trimmed, _ := truncatePreviewRunes(preview, keep)
		fileMap["content_preview"] = trimmed
		preview = trimmed
		runeCount = utf8.RuneCountInString(trimmed) // includes the appended ellipsis rune
		markCapped()
		n = encodedLen()
		if n < 0 || n <= maxHookRecordEncodedBytes {
			return
		}
	}
	// Fallback: if still over after bounded passes, remove content_preview entirely.
	if n > maxHookRecordEncodedBytes {
		delete(fileMap, "content_preview")
		markCapped()
	}
}

// buildRepoRecord gathers the hook inventory for one work tree and returns the header+detail records:
// one "repository" summary record FIRST, followed by one "hook" record per per-repo inventoried hook,
// then (first time only) any SHARED hook records for a global/system core.hooksPath directory not yet
// emitted in this run. runCfg threads the run-level config caches and the shared-hooksPath dedup set.
//
// core.hooksPath is resolved across system + global + repo-local config (resolveEffectiveHooksPath).
// A repo-local winning value behaves exactly as before: its directory is scanned per repo and emitted
// as per-repo "hook" records with repo-correlation fields. A global/system winning value is SHARED
// across many repos, so its directory is inventoried ONCE per run (deduped by resolved path) and
// emitted as SHARED "hook" records that carry the scope/origin but NOT repository_path / git_dir.
func buildRepoRecord(ctx context.Context, workTree, gitDir, discoveryRoot, hostname string, owners *ownerCache, runCfg *runConfigCache) ([]types.Record, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	gitDir = filepath.Clean(gitDir)
	hb := resolveHooksBaseDir(ctx, gitDir)
	hookBase := canonicalOutputPath(hb.base)

	wtFi, err := os.Stat(workTree)
	if err != nil {
		return nil, fmt.Errorf("git_hooks: stat work tree %q: %w", workTree, err)
	}
	ownWT, _ := owners.ownership(wtFi)

	hpc := resolveEffectiveHooksPath(gitDir, hookBase, workTree, ownWT.uid, runCfg)
	defaultHooksDir := canonicalOutputPath(filepath.Join(hookBase, "hooks"))

	// sharedHooksPath is true when the winning core.hooksPath is from a global/system scope: that dir
	// is shared across many repos, so it must NOT be added to this repo's per-repo hookDirs (it is
	// inventoried once via the run-level dedup set below). A repo-local winning value (or no winning
	// value) keeps the existing per-repo scan behaviour.
	sharedHooksPath := hpc.defined && (hpc.scope == coreHooksPathScopeGlobal || hpc.scope == coreHooksPathScopeSystem)

	hookDirs, hookDirIssues, modulesWalkErrPaths := collectHookDirectories(hookBase, hpc, defaultHooksDir)
	if !sharedHooksPath && hpc.defined && !hpc.disabled && hpc.resolved != "" {
		if fi, err := os.Stat(hpc.resolved); err == nil && fi.IsDir() {
			hookDirs = append(hookDirs, hpc.resolved)
		} else if err != nil {
			log.Debug().Str("path", hpc.resolved).Err(err).Msg("git_hooks: cannot stat core.hooksPath directory")
			hookDirIssues = append(hookDirIssues, hookDirIssue{
				path:        hpc.resolved,
				hookSource:  hookSourceCoreHooksPath,
				activeByGit: true,
				eventTime:   hookDirIssueEventTime(hpc.resolved),
				readErr:     fmt.Errorf("git_hooks: stat core.hooksPath directory %q: %w", hpc.resolved, err),
			})
		} else {
			log.Debug().Str("path", hpc.resolved).Msg("git_hooks: core.hooksPath is not a directory")
			hookDirIssues = append(hookDirIssues, hookDirIssue{
				path:         hpc.resolved,
				hookSource:   hookSourceCoreHooksPath,
				activeByGit:  true,
				eventTime:    logicalHookTimeFromInfo(fi),
				notDirectory: true,
			})
		}
	}
	hookDirs = dedupeDirs(hookDirs)

	res, err := scanHookDirectories(ctx, hookDirs, workTree, hpc, defaultHooksDir)
	if err != nil {
		return nil, fmt.Errorf("git_hooks: scan hooks for %s: %w", workTree, err)
	}
	appendHookDirIssues(&res, hookDirIssues, hpc)
	res.modulesWalkErrPaths = modulesWalkErrPaths
	for _, issue := range modulesWalkErrPaths {
		res.maxEvent = updateMaxEvent(res.maxEvent, issue.eventTime)
	}

	eventTime := res.maxEvent
	if eventTime.IsZero() {
		if gi, err := os.Stat(gitDir); err == nil {
			eventTime = gi.ModTime().UTC()
		} else {
			eventTime = wtFi.ModTime().UTC()
		}
	}
	rc := repoRecordContext{
		workTree:      workTree,
		gitDir:        gitDir,
		hookBase:      hookBase,
		discoveryRoot: discoveryRoot,
		hostname:      hostname,
		hpc:           hpc,
		ownWT:         ownWT,
	}
	out := assembleRepoRecord(rc, res, eventTime, hb)

	// Shared (global/system) hooksPath inventory: scan the shared dir ONCE per run (deduped by
	// resolved path) and append the resulting shared "hook" records AFTER the repository record. A
	// repo whose shared dir was already emitted contributes no extra records; its repository record
	// still references the dir via core_hooks_path_resolved + scope + config_origin (the join key).
	if sharedHooksPath && !hpc.disabled && hpc.resolved != "" {
		shared, err := buildSharedHooksPathRecords(ctx, hpc, discoveryRoot, hostname, runCfg)
		if err != nil {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			return nil, fmt.Errorf("git_hooks: inventory shared hooks %s (triggered by %s): %w", hpc.resolved, workTree, err)
		}
		out = append(out, shared...)
	}
	// Every Git installation reads its own system config. When the system scope decides
	// core.hooksPath, inventory each installation's directory too, so no installation hides
	// another's hooks. The run-level dedup set skips a directory that is already emitted.
	if hpc.gitHooksSystemCandidatesApply() {
		for _, c := range hpc.systemCandidates {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			chpc := gitHooksCandidateHooksPathConfig(c, hpc)
			if !chpc.defined || chpc.disabled || chpc.resolved == "" {
				continue
			}
			shared, err := buildSharedHooksPathRecords(ctx, chpc, discoveryRoot, hostname, runCfg)
			if err != nil {
				if ctx.Err() != nil {
					return nil, context.Cause(ctx)
				}
				return nil, fmt.Errorf("git_hooks: inventory %s system hooks %s (triggered by %s): %w", c.install, chpc.resolved, workTree, err)
			}
			out = append(out, shared...)
		}
	}

	return out, nil
}

// buildSharedHooksPathRecords inventories a global/system core.hooksPath directory ONCE per run and
// returns the SHARED "hook" records for it. The directory is deduped by its resolved path against
// runCfg.emittedShared: the first repo to reach a given shared dir scans+emits it; later repos sharing
// it get an empty slice (their repository record still references the dir). Shared records carry
// record_kind "hook", hook_source "core_hooks_path", the scope/origin, discovery_root, and the file{}
// map (full-file SHA-1, content_preview, ...) but NOT repository_path / repository_name / git_dir
// (those apply to many repos). A missing / unreadable / non-directory shared hooksPath dir is emitted
// once as a deduped shared placeholder row.
func buildSharedHooksPathRecords(ctx context.Context, hpc hooksPathConfig, discoveryRoot, hostname string, runCfg *runConfigCache) ([]types.Record, error) {
	key := canonicalOutputPath(hpc.resolved)
	if _, done := runCfg.emittedShared[key]; done {
		return nil, nil
	}
	// The dedup key is marked emitted only once a record (placeholder or hook rows) is actually
	// produced for this dir — never before a scan that might fail. Marking it early then returning
	// an error (e.g. context cancellation) would leave the dir permanently "done" with zero records,
	// silently breaking the repo->hooks join (a repo references core_hooks_path_resolved but no shared
	// record exists). So the mark happens in each return branch below.

	fi, statErr := os.Stat(hpc.resolved)
	switch {
	case statErr != nil:
		log.Debug().Str("path", hpc.resolved).Err(statErr).Msg("git_hooks: cannot stat shared core.hooksPath directory")
		runCfg.emittedShared[key] = struct{}{}
		return []types.Record{sharedHookDirPlaceholderRecord(hpc, discoveryRoot, hostname, map[string]any{
			"read_error": fmt.Errorf("git_hooks: stat core.hooksPath directory %q: %w", hpc.resolved, statErr).Error(),
		}, hookDirIssueEventTime(hpc.resolved))}, nil
	case !fi.IsDir():
		log.Debug().Str("path", hpc.resolved).Msg("git_hooks: shared core.hooksPath is not a directory")
		runCfg.emittedShared[key] = struct{}{}
		return []types.Record{sharedHookDirPlaceholderRecord(hpc, discoveryRoot, hostname, map[string]any{
			"not_directory": true,
		}, logicalHookTimeFromInfo(fi))}, nil
	}

	// Reuse the per-repo scan machinery: scanHookDirectories produces the full read+hash hook maps
	// (hook_source "core_hooks_path", active_by_git for recognized executables). The shared dir is the
	// effective path, so it scans with workTree == hpc.resolved (relative resolution is irrelevant for
	// an already-resolved absolute dir) and defaultHooksDir == key so the source classifies as
	// core_hooks_path via the explicit first branch of hookSourceForDirectory.
	res, err := scanHookDirectories(ctx, []string{key}, key, hpc, key)
	if err != nil {
		// scanHookDirectories errors only on context cancellation (collection is aborting). Do NOT
		// mark the key emitted in that case: marking then returning zero records would permanently
		// poison the dir, silently breaking the repo->hooks join if the walk ever revisited it.
		return nil, err
	}
	runCfg.emittedShared[key] = struct{}{}

	out := make([]types.Record, 0, len(res.hooks))
	for _, hr := range res.hooks {
		// Shared hook records carry the hook file's own owner as Username (set per row by
		// scanHookDirectories). They are not repo-correlated, so there is no work-tree-owner
		// fallback: an unknown owner leaves Username empty rather than attributing it to a repo owner.
		out = append(out, buildSharedHookRecord(hpc, discoveryRoot, hostname, hr))
	}
	return out, nil
}

// sharedHookDirPlaceholderRecord builds a single deduped shared placeholder "hook" record for a missing
// / unreadable / non-directory global/system core.hooksPath directory. extra carries the read_error or
// not_directory marker. It mirrors a per-repo dir placeholder but omits repo-correlation fields.
func sharedHookDirPlaceholderRecord(hpc hooksPathConfig, discoveryRoot, hostname string, extra map[string]any, eventTime time.Time) types.Record {
	data := map[string]any{
		"record_kind":    "hook",
		"hook_source":    hookSourceCoreHooksPath,
		"hook_dir":       canonicalOutputPath(hpc.resolved),
		"active_by_git":  hpc.defined && !hpc.disabled && hpc.resolved != "",
		"discovery_root": discoveryRoot,
	}
	addScopeOriginFields(data, hpc)
	maps.Copy(data, extra)
	if reasons := coreHooksPathConfigUncertainReasons(hpc, hookSourceCoreHooksPath); len(reasons) > 0 {
		addActiveByGitUncertainty(data, reasons...)
	}
	addConfigUnevaluatedUncertainty(data)
	return newGitHooksRecord(hostname, hookIssueRowSourcePath(data), eventTime, hookEventDescDir, "", data)
}

// buildSharedHookRecord assembles one SHARED per-hook record from a hookRecord produced by scanning a
// global/system core.hooksPath directory. It sets record_kind "hook" and the scope/origin/discovery_root
// fields but deliberately OMITS repository_path / repository_name / git_dir (the dir is shared across
// many repos). Envelope: SourcePath = hook_path (or hook_dir for placeholders), EventTime = the hook's
// logical time, Username = the hook file owner (empty when unknown). The encoded-size guard is applied.
func buildSharedHookRecord(hpc hooksPathConfig, discoveryRoot, hostname string, hr hookRecord) types.Record {
	// Shared hook records carry the hook file's own owner as Username (no work-tree-owner fallback,
	// as a shared dir is not repo-correlated) and the scope/origin instead of repo-correlation fields.
	extra := map[string]any{}
	addScopeOriginFields(extra, hpc)
	return buildHookRecordCommon(hostname, discoveryRoot, hr, extra, hr.username)
}

// collectHookDirectories returns the discovered hook directories under gitDir plus issue rows for
// hook-directory candidates that exist but cannot be read/validated. Returning the modules issues
// separately preserves the modules_walk_error_count field while still surfacing the placeholder row.
func collectHookDirectories(gitDir string, hpc hooksPathConfig, defaultHooksDir string) (dirs []string, dirIssues []hookDirIssue, modulesIssues []hookDirIssue) {
	main := filepath.Join(gitDir, "hooks")
	defaultActive := hookDirIsActive(hookSourceDefault, hpc, defaultHooksDir)
	if fi, err := os.Stat(main); err == nil && fi.IsDir() {
		dirs = append(dirs, main)
	} else if err != nil {
		if !errors.Is(err, fs.ErrNotExist) || lstatPathExists(main) {
			log.Debug().Str("path", main).Err(err).Msg("git_hooks: cannot stat default hooks directory")
			dirIssues = append(dirIssues, hookDirIssue{
				path:        main,
				hookSource:  hookSourceDefault,
				activeByGit: defaultActive,
				eventTime:   hookDirIssueEventTime(main),
				readErr:     fmt.Errorf("git_hooks: stat default hooks directory %q: %w", main, err),
			})
		}
	} else {
		log.Debug().Str("path", main).Msg("git_hooks: default hooks path is not a directory")
		dirIssues = append(dirIssues, hookDirIssue{
			path:         main,
			hookSource:   hookSourceDefault,
			activeByGit:  defaultActive,
			eventTime:    logicalHookTimeFromInfo(fi),
			notDirectory: true,
		})
	}
	modulesRoot := filepath.Join(gitDir, "modules")
	fi, err := os.Stat(modulesRoot)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) || lstatPathExists(modulesRoot) {
			log.Debug().Str("path", modulesRoot).Err(err).Msg("git_hooks: cannot stat modules root")
			modulesIssues = append(modulesIssues, hookDirIssue{
				path:        modulesRoot,
				hookSource:  hookSourceSubmodule,
				activeByGit: false,
				eventTime:   hookDirIssueEventTime(modulesRoot),
				walkErr:     fmt.Errorf("git_hooks: stat modules root %q: %w", modulesRoot, err),
			})
		}
		return dirs, dirIssues, modulesIssues
	}
	if !fi.IsDir() {
		log.Debug().Str("path", modulesRoot).Msg("git_hooks: modules root is not a directory")
		modulesIssues = append(modulesIssues, hookDirIssue{
			path:         modulesRoot,
			hookSource:   hookSourceSubmodule,
			activeByGit:  false,
			eventTime:    logicalHookTimeFromInfo(fi),
			notDirectory: true,
		})
		return dirs, dirIssues, modulesIssues
	}
	// filepath.WalkDir does not follow symlinks into directories; a symlinked directory
	// within modules/ is intentionally not descended. An entry named "hooks" that is itself
	// a symlink to a directory IS os.Stat'd (which follows the link) and included, mirroring
	// the top-level .git/hooks os.Stat handling, so a modules/<sub>/hooks -> /dir link is not
	// missed; the directory it points at is recorded as a hook directory (but not walked into).
	if err := filepath.WalkDir(modulesRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// An entry the walk could not read (e.g. an unreadable submodule hooks dir,
			// mode-000 or a failing mount): record the path so the caller can surface it,
			// then continue walking the rest of the tree rather than aborting.
			log.Debug().Str("path", path).Err(walkErr).Msg("git_hooks: cannot walk submodule hooks tree")
			modulesIssues = append(modulesIssues, hookDirIssue{
				path:        path,
				hookSource:  hookSourceSubmodule,
				activeByGit: false,
				eventTime:   hookDirIssueEventTime(path),
				walkErr:     fmt.Errorf("git_hooks: cannot walk submodule hooks tree at %q: %w", path, walkErr),
			})
			return nil
		}
		// A "hooks" entry may be a symlink to a directory, which WalkDir reports as a
		// non-directory (it does not follow links). Resolve it via os.Stat (which follows the
		// link) before the !d.IsDir() early return so a symlinked submodule hooks dir is still
		// collected. A real "hooks" directory is also collected here and then SkipDir'd so the
		// walk does not descend into its contents; a symlinked "hooks" entry is a non-directory
		// to the walk, so returning nil (not SkipDir, which would skip its siblings) is correct.
		if strings.EqualFold(d.Name(), "hooks") {
			if fi, err := os.Stat(path); err == nil && fi.IsDir() {
				dirs = append(dirs, path)
			} else if err == nil {
				log.Debug().Str("path", path).Msg("git_hooks: hooks entry is not a directory")
				modulesIssues = append(modulesIssues, hookDirIssue{
					path:         path,
					hookSource:   hookSourceSubmodule,
					activeByGit:  false,
					eventTime:    logicalHookTimeFromInfo(fi),
					notDirectory: true,
				})
			} else {
				// A "hooks" entry that is a dangling or unreadable-target symlink (os.Stat fails)
				// must not be silently dropped: record the path so the caller surfaces it as a
				// walk-error placeholder.
				log.Debug().Str("path", path).Err(err).Msg("git_hooks: cannot stat hooks entry")
				modulesIssues = append(modulesIssues, hookDirIssue{
					path:        path,
					hookSource:  hookSourceSubmodule,
					activeByGit: false,
					eventTime:   hookDirIssueEventTime(path),
					walkErr:     fmt.Errorf("git_hooks: cannot stat hooks entry %q: %w", path, err),
				})
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			if d.Type()&fs.ModeSymlink != 0 {
				log.Debug().Str("path", path).Msg("git_hooks: symlinked modules intermediate directory not descended")
				modulesIssues = append(modulesIssues, hookDirIssue{
					path:         path,
					hookSource:   hookSourceSubmodule,
					activeByGit:  false,
					eventTime:    hookDirIssueEventTime(path),
					notDescended: true,
					skipReason:   "symlinked_modules_intermediate_dir",
					walkErr:      fmt.Errorf("git_hooks: symlinked modules intermediate directory %q is not descended", path),
				})
			}
			return nil
		}
		switch strings.ToLower(d.Name()) {
		case "objects", "refs", "logs", "info", "branches", "worktrees", "pack":
			parent := filepath.Dir(path)
			if _, err := os.Stat(filepath.Join(parent, "HEAD")); err == nil {
				return filepath.SkipDir
			}
			return nil
		default:
			return nil
		}
	}); err != nil {
		// A non-nil top-level error (other than ones already forwarded to the callback)
		// means the walk could not start or was aborted: record modulesRoot so the
		// affected subtree is not silently lost from the record.
		log.Debug().Str("path", modulesRoot).Err(err).Msg("git_hooks: cannot walk submodule hooks tree")
		modulesIssues = append(modulesIssues, hookDirIssue{
			path:        modulesRoot,
			hookSource:  hookSourceSubmodule,
			activeByGit: false,
			eventTime:   hookDirIssueEventTime(modulesRoot),
			walkErr:     fmt.Errorf("git_hooks: cannot walk submodule hooks tree at %q: %w", modulesRoot, err),
		})
	}
	return dirs, dirIssues, modulesIssues
}

// hookComputedFields holds values derived from reading and hashing a hook file, used by buildHookFileMap.
// fi is the fstat of the read descriptor. entryInfo is the lstat of the directory entry; the record
// keeps it only when the entry is a symbolic link.
type hookComputedFields struct {
	fi                os.FileInfo
	entryInfo         os.FileInfo
	digest            string
	isBinary          bool
	symlinkTarget     string
	symlinkReadErr    string
	preview           string
	shebang           string
	previewBytesTrunc bool
}

// buildHookFileMap assembles the hook map with its nested "file" object from pre-computed fields.
// This is a pure transformation with no I/O — all values come from hookComputedFields. fdExec is the
// execute bit observed on the open fd (passed by hookFileToMap), so the emitted executable field and
// active_by_git reflect the actual opened file rather than the caller's pre-open stat.
func buildHookFileMap(displayPath string, cf hookComputedFields, opts hookReadOpts, fdExec bool) map[string]any {
	entryPath := opts.entryPath
	if entryPath == "" {
		entryPath = displayPath
	}
	// hook_path and sha1 live at the record top level (the primary identity and matching pivot for
	// a hook record); the nested "file" object holds the stat of the read descriptor.
	// hook_name is the directory ENTRY basename (opts.entryName) — the name Git dispatches on —
	// NOT filepath.Base(displayPath). displayPath is symlink-resolved, so for a symlinked hook
	// (e.g. pre-commit -> ../scripts/real-hook.sh) its basename would be "real-hook.sh", which
	// misrepresents which Git hook is configured and contradicts active_by_git (computed from the
	// entry name) and the stat-error placeholder (which already uses the entry name). hook_path
	// keeps the resolved displayPath; the symlink is captured in entry_file.
	//
	// active_by_git = name ∧ path ∧ fd-observed-exec: opts.activeIfExecutable already encodes the
	// name (recognized githooks(5) name) and path (Git uses this directory) factors; fdExec is the
	// execute bit observed on the open fd, so a TOCTOU exec-bit flip between the caller's pre-open
	// stat and the opened file is reflected in both executable and active_by_git.
	out := map[string]any{
		"hook_name":       opts.entryName,
		"hook_entry_path": entryPath,
		"hook_path":       displayPath,
		"sha1":            cf.digest,
		"executable":      fdExec,
		"hook_source":     opts.hookSource,
		"active_by_git":   opts.activeIfExecutable && fdExec,
		"file":            collection.FileObjectFromInfo(displayPath, collection.FileSourceFstat, cf.fi, collection.FileObjectOptions{SHA1: cf.digest}),
	}
	// logical_max_time is the later of the modification and birth times of
	// the read descriptor. It is derived, not a stat fact, so it is beside the
	// file object, and only when the birth time is later than the
	// modification time (a creation time after the last change).
	if cf.fi != nil {
		mod := cf.fi.ModTime().UTC()
		if birth := birthTimeFromInfo(cf.fi); birth.After(mod) {
			collection.SetTimeField(out, "logical_max", birth)
		}
	}
	// entry_file is always recorded for a symlinked hook so it is never reported as a plain
	// file, also when the link target could not be read (symlink_target_error).
	if cf.entryInfo != nil && cf.entryInfo.Mode()&os.ModeSymlink != 0 {
		out["entry_file"] = collection.FileObjectFromInfo(entryPath, collection.FileSourceLstat, cf.entryInfo, collection.FileObjectOptions{
			SymlinkTarget:      cf.symlinkTarget,
			SymlinkTargetError: cf.symlinkReadErr,
		})
	}
	if cf.isBinary {
		out["is_binary"] = true
	}
	if cf.previewBytesTrunc {
		out["preview_truncated"] = true
	}
	if !cf.isBinary {
		if cf.preview != "" {
			out["content_preview"] = cf.preview
		}
		if cf.shebang != "" {
			out["shebang"] = cf.shebang
		}
	}
	return out
}

// hookFileToMap reads one hook: full-file streaming SHA-1, preview from the first bytes via TeeReader, passwd cache lookups.
// The returned bool is the execute bit observed on the open fd (fdExec); callers use it for the emitted
// executable field and the hooks_executable_count tally so both agree with the opened file, not a pre-open stat.
func hookFileToMap(ctx context.Context, hookPath string, opts hookReadOpts) (map[string]any, bool, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, time.Time{}, err
	}
	lfi, err := os.Lstat(hookPath)
	if err != nil {
		return nil, false, time.Time{}, fmt.Errorf("git_hooks: lstat hook %q: %w", hookPath, err)
	}
	var symlinkTarget, symlinkReadErr string
	if lfi.Mode()&os.ModeSymlink != 0 {
		if t, err := os.Readlink(hookPath); err == nil {
			symlinkTarget = t
		} else {
			log.Debug().Str("path", hookPath).Err(err).Msg("git_hooks: cannot read symlink target")
			symlinkReadErr = err.Error()
		}
	}

	// Follow a symlinked hook, as Git does, but never block. O_NONBLOCK opens a FIFO at once, also
	// when it replaced the file after the caller's type check. The fd Stat below rejects it.
	fd, err := gitHooksOpen(ctx, hookPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, false, time.Time{}, fmt.Errorf("git_hooks: open hook %q: %w", hookPath, err)
	}
	f := os.NewFile(uintptr(fd), hookPath)
	if f == nil {
		_ = unix.Close(fd)
		return nil, false, time.Time{}, fmt.Errorf("git_hooks: create descriptor wrapper for hook %q", hookPath)
	}
	defer func() { _ = f.Close() }()

	// Re-stat via the open fd (not os.Stat) to follow symlinks and detect TOCTOU
	// changes between the caller's pre-open stat and the actual opened file.
	fi, err := f.Stat()
	if err != nil {
		return nil, false, time.Time{}, fmt.Errorf("git_hooks: stat opened hook %q: %w", hookPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, time.Time{}, fmt.Errorf("git_hooks: resolved path is not a regular file (mode %s)", fi.Mode())
	}
	// Non-executable regular files are inventoried (not rejected): a mode-0644 staged payload in a
	// hooks directory is evidence even though Git will not run it. Executability is derived here from
	// the open fd's stat (not the caller's pre-open stat) so the emitted executable field and
	// active_by_git reflect the actual opened file under a TOCTOU exec-bit flip.
	fdExec := fi.Mode().Perm()&0o111 != 0
	logicalTime := logicalHookTimeFromInfo(fi)

	bufp := hashBufPool.Get().(*[]byte)
	buf := *bufp
	defer hashBufPool.Put(bufp)

	h := sha1.New()
	// The first maxHookPreviewBytes bytes are captured simultaneously with hashing via TeeReader,
	// feeding the content_preview/shebang derivation and the is_binary heuristic. Hashing then
	// continues over the rest of the file with no cap: the sha1 always covers the WHOLE file so it
	// is matchable against external hashes (threat intel, sha1sum), not a partial digest.
	var previewScratch bytes.Buffer
	limitedFirst := io.LimitReader(f, int64(maxHookPreviewBytes))
	if _, err := io.CopyBuffer(h, io.TeeReader(limitedFirst, &previewScratch), buf); err != nil {
		return nil, fdExec, logicalTime, fmt.Errorf("git_hooks: read hook %q: %w", hookPath, err)
	}
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return nil, fdExec, logicalTime, fmt.Errorf("git_hooks: read hook %q: %w", hookPath, err)
	}

	previewBuf := previewScratch.Bytes()
	preview, shebang := previewShebangFromBuf(previewBuf)
	previewBytesTrunc := int64(len(previewBuf)) < fi.Size()

	cf := hookComputedFields{
		fi:                fi,
		entryInfo:         lfi,
		digest:            hex.EncodeToString(h.Sum(nil)),
		isBinary:          bufferLooksBinary(previewBuf),
		symlinkTarget:     symlinkTarget,
		symlinkReadErr:    symlinkReadErr,
		preview:           preview,
		shebang:           shebang,
		previewBytesTrunc: previewBytesTrunc,
	}
	return buildHookFileMap(canonicalOutputPath(hookPath), cf, opts, fdExec), fdExec, logicalTime, nil
}

func bufferLooksBinary(buf []byte) bool {
	// Null-byte check is separate from utf8.Valid: 0x00 is technically valid UTF-8
	// but indicates binary content (e.g. compiled hooks or ELF binaries).
	return bytes.IndexByte(buf, 0) >= 0 || (len(buf) > 0 && !utf8.Valid(buf))
}

func previewShebangFromBuf(buf []byte) (preview, shebang string) {
	if len(buf) == 0 {
		return "", ""
	}
	lineEnd := bytes.IndexByte(buf, '\n')
	firstLine := buf
	if lineEnd >= 0 {
		firstLine = buf[:lineEnd]
	}
	if len(firstLine) >= 2 && firstLine[0] == '#' && firstLine[1] == '!' {
		shebang = strings.TrimSpace(string(firstLine))
	}
	// The 256 KiB read window (maxHookPreviewBytes) is the sole bound on the preview length; the
	// whole captured buffer is the body. Truncation past that window is signalled by preview_truncated.
	return string(buf), shebang
}

// maxTime returns the later of a and b. time.Time does not satisfy cmp.Ordered,
// so the max builtin cannot be used directly.
func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func logicalHookTimeFromInfo(fi os.FileInfo) time.Time {
	return maxTime(fi.ModTime().UTC(), birthTimeFromInfo(fi))
}

func truncatePreviewRunes(s string, maxRunes int) (out string, truncated bool) {
	if maxRunes <= 0 {
		return "", false
	}
	n := 0
	for i := range s {
		if n >= maxRunes {
			return s[:i] + "…", true
		}
		n++
	}
	return s, false
}

func birthTimeFromInfo(fi os.FileInfo) time.Time {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}
	}
	// Volumes without birthtime support report a zero/epoch Birthtimespec ({0,0}), which
	// time.Unix would turn into 1970-01-01T00:00:00Z — not IsZero(), so it would leak a bogus
	// birth time into the hook event time. Treat the epoch sentinel as "unavailable" and return a
	// zero time. A real birth at exactly the epoch is not distinguishable here and
	// is vanishingly unlikely for a Git hook file, so it is also treated as unavailable.
	sec, nsec := stat.Birthtimespec.Sec, stat.Birthtimespec.Nsec
	if sec <= 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec).UTC()
}
