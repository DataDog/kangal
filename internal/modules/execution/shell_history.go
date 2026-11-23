// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package execution

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/types"
)

const (
	shellHistoryAnomalyAmbiguousTimestamp   = "ambiguous_timestamp_line"
	shellHistoryAnomalyTrailingTimestamp    = "trailing_timestamp_no_command"
	shellHistoryAnomalyMalformedExtended    = "malformed_extended_history"
	shellHistoryAnomalyDanglingMeta         = "dangling_meta"
	shellHistoryAnomalyDanglingContinuation = "dangling_continuation"

	// shellHistoryZshMeta is zsh's Meta escape byte. On disk, Meta followed by
	// byte b represents b^0x20. See zsh 5.9 Src/zsh.h and Src/utils.c.
	shellHistoryZshMeta = 0x83
)

const (
	shellHistoryModuleName = "shell_history"
	shellHistoryCategory   = "execution"

	shellHistoryKindCommand         = "command"
	shellHistoryKindCommandRawChunk = "command_raw_chunk"
	shellHistoryKindFile            = "history_file"
	shellHistoryKindStatus          = collection.StatusRecordKind

	shellHistoryShellBash    = "bash"
	shellHistoryShellZsh     = "zsh"
	shellHistoryShellUnknown = "unknown"

	shellHistorySourceMain             = "history"
	shellHistorySourceSession          = "session_history"
	shellHistorySourceSessionActive    = "session_history_active"
	shellHistorySourceSessionDirectory = "session_directory"
	shellHistorySourceHomeDirectory    = "home_directory"

	// shellHistoryStageDiscovery is the source_errors key of a failed home
	// discovery.
	shellHistoryStageDiscovery = "home_discovery"

	shellHistoryMaxCommandPreviewBytes    = 64 << 10
	shellHistoryRawChunkBytes             = 384 << 10
	shellHistoryMaxRecordEncodedBytes     = 920 << 10
	shellHistoryMaxDroppedTimestampDetail = 512
	shellHistoryDSCLTimeout               = 3 * time.Second
)

type shellHistoryHome struct {
	accountNames []string
	path         string
}

func (home *shellHistoryHome) addAccountName(name string) {
	for _, existing := range home.accountNames {
		if existing == name {
			return
		}
	}
	home.accountNames = append(home.accountNames, name)
	sort.Strings(home.accountNames)
}

func (home shellHistoryHome) recordUsername() string {
	if len(home.accountNames) == 1 {
		return home.accountNames[0]
	}
	return ""
}

type shellHistoryHomeResolver func(context.Context) ([]shellHistoryHome, string, error)

type shellHistoryModule struct {
	resolveHomes shellHistoryHomeResolver
	access       shellHistoryAccess
}

// shellHistoryAccess holds the filesystem and privacy functions that the
// module uses for a home. A zero field uses the default. Tests replace them.
type shellHistoryAccess struct {
	openDirectory  func(context.Context, string) (*os.File, error)
	openHomeAt     func(dirfd int, name string, flags int, mode uint32) (int, error)
	fullDiskAccess func() bool
	usersRoot      string
}

func (access shellHistoryAccess) withDefaults() shellHistoryAccess {
	if access.openDirectory == nil {
		access.openDirectory = openShellHistoryDirectoryPath
	}
	if access.openHomeAt == nil {
		access.openHomeAt = unix.Openat
	}
	if access.fullDiskAccess == nil {
		access.fullDiskAccess = collection.HasFullDiskAccess
	}
	if access.usersRoot == "" {
		access.usersRoot = "/Users"
	}
	return access
}

// shellHistoryDataVaultHomes are the homes of macOS service accounts that are
// macOS data vaults. The kernel sandbox lets only the owning Apple daemon read
// a data vault: root with Full Disk Access also gets EPERM. These accounts
// have the shell /usr/bin/false and no shell history. The module does not try
// to open these homes.
var shellHistoryDataVaultHomes = []string{
	"/var/db/appinstalld",          // _appinstalld
	"/var/db/installcoordinationd", // _installcoordinationd
	"/var/db/lockdown",             // _usbmuxd
}

const (
	shellHistoryDataVaultReason  = "protected by macOS (data vault); only its Apple service can read it"
	shellHistoryDataVaultCounter = "data_vault_homes_excluded"
	// shellHistoryServiceMaxUID is the first UID of a macOS user account.
	// An account with a lower UID is a service account.
	shellHistoryServiceMaxUID = 500
)

func isShellHistoryDataVaultHome(path string) bool {
	path = shellHistoryCanonicalDirectoryPath(filepath.Clean(path))
	for _, vault := range shellHistoryDataVaultHomes {
		if path == shellHistoryCanonicalDirectoryPath(vault) {
			return true
		}
	}
	return false
}

// isShellHistoryServiceHome tells if a home belongs to a service account: the
// home is outside the users root, or an account of the home has a UID below
// 500.
func isShellHistoryServiceHome(home shellHistoryHome, usersRoot string) bool {
	root := filepath.Clean(usersRoot) + string(filepath.Separator)
	if !strings.HasPrefix(filepath.Clean(home.path)+string(filepath.Separator), root) {
		return true
	}
	for _, name := range home.accountNames {
		account, err := user.Lookup(name)
		if err != nil {
			continue
		}
		if uid, err := strconv.Atoi(account.Uid); err == nil && uid < shellHistoryServiceMaxUID {
			return true
		}
	}
	return false
}

// excludeShellHistoryDataVaultHome records a data-vault home as an
// excluded_entry. sourceErr is the error of the read attempt or nil.
func excludeShellHistoryDataVaultHome(home shellHistoryHome, sourceErr error, state *shellHistoryRunState) error {
	fields := map[string]any{}
	if len(home.accountNames) > 0 {
		fields["account_names"] = slices.Clone(home.accountNames)
	}
	if sourceErr != nil {
		fields["read_error"] = sourceErr.Error()
	}
	return state.st.Exclude(collection.Exclusion{
		Counter: shellHistoryDataVaultCounter, Path: home.path, Reason: shellHistoryDataVaultReason, Username: home.recordUsername(), Fields: fields,
	})
}

var _ registry.Module = shellHistoryModule{}

func init() {
	registry.Register(shellHistoryModule{})
}

func (shellHistoryModule) Name() string { return shellHistoryModuleName }

func (shellHistoryModule) Description() string {
	return "Collect and parse Bash and zsh command history, including Apple Terminal session histories, for local accounts."
}

func (shellHistoryModule) Category() string { return shellHistoryCategory }

func (shellHistoryModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

type shellHistoryStats struct {
	discoverySource      string
	homesScanned         int
	filesEmitted         int
	commandsEmitted      int
	commandChunksEmitted int
	unreadable           int
	integrityIssues      int
	symlinksNotRead      int
	nonRegularNotRead    int
}

type shellHistoryRunState struct {
	collectedAt time.Time
	hostname    string
	access      shellHistoryAccess
	stats       shellHistoryStats
	// st counts every record and writes the collection status.
	st *collection.Status
}

func (module shellHistoryModule) Stream(ctx context.Context, _ *collection.Run, sink func(types.Record) error) error {
	hostname, hostnameErr := os.Hostname()
	if hostnameErr != nil {
		log.Debug().Err(hostnameErr).Msg("shell_history: hostname lookup failed")
	}
	state := &shellHistoryRunState{
		collectedAt: time.Now().UTC(),
		hostname:    hostname,
		access:      module.access.withDefaults(),
	}
	state.st = collection.NewStatus(collection.StatusEnvelope{
		Module:      shellHistoryModuleName,
		Category:    shellHistoryCategory,
		Hostname:    hostname,
		CollectedAt: state.collectedAt,
	}, sink)
	emit := func(record types.Record) error {
		if err := state.st.Emit(record); err != nil {
			return fmt.Errorf("shell_history: emit %v record: %w", record.Data["record_kind"], err)
		}
		return nil
	}

	log.Debug().Str("module", shellHistoryModuleName).Msg("shell_history: starting collection")
	collectErr := module.run(ctx, state, emit)
	addShellHistoryStatus(state)
	collectErr = state.st.Finish(ctx, collectErr)
	log.Debug().
		Str("module", shellHistoryModuleName).
		Str("discovery_source", state.stats.discoverySource).
		Int("homes_scanned", state.stats.homesScanned).
		Int("history_files_emitted", state.stats.filesEmitted).
		Int("commands_emitted", state.stats.commandsEmitted).
		Int("unreadable", state.stats.unreadable).
		Int("command_chunks_emitted", state.stats.commandChunksEmitted).
		Int("integrity_issues", state.stats.integrityIssues).
		Int("symlinks_not_read", state.stats.symlinksNotRead).
		Int("non_regular_not_read", state.stats.nonRegularNotRead).
		Msg("shell_history: finished collection")
	return collectErr
}

type shellHistorySourceSpec struct {
	name       string
	shell      string
	sourceType string
}

func shellHistoryMainSources() [2]shellHistorySourceSpec {
	return [2]shellHistorySourceSpec{
		{name: ".bash_history", shell: shellHistoryShellBash, sourceType: shellHistorySourceMain},
		{name: ".zsh_history", shell: shellHistoryShellZsh, sourceType: shellHistorySourceMain},
	}
}

func shellHistorySessionSources() [2]shellHistorySourceSpec {
	return [2]shellHistorySourceSpec{
		{name: ".bash_sessions", shell: shellHistoryShellBash, sourceType: shellHistorySourceSessionDirectory},
		{name: ".zsh_sessions", shell: shellHistoryShellZsh, sourceType: shellHistorySourceSessionDirectory},
	}
}

func (module shellHistoryModule) run(ctx context.Context, state *shellHistoryRunState, emit func(types.Record) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	resolveHomes := module.resolveHomes
	if resolveHomes == nil {
		resolveHomes = resolveShellHistoryHomes
	}
	homes, source, discoveryErr := resolveHomes(ctx)
	state.stats.discoverySource = source
	if err := ctx.Err(); err != nil {
		return errors.Join(discoveryErr, err)
	}
	if discoveryErr != nil {
		// A discovery failure is a source failure. When the fallback found
		// homes, the run collects them and completes with partial evidence.
		// Without a home, the run fails.
		if err := state.st.SourceFailure(shellHistoryStageDiscovery, "", "discover", discoveryErr); err != nil {
			return err
		}
		if len(homes) == 0 {
			return discoveryErr
		}
	}
	homes = append([]shellHistoryHome(nil), homes...)
	sort.Slice(homes, func(i, j int) bool { return homes[i].path < homes[j].path })
	state.stats.homesScanned = len(homes)

	for _, home := range homes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := collectShellHistoryHome(ctx, home, state, emit); err != nil {
			return err
		}
	}
	return nil
}

func collectShellHistoryHome(ctx context.Context, home shellHistoryHome, state *shellHistoryRunState, emit func(types.Record) error) error {
	if isShellHistoryDataVaultHome(home.path) {
		return excludeShellHistoryDataVaultHome(home, nil, state)
	}
	if !filepath.IsAbs(home.path) {
		err := fmt.Errorf("home path is not absolute: %q", home.path)
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, nil, "invalid_path", err, state, emit)
	}
	parentPath := filepath.Dir(home.path)
	name := filepath.Base(home.path)
	parentDir, err := state.access.openDirectory(ctx, parentPath)
	if errors.Is(err, fs.ErrNotExist) {
		return excludeShellHistoryHome(home, "the parent directory of the home does not exist", state)
	}
	if err != nil {
		reason := "open_error"
		var identityErr *shellHistoryDirectoryIdentityError
		if errors.As(err, &identityErr) {
			reason = "integrity_mismatch"
			state.stats.integrityIssues++
		}
		log.Debug().Err(err).Str("home", home.path).Msg("shell_history: home parent directory could not be opened safely")
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, nil, reason, err, state, emit)
	}
	defer func() {
		if closeErr := parentDir.Close(); closeErr != nil {
			state.stats.integrityIssues++
			state.st.Issue(collection.Issue{Kind: "close_error", Path: parentPath, Error: closeErr.Error()})
			log.Debug().Err(closeErr).Str("path", parentPath).Msg("shell_history: home parent directory close failed")
		}
	}()

	before, statErr := statShellHistoryAt(parentDir, name)
	if errors.Is(statErr, fs.ErrNotExist) {
		return excludeShellHistoryHome(home, "the home directory does not exist", state)
	}
	if statErr != nil {
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, nil, "stat_error", statErr, state, emit)
	}
	metadata := newShellHistoryFileMetadata(home.path, before)
	if metadata.fileType == "symlink" {
		metadata.readSymlinkTarget(parentDir, name)
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, &metadata, "symlink", nil, state, emit)
	}
	if metadata.fileType != "directory" {
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, &metadata, "non_regular", nil, state, emit)
	}

	homeFD, openErr := state.access.openHomeAt(int(parentDir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if openErr != nil {
		reason := "open_error"
		if errors.Is(openErr, unix.ELOOP) {
			reason = "symlink"
		}
		log.Debug().Err(openErr).Str("home", home.path).Msg("shell_history: home directory could not be opened")
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, &metadata, reason, openErr, state, emit)
	}
	var after unix.Stat_t
	if fstatErr := unix.Fstat(homeFD, &after); fstatErr != nil {
		if closeErr := unix.Close(homeFD); closeErr != nil {
			fstatErr = errors.Join(fstatErr, fmt.Errorf("close home directory after fstat failure: %w", closeErr))
		}
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, &metadata, "stat_error", fstatErr, state, emit)
	}
	if identityIssues := shellHistoryIdentityIssues(before, after); len(identityIssues) > 0 {
		if closeErr := unix.Close(homeFD); closeErr != nil {
			identityIssues = append(identityIssues, "close_error: "+closeErr.Error())
		}
		state.stats.integrityIssues++
		identityErr := fmt.Errorf("home directory identity changed during open: %s", strings.Join(identityIssues, ", "))
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, &metadata, "integrity_mismatch", identityErr, state, emit)
	}
	homeDir := os.NewFile(uintptr(homeFD), home.path)
	if homeDir == nil {
		_ = unix.Close(homeFD)
		err := errors.New("invalid home directory file descriptor")
		return emitShellHistorySkipped(home, shellHistoryShellUnknown, shellHistorySourceHomeDirectory, home.path, &metadata, "open_error", err, state, emit)
	}
	defer func() {
		if closeErr := homeDir.Close(); closeErr != nil {
			state.stats.integrityIssues++
			state.st.Issue(collection.Issue{Kind: "close_error", Path: home.path, Error: closeErr.Error()})
			log.Debug().Err(closeErr).Str("home", home.path).Msg("shell_history: home directory close failed")
		}
	}()
	for _, source := range shellHistoryMainSources() {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(home.path, source.name)
		if err := collectShellHistoryFileAt(ctx, homeDir, source.name, path, home, source.shell, source.sourceType, state, emit); err != nil {
			return err
		}
	}
	for _, source := range shellHistorySessionSources() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := collectShellHistorySessionDirectory(ctx, homeDir, home, source, state, emit); err != nil {
			return err
		}
	}
	return nil
}

type shellHistoryDirectoryIdentityError struct {
	path   string
	issues []string
}

func (err *shellHistoryDirectoryIdentityError) Error() string {
	return fmt.Sprintf("directory identity changed while opening %q: %s", err.path, strings.Join(err.issues, ", "))
}

func shellHistoryCanonicalDirectoryPath(path string) string {
	for _, alias := range []string{"/var", "/tmp", "/etc"} {
		if path == alias || strings.HasPrefix(path, alias+string(filepath.Separator)) {
			return "/private" + path
		}
	}
	return path
}

func openShellHistoryDirectoryPath(ctx context.Context, path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("directory path is not absolute: %q", path)
	}
	path = shellHistoryCanonicalDirectoryPath(filepath.Clean(path))
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	rootFD, err := unix.Open(string(filepath.Separator), flags, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	current := os.NewFile(uintptr(rootFD), string(filepath.Separator))
	if current == nil {
		_ = unix.Close(rootFD)
		return nil, errors.New("invalid filesystem root directory descriptor")
	}
	if path == string(filepath.Separator) {
		return current, nil
	}

	currentPath := string(filepath.Separator)
	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for _, component := range components {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, current.Close())
		}
		before, statErr := statShellHistoryAt(current, component)
		if statErr != nil {
			return nil, errors.Join(fmt.Errorf("stat directory component %q: %w", filepath.Join(currentPath, component), statErr), current.Close())
		}
		componentPath := filepath.Join(currentPath, component)
		if fileType := shellHistoryFileType(before.Mode); fileType != "directory" {
			return nil, errors.Join(fmt.Errorf("directory component %q has type %s", componentPath, fileType), current.Close())
		}
		nextFD, identityIssues, openErr := openVerifiedShellHistoryDirectory(before, func() (int, error) {
			return unix.Openat(int(current.Fd()), component, flags, 0)
		})
		if openErr != nil {
			closeErr := current.Close()
			if len(identityIssues) > 0 {
				return nil, errors.Join(&shellHistoryDirectoryIdentityError{path: componentPath, issues: identityIssues}, closeErr)
			}
			return nil, errors.Join(fmt.Errorf("open directory component %q: %w", componentPath, openErr), closeErr)
		}
		next := os.NewFile(uintptr(nextFD), componentPath)
		if next == nil {
			_ = unix.Close(nextFD)
			return nil, errors.Join(fmt.Errorf("invalid directory descriptor for %q", componentPath), current.Close())
		}
		if closeErr := current.Close(); closeErr != nil {
			return nil, errors.Join(fmt.Errorf("close parent while opening %q: %w", componentPath, closeErr), next.Close())
		}
		current = next
		currentPath = componentPath
	}
	return current, nil
}

func openVerifiedShellHistoryDirectory(before unix.Stat_t, openDirectory func() (int, error)) (int, []string, error) {
	fd, err := openDirectory()
	if err != nil {
		return -1, nil, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		if closeErr := unix.Close(fd); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close directory after fstat failure: %w", closeErr))
		}
		return -1, nil, err
	}
	issues := shellHistoryIdentityIssues(before, after)
	if len(issues) == 0 {
		return fd, nil, nil
	}
	if closeErr := unix.Close(fd); closeErr != nil {
		issues = append(issues, "close_error: "+closeErr.Error())
	}
	return -1, issues, fmt.Errorf("directory identity mismatch: %s", strings.Join(issues, ", "))
}

func collectShellHistorySessionDirectory(ctx context.Context, homeDir *os.File, home shellHistoryHome, source shellHistorySourceSpec, state *shellHistoryRunState, emit func(types.Record) error) error {
	path := filepath.Join(home.path, source.name)
	stat, err := statShellHistoryAt(homeDir, source.name)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return emitShellHistorySkipped(home, source.shell, source.sourceType, path, nil, "stat_error", err, state, emit)
	}
	metadata := newShellHistoryFileMetadata(path, stat)
	if metadata.fileType == "symlink" {
		metadata.readSymlinkTarget(homeDir, source.name)
		return emitShellHistorySkipped(home, source.shell, source.sourceType, path, &metadata, "symlink", nil, state, emit)
	}
	if metadata.fileType != "directory" {
		return emitShellHistorySkipped(home, source.shell, source.sourceType, path, &metadata, "non_regular", nil, state, emit)
	}

	dirFD, identityIssues, openErr := openVerifiedShellHistoryDirectory(stat, func() (int, error) {
		return unix.Openat(int(homeDir.Fd()), source.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	})
	if openErr != nil {
		reason := "open_error"
		switch {
		case len(identityIssues) > 0:
			reason = "integrity_mismatch"
			state.stats.integrityIssues++
		case errors.Is(openErr, unix.ELOOP):
			reason = "symlink"
		}
		return emitShellHistorySkipped(home, source.shell, source.sourceType, path, &metadata, reason, openErr, state, emit)
	}
	sessionDir := os.NewFile(uintptr(dirFD), path)
	if sessionDir == nil {
		_ = unix.Close(dirFD)
		err := errors.New("invalid session directory file descriptor")
		return emitShellHistorySkipped(home, source.shell, source.sourceType, path, &metadata, "open_error", err, state, emit)
	}
	defer func() {
		if closeErr := sessionDir.Close(); closeErr != nil {
			state.stats.integrityIssues++
			state.st.Issue(collection.Issue{Kind: "close_error", Path: path, Error: closeErr.Error()})
			log.Debug().Err(closeErr).Str("path", path).Msg("shell_history: session directory close failed")
		}
	}()

	names, readErr := readShellHistorySessionNames(ctx, sessionDir)
	if readErr != nil {
		if err := emitShellHistorySkipped(home, source.shell, source.sourceType, path, &metadata, "read_error", readErr, state, emit); err != nil {
			return err
		}
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		sourceType := shellHistorySourceSession
		if strings.HasSuffix(name, ".historynew") {
			sourceType = shellHistorySourceSessionActive
		}
		entryPath := filepath.Join(path, name)
		if err := collectShellHistoryFileAt(ctx, sessionDir, name, entryPath, home, source.shell, sourceType, state, emit); err != nil {
			return err
		}
	}
	return nil
}

func readShellHistorySessionNames(ctx context.Context, directory *os.File) ([]string, error) {
	var names []string
	for {
		if err := ctx.Err(); err != nil {
			sort.Strings(names)
			return names, err
		}
		entries, readErr := directory.ReadDir(256)
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasSuffix(name, ".history") || strings.HasSuffix(name, ".historynew") {
				names = append(names, name)
			}
		}
		if readErr != nil {
			sort.Strings(names)
			if errors.Is(readErr, io.EOF) {
				return names, nil
			}
			return names, readErr
		}
	}
}

func statShellHistoryAt(parent *os.File, name string) (unix.Stat_t, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) || filepath.Base(name) != name {
		return unix.Stat_t{}, fmt.Errorf("invalid direct child name %q", name)
	}
	var stat unix.Stat_t
	err := unix.Fstatat(int(parent.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	return stat, err
}

type shellHistoryFileMetadata struct {
	path               string
	fileType           string
	mode               uint32
	size               int64
	modTime            time.Time
	birthTime          time.Time
	uid                uint32
	gid                uint32
	device             uint64
	inode              uint64
	linkCount          uint64
	symlinkTarget      string
	symlinkTargetError string
}

func newShellHistoryFileMetadata(path string, stat unix.Stat_t) shellHistoryFileMetadata {
	metadata := shellHistoryFileMetadata{
		path:      path,
		fileType:  shellHistoryFileType(stat.Mode),
		mode:      uint32(stat.Mode) & 0o7777,
		size:      stat.Size,
		modTime:   time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC(),
		uid:       stat.Uid,
		gid:       stat.Gid,
		device:    uint64(stat.Dev),
		inode:     stat.Ino,
		linkCount: uint64(stat.Nlink),
	}
	if stat.Btim.Sec > 0 {
		metadata.birthTime = time.Unix(stat.Btim.Sec, stat.Btim.Nsec).UTC()
	}
	return metadata
}

func shellHistoryFileType(mode uint16) string {
	switch uint32(mode) & unix.S_IFMT {
	case unix.S_IFREG:
		return "regular"
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFCHR:
		return "character_device"
	case unix.S_IFBLK:
		return "block_device"
	case unix.S_IFSOCK:
		return "socket"
	default:
		return "unknown"
	}
}

func (metadata *shellHistoryFileMetadata) readSymlinkTarget(parent *os.File, name string) {
	buffer := make([]byte, 256)
	for len(buffer) <= 64<<10 {
		count, err := unix.Readlinkat(int(parent.Fd()), name, buffer)
		if err != nil {
			metadata.symlinkTargetError = err.Error()
			return
		}
		if count < len(buffer) {
			metadata.symlinkTarget = string(buffer[:count])
			return
		}
		buffer = make([]byte, len(buffer)*2)
	}
	metadata.symlinkTargetError = "symlink target exceeds 64 KiB"
}

func (metadata shellHistoryFileMetadata) eventTime() (time.Time, string) {
	if !metadata.birthTime.IsZero() {
		return metadata.birthTime, "history source creation time"
	}
	return metadata.modTime, "history source modification time"
}

func (metadata shellHistoryFileMetadata) toMap() map[string]any {
	fields := map[string]any{
		"path":       metadata.path,
		"file_type":  metadata.fileType,
		"mode":       fmt.Sprintf("%#o", metadata.mode),
		"size":       metadata.size,
		"mod_time":   metadata.modTime.Format(time.RFC3339Nano),
		"uid":        metadata.uid,
		"gid":        metadata.gid,
		"device":     metadata.device,
		"inode":      metadata.inode,
		"link_count": metadata.linkCount,
	}
	if !metadata.birthTime.IsZero() {
		fields["birth_time"] = metadata.birthTime.Format(time.RFC3339Nano)
	}
	if metadata.symlinkTarget != "" {
		fields["symlink_target"] = metadata.symlinkTarget
	}
	if metadata.symlinkTargetError != "" {
		fields["symlink_target_error"] = metadata.symlinkTargetError
	}
	return fields
}

type shellHistoryStatSnapshot struct {
	device uint64
	inode  uint64
	uid    uint32
	gid    uint32
	size   int64
}

func newShellHistoryStatSnapshot(stat unix.Stat_t) shellHistoryStatSnapshot {
	return shellHistoryStatSnapshot{
		device: uint64(stat.Dev),
		inode:  stat.Ino,
		uid:    stat.Uid,
		gid:    stat.Gid,
		size:   stat.Size,
	}
}

func shellHistoryIdentityIssues(before, after unix.Stat_t) []string {
	pre := newShellHistoryStatSnapshot(before)
	post := newShellHistoryStatSnapshot(after)
	var issues []string
	if pre.device != post.device {
		issues = append(issues, "opened_file_device_changed")
	}
	if pre.inode != post.inode {
		issues = append(issues, "opened_file_inode_changed")
	}
	if pre.uid != post.uid {
		issues = append(issues, "opened_file_uid_changed")
	}
	if pre.gid != post.gid {
		issues = append(issues, "opened_file_gid_changed")
	}
	if uint32(before.Mode)&unix.S_IFMT != uint32(after.Mode)&unix.S_IFMT {
		issues = append(issues, "opened_file_type_changed")
	}
	return issues
}

func shellHistoryIntegrityIssues(before, after unix.Stat_t) []string {
	issues := shellHistoryIdentityIssues(before, after)
	if before.Size != after.Size {
		issues = append(issues, "opened_file_size_changed")
	}
	return issues
}

type shellHistoryReadResult struct {
	data []byte
	err  error
}

func readShellHistory(reader io.Reader) shellHistoryReadResult {
	return readShellHistoryContext(context.Background(), reader)
}

type shellHistoryContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader shellHistoryContextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}

func readShellHistoryContext(ctx context.Context, reader io.Reader) shellHistoryReadResult {
	data, err := io.ReadAll(shellHistoryContextReader{ctx: ctx, reader: reader})
	return shellHistoryReadResult{data: data, err: err}
}

func collectShellHistoryFileAt(ctx context.Context, parent *os.File, name, path string, home shellHistoryHome, shell, sourceType string, state *shellHistoryRunState, emit func(types.Record) error) error {
	before, statErr := statShellHistoryAt(parent, name)
	if errors.Is(statErr, unix.ENOENT) {
		return nil
	}
	if statErr != nil {
		return emitShellHistorySkipped(home, shell, sourceType, path, nil, "stat_error", statErr, state, emit)
	}
	metadata := newShellHistoryFileMetadata(path, before)
	if metadata.fileType == "symlink" {
		metadata.readSymlinkTarget(parent, name)
		return emitShellHistorySkipped(home, shell, sourceType, path, &metadata, "symlink", nil, state, emit)
	}
	if metadata.fileType != "regular" {
		return emitShellHistorySkipped(home, shell, sourceType, path, &metadata, "non_regular", nil, state, emit)
	}

	fd, openErr := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if openErr != nil {
		reason := "open_error"
		if errors.Is(openErr, unix.ELOOP) {
			reason = "symlink"
		}
		return emitShellHistorySkipped(home, shell, sourceType, path, &metadata, reason, openErr, state, emit)
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		err := errors.New("invalid history file descriptor")
		return emitShellHistorySkipped(home, shell, sourceType, path, &metadata, "open_error", err, state, emit)
	}

	var after unix.Stat_t
	if fstatErr := unix.Fstat(fd, &after); fstatErr != nil {
		_ = file.Close()
		return emitShellHistorySkipped(home, shell, sourceType, path, &metadata, "stat_error", fstatErr, state, emit)
	}
	metadata = newShellHistoryFileMetadata(path, after)
	if metadata.fileType != "regular" {
		_ = file.Close()
		return emitShellHistorySkipped(home, shell, sourceType, path, &metadata, "non_regular", nil, state, emit)
	}
	integrityIssues := shellHistoryIntegrityIssues(before, after)
	readResult := readShellHistoryContext(ctx, file)
	if closeErr := file.Close(); closeErr != nil {
		integrityIssues = append(integrityIssues, "close_error: "+closeErr.Error())
	}
	if len(integrityIssues) > 0 {
		state.stats.integrityIssues++
		state.st.Issue(collection.Issue{Kind: "integrity", Path: path, Error: strings.Join(integrityIssues, ", ")})
	}
	if readResult.err != nil {
		state.stats.unreadable++
		state.st.Issue(collection.Issue{Kind: "read_error", Path: path, Error: readResult.err.Error()})
		log.Debug().Err(readResult.err).Str("path", path).Msg("shell_history: preserving partial history read")
	}

	contentCaptured := readResult.err == nil || len(readResult.data) > 0
	parsed := shellHistoryParseResult{}
	sha1Value := ""
	if contentCaptured {
		sum := sha1.Sum(readResult.data)
		sha1Value = hex.EncodeToString(sum[:])
		var parseErr error
		parsed, parseErr = parseShellHistoryContext(ctx, shell, readResult.data, nil)
		if parseErr != nil {
			return parseErr
		}
	}

	state.stats.filesEmitted++
	anchor := newShellHistoryFileRecord(home, shell, sourceType, path, metadata, sha1Value, parsed, readResult, integrityIssues, state)
	if err := emit(anchor); err != nil {
		return err
	}
	if !contentCaptured {
		return nil
	}
	_, parseErr := parseShellHistoryContext(ctx, shell, readResult.data, func(entry shellHistoryEntry) error {
		return emitShellHistoryCommand(home, shell, sourceType, path, sha1Value, metadata.modTime, entry, state, emit)
	})
	return parseErr
}

type shellHistoryEntryVisitor func(shellHistoryEntry) error

func parseShellHistoryContext(ctx context.Context, shell string, data []byte, visit shellHistoryEntryVisitor) (shellHistoryParseResult, error) {
	switch shell {
	case shellHistoryShellBash:
		return parseShellHistoryBashContext(ctx, data, visit)
	case shellHistoryShellZsh:
		return parseShellHistoryZshContext(ctx, data, visit)
	default:
		return shellHistoryParseResult{}, fmt.Errorf("unsupported shell %q", shell)
	}
}

// emitShellHistorySkipped emits the history_file record of a source whose
// content was not read. The record keeps the metadata that is available. A
// symlink or a non-regular file is excluded by design: it also gets an
// excluded_entry record. Every other reason is a failure: the record gets
// evidence_partial. A failed home or session directory is a whole source and
// gets a collection_error record. A failed history file is one item and gets
// an issue.
func emitShellHistorySkipped(home shellHistoryHome, shell, sourceType, path string, metadata *shellHistoryFileMetadata, reason string, sourceErr error, state *shellHistoryRunState, emit func(types.Record) error) error {
	// With Full Disk Access, EPERM on a service-account home comes from a
	// macOS data vault. Without Full Disk Access it is a privacy denial and
	// stays a failure.
	if sourceType == shellHistorySourceHomeDirectory && errors.Is(sourceErr, unix.EPERM) &&
		isShellHistoryServiceHome(home, state.access.usersRoot) && state.access.fullDiskAccess() {
		return excludeShellHistoryDataVaultHome(home, sourceErr, state)
	}
	state.stats.filesEmitted++
	data := map[string]any{
		"record_kind":      shellHistoryKindFile,
		"shell":            shell,
		"source_type":      sourceType,
		"path":             path,
		"content_not_read": true,
		"skip_reason":      reason,
	}
	if metadata != nil {
		data["file"] = metadata.toMap()
	}
	if sourceErr != nil {
		data["read_error"] = sourceErr.Error()
	}
	excludedCounter, excludedReason := "", ""
	switch reason {
	case "symlink":
		state.stats.symlinksNotRead++
		excludedCounter, excludedReason = "symlinks_excluded", "the source is a symbolic link; the module does not follow symbolic links"
	case "non_regular":
		state.stats.nonRegularNotRead++
		excludedCounter, excludedReason = "non_regular_excluded", "the source does not have the expected file type; the module does not read it"
	default:
		state.stats.unreadable++
		data["evidence_partial"] = true
	}
	record := newShellHistoryHomeRecord(home, path, state.collectedAt, "history source metadata captured; content not read", data, state)
	if err := emit(record); err != nil {
		return err
	}
	if excludedCounter != "" {
		return state.st.Excluded(excludedCounter, path, excludedReason)
	}
	errText := sourceErr
	if errText == nil {
		errText = errors.New(reason)
	}
	if sourceType == shellHistorySourceHomeDirectory || sourceType == shellHistorySourceSessionDirectory {
		return state.st.SourceFailure(path, path, reason, errText)
	}
	state.st.Issue(collection.Issue{Kind: reason, Path: path, Error: errText.Error()})
	return nil
}

type shellHistoryFileStats struct {
	total       int
	timestamped int
	untimed     int
	multiline   int
	anomalies   int
	earliest    time.Time
	latest      time.Time
}

func (stats *shellHistoryFileStats) add(entry shellHistoryEntry) {
	stats.total++
	if entry.hasTimestamp {
		stats.timestamped++
		if stats.earliest.IsZero() || entry.timestamp.Before(stats.earliest) {
			stats.earliest = entry.timestamp
		}
		if stats.latest.IsZero() || entry.timestamp.After(stats.latest) {
			stats.latest = entry.timestamp
		}
	} else {
		stats.untimed++
	}
	if entry.multiline {
		stats.multiline++
	}
	if entry.anomaly != "" {
		stats.anomalies++
	}
}

func newShellHistoryFileRecord(home shellHistoryHome, shell, sourceType, path string, metadata shellHistoryFileMetadata, sha1Value string, parsed shellHistoryParseResult, readResult shellHistoryReadResult, integrityIssues []string, state *shellHistoryRunState) types.Record {
	stats := parsed.stats
	data := map[string]any{
		"record_kind": shellHistoryKindFile,
		"shell":       shell,
		"source_type": sourceType,
		"path":        path,
		"file":        metadata.toMap(),
	}
	if sha1Value != "" {
		data["sha1"] = sha1Value
		data["command_count"] = stats.total
		data["timestamped_count"] = stats.timestamped
		data["untimed_count"] = stats.untimed
		data["multiline_count"] = stats.multiline
		data["anomaly_count"] = stats.anomalies
		if shell == shellHistoryShellBash {
			data["histtimeformat_detected"] = parsed.histtimeDetected
		} else if shell == shellHistoryShellZsh {
			data["extended_history_detected"] = parsed.extendedDetected
		}
	}
	if !stats.earliest.IsZero() {
		data["earliest_event"] = stats.earliest.Format(time.RFC3339Nano)
	}
	if !stats.latest.IsZero() {
		data["latest_event"] = stats.latest.Format(time.RFC3339Nano)
	}
	if readResult.err != nil {
		data["read_error"] = readResult.err.Error()
		data["evidence_partial"] = true
		if len(readResult.data) > 0 {
			data["content_partial"] = true
		}
	}
	if len(integrityIssues) > 0 {
		data["integrity_issues"] = integrityIssues
	}
	eventTime, eventDescription := metadata.eventTime()
	return newShellHistoryHomeRecord(home, path, eventTime, eventDescription, data, state)
}

func emitShellHistoryCommand(home shellHistoryHome, shell, sourceType, path, fileSHA1 string, sourceModTime time.Time, entry shellHistoryEntry, state *shellHistoryRunState, emit func(types.Record) error) error {
	chunkMetadata := newShellHistoryRawChunkMetadata(entry)
	record := newShellHistoryCommandRecord(home, shell, sourceType, path, fileSHA1, sourceModTime, entry, chunkMetadata, state)
	if err := emitShellHistoryRecordWithinLimit(record, emit); err != nil {
		return err
	}
	state.stats.commandsEmitted++
	if chunkMetadata.count == 0 {
		return nil
	}

	rawSHA1Value := chunkMetadata.sha1
	chunkCount := chunkMetadata.count
	eventTime, eventDescription := shellHistoryEntryEvent(shell, entry, sourceModTime)
	for chunkIndex, offset := 0, 0; offset < len(entry.rawSource); chunkIndex, offset = chunkIndex+1, offset+shellHistoryRawChunkBytes {
		end := min(offset+shellHistoryRawChunkBytes, len(entry.rawSource))
		chunk := entry.rawSource[offset:end]
		data := map[string]any{
			"record_kind":      shellHistoryKindCommandRawChunk,
			"shell":            shell,
			"source_type":      sourceType,
			"path":             path,
			"source_file_sha1": fileSHA1,
			"entry_index":      entry.entryIndex,
			"line_number":      entry.lineNumber,
			"raw_source_sha1":  rawSHA1Value,
			"raw_source_bytes": len(entry.rawSource),
			"raw_chunk_index":  chunkIndex,
			"raw_chunk_count":  chunkCount,
			"raw_chunk_bytes":  len(chunk),
			"raw_chunk_base64": base64.StdEncoding.EncodeToString(chunk),
		}
		chunkRecord := newShellHistoryHomeRecord(home, path, eventTime, eventDescription, data, state)
		if err := emitShellHistoryRecordWithinLimit(chunkRecord, emit); err != nil {
			return err
		}
		state.stats.commandChunksEmitted++
	}
	return nil
}

func shellHistoryEntryNeedsChunks(entry shellHistoryEntry) bool {
	return len(entry.command) > shellHistoryMaxCommandPreviewBytes ||
		len(entry.rawEntry) > shellHistoryMaxCommandPreviewBytes ||
		len(entry.rawSource) > shellHistoryMaxCommandPreviewBytes
}

type shellHistoryRawChunkMetadata struct {
	sha1  string
	count int
}

func newShellHistoryRawChunkMetadata(entry shellHistoryEntry) shellHistoryRawChunkMetadata {
	if !shellHistoryEntryNeedsChunks(entry) {
		return shellHistoryRawChunkMetadata{}
	}
	rawSHA1 := sha1.Sum(entry.rawSource)
	return shellHistoryRawChunkMetadata{
		sha1:  hex.EncodeToString(rawSHA1[:]),
		count: (len(entry.rawSource) + shellHistoryRawChunkBytes - 1) / shellHistoryRawChunkBytes,
	}
}

func shellHistoryTextPreview(value string) (string, bool) {
	if len(value) <= shellHistoryMaxCommandPreviewBytes {
		return value, false
	}
	prefix := value[:shellHistoryMaxCommandPreviewBytes]
	return strings.ToValidUTF8(prefix, "\uFFFD"), true
}

func newShellHistoryCommandRecord(home shellHistoryHome, shell, sourceType, path, fileSHA1 string, sourceModTime time.Time, entry shellHistoryEntry, chunkMetadata shellHistoryRawChunkMetadata, state *shellHistoryRunState) types.Record {
	command, commandTruncated := shellHistoryTextPreview(entry.command)
	rawEntry, rawEntryTruncated := shellHistoryTextPreview(entry.rawEntry)
	data := map[string]any{
		"record_kind":       shellHistoryKindCommand,
		"shell":             shell,
		"source_type":       sourceType,
		"command":           command,
		"raw_entry":         rawEntry,
		"entry_index":       entry.entryIndex,
		"line_number":       entry.lineNumber,
		"timestamp_present": entry.hasTimestamp,
		"path":              path,
		"source_file_sha1":  fileSHA1,
	}
	if entry.hasTimestamp {
		data["timestamp_value"] = entry.timestamp.Unix()
	}
	if entry.rawTimestamp != "" {
		data["timestamp_raw"] = entry.rawTimestamp
	}
	if entry.multiline {
		data["multiline"] = true
	}
	if entry.hasElapsed {
		data["elapsed_seconds"] = entry.elapsedSeconds
	}
	if entry.anomaly != "" {
		data["parse_anomaly"] = entry.anomaly
	}
	if entry.droppedTimestampCount > 0 {
		dropped := make([]string, len(entry.droppedTimestamps))
		for i, timestamp := range entry.droppedTimestamps {
			dropped[i] = timestamp.Format(time.RFC3339Nano)
		}
		data["dropped_timestamp_count"] = entry.droppedTimestampCount
		data["dropped_timestamps"] = dropped
		data["dropped_timestamps_raw"] = entry.droppedTimestampsRaw
		if entry.droppedTimestampsOmitted > 0 {
			data["dropped_timestamps_omitted"] = entry.droppedTimestampsOmitted
		}
	}
	if entry.nonUTF8 {
		data["command_encoding"] = "non_utf8"
	}
	if chunkMetadata.count > 0 {
		data["content_chunked"] = true
		data["command_bytes"] = len(entry.command)
		data["raw_entry_bytes"] = len(entry.rawEntry)
		data["raw_source_bytes"] = len(entry.rawSource)
		data["raw_source_sha1"] = chunkMetadata.sha1
		data["raw_chunk_count"] = chunkMetadata.count
		if commandTruncated {
			data["command_truncated"] = true
		}
		if rawEntryTruncated {
			data["raw_entry_truncated"] = true
		}
	} else if entry.nonUTF8 || !bytes.Equal(entry.rawSource, []byte(entry.rawEntry)) {
		data["raw_entry_base64"] = base64.StdEncoding.EncodeToString(entry.rawSource)
	}

	eventTime, eventDescription := shellHistoryEntryEvent(shell, entry, sourceModTime)
	return newShellHistoryHomeRecord(home, path, eventTime, eventDescription, data, state)
}

func shellHistoryEntryEvent(shell string, entry shellHistoryEntry, sourceModTime time.Time) (time.Time, string) {
	if !entry.hasTimestamp {
		return sourceModTime, "history file modification time"
	}
	eventTime := entry.timestamp
	eventDescription := ""
	switch {
	case entry.anomaly == shellHistoryAnomalyTrailingTimestamp:
		eventDescription = "orphan Bash history timestamp with no following command"
	case shell == shellHistoryShellBash:
		eventDescription = "Bash command history timestamp"
	default:
		eventDescription = "zsh EXTENDED_HISTORY command start time"
	}
	return eventTime, eventDescription
}

func emitShellHistoryRecordWithinLimit(record types.Record, emit func(types.Record) error) error {
	encoded, err := record.JSONLine()
	if err != nil {
		return fmt.Errorf("shell_history: encode %v record for size check: %w", record.Data["record_kind"], err)
	}
	if len(encoded) > shellHistoryMaxRecordEncodedBytes {
		return fmt.Errorf("shell_history: encoded %v record is %d bytes, above %d-byte limit", record.Data["record_kind"], len(encoded), shellHistoryMaxRecordEncodedBytes)
	}
	return emit(record)
}

// addShellHistoryStatus writes the module fields and counters to the
// status.
func addShellHistoryStatus(state *shellHistoryRunState) {
	st, stats := state.st, state.stats
	st.Set("discovery_source", stats.discoverySource)
	st.Add("homes_scanned_count", stats.homesScanned)
	st.Add("history_files_emitted", stats.filesEmitted)
	st.Add("commands_emitted", stats.commandsEmitted)
	st.Add("command_chunks_emitted", stats.commandChunksEmitted)
	st.Add("read_errors", stats.unreadable)
	st.Add("integrity_errors", stats.integrityIssues)
	// Excluded counts the excluded paths. Add 0 keeps each key present.
	st.Add("symlinks_excluded", 0)
	st.Add("non_regular_excluded", 0)
	st.Add("homes_excluded", 0)
	st.Add(shellHistoryDataVaultCounter, 0)
}

// excludeShellHistoryHome records a home that does not exist as an
// excluded_entry. The record keeps the accounts of the home: the envelope
// username when one account has the home, and account_names.
func excludeShellHistoryHome(home shellHistoryHome, reason string, state *shellHistoryRunState) error {
	fields := map[string]any{}
	if len(home.accountNames) > 0 {
		fields["account_names"] = slices.Clone(home.accountNames)
	}
	return state.st.Exclude(collection.Exclusion{
		Counter: "homes_excluded", Path: home.path, Reason: reason, Username: home.recordUsername(), Fields: fields,
	})
}

func newShellHistoryHomeRecord(home shellHistoryHome, sourcePath string, eventTime time.Time, eventDescription string, data map[string]any, state *shellHistoryRunState) types.Record {
	if len(home.accountNames) > 0 {
		data["account_names"] = home.accountNames
	}
	return newShellHistoryRecord(home.recordUsername(), sourcePath, eventTime, eventDescription, data, state)
}

func newShellHistoryRecord(username, sourcePath string, eventTime time.Time, eventDescription string, data map[string]any, state *shellHistoryRunState) types.Record {
	return types.Record{
		Module:        shellHistoryModuleName,
		Category:      shellHistoryCategory,
		Hostname:      state.hostname,
		Username:      username,
		Collected:     state.collectedAt,
		EventTime:     eventTime,
		EventTimeDesc: eventDescription,
		SourcePath:    sourcePath,
		Tool:          "kangal",
		ToolVersion:   types.Version,
		Data:          data,
	}
}

func resolveShellHistoryHomes(ctx context.Context) ([]shellHistoryHome, string, error) {
	queryDSCL := func(queryCtx context.Context) ([]byte, error) {
		return exec.CommandContext(queryCtx, "/usr/bin/dscl", ".", "-list", "/Users", "NFSHomeDirectory").Output()
	}
	return resolveShellHistoryHomesWith(ctx, queryDSCL, fallbackShellHistoryHomes)
}

func resolveShellHistoryHomesWith(ctx context.Context, queryDSCL func(context.Context) ([]byte, error), fallback func() ([]shellHistoryHome, error)) ([]shellHistoryHome, string, error) {
	dsclCtx, cancel := context.WithTimeout(ctx, shellHistoryDSCLTimeout)
	defer cancel()
	output, err := queryDSCL(dsclCtx)
	if err == nil {
		if homes := parseShellHistoryDSCLHomes(output); len(homes) > 0 {
			return homes, "dscl", nil
		}
		err = errors.New("directory services returned no parseable account homes")
	} else {
		err = fmt.Errorf("query directory services account homes: %w", err)
	}
	log.Debug().Err(err).Msg("shell_history: dscl home discovery failed; using filesystem fallback")
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "cancelled", ctxErr
	}
	homes, fallbackErr := fallback()
	return homes, "filesystem_fallback", errors.Join(err, fallbackErr)
}

func parseShellHistoryDSCLHomes(output []byte) []shellHistoryHome {
	indexByPath := make(map[string]int)
	var homes []shellHistoryHome
	for _, rawLine := range strings.Split(string(output), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		separator := strings.IndexFunc(line, unicode.IsSpace)
		if separator <= 0 {
			continue
		}
		name := line[:separator]
		homePath := strings.TrimSpace(line[separator:])
		if name == "root" {
			if fields := strings.Fields(homePath); len(fields) > 0 {
				homePath = fields[0]
			}
		}
		if homePath == "" || homePath == "/var/empty" || homePath == "/dev/null" {
			continue
		}
		homePath = filepath.Clean(homePath)
		if index, duplicate := indexByPath[homePath]; duplicate {
			homes[index].addAccountName(name)
			continue
		}
		indexByPath[homePath] = len(homes)
		homes = append(homes, shellHistoryHome{accountNames: []string{name}, path: homePath})
	}
	sort.Slice(homes, func(i, j int) bool { return homes[i].path < homes[j].path })
	return homes
}

func fallbackShellHistoryHomes() ([]shellHistoryHome, error) {
	var candidates []shellHistoryHome
	var discoveryErr error
	current, currentErr := user.Current()
	if currentErr == nil {
		candidates = append(candidates, shellHistoryHome{accountNames: []string{current.Username}, path: current.HomeDir})
	} else {
		log.Debug().Err(currentErr).Msg("shell_history: current-user fallback discovery failed")
		discoveryErr = errors.Join(discoveryErr, fmt.Errorf("discover current user: %w", currentErr))
	}
	userHomes, usersErr := fallbackShellHistoryUserHomes("/Users")
	if usersErr != nil {
		log.Debug().Err(usersErr).Msg("shell_history: /Users fallback discovery failed")
		discoveryErr = errors.Join(discoveryErr, fmt.Errorf("enumerate /Users: %w", usersErr))
	} else {
		candidates = append(candidates, userHomes...)
	}
	candidates = append(candidates, shellHistoryHome{accountNames: []string{"root"}, path: "/var/root"})
	return mergeShellHistoryHomes(candidates), discoveryErr
}

func fallbackShellHistoryUserHomes(usersRoot string) ([]shellHistoryHome, error) {
	entries, err := os.ReadDir(usersRoot)
	if err != nil {
		return nil, err
	}
	homes := make([]shellHistoryHome, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		homes = append(homes, shellHistoryHome{
			accountNames: []string{entry.Name()},
			path:         filepath.Join(usersRoot, entry.Name()),
		})
	}
	return homes, nil
}

func mergeShellHistoryHomes(candidates []shellHistoryHome) []shellHistoryHome {
	indexByPath := make(map[string]int)
	homes := make([]shellHistoryHome, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.path == "" || candidate.path == "/var/empty" || candidate.path == "/dev/null" {
			continue
		}
		candidate.path = filepath.Clean(candidate.path)
		if index, duplicate := indexByPath[candidate.path]; duplicate {
			for _, name := range candidate.accountNames {
				homes[index].addAccountName(name)
			}
			continue
		}
		indexByPath[candidate.path] = len(homes)
		homes = append(homes, candidate)
	}
	sort.Slice(homes, func(i, j int) bool { return homes[i].path < homes[j].path })
	return homes
}

type shellHistoryEntry struct {
	command                  string
	rawEntry                 string
	rawSource                []byte
	rawTimestamp             string
	lineNumber               int
	entryIndex               int
	timestamp                time.Time
	hasTimestamp             bool
	elapsedSeconds           int64
	hasElapsed               bool
	multiline                bool
	anomaly                  string
	nonUTF8                  bool
	droppedTimestamps        []time.Time
	droppedTimestampsRaw     []string
	droppedTimestampCount    int
	droppedTimestampsOmitted int
}

type shellHistoryParseResult struct {
	entries          []shellHistoryEntry
	stats            shellHistoryFileStats
	extendedDetected bool
	histtimeDetected bool
}

func (result *shellHistoryParseResult) accept(entry shellHistoryEntry, visit shellHistoryEntryVisitor) error {
	entry.entryIndex = result.stats.total
	result.stats.add(entry)
	if visit != nil {
		return visit(entry)
	}
	return nil
}

type shellHistoryPhysicalLine struct {
	text       []byte
	num        int
	start      int
	end        int
	terminated bool
}

// shellHistoryPhysicalLineCursor walks newline-delimited physical lines without
// materializing one descriptor per line. Slices refer to the immutable input.
type shellHistoryPhysicalLineCursor struct {
	data       []byte
	offset     int
	lineNumber int
}

func newShellHistoryPhysicalLineCursor(data []byte) shellHistoryPhysicalLineCursor {
	return shellHistoryPhysicalLineCursor{data: data, lineNumber: 1}
}

func (cursor *shellHistoryPhysicalLineCursor) next() (shellHistoryPhysicalLine, bool) {
	if cursor.offset >= len(cursor.data) {
		return shellHistoryPhysicalLine{}, false
	}
	start := cursor.offset
	if relativeEnd := bytes.IndexByte(cursor.data[start:], '\n'); relativeEnd >= 0 {
		end := start + relativeEnd
		line := shellHistoryPhysicalLine{
			text:       cursor.data[start:end],
			num:        cursor.lineNumber,
			start:      start,
			end:        end,
			terminated: true,
		}
		cursor.offset = end + 1
		cursor.lineNumber++
		return line, true
	}
	line := shellHistoryPhysicalLine{
		text:  cursor.data[start:],
		num:   cursor.lineNumber,
		start: start,
		end:   len(cursor.data),
	}
	cursor.offset = len(cursor.data)
	return line, true
}

func (cursor shellHistoryPhysicalLineCursor) peek() (shellHistoryPhysicalLine, bool) {
	return cursor.next()
}

// parseShellHistoryBash parses Bash's history-file format. A line beginning
// with the history comment character immediately followed by digits is the
// timestamp for, and delimiter of, the following history entry. Bash uses those
// delimiters to preserve multiline entries in the history file; therefore all
// physical lines up to the next timestamp belong to one command. Without a
// timestamp delimiter, physical lines remain independent entries because their
// original logical boundaries are not recoverable.
//
// Source: GNU Bash manual, Bash History Facilities and Bash History Builtins.
func parseShellHistoryBash(data []byte) shellHistoryParseResult {
	entries := make([]shellHistoryEntry, 0)
	result, _ := parseShellHistoryBashContext(context.Background(), data, func(entry shellHistoryEntry) error {
		entries = append(entries, entry)
		return nil
	})
	result.entries = entries
	return result
}

func parseShellHistoryBashContext(ctx context.Context, data []byte, visit shellHistoryEntryVisitor) (shellHistoryParseResult, error) {
	result := shellHistoryParseResult{}
	cursor := newShellHistoryPhysicalLineCursor(data)

	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		line, ok := cursor.peek()
		if !ok {
			return result, nil
		}
		line, _ = cursor.next()

		timestamp, timestamped := parseShellHistoryBashTimestamp(line.text)
		if !timestamped {
			text := string(line.text)
			entry := shellHistoryEntry{
				command:    text,
				rawEntry:   text,
				rawSource:  line.text,
				lineNumber: line.num,
				nonUTF8:    !utf8.Valid(line.text),
			}
			if err := result.accept(entry, visit); err != nil {
				return result, err
			}
			continue
		}

		result.histtimeDetected = true
		currentTimestamp := timestamp
		currentRawTimestamp := string(line.text)
		currentTimestampLine := line
		var dropped []time.Time
		var droppedRaw []string
		droppedCount := 0
		droppedOmitted := 0

		// Consecutive timestamp lines have no command between them. Bash applies
		// the last one to the next entry. Retain bounded detail plus exact counts.
		for {
			next, ok := cursor.peek()
			if !ok {
				break
			}
			nextTimestamp, timestamped := parseShellHistoryBashTimestamp(next.text)
			if !timestamped {
				break
			}
			_, _ = cursor.next()
			droppedCount++
			if len(dropped) < shellHistoryMaxDroppedTimestampDetail {
				dropped = append(dropped, currentTimestamp)
				droppedRaw = append(droppedRaw, currentRawTimestamp)
			} else {
				droppedOmitted++
			}
			if droppedCount%1024 == 0 {
				if err := ctx.Err(); err != nil {
					return result, err
				}
			}
			currentTimestamp = nextTimestamp
			currentRawTimestamp = string(next.text)
			currentTimestampLine = next
		}

		if _, ok := cursor.peek(); !ok {
			entry := shellHistoryEntry{
				rawEntry:                 currentRawTimestamp,
				rawSource:                currentTimestampLine.text,
				rawTimestamp:             currentRawTimestamp,
				lineNumber:               currentTimestampLine.num,
				timestamp:                currentTimestamp,
				hasTimestamp:             true,
				anomaly:                  shellHistoryAnomalyTrailingTimestamp,
				droppedTimestamps:        dropped,
				droppedTimestampsRaw:     droppedRaw,
				droppedTimestampCount:    droppedCount,
				droppedTimestampsOmitted: droppedOmitted,
			}
			if err := result.accept(entry, visit); err != nil {
				return result, err
			}
			return result, nil
		}

		commandStart, _ := cursor.next()
		commandEnd := commandStart
		multiline := false
		for {
			next, ok := cursor.peek()
			if !ok {
				break
			}
			if _, timestamped := parseShellHistoryBashTimestamp(next.text); timestamped {
				break
			}
			commandEnd, _ = cursor.next()
			multiline = true
			if commandEnd.num%1024 == 0 {
				if err := ctx.Err(); err != nil {
					return result, err
				}
			}
		}
		raw := data[commandStart.start:commandEnd.end]
		text := string(raw)
		entry := shellHistoryEntry{
			command:                  text,
			rawEntry:                 text,
			rawSource:                raw,
			rawTimestamp:             currentRawTimestamp,
			lineNumber:               commandStart.num,
			timestamp:                currentTimestamp,
			hasTimestamp:             true,
			multiline:                multiline,
			nonUTF8:                  !utf8.Valid(raw),
			droppedTimestamps:        dropped,
			droppedTimestampsRaw:     droppedRaw,
			droppedTimestampCount:    droppedCount,
			droppedTimestampsOmitted: droppedOmitted,
		}
		if droppedCount > 0 {
			entry.anomaly = shellHistoryAnomalyAmbiguousTimestamp
		}
		if err := result.accept(entry, visit); err != nil {
			return result, err
		}
	}
}

func parseShellHistoryBashTimestamp(line []byte) (time.Time, bool) {
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if len(line) < 2 || line[0] != '#' {
		return time.Time{}, false
	}
	for _, b := range line[1:] {
		if b < '0' || b > '9' {
			return time.Time{}, false
		}
	}
	epoch, err := strconv.ParseInt(string(line[1:]), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return shellHistoryUnixTime(epoch)
}

func shellHistoryUnixTime(epoch int64) (time.Time, bool) {
	timestamp := time.Unix(epoch, 0).UTC()
	if timestamp.Year() < 0 || timestamp.Year() > 9999 {
		return time.Time{}, false
	}
	return timestamp, true
}

// parseShellHistoryZsh follows zsh 5.9 readhistline semantics: split on literal
// on-disk newlines and continue only when a newline-terminated raw line ends in
// a literal '\\'. Exactly that final backslash is replaced by a newline before
// the logical entry is unmetafied. The count of trailing backslashes is irrelevant.
func parseShellHistoryZsh(data []byte) shellHistoryParseResult {
	entries := make([]shellHistoryEntry, 0)
	result, _ := parseShellHistoryZshContext(context.Background(), data, func(entry shellHistoryEntry) error {
		entries = append(entries, entry)
		return nil
	})
	result.entries = entries
	return result
}

func parseShellHistoryZshContext(ctx context.Context, data []byte, visit shellHistoryEntryVisitor) (shellHistoryParseResult, error) {
	result := shellHistoryParseResult{}
	cursor := newShellHistoryPhysicalLineCursor(data)

	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		firstLine, ok := cursor.peek()
		if !ok {
			return result, nil
		}
		firstLine, _ = cursor.next()
		currentLine := firstLine
		var rawEntry strings.Builder
		var logical strings.Builder
		multiline := false
		danglingMeta := false
		danglingContinuation := false

		for physicalLineIndex := 0; ; physicalLineIndex++ {
			if physicalLineIndex%1024 == 0 {
				if err := ctx.Err(); err != nil {
					return result, err
				}
			}
			decoded, lineDanglingMeta := unmetafyShellHistoryZsh(currentLine.text)
			danglingMeta = danglingMeta || lineDanglingMeta
			if physicalLineIndex > 0 {
				rawEntry.WriteByte('\n')
			}
			rawEntry.Write(decoded)

			continued := currentLine.terminated && len(currentLine.text) > 0 && currentLine.text[len(currentLine.text)-1] == '\\'
			if !continued {
				logical.Write(decoded)
				break
			}
			logical.Write(decoded[:len(decoded)-1])
			logical.WriteByte('\n')
			multiline = true
			next, ok := cursor.next()
			if !ok {
				danglingContinuation = true
				break
			}
			currentLine = next
		}

		rawSource := data[firstLine.start:currentLine.end]
		logicalEntry := logical.String()
		entry := shellHistoryEntry{
			rawEntry:   rawEntry.String(),
			rawSource:  rawSource,
			lineNumber: firstLine.num,
			multiline:  multiline || strings.Contains(logicalEntry, "\n"),
		}

		if start, elapsed, command, ok := parseShellHistoryZshExtended(logicalEntry); ok {
			result.extendedDetected = true
			entry.command = command
			entry.timestamp = start
			entry.hasTimestamp = true
			entry.elapsedSeconds = elapsed
			entry.hasElapsed = true
		} else {
			entry.command = logicalEntry
			if strings.HasPrefix(logicalEntry, ": ") {
				entry.anomaly = shellHistoryAnomalyMalformedExtended
			}
		}

		entry.nonUTF8 = !utf8.Valid(rawSource) || !utf8.ValidString(entry.command)
		switch {
		case danglingMeta:
			entry.anomaly = shellHistoryAnomalyDanglingMeta
		case danglingContinuation:
			entry.anomaly = shellHistoryAnomalyDanglingContinuation
		}
		if err := result.accept(entry, visit); err != nil {
			return result, err
		}
	}
}

func unmetafyShellHistoryZsh(data []byte) ([]byte, bool) {
	decoded := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] != shellHistoryZshMeta {
			decoded = append(decoded, data[i])
			continue
		}
		if i+1 == len(data) {
			decoded = append(decoded, data[i])
			return decoded, true
		}
		i++
		decoded = append(decoded, data[i]^0x20)
	}
	return decoded, false
}

func parseShellHistoryZshExtended(entry string) (time.Time, int64, string, bool) {
	if !strings.HasPrefix(entry, ": ") {
		return time.Time{}, 0, "", false
	}
	rest := entry[2:]
	separator := strings.IndexByte(rest, ';')
	if separator < 0 {
		return time.Time{}, 0, "", false
	}
	header := rest[:separator]
	colon := strings.IndexByte(header, ':')
	if colon < 0 {
		return time.Time{}, 0, "", false
	}
	startEpoch, startErr := strconv.ParseInt(strings.TrimSpace(header[:colon]), 10, 64)
	elapsed, elapsedErr := strconv.ParseInt(strings.TrimSpace(header[colon+1:]), 10, 64)
	if startErr != nil || elapsedErr != nil {
		return time.Time{}, 0, "", false
	}
	start, ok := shellHistoryUnixTime(startEpoch)
	if !ok {
		return time.Time{}, 0, "", false
	}
	return start, elapsed, rest[separator+1:], true
}
