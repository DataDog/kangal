// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
)

type pluginHome struct {
	Path     string
	Username string
}

// pluginDiscoveryIssue is one home discovery issue. Stage is set only for a
// whole-source failure: "run" or "decode" for dscl, and "read directory",
// "identity", "verify" or "close" for /Users. An issue with no Stage
// concerns one account or one home.
type pluginDiscoveryIssue struct {
	Path  string
	Error string
	Stage string
	// Excluded is the excluded_entry of a home that macOS protects
	// (pluginProtectedRead). The issue is then not an error.
	Excluded *collection.Exclusion
}

// Test seams of the macOS protected-path rule for the plugin modules. They
// run only after an EPERM (collection.MacOSProtectionFor).
var (
	pluginEntryFlags             = collection.EntryFlags
	pluginRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// pluginProtectedStatus is the source_status status of a root that macOS
// protects.
const pluginProtectedStatus = "protected_by_macos"

// pluginProtectedRead tells if err, from the read of path at stage, is a
// read that macOS protects (macOSProtectionBelow, home "" for none). It
// returns the excluded_entry then. Otherwise it returns nil and the fields
// to add to the failure: uf_datavault_error, or nil.
func pluginProtectedRead(ctx context.Context, path, home, username, stage string, err error) (*collection.Exclusion, map[string]any) {
	protection, denied, ok := macOSProtectionBelow(ctx, err, path, home, pluginEntryFlags, pluginRootWithFullDiskAccess)
	if !ok {
		return nil, protection.FailureFields()
	}
	exclusion := protection.Exclusion(collection.ProtectedRead{Path: denied, Username: username, Stage: stage, Error: err.Error()})
	return &exclusion, nil
}

// pluginUsersDirSteps holds the descriptor steps that discoverPluginHomes
// applies to /Users. Tests replace them.
type pluginUsersDirSteps struct {
	lstat    func(context.Context, *os.File, string, *unix.Stat_t) error
	identity func(*os.File) (collection.FileIdentity, error)
	verify   func(context.Context, string, collection.FileIdentity, bool) error
	close    func(*os.File) error
}

var pluginUsersDir = pluginUsersDirSteps{
	lstat: func(ctx context.Context, dir *os.File, name string, stat *unix.Stat_t) error {
		return sysretry.Fstatat(ctx, int(dir.Fd()), name, stat, unix.AT_SYMLINK_NOFOLLOW)
	},
	identity: pluginDescriptorIdentity,
	verify:   verifyPluginPath,
	close:    func(f *os.File) error { return f.Close() },
}

// discoverPluginHomes combines account records with visible local homes.
// Failed account or filesystem discovery remains evidence for each caller.
// Artifact reads still reject links in every home-path component.
func discoverPluginHomes(ctx context.Context) ([]pluginHome, []pluginDiscoveryIssue) {
	var issues []pluginDiscoveryIssue
	homes := make(map[string]pluginHome)
	add := func(path, username string) {
		if path == "/var/root" {
			path = "/private/var/root" // Fixed macOS root-home alias.
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			issues = append(issues, pluginDiscoveryIssue{Path: path, Error: "account home is not an absolute clean path"})
			return
		}
		if _, exists := homes[path]; !exists {
			homes[path] = pluginHome{Path: path, Username: username}
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	command := exec.CommandContext(callCtx, "/usr/bin/dscl", pluginAccountQuery...)
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C"}
	output := &pluginHomeOutput{}
	command.Stdout = output
	commandErr := command.Run()
	cancel()
	if commandErr != nil {
		issues = append(issues, pluginDiscoveryIssue{Path: "directory_service", Error: fmt.Sprintf("discover account homes: %v", commandErr), Stage: "run"})
	} else {
		accounts, parseIssues := parseAccountHomes(output.Bytes())
		issues = append(issues, parseIssues...)
		for _, home := range accounts {
			add(home.Path, home.Username)
		}
	}
	if ctx.Err() != nil {
		return nil, issues
	}
	if current, err := user.Current(); err == nil {
		add(current.HomeDir, current.Username)
	} else {
		issues = append(issues, pluginDiscoveryIssue{Path: "current_user", Error: err.Error()})
	}
	dir, err := openPluginPath(ctx, "/Users", true)
	if err != nil {
		issues = append(issues, pluginDiscoveryIssue{Path: "/Users", Error: err.Error(), Stage: "read directory"})
	} else {
		identity, identityErr := pluginUsersDir.identity(dir)
		if identityErr != nil {
			issues = append(issues, pluginDiscoveryIssue{Path: "/Users", Error: identityErr.Error(), Stage: "identity"})
		}
		for ctx.Err() == nil {
			entries, readErr := dir.ReadDir(64)
			for _, entry := range entries {
				if entry.Name() == "Shared" || entry.Name() == ".localized" {
					continue
				}
				path := filepath.Join("/Users", entry.Name())
				var stat unix.Stat_t
				if err := pluginUsersDir.lstat(ctx, dir, entry.Name(), &stat); err != nil {
					excluded, _ := pluginProtectedRead(ctx, path, "", "", "lstat", &os.PathError{Op: "lstat", Path: path, Err: err})
					issues = append(issues, pluginDiscoveryIssue{Path: path, Error: err.Error(), Excluded: excluded})
					continue
				}
				switch uint32(stat.Mode) & unix.S_IFMT {
				case unix.S_IFDIR:
					add(path, entry.Name())
				case unix.S_IFLNK:
					// Include the source so the module emits a non-followed
					// home boundary rather than silently hiding its scope.
					add(path, entry.Name())
					issues = append(issues, pluginDiscoveryIssue{Path: path, Error: "user-home symlink not followed"})
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					issues = append(issues, pluginDiscoveryIssue{Path: "/Users", Error: readErr.Error(), Stage: "read directory"})
				}
				break
			}
		}
		if identityErr == nil {
			if err := pluginUsersDir.verify(ctx, "/Users", identity, true); err != nil {
				issues = append(issues, pluginDiscoveryIssue{Path: "/Users", Error: err.Error(), Stage: "verify"})
			}
		}
		if err := pluginUsersDir.close(dir); err != nil {
			issues = append(issues, pluginDiscoveryIssue{Path: "/Users", Error: err.Error(), Stage: "close"})
		}
	}
	result := make([]pluginHome, 0, len(homes))
	for _, home := range homes {
		result = append(result, home)
	}
	slices.SortFunc(result, func(a, b pluginHome) int { return strings.Compare(a.Path, b.Path) })
	return result, issues
}

// pluginAccountQuery requests every Directory Services attribute that
// parseAccountHomes reads. dscl returned RecordName implicitly on tested
// hosts, but the query names it rather than relying on that behavior.
var pluginAccountQuery = []string{"-plist", ".", "-readall", "/Users", "NFSHomeDirectory", "UniqueID", "RecordName"}

func parseAccountHomes(raw []byte) ([]pluginHome, []pluginDiscoveryIssue) {
	var accounts []map[string]any
	if _, err := plist.Unmarshal(raw, &accounts); err != nil {
		return nil, []pluginDiscoveryIssue{{Path: "directory_service", Error: fmt.Sprintf("decode account-home plist: %v", err), Stage: "decode"}}
	}
	var homes []pluginHome
	var issues []pluginDiscoveryIssue
	stringsField := func(account map[string]any, key string, accountIndex int) []string {
		values, ok := account[key].([]any)
		if !ok {
			if _, exists := account[key]; exists {
				issues = append(issues, pluginDiscoveryIssue{Path: "directory_service", Error: fmt.Sprintf("account %d field %s is not an array", accountIndex, key)})
			}
			return nil
		}
		result := make([]string, 0, len(values))
		for valueIndex, value := range values {
			if text, ok := value.(string); ok {
				result = append(result, text)
			} else {
				issues = append(issues, pluginDiscoveryIssue{Path: "directory_service", Error: fmt.Sprintf("account %d field %s value %d is not a string", accountIndex, key, valueIndex)})
			}
		}
		return result
	}
	for index, account := range accounts {
		uids := stringsField(account, "dsAttrTypeStandard:UniqueID", index)
		if len(uids) != 1 {
			issues = append(issues, pluginDiscoveryIssue{Path: "directory_service", Error: fmt.Sprintf("account %d has no unique numeric UID", index)})
			continue
		}
		uid, err := strconv.ParseInt(uids[0], 10, 64)
		if err != nil {
			issues = append(issues, pluginDiscoveryIssue{Path: "directory_service", Error: fmt.Sprintf("account %d has an invalid UID", index)})
			continue
		}
		if uid != 0 && uid < 500 {
			continue // macOS service accounts do not define local user scope.
		}
		paths := stringsField(account, "dsAttrTypeStandard:NFSHomeDirectory", index)
		names := stringsField(account, "dsAttrTypeStandard:RecordName", index)
		if len(paths) == 0 || len(names) == 0 {
			issues = append(issues, pluginDiscoveryIssue{Path: "directory_service", Error: fmt.Sprintf("account %d has no home or record name", index)})
			continue
		}
		for _, path := range paths {
			homes = append(homes, pluginHome{Path: path, Username: names[0]})
		}
	}
	return homes, issues
}

// Bound account-discovery output before parsing. A failed or truncated result is
// an explicit coverage error; local-home discovery still supplies visible roots.
type pluginHomeOutput struct{ bytes.Buffer }

func (b *pluginHomeOutput) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > 8<<20 {
		return 0, errors.New("account discovery output exceeds 8 MiB")
	}
	return b.Buffer.Write(raw)
}
