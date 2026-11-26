// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package codex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"howett.net/plist"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/safefile"
)

const (
	// transcriptsDsclWaitDelay is the time that Kangal waits for the dscl
	// pipes after the run ends (BOUNDS). transcriptsDsclTimeout is the time
	// limit of the one dscl run.
	transcriptsDsclWaitDelay = 5 * time.Second
	// maxTranscriptsDsclStdoutBytes is the dscl output that the module
	// parses. More output is a truncated discovery (BOUNDS).
	maxTranscriptsDsclStdoutBytes = 8 << 20
	// maxTranscriptsDsclStderrBytes is the dscl stderr that the module keeps.
	maxTranscriptsDsclStderrBytes = 64 << 10
)

// transcriptsHome is one home directory to scan. username is the name of the
// directory-service account, or "" when the home has no account (ACQ-6).
type transcriptsHome struct {
	path     string
	username string
	uid      uint64
}

// homeIssue is one candidate that discovery did not turn into a home, or a
// home with no account, so that a discovery gap is durable evidence. reason
// names the ACQ-6 class: addHomeDiscovery and homeDiscoveryFailures give the
// meaning of each reason.
type homeIssue struct {
	home       string // the candidate home, when there is one
	uidRaw     string
	reason     string
	parseError string // the error text
	account    string // the other account's RecordName, shared_home only
}

// Seams for tests. Production never changes them (ACQ-8).
var (
	transcriptsHomes       = discoverTranscriptsHomes
	transcriptsDsclCommand = exec.CommandContext
	transcriptsUsersDir    = "/Users"
	transcriptsCurrentUser = user.Current
	transcriptsRootHome    = "/var/root"
	transcriptsDsclTimeout = 5 * time.Second
	// transcriptsOpenHome opens a home directory and checks it against its
	// Lstat. transcriptsEntryFlags and transcriptsRootWithFullDiskAccess run
	// only after an EPERM on a home (collection.MacOSProtectionFor).
	transcriptsOpenHome               = safefile.OpenDirSame
	transcriptsEntryFlags             = collection.EntryFlags
	transcriptsRootWithFullDiskAccess = collection.RootWithFullDiskAccess
)

// discoverTranscriptsHomes finds the homes to scan (ACQ-6): every directory
// service home, then every /Users home that the directory service does not
// list, with username "". The home of the user that runs Kangal keeps the
// account-database name. A cancelled run reports no issue.
func discoverTranscriptsHomes(ctx context.Context) ([]transcriptsHome, []homeIssue) {
	var homes []transcriptsHome
	seen := map[string]struct{}{}
	add := func(h transcriptsHome) bool {
		h.path = filepath.Clean(h.path)
		key := transcriptsHomeKey(h.path)
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
		homes = append(homes, h)
		return true
	}

	dsclHomes, issues := dsclTranscriptsHomes(ctx)
	if ctx.Err() != nil {
		return nil, nil
	}
	dsclFailed := slices.ContainsFunc(issues, func(issue homeIssue) bool { return dsclFailureStages[issue.reason] != "" })

	// A home shared by several accounts is collected once, for the account
	// with the lowest UniqueID. Every other account is a shared_home issue.
	sort.SliceStable(dsclHomes, func(i, j int) bool { return dsclHomes[i].uid < dsclHomes[j].uid })
	for _, h := range dsclHomes {
		if !add(h) {
			issues = append(issues, homeIssue{home: filepath.Clean(h.path), uidRaw: strconv.FormatUint(h.uid, 10), reason: "shared_home", account: h.username})
		}
	}
	// A home that the directory service reported as an issue is not found
	// again on the filesystem.
	for _, issue := range issues {
		if issue.home != "" {
			seen[transcriptsHomeKey(issue.home)] = struct{}{}
		}
	}

	fsHomes, fsIssues := usersDirTranscriptsHomes(seen)
	issues = append(issues, fsIssues...)
	for _, issue := range fsIssues {
		seen[transcriptsHomeKey(issue.home)] = struct{}{}
	}
	fallbackHomes, fallbackIssues := fallbackTranscriptsHomes()
	for _, issue := range fallbackIssues {
		if _, dup := seen[transcriptsHomeKey(issue.home)]; issue.home == "" || !dup {
			issues = append(issues, issue)
		}
	}

	// Only the home of the current user has a name, from the account
	// database. No name comes from the owner of a directory.
	merged := make([]transcriptsHome, 0, len(fsHomes)+len(fallbackHomes))
	index := map[string]int{}
	for _, h := range append(fsHomes, fallbackHomes...) {
		key := transcriptsHomeKey(h.path)
		if i, ok := index[key]; ok {
			if h.username != "" && merged[i].username == "" {
				merged[i].username, merged[i].uid = h.username, h.uid
			}
			continue
		}
		index[key] = len(merged)
		merged = append(merged, h)
	}
	for _, h := range merged {
		if add(h) && h.username == "" && !dsclFailed {
			issues = append(issues, homeIssue{home: filepath.Clean(h.path), uidRaw: strconv.FormatUint(h.uid, 10), reason: "home_without_account"})
		}
	}
	sort.Slice(homes, func(i, j int) bool { return homes[i].path < homes[j].path })
	return homes, issues
}

// transcriptsHomeKey is the deduplication key of a home: the path with the
// fixed, root-owned aliases (/var, /tmp, /etc) mapped to /private. It is
// lexical and never resolves a symbolic link, which a user could plant.
func transcriptsHomeKey(home string) string {
	home = filepath.Clean(home)
	for _, alias := range [...]string{"/var", "/tmp", "/etc"} {
		if home == alias || strings.HasPrefix(home, alias+"/") {
			return "/private" + home
		}
	}
	return home
}

// dsclFailureStages maps each failed-dscl reason to the stage name in the
// error text of the failed source.
var dsclFailureStages = map[string]string{
	"dscl_exec_failed":       "exec",
	"dscl_deadline_exceeded": "deadline",
	"dscl_decode_failed":     "decode",
	"dscl_output_truncated":  "truncated",
}

// dsclTranscriptsHomes runs dscl once and returns every published home of
// every account (ACQ-6). A failed run is an issue and no homes.
func dsclTranscriptsHomes(ctx context.Context) ([]transcriptsHome, []homeIssue) {
	callCtx, cancel := context.WithTimeout(ctx, transcriptsDsclTimeout)
	defer cancel()
	cmd := transcriptsDsclCommand(callCtx, "/usr/bin/dscl", "-plist", ".", "-readall", "/Users", "RecordName", "UniqueID", "NFSHomeDirectory")
	var stdout, stderr cappedBuffer
	stdout.limit, stderr.limit = maxTranscriptsDsclStdoutBytes, maxTranscriptsDsclStderrBytes
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C", "HOME=/var/empty"}
	cmd.WaitDelay = transcriptsDsclWaitDelay
	if err := cmd.Run(); err != nil {
		log.Debug().Err(err).Msg("codex_transcripts: dscl enumeration failed")
		if ctx.Err() != nil {
			return nil, nil
		}
		reason := "dscl_exec_failed"
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			reason = "dscl_deadline_exceeded"
		}
		if text := bytes.TrimSpace(stderr.buf.Bytes()); len(text) > 0 {
			err = fmt.Errorf("%w; %s", err, stderrText(text, stderr.overflow))
		}
		return nil, []homeIssue{{reason: reason, parseError: err.Error()}}
	}
	if stdout.overflow {
		return nil, []homeIssue{{reason: "dscl_output_truncated", parseError: fmt.Sprintf("dscl printed more than %d bytes", maxTranscriptsDsclStdoutBytes)}}
	}
	return parseDsclHomes(stdout.buf.Bytes())
}

// cappedBuffer keeps the first limit bytes of what is written to it and
// remembers that more arrived.
type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	written := len(p)
	room := c.limit - c.buf.Len()
	if len(p) > room {
		c.overflow = true
		p = p[:room]
	}
	c.buf.Write(p)
	return written, nil
}

// stderrText formats the dscl stderr for an error text: quoted, or base64
// when it is not valid UTF-8, with a marker when it was cut.
func stderrText(text []byte, cut bool) string {
	marker := ""
	if cut {
		marker = fmt.Sprintf(" [truncated after %d bytes]", maxTranscriptsDsclStderrBytes)
	}
	if !utf8.Valid(text) {
		return fmt.Sprintf("stderr_hex: %x%s", text, marker)
	}
	return fmt.Sprintf("stderr: %q%s", text, marker)
}

// parseDsclHomes decodes the record array of
// dscl -plist . -readall /Users RecordName UniqueID NFSHomeDirectory.
// An account with no home, with /var/empty, with a relative home or with an
// absent home is not a home. Any other candidate that cannot become a home
// is an issue.
func parseDsclHomes(out []byte) ([]transcriptsHome, []homeIssue) {
	var records []map[string]any
	if _, err := plist.Unmarshal(out, &records); err != nil {
		return nil, []homeIssue{{reason: "dscl_decode_failed", parseError: err.Error()}}
	}
	var homes []transcriptsHome
	var issues []homeIssue
	for _, record := range records {
		uidText := firstDsclValue(record, "dsAttrTypeStandard:UniqueID")
		uid, uidErr := parseDsclUID(uidText)
		name := firstDsclValue(record, "dsAttrTypeStandard:RecordName")
		published := dsclValues(record, "dsAttrTypeStandard:NFSHomeDirectory")
		if len(published) == 0 {
			issues = append(issues, homeIssue{uidRaw: uidText, reason: "missing_home"})
			continue
		}
		listed := map[string]struct{}{}
		for _, home := range published {
			// One record that lists a home under two aliases is one home.
			key := transcriptsHomeKey(home)
			if _, dup := listed[key]; dup {
				continue
			}
			listed[key] = struct{}{}
			switch {
			case home == "/var/empty" || home == "/private/var/empty":
				issues = append(issues, homeIssue{home: home, uidRaw: uidText, reason: "var_empty_home"})
				continue
			case !filepath.IsAbs(home):
				issues = append(issues, homeIssue{home: home, uidRaw: uidText, reason: "relative_home"})
				continue
			}
			if _, reason, err := lstatHome(home); reason != "" {
				issues = append(issues, newHomeIssue(home, uidText, reason, err))
				continue
			}
			if uidErr != nil {
				issues = append(issues, homeIssue{home: home, uidRaw: uidText, reason: "unusable_uid", parseError: uidErr.Error()})
				continue
			}
			homes = append(homes, transcriptsHome{path: home, username: name, uid: uid})
		}
	}
	return homes, issues
}

// parseDsclUID parses a directory-service UniqueID. dscl prints the 32-bit
// uid_t signed (nobody is -2), so a value in the signed or the unsigned
// range maps to the same uid_t. The error names the category only.
func parseDsclUID(raw string) (uint64, error) {
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		var numErr *strconv.NumError
		if errors.As(err, &numErr) {
			return 0, numErr.Err
		}
		return 0, err
	}
	if v < math.MinInt32 || v > math.MaxUint32 {
		return 0, strconv.ErrRange
	}
	return uint64(uint32(v)), nil
}

func firstDsclValue(record map[string]any, key string) string {
	if values := dsclValues(record, key); len(values) > 0 {
		return values[0]
	}
	return ""
}

// dsclValues returns every non-empty string of one dscl attribute array.
func dsclValues(record map[string]any, key string) []string {
	raw, _ := record[key].([]any)
	var values []string
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			values = append(values, s)
		}
	}
	return values
}

// lstatHome applies the ACQ-6 no-follow check to one candidate home. reason
// is "" for a home. An absent home is "home_absent".
func lstatHome(home string) (uid uint64, reason string, err error) {
	fi, err := os.Lstat(home)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, "home_absent", nil
	case err != nil:
		return 0, "home_unreadable", err
	case fi.Mode()&os.ModeSymlink != 0:
		return 0, "home_symlink", nil
	case !fi.IsDir():
		return 0, "home_not_directory", nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = uint64(st.Uid)
	}
	return uid, "", nil
}

func newHomeIssue(home, uidRaw, reason string, err error) homeIssue {
	issue := homeIssue{home: home, uidRaw: uidRaw, reason: reason}
	if err != nil {
		issue.parseError = err.Error()
	}
	return issue
}

// usersDirTranscriptsHomes classifies the users directory (no link
// followed), skipping the homes in listed. A failed listing is an issue, and
// the entries that it returned before the failure are still classified.
func usersDirTranscriptsHomes(listed map[string]struct{}) ([]transcriptsHome, []homeIssue) {
	entries, err := os.ReadDir(transcriptsUsersDir)
	var homes []transcriptsHome
	var issues []homeIssue
	if err != nil {
		issues = append(issues, homeIssue{home: transcriptsUsersDir, reason: "users_dir_unreadable", parseError: err.Error()})
	}
	for _, e := range entries {
		home := filepath.Join(transcriptsUsersDir, e.Name())
		if _, ok := listed[transcriptsHomeKey(home)]; ok {
			continue
		}
		switch {
		case e.Name() == "Shared":
			issues = append(issues, homeIssue{home: home, reason: "users_shared"})
		case e.Type()&os.ModeSymlink != 0:
			issues = append(issues, homeIssue{home: home, reason: "unlisted_home_symlink"})
		case !e.IsDir():
			issues = append(issues, homeIssue{home: home, reason: "users_entry_not_directory"})
		default:
			uid, reason, err := lstatHome(home)
			switch reason {
			case "":
				homes = append(homes, transcriptsHome{path: home, uid: uid})
			case "home_absent": // removed since the listing
			default:
				issues = append(issues, newHomeIssue(home, "", reason, err))
			}
		}
	}
	return homes, issues
}

// fallbackTranscriptsHomes returns the home of the current user, named by the
// account database, and the home of root. The union keeps them also when the
// directory service fails.
func fallbackTranscriptsHomes() ([]transcriptsHome, []homeIssue) {
	var homes []transcriptsHome
	var issues []homeIssue
	cur, err := transcriptsCurrentUser()
	switch {
	case err != nil:
		issues = append(issues, newHomeIssue("", "", "current_user_unavailable", err))
	case cur.HomeDir == "":
		issues = append(issues, homeIssue{uidRaw: cur.Uid, reason: "missing_home"})
	case !filepath.IsAbs(cur.HomeDir):
		issues = append(issues, homeIssue{home: cur.HomeDir, uidRaw: cur.Uid, reason: "relative_home"})
	default:
		uid, uidErr := parseDsclUID(cur.Uid)
		_, reason, lstatErr := lstatHome(cur.HomeDir)
		switch {
		case uidErr != nil:
			issues = append(issues, newHomeIssue(cur.HomeDir, cur.Uid, "unusable_uid", uidErr))
		case reason == "":
			homes = append(homes, transcriptsHome{path: cur.HomeDir, username: cur.Username, uid: uid})
		case reason != "home_absent":
			issues = append(issues, newHomeIssue(cur.HomeDir, cur.Uid, reason, lstatErr))
		}
	}
	uid, reason, lstatErr := lstatHome(transcriptsRootHome)
	switch reason {
	case "":
		homes = append(homes, transcriptsHome{path: transcriptsRootHome, uid: uid})
	case "home_absent":
	default:
		issues = append(issues, newHomeIssue(transcriptsRootHome, "", reason, lstatErr))
	}
	return homes, issues
}

// addHomeDiscovery writes the home discovery outcome to the status (ACQ-6,
// OUT-4): the two exclusion counters and one issue for each other discovery
// issue. A shared_home or home_without_account issue loses no evidence, so it
// does not set partial. emitHomeDiscoveryFailures writes a failed source.
func addHomeDiscovery(st *collection.Status, issues []homeIssue) {
	accountsExcluded, homesExcluded := 0, 0
	for _, issue := range issues {
		switch issue.reason {
		case "dscl_exec_failed", "dscl_deadline_exceeded", "dscl_decode_failed", "dscl_output_truncated", "users_dir_unreadable":
			// emitHomeDiscoveryFailures records a failed source.
		case "missing_home", "var_empty_home", "relative_home", "home_absent":
			accountsExcluded++
		case "users_shared", "users_entry_not_directory":
			homesExcluded++
		case "shared_home":
			st.Issue(collection.Issue{
				Kind:    "shared_home",
				Path:    issue.home,
				Account: issue.account,
				Error:   "another account uses this home, so Kangal collects it once, for that account, and not again for " + sharedHomeAccount(issue),
			})
		default:
			st.Issue(collection.Issue{Kind: issue.reason, Path: issue.home, Error: issue.parseError, Account: issue.account})
		}
	}
	st.Add("accounts_excluded", accountsExcluded)
	st.Add("homes_excluded", homesExcluded)
}

// sharedHomeAccount names the account that Kangal did not collect a shared
// home for.
func sharedHomeAccount(issue homeIssue) string {
	switch {
	case issue.account != "":
		return issue.account
	case strings.TrimSpace(issue.uidRaw) != "":
		return "uid " + issue.uidRaw
	}
	return "an unidentified account"
}

// emitHomeDiscoveryFailures records each failed discovery source (dscl or
// the users directory) as a failed source (OUT-7). The error text is
// "<stage>: <error>". A cancelled run writes nothing and returns the cause.
func emitHomeDiscoveryFailures(ctx context.Context, st *collection.Status, issues []homeIssue) error {
	for _, issue := range issues {
		source, path, stage := "", "", ""
		switch {
		case dsclFailureStages[issue.reason] != "":
			source, stage = "dscl", dsclFailureStages[issue.reason]
		case issue.reason == "users_dir_unreadable":
			source, path, stage = "/Users", issue.home, "list"
		default:
			continue
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err := st.SourceFailure(source, path, stage, errors.New(issue.parseError)); err != nil {
			return err
		}
	}
	return nil
}
