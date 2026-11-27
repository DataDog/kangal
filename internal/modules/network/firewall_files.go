// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/safefile"
)

// firewallReadAll is the read limit of a file. The module sets no byte cap on
// evidence (DEC-10). The writer splits a large record into chunks.
const firewallReadAll int64 = math.MaxInt64 - 1

var errFirewallSymlinkAncestor = errors.New("an ancestor is a symbolic link, and Kangal does not follow it")

type firewallReadState int

const (
	firewallReadAbsent firewallReadState = iota
	firewallReadRegular
	firewallReadSymlink
	firewallReadNotRegular
	firewallReadFailed
)

// firewallRead is the result of one no-follow read of one path.
type firewallRead struct {
	state firewallReadState
	// info is the metadata of the file: the Fstat of the open file, or the
	// Lstat of a symbolic link or of an entry that is not a regular file.
	info fs.FileInfo
	// source names the stat of info: fstat or fstatat.
	source string
	raw    []byte
	target string
	// targetErr is the symlink_target_error of a symbolic link whose
	// readlink failed.
	targetErr string
	// stage and err describe a failure: stage is "stat" or "read".
	stage string
	err   error
	// symlinkAncestor is the path of an ancestor that is a symbolic link.
	// It is set only when that ancestor stopped the read.
	symlinkAncestor string
}

// openFirewallDir opens the directory at path. It walks the components from
// "/" with no-follow opens, and it refuses a symbolic link as an ancestor
// (ACQ-2). The caller closes the directory.
func openFirewallDir(path string) (*os.File, error) {
	dir, err := safefile.OpenDirSame("/", nil)
	if err != nil {
		return nil, err
	}
	for component := range strings.SplitSeq(strings.Trim(path, "/"), "/") {
		if component == "" {
			continue
		}
		next, err := openFirewallComponent(dir, component)
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func openFirewallComponent(dir *os.File, name string) (*os.File, error) {
	baseline, err := safefile.LstatAt(dir, name)
	if err != nil {
		return nil, err
	}
	if baseline.Mode()&fs.ModeSymlink != 0 {
		return nil, &os.PathError{Op: "open", Path: filepath.Join(dir.Name(), name), Err: errFirewallSymlinkAncestor}
	}
	return safefile.OpenDirAt(dir, name, baseline)
}

// firewallSymlinkTarget returns the target of path when path is a symbolic
// link, and the Lstat of the link. It does not follow the link.
func firewallSymlinkTarget(path string) (string, fs.FileInfo, bool) {
	dir, err := openFirewallDir(filepath.Dir(path))
	if err != nil {
		return "", nil, false
	}
	defer dir.Close()
	baseline, err := safefile.LstatAt(dir, filepath.Base(path))
	if err != nil || baseline.Mode()&fs.ModeSymlink == 0 {
		return "", nil, false
	}
	target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, filepath.Base(path), baseline)
	if errors.Join(readlinkErr, changed) != nil {
		return "", nil, false
	}
	return target, baseline, true
}

// readFirewallPath reads the file at path without following a symbolic link.
func readFirewallPath(path string) firewallRead {
	dir, err := openFirewallDir(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return firewallRead{state: firewallReadAbsent, stage: "stat", err: err}
		}
		read := firewallRead{state: firewallReadFailed, stage: "read", err: err}
		if pathErr := (*os.PathError)(nil); errors.Is(err, errFirewallSymlinkAncestor) && errors.As(err, &pathErr) {
			read.symlinkAncestor = pathErr.Path
		}
		return read
	}
	defer dir.Close()
	return readFirewallEntry(dir, filepath.Base(path))
}

// readFirewallEntry reads the entry name of the open directory dir. The
// Lstat of the entry is the baseline of the read (ACQ-2).
func readFirewallEntry(dir *os.File, name string) firewallRead {
	baseline, err := safefile.LstatAt(dir, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return firewallRead{state: firewallReadAbsent, stage: "stat", err: err}
		}
		return firewallRead{state: firewallReadFailed, stage: "stat", err: err}
	}
	switch {
	case baseline.Mode()&fs.ModeSymlink != 0:
		target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, name, baseline)
		if err := errors.Join(changed, readlinkErr); err != nil {
			return firewallRead{
				state: firewallReadFailed, info: baseline, source: collection.FileSourceFstatat, stage: "read", err: err,
				targetErr: collection.SymlinkTargetErrorText(readlinkErr, changed),
			}
		}
		return firewallRead{state: firewallReadSymlink, info: baseline, source: collection.FileSourceFstatat, target: target}
	case baseline.Mode().IsRegular():
		raw, info, err := safefile.ReadRegularAt(dir, name, baseline, firewallReadAll)
		if err != nil {
			return firewallRead{state: firewallReadFailed, info: baseline, source: collection.FileSourceFstatat, stage: "read", err: err, raw: raw}
		}
		return firewallRead{state: firewallReadRegular, info: info, source: collection.FileSourceFstat, raw: raw}
	default:
		return firewallRead{
			state: firewallReadNotRegular, info: baseline, source: collection.FileSourceFstatat, stage: "read",
			err: fmt.Errorf("not a regular file (mode %s)", baseline.Mode()),
		}
	}
}

// firewallFileObject returns the file metadata object of the file at path.
// info is its stat, which source names, and target is the link target of a
// symbolic link, or targetErr the reason that the link text is missing. A
// nil info gives a not_observed object.
func firewallFileObject(path, source string, info fs.FileInfo, target, targetErr string) map[string]any {
	return collection.FileObjectFromInfo(path, source, info, collection.FileObjectOptions{SymlinkTarget: target, SymlinkTargetError: targetErr})
}

// fileObject returns the file metadata object of the read at path. A file
// that Kangal read whole has the SHA-1 of its content in sha1.
func (read firewallRead) fileObject(path string) map[string]any {
	options := collection.FileObjectOptions{SymlinkTarget: read.target, SymlinkTargetError: read.targetErr}
	if read.state == firewallReadRegular {
		options.SHA1 = firewallSHA1(read.raw)
	}
	return collection.FileObjectFromInfo(path, read.source, read.info, options)
}

// firewallModifiedTime returns the modification time of info when it is in
// the years 0-9999 (OUT-2).
func firewallModifiedTime(info fs.FileInfo) (time.Time, bool) {
	if info == nil {
		return time.Time{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	t := time.Unix(stat.Mtimespec.Sec, stat.Mtimespec.Nsec).UTC()
	if year := t.Year(); year < 0 || year > 9999 {
		return time.Time{}, false
	}
	return t, true
}

func firewallSHA1(raw []byte) string {
	sum := sha1.Sum(raw)
	return hex.EncodeToString(sum[:])
}

// addFirewallContent writes the whole bytes of a file (OUT-6).
func addFirewallContent(data map[string]any, raw []byte) {
	data["content_base64"] = base64.StdEncoding.EncodeToString(raw)
	data["content_sha1"] = firewallSHA1(raw)
	data["content_original_length"] = len(raw)
	if utf8.Valid(raw) {
		data["content"] = string(raw)
	}
}

// setFirewallText writes text under key, or under key + "_base64" when the
// bytes are not valid UTF-8.
func setFirewallText(data map[string]any, key string, raw []byte) {
	if utf8.Valid(raw) {
		data[key] = string(raw)
		return
	}
	data[key+"_base64"] = base64.StdEncoding.EncodeToString(raw)
}

// mapFirewallPath maps /etc, /var and /tmp to their /private form by prefix.
// It does not resolve a link.
func mapFirewallPath(path string) string {
	path = filepath.Clean(path)
	for _, prefix := range []string{"/etc", "/var", "/tmp"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return "/private" + path
		}
	}
	return path
}

// pf accepts a string in double or in single quotes. In each pattern, the
// path is in group 1 (double quotes) or in group 2 (single quotes).
var (
	firewallIncludeRE    = regexp.MustCompile(`^\s*include\s+(?:"([^"]*)"|'([^']*)')`)
	firewallLoadAnchorRE = regexp.MustCompile(`^\s*load\s+anchor\s+(?:"[^"]*"|'[^']*'|\S+)\s+from\s+(?:"([^"]*)"|'([^']*)')`)
	firewallTableRE      = regexp.MustCompile(`^\s*table\s+<[^>]*>`)
	firewallTableFileRE  = regexp.MustCompile(`\bfile\s+(?:"([^"]*)"|'([^']*)')`)
)

// firewallQuoted returns the path of a match of a reference pattern.
func firewallQuoted(match []string) string {
	if match[1] != "" {
		return match[1]
	}
	return match[2]
}

// stripFirewallComment removes a # comment from a ruleset line. As in the
// pf lexer, a # in a quoted string does not start a comment.
func stripFirewallComment(line string) string {
	var quote rune
	for index, c := range line {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return line[:index]
		}
	}
	return line
}

// firewallReference is one file reference of a ruleset file.
type firewallReference struct {
	directive  string
	lineNumber int
	line       string
	reference  string
}

// extractFirewallReferences finds the file references of a ruleset, line by
// line. It does not expand macros or continued lines (DEC-20). It removes a
// # comment before the match, and the reference keeps the whole line.
func extractFirewallReferences(content []byte) []firewallReference {
	var refs []firewallReference
	for index, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSuffix(line, "\r")
		code := stripFirewallComment(line)
		add := func(directive, reference string) {
			refs = append(refs, firewallReference{directive: directive, lineNumber: index + 1, line: line, reference: reference})
		}
		switch {
		case firewallIncludeRE.MatchString(code):
			add("include", firewallQuoted(firewallIncludeRE.FindStringSubmatch(code)))
		case firewallLoadAnchorRE.MatchString(code):
			add("load_anchor", firewallQuoted(firewallLoadAnchorRE.FindStringSubmatch(code)))
		case firewallTableRE.MatchString(code):
			for _, match := range firewallTableFileRE.FindAllStringSubmatch(code, -1) {
				add("table_file", firewallQuoted(match))
			}
		}
	}
	return refs
}
