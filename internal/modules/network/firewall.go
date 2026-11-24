// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	firewallName = "firewall"
	// maxFirewallReferenceDepth is the BOUNDS reference-following depth.
	maxFirewallReferenceDepth = 8
)

// firewallPathSet holds the artifact paths. Tests replace firewallPaths
// (ACQ-8 seam).
type firewallPathSet struct {
	pfConf, pfAnchors, legacyPlist, managedPlist string
}

var firewallPaths = firewallPathSet{
	pfConf:       "/private/etc/pf.conf",
	pfAnchors:    "/private/etc/pf.anchors",
	legacyPlist:  "/Library/Preferences/com.apple.alf.plist",
	managedPlist: "/Library/Managed Preferences/com.apple.security.firewall.plist",
}

// firewallALFOptions are the socketfilterfw calls. Each call has its own
// record (DEC-05).
var firewallALFOptions = []string{"--getglobalstate", "--getblockall", "--getallowsigned", "--getstealthmode", "--listapps"}

// firewallPFQueries are the pfctl queries of the main ruleset. The first,
// -s info, is the gate.
var firewallPFQueries = []struct {
	name string
	args []string
}{
	{"info", []string{"-s", "info"}},
	{"references", []string{"-s", "References"}},
	{"anchors", []string{"-v", "-s", "Anchors"}},
	{"rules", []string{"-s", "rules"}},
	{"nat", []string{"-s", "nat"}},
	{"tables", []string{"-s", "Tables"}},
}

// firewallPFAnchorQueries are the pfctl queries for each anchor of the
// -v -s Anchors output. pfctl on macOS does not recurse with -a '*'.
var firewallPFAnchorQueries = []struct {
	name string
	args []string
}{
	{"rules", []string{"-s", "rules"}},
	{"nat", []string{"-s", "nat"}},
	{"tables", []string{"-s", "Tables"}},
}

// firewallCounters are the status counters. Stream adds each at 0 at the
// start of the run (OUT-4).
var firewallCounters = []string{
	"pf_config_files_emitted", "pf_queries_emitted", "alf_queries_emitted", "alf_app_rules_emitted", "alf_plists_emitted",
	"artifacts_excluded", "pf_references_excluded", "pf_anchor_entries_excluded", "symlinks_excluded",
	"pf_config_file_errors", "alf_plist_errors",
	"pf_references_skipped", "pf_queries_skipped", "pf_tables_skipped", "pf_anchors_skipped",
	"alf_queries_unparsed_count", "alf_app_rules_unparsed_count", "alf_plists_unparsed_count", "pf_queries_unparsed_count",
}

// firewallModule collects the Packet Filter (PF) and Application Firewall
// (ALF) settings: the PF ruleset files, the PF runtime state (root), the
// socketfilterfw state and app rules, and the ALF property lists.
type firewallModule struct{}

func (firewallModule) Name() string     { return firewallName }
func (firewallModule) Category() string { return netCategory }
func (firewallModule) Description() string {
	return "Collect the PF and Application Firewall configuration: PF ruleset files and the files that they reference, PF runtime state from pfctl (root only), socketfilterfw state and app rules, and the legacy and managed Application Firewall property lists."
}

func (firewallModule) Plan() collection.ModulePlan { return collection.ModulePlan{} }

var _ registry.Module = firewallModule{}

func init() { registry.Register(firewallModule{}) }

// firewallRun holds the state of one Stream call.
type firewallRun struct {
	ctx         context.Context
	st          *collection.Status
	hostname    string
	collectedAt time.Time
	// seen holds the mapped paths of the PF files that the run has recorded.
	seen map[string]struct{}
}

func (m firewallModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	collectedAt := time.Now().UTC()
	hostname := run.Snapshot().Hostname()
	r := &firewallRun{
		ctx:         ctx,
		hostname:    hostname,
		collectedAt: collectedAt,
		seen:        map[string]struct{}{},
		st: collection.NewStatus(collection.StatusEnvelope{
			Module:      firewallName,
			Category:    netCategory,
			Hostname:    hostname,
			CollectedAt: collectedAt,
			SourcePath:  firewallName,
		}, fn),
	}
	for _, counter := range firewallCounters {
		r.st.Add(counter, 0)
	}
	log.Debug().Msg("firewall: starting collection")
	err := r.collect()
	log.Debug().Err(err).Msg("firewall: finished collection")
	return r.st.Finish(ctx, err)
}

// collect runs the sources in order. It returns at once on an error of the
// callback or of the context.
func (r *firewallRun) collect() error {
	steps := []func() error{r.collectPFFiles, r.collectALFPlists, r.collectALFQueries, r.collectPFQueries}
	for _, step := range steps {
		if err := r.ctx.Err(); err != nil {
			return context.Cause(r.ctx)
		}
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// record builds one record of the module (OUT-1).
func (r *firewallRun) record(kind, sourcePath string, eventTime time.Time, eventDesc string, data map[string]any) types.Record {
	data["record_kind"] = kind
	return newRecord(recordSpec{
		module:      firewallName,
		tool:        "kangal",
		collectedAt: r.collectedAt,
		eventTime:   eventTime,
		eventDesc:   eventDesc,
		sourcePath:  sourcePath,
		hostname:    r.hostname,
		data:        data,
	})
}

// firewallFile is one PF ruleset file that the run read.
type firewallFile struct {
	path      string
	discovery string
	depth     int
	// reference fields
	writtenPath string
	parentPath  string
	parentLine  int
	read        firewallRead
	refs        []map[string]any
}

// collectPFFiles reads pf.conf and the pf.anchors entries, follows their
// references, and emits one record per file. The listing comes before the
// referenced files.
func (r *firewallRun) collectPFFiles() error {
	var files []*firewallFile
	pfConf := firewallPaths.pfConf
	read := readFirewallPath(pfConf)
	switch read.state {
	case firewallReadAbsent:
		r.st.Add("artifacts_excluded", 1)
	case firewallReadFailed, firewallReadNotRegular:
		// pf.conf is the only PF file source of the default path.
		if err := r.st.Fail(collection.Failure{Source: pfConf, Path: pfConf, Stage: read.stage, Err: read.err}); err != nil {
			return err
		}
	default:
		files = append(files, &firewallFile{path: pfConf, discovery: "default_path", read: read})
		r.seen[pfConf] = struct{}{}
	}
	files, err := r.listPFAnchors(files)
	if err != nil {
		return err
	}
	files, err = r.followPFReferences(files)
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := r.emitPFFile(file); err != nil {
			return err
		}
	}
	return nil
}

// listPFAnchors adds the entries of the pf.anchors directory to files. pf
// loads only files that a ruleset names, so a directory or another special
// entry is excluded.
func (r *firewallRun) listPFAnchors(files []*firewallFile) ([]*firewallFile, error) {
	dirPath := firewallPaths.pfAnchors
	dir, err := openFirewallDir(dirPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			r.st.Add("artifacts_excluded", 1)
			return files, nil
		}
		if target, info, ok := firewallSymlinkTarget(dirPath); ok {
			fields := map[string]any{"file": firewallFileObject(dirPath, collection.FileSourceFstatat, info, target, "")}
			return files, r.st.ExcludedWith("symlinks_excluded", dirPath,
				"Kangal does not follow a symbolic link; /etc/pf.anchors is a symbolic link", fields)
		}
		return files, r.st.Fail(collection.Failure{Source: dirPath, Path: dirPath, Stage: "open", Err: err})
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return files, r.st.Fail(collection.Failure{Source: dirPath, Path: dirPath, Stage: "list", Err: err})
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	for _, name := range names {
		if err := r.ctx.Err(); err != nil {
			return files, context.Cause(r.ctx)
		}
		path := filepath.Join(dirPath, name)
		read := readFirewallEntry(dir, name)
		switch read.state {
		case firewallReadNotRegular:
			err := r.st.Excluded("pf_anchor_entries_excluded", path,
				"pf loads only files named in a ruleset; a directory or special entry in /etc/pf.anchors is not loaded")
			if err != nil {
				return files, err
			}
			continue
		case firewallReadAbsent:
			// The entry disappeared after the listing: an item failure.
			read.state = firewallReadFailed
		}
		files = append(files, &firewallFile{path: path, discovery: "pf_anchors_listing", read: read})
		r.seen[path] = struct{}{}
	}
	return files, nil
}

// followPFReferences extracts the references of each regular file, reads the
// referenced files, and adds them to files. files grows while the loop runs,
// so the references of a referenced file are followed in turn.
func (r *firewallRun) followPFReferences(files []*firewallFile) ([]*firewallFile, error) {
	for index := 0; index < len(files); index++ {
		file := files[index]
		if file.read.state != firewallReadRegular {
			continue
		}
		for _, ref := range extractFirewallReferences(file.read.raw) {
			if err := r.ctx.Err(); err != nil {
				return files, context.Cause(r.ctx)
			}
			entry := map[string]any{
				"directive":   ref.directive,
				"line_number": ref.lineNumber,
				"line":        ref.line,
				"reference":   ref.reference,
			}
			file.refs = append(file.refs, entry)
			if !filepath.IsAbs(ref.reference) {
				entry["outcome"] = "not_absolute"
				r.st.Add("pf_references_excluded", 1)
				continue
			}
			mapped := mapFirewallPath(ref.reference)
			entry["resolved_path"] = mapped
			if _, duplicate := r.seen[mapped]; duplicate {
				entry["outcome"] = "duplicate"
				r.st.Add("pf_references_excluded", 1)
				continue
			}
			if file.depth+1 > maxFirewallReferenceDepth {
				entry["outcome"] = "depth_limit"
				r.st.Add("pf_references_skipped", 1)
				continue
			}
			read := readFirewallPath(mapped)
			if read.symlinkAncestor != "" {
				// Kangal does not follow the ancestor link. This is an
				// exclusion, not a read failure.
				entry["outcome"] = "symlink_ancestor"
				entry["symlink_ancestor_path"] = read.symlinkAncestor
				if target, info, ok := firewallSymlinkTarget(read.symlinkAncestor); ok {
					entry["symlink_ancestor_file"] = firewallFileObject(read.symlinkAncestor, collection.FileSourceFstatat, info, target, "")
				}
				r.st.Add("pf_references_excluded", 1)
				continue
			}
			switch read.state {
			case firewallReadAbsent:
				entry["outcome"] = "absent"
				r.st.Add("pf_references_excluded", 1)
				continue
			case firewallReadSymlink:
				entry["outcome"] = "symlink"
				r.st.Add("pf_references_excluded", 1)
			case firewallReadRegular:
				entry["outcome"] = "collected"
			default:
				entry["outcome"] = "read_error"
			}
			files = append(files, &firewallFile{
				path: mapped, discovery: "reference", depth: file.depth + 1,
				writtenPath: ref.reference, parentPath: file.path, parentLine: ref.lineNumber, read: read,
			})
			r.seen[mapped] = struct{}{}
		}
	}
	return files, nil
}

// emitPFFile emits the pf_config_file record of one file.
func (r *firewallRun) emitPFFile(file *firewallFile) error {
	data := map[string]any{
		"path":            file.path,
		"discovery":       file.discovery,
		"reference_depth": file.depth,
	}
	if file.discovery == "reference" {
		data["written_path"] = file.writtenPath
		data["referenced_from_path"] = file.parentPath
		data["reference_line_number"] = file.parentLine
	}
	read := file.read
	data["file"] = firewallFileObject(file.path, read.source, read.info, read.target, read.targetErr)
	eventTime, hasTime := firewallModifiedTime(read.info)
	switch read.state {
	case firewallReadRegular:
		addFirewallContent(data, read.raw)
	case firewallReadSymlink:
		// The file object holds the link target. Kangal does not read it.
	default:
		data[read.stage+"_error"] = read.err.Error()
		data["evidence_partial"] = true
		r.st.Add("pf_config_file_errors", 1)
		r.st.Issue(collection.Issue{Kind: read.stage, Path: file.path, Error: read.err.Error()})
	}
	if len(file.refs) > 0 {
		data["file_references"] = file.refs
	}
	desc := "file modification time of the ruleset file; the last write, not the time pf loaded the rules"
	if read.state == firewallReadSymlink {
		desc = "modification time of the symbolic link itself (lstat), not of its target"
	}
	if !hasTime {
		eventTime, desc = r.collectedAt, "collection_time (file modification time unavailable)"
	}
	if err := r.st.Emit(r.record("pf_config_file", file.path, eventTime, desc, data)); err != nil {
		return err
	}
	r.st.Add("pf_config_files_emitted", 1)
	return nil
}

// collectALFPlists reads the legacy and the managed Application Firewall
// plists.
func (r *firewallRun) collectALFPlists() error {
	for _, plistFile := range []struct{ path, sourceType string }{
		{firewallPaths.legacyPlist, "legacy_alf_preferences"},
		{firewallPaths.managedPlist, "managed_firewall_policy"},
	} {
		if err := r.ctx.Err(); err != nil {
			return context.Cause(r.ctx)
		}
		if err := r.collectALFPlist(plistFile.path, plistFile.sourceType); err != nil {
			return err
		}
	}
	return nil
}

func (r *firewallRun) collectALFPlist(path, sourceType string) error {
	read := readFirewallPath(path)
	if read.state == firewallReadAbsent {
		r.st.Add("artifacts_excluded", 1)
		return nil
	}
	data := map[string]any{"path": path, "source_type": sourceType}
	data["file"] = firewallFileObject(path, read.source, read.info, read.target, read.targetErr)
	eventTime, hasTime := firewallModifiedTime(read.info)
	switch read.state {
	case firewallReadRegular:
		r.addPlistContent(data, read.raw)
	case firewallReadSymlink:
		// The file object holds the link target. Kangal does not read it.
	default:
		data[read.stage+"_error"] = read.err.Error()
		data["evidence_partial"] = true
		r.st.Add("alf_plist_errors", 1)
		r.st.Issue(collection.Issue{Kind: read.stage, Path: path, Error: read.err.Error()})
	}
	desc := "plist file modification time; the last write of the settings, not when they took effect"
	if read.state == firewallReadSymlink {
		desc = "modification time of the symbolic link itself (lstat), not of its target"
	}
	if !hasTime {
		eventTime, desc = r.collectedAt, "collection_time (file modification time unavailable)"
	}
	if err := r.st.Emit(r.record("alf_plist", path, eventTime, desc, data)); err != nil {
		return err
	}
	r.st.Add("alf_plists_emitted", 1)
	return nil
}

// addPlistContent decodes the plist bytes into data. A decode failure keeps
// the bytes and is not partial (OUT-7).
func (r *firewallRun) addPlistContent(data map[string]any, raw []byte) {
	parsed, normalized, err := decodeFirewallPlist(raw)
	if err != nil {
		safefile.AddUnparsedBytes(data, "content", raw, err)
		r.st.Add("alf_plists_unparsed_count", 1)
		return
	}
	values := map[string]any{}
	data["plist"] = walkFirewallPlist(parsed, "", values)
	if len(values) > 0 {
		data["plist_values"] = values
	}
	if normalized {
		data["plist_normalized"] = true
		safefile.AddUnparsedBytes(data, "content", raw, nil)
		return
	}
	data["content_sha1"] = firewallSHA1(raw)
	data["content_original_length"] = len(raw)
}

// firewallQuery is the result of one command.
type firewallQuery struct {
	args     []string
	line     string
	result   commandResult
	exitCode int
	// ok is false when the command failed with no stdout. The run has then
	// written the collection_error record.
	ok bool
}

// query runs one command of tool. A command that failed and printed no
// stdout is a failed source. A command that failed but printed stdout gets a
// source error only, and the caller parses the output (OUT-7).
func (r *firewallRun) query(tool, path string, timeout time.Duration, args []string) (firewallQuery, error) {
	q := firewallQuery{args: args, line: firewallCommandLine(path, args)}
	result, cmdErr := firewallCommandRunner(r.ctx, timeout, path, args...)
	if r.ctx.Err() != nil {
		return q, context.Cause(r.ctx)
	}
	q.result, q.exitCode = result, firewallExitCode(cmdErr)
	if cmdErr != nil && len(bytes.TrimSpace(result.stdout)) == 0 {
		fields := map[string]any{}
		setFirewallText(fields, tool+"_output", result.stdout)
		setFirewallText(fields, tool+"_stderr", []byte(result.stderr))
		err := r.st.Fail(collection.Failure{Source: tool, Path: q.line, Stage: "run", Err: cmdErr, Fields: fields})
		return q, err
	}
	if cmdErr != nil {
		r.st.SourceError(tool, "run: "+cmdErr.Error())
	} else if tool == "pfctl" {
		// pfctl can print an error and exit 0, for example
		// "pfctl: DIOCGETRULES: Invalid argument". The ALTQ lines on stderr
		// have no "pfctl: " prefix and are not errors.
		for line := range strings.SplitSeq(result.stderr, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "pfctl: ") {
				r.st.SourceError(tool, "stderr of "+q.line+": "+line)
			}
		}
	}
	q.ok = true
	return q, nil
}

// queryData returns the data keys that every command record has.
func (q firewallQuery) data(tool string) map[string]any {
	data := map[string]any{"command_line": q.line, "exit_code": q.exitCode}
	setFirewallText(data, tool+"_output", q.result.stdout)
	setFirewallText(data, tool+"_stderr", []byte(q.result.stderr))
	return data
}

// collectALFQueries runs the socketfilterfw getters and --listapps.
func (r *firewallRun) collectALFQueries() error {
	for _, option := range firewallALFOptions {
		if err := r.ctx.Err(); err != nil {
			return context.Cause(r.ctx)
		}
		q, err := r.query("socketfilterfw", firewallSocketfilterfwPath, firewallSocketfilterfwTimeout, []string{option})
		if err != nil {
			return err
		}
		if !q.ok {
			continue
		}
		data := q.data("socketfilterfw")
		data["option"] = option
		output := string(q.result.stdout)
		var apps firewallApps
		parseErr := ""
		if option == "--listapps" {
			apps = parseFirewallApps(output)
			parseErr = r.addAppsSummary(data, q, apps)
		} else {
			parseErr = parseFirewallALF(option, output, data)
		}
		if parseErr != "" {
			data["parse_error"] = parseErr
			r.st.Add("alf_queries_unparsed_count", 1)
		}
		desc := "collection_time (socketfilterfw output has no timestamp)"
		if err := r.st.Emit(r.record("alf_query", q.line, r.collectedAt, desc, data)); err != nil {
			return err
		}
		r.st.Add("alf_queries_emitted", 1)
		if option != "--listapps" {
			continue
		}
		for _, entry := range apps.entries {
			if err := r.emitAppRule(q, entry); err != nil {
				return err
			}
		}
	}
	return nil
}

// addAppsSummary writes the --listapps keys of the query record. It returns
// the parse error text, or "". A header count that differs from the number of
// entries is an issue and sets partial.
func (r *firewallRun) addAppsSummary(data map[string]any, q firewallQuery, apps firewallApps) string {
	var problems []string
	if apps.reported == nil {
		problems = append(problems, "the output has no Total number of apps line")
	} else {
		data["reported_app_count"] = *apps.reported
		if *apps.reported != len(apps.entries) {
			r.st.Issue(collection.Issue{
				Kind: "app_count_mismatch", Path: q.line,
				Error: "the output reports " + strconv.Itoa(*apps.reported) + " apps and Kangal parsed " + strconv.Itoa(len(apps.entries)) + " entries",
			})
		}
	}
	if len(apps.unparsed) > 0 {
		data["unparsed_lines"] = apps.unparsed
		problems = append(problems, strconv.Itoa(len(apps.unparsed))+" lines match no entry pattern")
	}
	return strings.Join(problems, "; ")
}

func (r *firewallRun) emitAppRule(q firewallQuery, entry firewallAppEntry) error {
	data := map[string]any{
		"entry_index": entry.index,
		"application": entry.application,
		"entry_lines": entry.lines,
	}
	if entry.hasRule {
		data["rule"] = entry.rule
	}
	if entry.allowed != nil {
		data["allowed"] = *entry.allowed
	}
	if entry.parseError != "" {
		data["parse_error"] = entry.parseError
		r.st.Add("alf_app_rules_unparsed_count", 1)
	}
	desc := "collection_time (socketfilterfw output has no timestamp)"
	if err := r.st.Emit(r.record("alf_app_rule", q.line, r.collectedAt, desc, data)); err != nil {
		return err
	}
	r.st.Add("alf_app_rules_emitted", 1)
	return nil
}

// collectPFQueries runs the pfctl queries. The first query, -s info, is the
// gate: when it fails with no stdout, pfctl cannot read PF (without root, it
// cannot open /dev/pf), and the run skips the other queries (DEC-13). pfctl
// on macOS does not recurse into the anchors with -a '*', so the run queries
// each anchor of the -v -s Anchors output.
func (r *firewallRun) collectPFQueries() error {
	runs := 0
	var tableNames, anchors []string
	for index, query := range firewallPFQueries {
		if err := r.ctx.Err(); err != nil {
			return context.Cause(r.ctx)
		}
		q, err := r.query("pfctl", firewallPfctlPath, firewallPfctlTimeout, query.args)
		runs++
		if err != nil {
			return err
		}
		if !q.ok {
			if index == 0 {
				r.st.Add("pf_queries_skipped", len(firewallPFQueries)-1)
				return nil
			}
			continue
		}
		if err := r.emitPFQuery(q, query.name, "", ""); err != nil {
			return err
		}
		switch query.name {
		case "tables":
			tableNames = parsePFNames(string(q.result.stdout))
		case "anchors":
			anchors = parsePFNames(string(q.result.stdout))
		}
	}
	if err := r.queryPFTables("", tableNames, &runs); err != nil {
		return err
	}
	for index, anchor := range anchors {
		if err := r.ctx.Err(); err != nil {
			return context.Cause(r.ctx)
		}
		if runs+len(firewallPFAnchorQueries) > maxFirewallToolRuns {
			r.st.Add("pf_anchors_skipped", len(anchors)-index)
			return nil
		}
		var anchorTables []string
		for _, query := range firewallPFAnchorQueries {
			q, err := r.query("pfctl", firewallPfctlPath, firewallPfctlTimeout, append([]string{"-a", anchor}, query.args...))
			runs++
			if err != nil {
				return err
			}
			if !q.ok {
				continue
			}
			if err := r.emitPFQuery(q, query.name, anchor, ""); err != nil {
				return err
			}
			if query.name == "tables" {
				anchorTables = parsePFNames(string(q.result.stdout))
			}
		}
		if err := r.queryPFTables(anchor, anchorTables, &runs); err != nil {
			return err
		}
	}
	return nil
}

// queryPFTables runs -T show for each table of the main ruleset (anchor "")
// or of one anchor. runs counts the pfctl runs of the module.
func (r *firewallRun) queryPFTables(anchor string, tableNames []string, runs *int) error {
	for index, name := range tableNames {
		if err := r.ctx.Err(); err != nil {
			return context.Cause(r.ctx)
		}
		if *runs >= maxFirewallToolRuns {
			r.st.Add("pf_tables_skipped", len(tableNames)-index)
			return nil
		}
		args := []string{"-t", name, "-T", "show"}
		if anchor != "" {
			args = append([]string{"-a", anchor}, args...)
		}
		q, err := r.query("pfctl", firewallPfctlPath, firewallPfctlTimeout, args)
		*runs++
		if err != nil {
			return err
		}
		if !q.ok {
			continue
		}
		if err := r.emitPFQuery(q, "table_addresses", anchor, name); err != nil {
			return err
		}
	}
	return nil
}

func (r *firewallRun) emitPFQuery(q firewallQuery, name, anchor, table string) error {
	data := q.data("pfctl")
	data["query"] = name
	data["arguments"] = q.args
	if anchor != "" {
		data["anchor"] = anchor
	}
	if table != "" {
		data["table"] = table
	}
	if name == "info" {
		if status, duration, ok := parsePFInfo(string(q.result.stdout)); ok {
			data["pf_status"] = status
			if duration != "" {
				data["pf_enabled_duration"] = duration
			}
		} else {
			data["parse_error"] = "the output has no Status line"
			r.st.Add("pf_queries_unparsed_count", 1)
		}
	}
	desc := "collection_time (pfctl output has no timestamp)"
	if name == "references" {
		// -s References has a TIMESTAMP column for each enable token. One
		// record can have many tokens, so the column is not event_time.
		desc = "collection_time (the TIMESTAMP column of the References output stays in pfctl_output and is not parsed)"
	}
	if err := r.st.Emit(r.record("pf_query", q.line, r.collectedAt, desc, data)); err != nil {
		return err
	}
	r.st.Add("pf_queries_emitted", 1)
	return nil
}
