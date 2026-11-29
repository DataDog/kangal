// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/registry"
	"github.com/DataDog/kangal/internal/safefile"
	"github.com/DataDog/kangal/internal/types"
)

const (
	pamModulesName     = "pam_modules"
	pamModulesCategory = "system"
	pamModulesTool     = "kangal"

	pamStyleDir  = "pam_d"
	pamStyleConf = "pam_conf"

	pamStateFound      = "found"
	pamStateSymlink    = "symlink"
	pamStateNotFound   = "not_found"
	pamStateRelative   = "relative_unresolved"
	pamStateDotDot     = "dotdot_unresolved"
	pamStateObserveErr = "observe_error"
	// pamStateSymlinkComponent: a folder above the module is a symlink. OpenPAM
	// follows it. Kangal does not.
	pamStateSymlinkComponent = "symlink_component"

	pamFormBare     = "bare"
	pamFormAbsolute = "absolute"
	pamFormRelative = "relative"

	pamPolicyFileDesc  = "policy file modification time (st_mtime); last content change, not when PAM read it"
	pamPolicyLinkDesc  = "symbolic link modification time (st_mtime from lstat); not the target or when PAM read it"
	pamPolicyEntryDesc = "entry modification time (st_mtime from lstat); not a file that PAM reads"
	pamRuleDesc        = "policy file modification time (st_mtime); the line may be older"
	pamModuleDesc      = "module file modification time (st_mtime); not load or install time"
	pamModuleLinkDesc  = "symbolic link modification time (st_mtime from lstat); not the target, load or install time"
)

// pamFacilities and pamControls are the words that OpenPAM accepts. OpenPAM
// matches them without regard to case.
var (
	pamFacilities = []string{"auth", "account", "password", "session"}
	pamControls   = []string{"required", "requisite", "sufficient", "optional", "binding"}
)

// pamPolicyRoot is one place where OpenPAM looks for policy. Rank 1 is the
// first place that OpenPAM searches.
type pamPolicyRoot struct {
	path  string
	rank  int
	style string
}

// pamModulesModule has unexported seams for tests: the policy roots and
// the module directories (a nil value means the production list),
// afterLstat, which runs between the lstat and the read (or the readlink) of
// a policy entry, and readAt, which reads a policy file (nil means
// safefile.ReadAllAt).
type pamModulesModule struct {
	roots      []pamPolicyRoot
	moduleDirs []string
	afterLstat func(path string)
	readAt     func(dir *os.File, name string, baseline fs.FileInfo) ([]byte, os.FileInfo, error)
}

var _ registry.Module = pamModulesModule{}

func (pamModulesModule) Name() string     { return pamModulesName }
func (pamModulesModule) Category() string { return pamModulesCategory }
func (pamModulesModule) Description() string {
	return "Collect PAM policy files, the rules in them, and the PAM module files that the rules load, with hashes and code signatures."
}

// Plan declares the services that Stream uses.
func (pamModulesModule) Plan() collection.ModulePlan {
	return collection.ModulePlan{Lazy: []collection.LazyService{collection.LazyServiceSHA1, collection.LazyServiceCodeSign}}
}

func init() { registry.Register(pamModulesModule{}) }

// pamDefaultRoots lists the policy roots in the order that OpenPAM searches
// them. /etc is a symlink to /private/etc, so the list holds the /private
// form and never resolves it.
func pamDefaultRoots() []pamPolicyRoot {
	const managed = "/private/var/db/ManagedConfigurationFiles/com.apple.pam/etc"
	return []pamPolicyRoot{
		{managed + "/pam.d", 1, pamStyleDir},
		{managed + "/pam.conf", 2, pamStyleConf},
		{"/private/etc/pam.d", 3, pamStyleDir},
		{"/private/etc/pam.conf", 4, pamStyleConf},
		{"/usr/local/etc/pam.d", 5, pamStyleDir},
		{"/usr/local/etc/pam.conf", 6, pamStyleConf},
		{"/usr/share/pam.d", 7, pamStyleDir},
	}
}

// pamDefaultModuleDirs lists the module directories in the order that
// OpenPAM searches them (OPENPAM_MODULES_DIR). The first one is the standard
// directory.
func pamDefaultModuleDirs() []string { return []string{"/usr/lib/pam", "/usr/local/lib/pam"} }

// pamReference is one rule that resolves to a module path.
type pamReference struct {
	policyPath string
	lineNumber int
	service    string
}

// pamObservation is the result of SHA1Handle.Observe for one path.
type pamObservation struct {
	reference collection.FileReference
	err       error
	counted   bool // the failure is already counted as enrichment
}

// pamResolution is the resolution of one module name as written in a rule.
type pamResolution struct {
	form       string
	state      string
	path       string
	errText    string
	candidates []string
	// errPath is the candidate that failed with observe_error. The rule
	// references it, but it is not a resolved path.
	errPath string

	symlinkComponent, symlinkTarget string
}

// pamModuleEntry is one distinct module path.
type pamModuleEntry struct {
	listed bool
	refs   []pamReference
}

// pamRun holds the state of one Stream call.
type pamRun struct {
	module      pamModulesModule
	st          *collection.Status
	hostname    string
	collectedAt time.Time
	sha         collection.SHA1Handle
	sign        collection.CodeSignHandle
	moduleDirs  []string
	resolutions map[string]*pamResolution
	observed    map[string]pamObservation
	modules     map[string]*pamModuleEntry
}

func newPamModulesStatus(hostname string, fn func(types.Record) error) *collection.Status {
	st := collection.NewStatus(collection.StatusEnvelope{
		Module:   pamModulesName,
		Category: pamModulesCategory,
		Hostname: hostname,
	}, fn)
	for _, counter := range []string{
		"policy_roots_count",
		"artifacts_excluded",       // absent roots and module directories; not partial
		"symlinks_excluded",        // roots and module directories with a symbolic link in the path; not partial
		"policy_files_emitted",     // pam_policy_file records
		"rules_emitted",            // pam_rule records
		"rules_unparsed_count",     // rules with parse_error; raw kept, not partial
		"policy_symlinks_count",    // symlinked policy entries; target not read by design
		"policy_non_regular_count", // directories, fifos and other entries; not entered
		"policy_read_errors",       // policy entries whose bytes were lost; partial
		"modules_emitted",          // pam_module records
		"modules_unreferenced_count",
		"modules_not_found_count",
		"enrichment_failed_count", // SHA-1, code-signing or resolution failures; not partial
	} {
		st.Add(counter, 0)
	}
	return st
}

func (m pamModulesModule) Stream(ctx context.Context, run *collection.Run, fn func(types.Record) error) error {
	snapshot := run.Snapshot()
	st := newPamModulesStatus(snapshot.Hostname(), fn)
	return st.Finish(ctx, m.collect(ctx, run, st, snapshot))
}

func (m pamModulesModule) collect(ctx context.Context, run *collection.Run, st *collection.Status, snapshot collection.Snapshot) error {
	roots := m.roots
	if roots == nil {
		roots = pamDefaultRoots()
	}
	dirs := m.moduleDirs
	if dirs == nil {
		dirs = pamDefaultModuleDirs()
	}
	st.Add("policy_roots_count", len(roots))
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	sha, err := run.SHA1(pamModulesName)
	if err != nil {
		return fmt.Errorf("%s: %w", pamModulesName, err)
	}
	sign, err := run.CodeSign(pamModulesName)
	if err != nil {
		return fmt.Errorf("%s: %w", pamModulesName, err)
	}
	r := &pamRun{
		module:      m,
		st:          st,
		hostname:    snapshot.Hostname(),
		collectedAt: snapshot.StartedAt().UTC(),
		sha:         sha,
		sign:        sign,
		moduleDirs:  dirs,
		resolutions: map[string]*pamResolution{},
		observed:    map[string]pamObservation{},
		modules:     map[string]*pamModuleEntry{},
	}
	for _, root := range roots {
		if err := r.collectRoot(ctx, root); err != nil {
			return err
		}
	}
	for _, dir := range dirs {
		if err := r.listModuleDir(ctx, dir); err != nil {
			return err
		}
	}
	return r.emitModules(ctx)
}

func (r *pamRun) record(path string, eventTime time.Time, desc string, data map[string]any) types.Record {
	return newRecord(pamModulesName, pamModulesCategory, pamModulesTool, r.collectedAt, eventTime.UTC(), desc, path, r.hostname, "", data)
}

// eventTime returns the modification time of identity, or the collection
// time with the collection_time token (OUT-2) when the time is not usable.
func (r *pamRun) eventTime(identity collection.FileIdentity, desc, unavailable string) (time.Time, string) {
	if !identity.IsZero() {
		t := time.Unix(identity.MTimeSec, identity.MTimeNsec).UTC()
		if t.Year() >= 0 && t.Year() <= 9999 {
			return t, desc
		}
	}
	return r.collectedAt, "collection_time (" + unavailable + ")"
}

// openFailed records a root or directory that cannot be opened. An absent
// path and a path with a symlink are excluded by design: the symlink and its
// target are kept as data and Kangal does not follow the link. Any other
// failure is a failed source.
func (r *pamRun) openFailed(ctx context.Context, path string, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if errors.Is(err, unix.ENOENT) {
		r.st.Add("artifacts_excluded", 1)
		log.Debug().Str("path", path).Msg(pamModulesName + ": path does not exist")
		return nil
	}
	var link *collection.FileSymlinkError
	if errors.As(err, &link) {
		fields := map[string]any{"symlink_component": link.Component, "symlink_target": link.Target}
		return r.st.Exclude(collection.Exclusion{Counter: "symlinks_excluded", Path: path, Reason: "symlink in path; Kangal does not follow it", Fields: fields})
	}
	return r.st.Fail(collection.Failure{Source: path, Path: path, Stage: "open", Err: err})
}

// pamListNames returns the sorted entry names of an open directory. When the
// listing fails, it returns the names read so far and the error.
func pamListNames(dir *os.File) ([]string, error) {
	entries, err := dir.ReadDir(-1)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	return names, err
}

func (r *pamRun) collectRoot(ctx context.Context, root pamPolicyRoot) error {
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	log.Debug().Str("path", root.path).Msg(pamModulesName + ": collecting policy root")
	if root.style == pamStyleConf {
		return r.collectConf(ctx, root)
	}
	dir, err := openPluginPath(ctx, root.path, true)
	if err != nil {
		return r.openFailed(ctx, root.path, err)
	}
	defer func() { _ = dir.Close() }() // Read-only directory descriptor.
	names, listErr := pamListNames(dir)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		info, lstatErr := safefile.LstatAt(dir, name)
		if err := r.policyEntry(ctx, dir, name, root.path+"/"+name, root, info, lstatErr); err != nil {
			return err
		}
	}
	if listErr != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return r.st.Fail(collection.Failure{Source: root.path, Path: root.path, Stage: "list", Err: listErr})
	}
	return nil
}

// collectConf reads one pam.conf file through its parent directory.
func (r *pamRun) collectConf(ctx context.Context, root pamPolicyRoot) error {
	dir, err := openPluginPath(ctx, filepath.Dir(root.path), true)
	if err != nil {
		return r.openFailed(ctx, root.path, err)
	}
	defer func() { _ = dir.Close() }() // Read-only directory descriptor.
	name := filepath.Base(root.path)
	info, lstatErr := safefile.LstatAt(dir, name)
	if lstatErr != nil && errors.Is(lstatErr, unix.ENOENT) {
		r.st.Add("artifacts_excluded", 1)
		return nil
	}
	return r.policyEntry(ctx, dir, name, root.path, root, info, lstatErr)
}

// readFailure records the loss of bytes of one policy entry (OUT-7).
func (r *pamRun) readFailure(data map[string]any, path string, err error) {
	data["read_error"] = err.Error()
	data["evidence_partial"] = true
	r.st.Add("policy_read_errors", 1)
	r.st.Issue(collection.Issue{Kind: "read", Path: path, Error: err.Error()})
	log.Debug().Str("path", path).Msg(pamModulesName + ": policy entry read failed")
}

// pamIdentity returns the file identity of the lstat of an entry.
func pamIdentity(info fs.FileInfo) collection.FileIdentity {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return collection.FileIdentity{}
	}
	return collection.FileIdentity{
		Device: uint64(s.Dev), Inode: s.Ino, Generation: s.Gen, Mode: uint32(s.Mode), LinkCount: uint64(s.Nlink),
		UID: s.Uid, GID: s.Gid, Size: s.Size, Flags: s.Flags,
		ATimeSec: s.Atimespec.Sec, ATimeNsec: s.Atimespec.Nsec,
		MTimeSec: s.Mtimespec.Sec, MTimeNsec: s.Mtimespec.Nsec,
		CTimeSec: s.Ctimespec.Sec, CTimeNsec: s.Ctimespec.Nsec,
		BTimeSec: s.Birthtimespec.Sec, BTimeNsec: s.Birthtimespec.Nsec,
	}
}

// addPamBytes keeps raw bytes as <field>_base64, <field>_sha1 and
// <field>_original_length (OUT-6), plus the printable <field> when the bytes
// are valid UTF-8.
func addPamBytes(data map[string]any, field string, raw []byte) {
	safefile.AddUnparsedBytes(data, field, raw, nil)
	if utf8.Valid(raw) {
		data[field] = string(raw)
	}
}

// policyEntry emits the pam_policy_file record of one entry and the pam_rule
// records of the lines in it. Policy symlinks are recorded and never
// followed. Directories and other entries are recorded and not entered.
func (r *pamRun) policyEntry(ctx context.Context, dir *os.File, name, path string, root pamPolicyRoot, info fs.FileInfo, lstatErr error) error {
	data := map[string]any{
		"record_kind":        "pam_policy_file",
		"path":               path,
		"policy_root_path":   root.path,
		"policy_search_rank": root.rank,
		"policy_style":       root.style,
	}
	if root.style == pamStyleDir {
		data["service"] = name
	}
	var identity collection.FileIdentity
	var content []byte
	hasContent := false
	if lstatErr != nil {
		r.readFailure(data, path, lstatErr)
		data["file"] = collection.FileObjectNotObserved(path)
	} else {
		identity = pamIdentity(info)
		// The object is the lstat of the entry, not of a descriptor.
		var options collection.FileObjectOptions
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			r.st.Add("policy_symlinks_count", 1)
			if r.module.afterLstat != nil {
				r.module.afterLstat(path)
			}
			target, readlinkErr, changed := safefile.ReadlinkSameAt(dir, name, info)
			options.SymlinkTargetError = collection.SymlinkTargetErrorText(readlinkErr, changed)
			switch {
			case changed != nil:
				data["integrity_issues"] = []string{changed.Error()}
				r.readFailure(data, path, changed)
			case readlinkErr != nil:
				r.readFailure(data, path, readlinkErr)
			default:
				options.SymlinkTarget = target
			}
		case !info.Mode().IsRegular():
			r.st.Add("policy_non_regular_count", 1)
		default:
			content, hasContent = r.readPolicy(dir, name, path, info, data)
		}
		data["file"] = collection.FileObjectFromInfo(path, collection.FileSourceFstatat, info, options)
	}
	var lines []pamLine
	if hasContent {
		lines = parsePamLines(content)
		data["rule_count"] = len(lines)
	}
	desc := pamPolicyFileDesc
	switch {
	case identity.IsZero():
	case info.Mode()&fs.ModeSymlink != 0:
		desc = pamPolicyLinkDesc
	case !info.Mode().IsRegular():
		desc = pamPolicyEntryDesc
	}
	eventTime, desc := r.eventTime(identity, desc, "policy file metadata unavailable")
	if err := r.st.Emit(r.record(path, eventTime, desc, data)); err != nil {
		return err
	}
	r.st.Add("policy_files_emitted", 1)
	for _, line := range lines {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		if err := r.emitRule(ctx, path, name, root, eventTime, line); err != nil {
			return err
		}
	}
	return nil
}

// readPolicy reads a regular policy file whole. For a file whose size changed
// after the lstat, the record keeps all the bytes that Kangal read, with
// changed_during_read. It reports the bytes that Kangal read.
func (r *pamRun) readPolicy(dir *os.File, name, path string, info fs.FileInfo, data map[string]any) ([]byte, bool) {
	if r.module.afterLstat != nil {
		r.module.afterLstat(path)
	}
	readAt := safefile.ReadAllAt
	if r.module.readAt != nil {
		readAt = r.module.readAt
	}
	raw, opened, err := readAt(dir, name, info)
	switch {
	case err == nil:
		addPamBytes(data, "content", raw)
		if int64(len(raw)) != info.Size() {
			data["changed_during_read"] = true
		}
		return raw, true
	default:
		if errors.Is(err, safefile.ErrFileChanged) {
			data["integrity_issues"] = []string{err.Error()}
		}
		size := info.Size()
		if opened != nil {
			size = opened.Size()
		}
		addReadFailurePrefix(data, "content", &partialFileReadError{cause: err, raw: raw, originalLength: size})
		r.readFailure(data, path, err)
		return raw, len(raw) > 0
	}
}

// emitRule builds and emits the pam_rule record of one logical line.
func (r *pamRun) emitRule(ctx context.Context, path, name string, root pamPolicyRoot, eventTime time.Time, line pamLine) error {
	// OpenPAM keeps a NUL byte in the line, but its C string ends there. The
	// rule is parsed from the text before the first NUL.
	text, _, nul := strings.Cut(line.logical, "\x00")
	rule := parsePamRule(strings.TrimRight(text, " "), root.style)
	service := rule.service
	if root.style == pamStyleDir {
		service = name
	}
	data := map[string]any{
		"record_kind":         "pam_rule",
		"policy_path":         path,
		"policy_root_path":    root.path,
		"policy_search_rank":  root.rank,
		"policy_style":        root.style,
		"service":             service,
		"line_number":         line.number,
		"physical_line_count": line.physical,
		"logical_line":        line.logical,
	}
	addPamBytes(data, "raw_line", line.raw)
	if nul {
		data["nul_in_line"] = true
	}
	if rule.facility != "" {
		data["facility"] = rule.facility
	}
	if rule.control != "" {
		data["control"] = rule.control
	}
	if rule.parseError != "" {
		data["parse_error"] = rule.parseError
		r.st.Add("rules_unparsed_count", 1)
	} else {
		data["arguments"] = rule.arguments
	}
	if rule.includeTarget != "" {
		data["include_target"] = rule.includeTarget
	}
	if rule.module != "" {
		data["module"] = rule.module
		res, err := r.resolve(ctx, rule.module)
		if err != nil {
			return err
		}
		data["module_name_form"] = res.form
		data["module_resolution_state"] = res.state
		if len(res.candidates) > 0 {
			data["module_candidate_paths"] = res.candidates
		}
		if res.errText != "" {
			data["module_resolution_error"] = res.errText
		}
		if res.symlinkComponent != "" {
			data["module_symlink_component"] = res.symlinkComponent
			data["module_symlink_target"] = res.symlinkTarget
		}
		if res.path != "" {
			data["module_resolved_path"] = res.path
			data["module_in_standard_directory"] = r.inStandardDir(res.path)
		}
	}
	if err := r.st.Emit(r.record(path, eventTime, pamRuleDesc, data)); err != nil {
		return err
	}
	r.st.Add("rules_emitted", 1)
	if rule.module != "" {
		res := r.resolutions[rule.module]
		if refPath := cmp.Or(res.path, res.errPath); refPath != "" {
			entry := r.entry(refPath)
			entry.refs = append(entry.refs, pamReference{policyPath: path, lineNumber: line.number, service: service})
		}
	}
	return nil
}

func (r *pamRun) entry(path string) *pamModuleEntry {
	e := r.modules[path]
	if e == nil {
		e = &pamModuleEntry{}
		r.modules[path] = e
	}
	return e
}

// inStandardDir reports whether path is a file in the standard module
// directory, the first directory that OpenPAM searches.
func (r *pamRun) inStandardDir(path string) bool {
	return len(r.moduleDirs) > 0 && filepath.Dir(path) == r.moduleDirs[0]
}

// enrichmentFailed counts one failed enrichment step. It never sets partial
// (R20): the record keeps the evidence that the step adds context to.
func (r *pamRun) enrichmentFailed(path string, err error) {
	r.st.Add("enrichment_failed_count", 1)
	r.st.Issue(collection.Issue{Kind: "enrichment", Path: path, Error: err.Error()})
	log.Debug().Str("path", path).Msg(pamModulesName + ": enrichment failed")
}

func pamModuleForm(name string) string {
	switch {
	case strings.HasPrefix(name, "/"):
		return pamFormAbsolute
	case strings.Contains(name, "/"):
		return pamFormRelative
	default:
		return pamFormBare
	}
}

// resolve finds the file that OpenPAM would load for a module name (OpenPAM
// openpam_dynamic.c). Each directory gets the name with ".2" first, then the
// name alone. An absolute name has no directory. A name with a slash that is
// not absolute is not resolved. The kernel accepts "//" and "/./" in an
// absolute name, so Kangal removes them. The SHA-1 service does not follow
// the system symlinks /etc, /tmp and /var, so Kangal uses the /private form of
// a name under them. The rule keeps the name as written.
// Kangal does not resolve an absolute name with "..": the kernel follows the
// component before "..", and text cleaning can name a different file. The
// result is cached by name.
func (r *pamRun) resolve(ctx context.Context, name string) (*pamResolution, error) {
	if res, ok := r.resolutions[name]; ok {
		return res, nil
	}
	res := &pamResolution{form: pamModuleForm(name), state: pamStateNotFound}
	r.resolutions[name] = res
	switch res.form {
	case pamFormRelative:
		res.state = pamStateRelative
		return res, nil
	case pamFormAbsolute:
		clean, ok := pamDropEmptyAndDot(name)
		if !ok {
			res.state = pamStateDotDot
			return res, nil
		}
		clean = collection.PrivateAliasPath(clean)
		res.candidates = []string{clean + ".2", clean}
	default:
		for _, dir := range r.moduleDirs {
			res.candidates = append(res.candidates, dir+"/"+name+".2", dir+"/"+name)
		}
	}
	for _, candidate := range res.candidates {
		if err := ctx.Err(); err != nil {
			return nil, context.Cause(ctx)
		}
		reference, err := r.sha.Observe(ctx, candidate)
		if err == nil {
			res.state, res.path = pamStateFound, candidate
			r.observed[candidate] = pamObservation{reference: reference}
			break
		}
		var link *collection.FileSymlinkError
		if errors.As(err, &link) {
			if link.Component == "" || link.Component == candidate {
				res.state, res.path = pamStateSymlink, candidate
				r.observed[candidate] = pamObservation{reference: reference, err: err}
			} else {
				res.state, res.symlinkComponent, res.symlinkTarget = pamStateSymlinkComponent, link.Component, link.Target
			}
			break
		}
		if collection.CancelledFailure(ctx, err) {
			return nil, context.Cause(ctx)
		}
		if pluginComponentMissing(err) {
			continue
		}
		res.state, res.errText, res.errPath = pamStateObserveErr, err.Error(), candidate
		r.enrichmentFailed(candidate, err)
		r.observed[candidate] = pamObservation{reference: reference, err: err, counted: true}
		break
	}
	if res.state == pamStateNotFound {
		r.st.Add("modules_not_found_count", 1)
	}
	return res, nil
}

// pamDropEmptyAndDot removes empty and "." components from an absolute name.
// It returns false if the name has a ".." component.
func pamDropEmptyAndDot(name string) (string, bool) {
	var parts []string
	for _, part := range strings.Split(name, "/") {
		switch part {
		case "", ".":
		case "..":
			return "", false
		default:
			parts = append(parts, part)
		}
	}
	return "/" + strings.Join(parts, "/"), true
}

// listModuleDir adds every entry of a module directory to the module set.
func (r *pamRun) listModuleDir(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	dir, err := openPluginPath(ctx, path, true)
	if err != nil {
		return r.openFailed(ctx, path, err)
	}
	defer func() { _ = dir.Close() }() // Read-only directory descriptor.
	names, listErr := pamListNames(dir)
	for _, name := range names {
		r.entry(path + "/" + name).listed = true
	}
	if listErr != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return r.st.Fail(collection.Failure{Source: path, Path: path, Stage: "list", Err: listErr})
	}
	return nil
}

// emitModules emits one pam_module record per distinct path, in path order.
func (r *pamRun) emitModules(ctx context.Context) error {
	paths := slices.Sorted(maps.Keys(r.modules))
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		data, identity, err := r.moduleData(ctx, path, r.modules[path])
		if err != nil {
			return err
		}
		desc := pamModuleDesc
		if identity.Mode&unix.S_IFMT == unix.S_IFLNK {
			desc = pamModuleLinkDesc
		}
		eventTime, desc := r.eventTime(identity, desc, "module file metadata unavailable")
		if err := r.st.Emit(r.record(path, eventTime, desc, data)); err != nil {
			return err
		}
		r.st.Add("modules_emitted", 1)
		if len(r.modules[path].refs) == 0 {
			r.st.Add("modules_unreferenced_count", 1)
		}
	}
	return nil
}

// moduleData builds the data of one pam_module record. A symlink is not
// followed, so it has no hash and no signing data. An unsigned file is a
// signing result. A failed hash or signing step is enrichment (R20).
func (r *pamRun) moduleData(ctx context.Context, path string, e *pamModuleEntry) (map[string]any, collection.FileIdentity, error) {
	references := make([]map[string]any, 0, len(e.refs))
	for _, ref := range e.refs {
		references = append(references, map[string]any{"policy_path": ref.policyPath, "line_number": ref.lineNumber, "service": ref.service})
	}
	var discovery []string
	if len(e.refs) > 0 {
		discovery = append(discovery, "reference")
	}
	if e.listed {
		discovery = append(discovery, "directory_listing")
	}
	data := map[string]any{
		"record_kind":           "pam_module",
		"path":                  path,
		"discovery":             discovery,
		"referenced":            len(e.refs) > 0,
		"references":            references,
		"in_standard_directory": r.inStandardDir(path),
	}
	observation, ok := r.observed[path]
	if !ok {
		reference, err := r.sha.Observe(ctx, path)
		observation = pamObservation{reference: reference, err: err}
	}
	reference, observeErr := observation.reference, observation.err
	// An observed module has the fstat of the descriptor; a refused symlink
	// or a non-regular entry has the fstatat (the lstat) of the path.
	var link *collection.FileSymlinkError
	finalLink := errors.As(observeErr, &link) && (link.Component == "" || link.Component == path)
	if finalLink && reference.SymlinkTarget == "" {
		reference.SymlinkTarget = link.Target
	}
	data["file"] = pluginReferenceFile(path, reference, observeErr)
	if observeErr != nil {
		if collection.CancelledFailure(ctx, observeErr) {
			return nil, collection.FileIdentity{}, context.Cause(ctx)
		}
		var integrity *collection.FileIntegrityError
		switch {
		case finalLink:
			// The link is kept in the file object and not followed.
		case errors.As(observeErr, &integrity) && slices.Contains(integrity.Issues, "not_regular_file"):
			// A directory or another entry that is not a file has no hash.
		default:
			data["sha1_error"] = observeErr.Error()
			if !observation.counted {
				r.enrichmentFailed(path, observeErr)
			}
		}
		return data, reference.Identity, nil
	}
	digest, err := r.sha.Digest(ctx, reference)
	switch {
	case err == nil:
		data["sha1"] = digest.Digest
		setFileObjectSHA1(data, "file", digest.Digest)
	case collection.CancelledFailure(ctx, err):
		return nil, collection.FileIdentity{}, context.Cause(ctx)
	default:
		data["sha1_error"] = err.Error()
		r.enrichmentFailed(path, err)
	}
	result, err := r.sign.Inspect(ctx, reference)
	if collection.CancelledFailure(ctx, err) {
		return nil, collection.FileIdentity{}, context.Cause(ctx)
	}
	if classifyUnsigned(reference.Path, err) {
		// codesign exits 1 for a file without a signature. That is a result
		// (signed false, adhoc false), not a failed check.
		result.Error, err = "", nil
	}
	info := signedInfoFromResult(result, err)
	signing := info.toMap()
	if info.Error == "" {
		signing["adhoc"] = result.Adhoc
	} else {
		// A failed check does not show that the file has no signature.
		delete(signing, "signed")
	}
	data["signing"] = signing
	if info.Error != "" {
		r.enrichmentFailed(path, errors.New(info.Error))
	}
	if len(result.Authorities) > 0 {
		platform, verified, known, err := r.platformSigned(ctx, reference, result.Authorities)
		if err != nil {
			return nil, collection.FileIdentity{}, err
		}
		if known {
			data["platform_signed"] = platform
		}
		// Keep the codesign --verify verdict, so that a modified Apple module
		// (invalid) is different from a self-signed name (non_apple).
		if verified.Status != "" {
			data["platform_signature_status"] = verified.Status
		}
		if verified.Diagnostic != "" {
			data["platform_signature_diagnostic"] = verified.Diagnostic
		}
		if verified.Error != "" {
			data["platform_signature_error"] = verified.Error
		}
	}
	return data, reference.Identity, nil
}

// platformSigned does not trust the displayed leaf name alone, because a
// self-signed certificate can have any name. A platform leaf name must also
// pass codesign --verify -R=anchor apple. A failed verification is enrichment
// (R20): it gives an issue, does not set partial, and leaves the value
// unknown. verified is the codesign --verify result, and is empty when Kangal
// did not run the check. After a failed check, verified has status unknown,
// the codesign output that Kangal read and the error.
func (r *pamRun) platformSigned(ctx context.Context, reference collection.FileReference, authorities []string) (platform bool, verified collection.AppleSignatureResult, known bool, err error) {
	if !isPlatformSigner(authorities) {
		return false, collection.AppleSignatureResult{}, true, nil
	}
	verified, verifyErr := r.sign.VerifyAppleFile(ctx, reference)
	if collection.CancelledFailure(ctx, verifyErr) {
		return false, collection.AppleSignatureResult{}, false, context.Cause(ctx)
	}
	if failure := serviceResultError(verifyErr, verified.Error); failure != nil {
		r.enrichmentFailed(reference.Path, failure)
		verified.Status, verified.Error = "unknown", failure.Error()
		return false, verified, false, nil
	}
	return isVerifiedApple(verified), verified, true, nil
}

// pamLine is one logical line of a policy file: the text that OpenPAM
// tokenizes.
type pamLine struct {
	number   int    // first physical line, 1-based
	physical int    // physical lines in the logical line
	raw      []byte // physical lines as read, without the last line feed
	logical  string
}

// isPamSpace is the C isspace set: space, tab, line feed, vertical tab, form
// feed and carriage return.
func isPamSpace(b byte) bool { return b == ' ' || (b >= '\t' && b <= '\r') }

// parsePamLines splits a policy file into logical lines. It ports
// openpam_readline (OpenPAM openpam_readline.c) byte by byte. A "#" starts a
// comment anywhere. Trailing white space is dropped, runs of white space
// become one space, blank lines are skipped, and a trailing "\" joins the
// next line. A comment line or a blank line ends a joined line.
func parsePamLines(content []byte) []pamLine {
	var lines []pamLine
	var buf []byte
	lineNo, lineStart := 1, 0
	started := false
	var startLine, startOffset int
	trim := func() {
		for len(buf) > 0 && isPamSpace(buf[len(buf)-1]) {
			buf = buf[:len(buf)-1]
		}
	}
	emit := func(endOffset, endLine int) {
		lines = append(lines, pamLine{
			number:   startLine,
			physical: endLine - startLine + 1,
			raw:      content[startOffset:endOffset],
			logical:  string(buf),
		})
		buf = buf[:0]
		started = false
	}
	i := 0
	next := func() int {
		if i >= len(content) {
			return -1
		}
		i++
		return int(content[i-1])
	}
	for {
		ch := next()
		if ch == '#' {
			for ch != -1 && ch != '\n' {
				ch = next()
			}
		}
		if ch == -1 {
			trim()
			switch {
			case len(buf) == 0:
			case lineStart == len(content):
				// The file ends with the line feed of a continuation, so no
				// physical line follows it.
				emit(len(content)-1, lineNo-1)
			default:
				emit(len(content), lineNo)
			}
			return lines
		}
		if ch == '\n' {
			lineEnd, endLine := i-1, lineNo
			lineNo++
			lineStart = i
			trim()
			if len(buf) == 0 {
				started = false
				continue
			}
			if buf[len(buf)-1] != '\\' {
				emit(lineEnd, endLine)
				continue
			}
			// A continuation: drop the backslash. The line feed then counts
			// as white space.
			buf = buf[:len(buf)-1]
		}
		if isPamSpace(byte(ch)) {
			if len(buf) > 0 && buf[len(buf)-1] != ' ' {
				buf = append(buf, ' ')
			}
			continue
		}
		if !started {
			started, startLine, startOffset = true, lineNo, lineStart
		}
		buf = append(buf, byte(ch))
	}
}

// pamRule is the parsed form of one logical line.
type pamRule struct {
	service       string // pam_conf style only
	facility      string
	control       string
	module        string
	includeTarget string
	arguments     []string
	parseError    string
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// parsePamRule tokenizes a logical line the way OpenPAM does. The words are
// separated by single spaces. The facility and the control are lowercase
// (OpenPAM matches them without regard to case); the module and its
// arguments stay as written. A line that OpenPAM rejects gets parseError,
// and OpenPAM then fails the whole service.
func parsePamRule(logical, style string) pamRule {
	var rule pamRule
	words := strings.Split(logical, " ")
	if style == pamStyleConf {
		rule.service, words = words[0], words[1:]
		if len(words) == 0 {
			rule.parseError = "missing facility"
			return rule
		}
	}
	facility := asciiLower(words[0])
	if !slices.Contains(pamFacilities, facility) {
		rule.parseError = fmt.Sprintf("invalid facility %q", words[0])
		return rule
	}
	rule.facility = facility
	if len(words) < 2 {
		rule.parseError = "missing control flag"
		return rule
	}
	control := asciiLower(words[1])
	if control != "include" && !slices.Contains(pamControls, control) {
		rule.parseError = fmt.Sprintf("invalid control flag %q", words[1])
		return rule
	}
	rule.control = control
	if len(words) < 3 {
		if control == "include" {
			rule.parseError = "missing include target"
		} else {
			rule.parseError = "missing module name"
		}
		return rule
	}
	if control == "include" {
		rule.includeTarget = words[2]
	} else {
		rule.module = words[2]
	}
	rule.arguments = slices.Clone(words[3:])
	if rule.arguments == nil {
		rule.arguments = []string{}
	}
	return rule
}
