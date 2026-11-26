// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package orchestration

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DataDog/kangal/internal/collection"
	"github.com/DataDog/kangal/internal/sysretry"
)

const (
	filesystemQueueCapacity = 64
	filesystemIssueLimit    = collection.MaxStatusIssues
)

var (
	errFilesystemNotPrepared   = errors.New("shared filesystem source is not prepared")
	errFilesystemRunRepeated   = errors.New("shared filesystem source Run called more than once")
	errFilesystemConsumeRepeat = errors.New("shared filesystem handle Consume called more than once")
	errFilesystemReleased      = errors.New("shared filesystem consumer was released")
	errFilesystemLastRelease   = errors.New("all shared filesystem consumers were released")
)

// These fixed boundaries remove Darwin system, pseudo-filesystem, and cache
// trees from the broad Git-hooks partition. Dependency trees stay searchable.
// The walker does not follow directory symlinks and reports repeated ancestor
// identities. Depth and visit caps would make repository discovery incomplete.
var filesystemGitHooksPrunedDirectories = [...]string{
	"/System",
	"/dev",
	"/Network",
	"/net",
	"/home",
	"/cores",
	"/.vol",
	"/.fseventsd",
	"/.Spotlight-V100",
	"/.DocumentRevisions-V100",
	"/private/var/db",
	"/private/var/folders",
	"/private/var/vm",
}

type filesystemRootDiscovery func(context.Context) ([]string, []collection.FilesystemIssue)
type filesystemNPMRootDiscovery func(context.Context, []string) ([]string, []collection.FilesystemIssue)
type filesystemTimelineScopeDiscovery func(context.Context) (filesystemTimelineScope, []collection.FilesystemIssue)
type filesystemWalkDir func(context.Context, string, fs.WalkDirFunc) error
type filesystemPartitionObservation func(string) (collection.FilesystemMetadata, fs.FileMode, error)

type filesystemObservedDirEntry interface {
	fs.DirEntry
	filesystemMetadata() collection.FilesystemMetadata
	filesystemObservationError() string
}

type filesystemDelivery struct {
	candidate     collection.FilesystemCandidate
	coverageError collection.FilesystemCoverageError
	coverage      bool
	exclusion     collection.Exclusion
	excluded      bool
	terminal      bool
	summary       collection.FilesystemSummary
}

type filesystemConsumerStats struct {
	routedCandidates     int
	prunedDirectories    int
	symlinksExcluded     int
	mountBoundaries      int
	firmlinkDuplicates   int
	keptEvidenceIssues   int
	backpressureEvents   int
	backpressureDuration time.Duration
	issueCount           int
	issues               []collection.FilesystemIssue
}

type filesystemConsumer struct {
	moduleName string
	interests  []collection.FilesystemInterest
	queue      chan filesystemDelivery
	done       chan struct{}
	released   atomic.Bool
	consumed   atomic.Bool
	stats      filesystemConsumerStats
}

type filesystemConsumerMatch struct {
	consumer     *filesystemConsumer
	interestMask uint8
}

type filesystemDirectoryID struct {
	device uint64
	inode  uint64
}

func (c *filesystemConsumer) detach() bool {
	if !c.released.CompareAndSwap(false, true) {
		return false
	}
	close(c.done)
	return true
}

type filesystemHandle struct {
	consumer *filesystemConsumer
}

func (h *filesystemHandle) Consume(
	ctx context.Context,
	callbacks collection.FilesystemCallbacks,
) (collection.FilesystemSummary, error) {
	if callbacks.Candidate == nil {
		return collection.FilesystemSummary{}, fmt.Errorf("filesystem consumer callback is required")
	}
	if h.consumer.released.Load() {
		return collection.FilesystemSummary{}, errFilesystemReleased
	}
	if !h.consumer.consumed.CompareAndSwap(false, true) {
		return collection.FilesystemSummary{}, errFilesystemConsumeRepeat
	}
	// excluded counts the exclusions that the module did not take. The
	// summary gives them to the module status (FilesystemSummary.Excluded).
	var excluded map[string]int
	for {
		select {
		case delivery := <-h.consumer.queue:
			if h.consumer.released.Load() {
				return collection.FilesystemSummary{}, errFilesystemReleased
			}
			if cause := context.Cause(ctx); cause != nil {
				return collection.FilesystemSummary{}, cause
			}
			if delivery.terminal {
				summary := delivery.summary.Clone()
				summary.Excluded = excluded
				return summary, nil
			}
			if delivery.excluded {
				if callbacks.Exclusion == nil {
					if excluded == nil {
						excluded = map[string]int{}
					}
					excluded[delivery.exclusion.Counter]++
					continue
				}
				if err := callbacks.Exclusion(delivery.exclusion); err != nil {
					return collection.FilesystemSummary{}, err
				}
				continue
			}
			if delivery.coverage {
				if callbacks.CoverageError == nil {
					continue
				}
				if err := callbacks.CoverageError(delivery.coverageError); err != nil {
					return collection.FilesystemSummary{}, err
				}
				continue
			}
			if err := callbacks.Candidate(delivery.candidate); err != nil {
				return collection.FilesystemSummary{}, err
			}
		case <-ctx.Done():
			return collection.FilesystemSummary{}, context.Cause(ctx)
		case <-h.consumer.done:
			return collection.FilesystemSummary{}, errFilesystemReleased
		}
	}
}

type filesystemSource struct {
	ctx                   context.Context
	cancel                context.CancelCauseFunc
	interests             []collection.FilesystemInterest
	discoverRoots         filesystemRootDiscovery
	discoverNPMRoots      filesystemNPMRootDiscovery
	discoverTimelineScope filesystemTimelineScopeDiscovery
	walkDir               filesystemWalkDir
	observePartition      filesystemPartitionObservation
	canonicalRoot         func(string) (string, error)
	// rootWithFullDiskAccess runs only after an EPERM walk error.
	rootWithFullDiskAccess func() bool
	issueLimit             int
	onBackpressure         func(string)
	consumers              []*filesystemConsumer
	byModule               map[string]*filesystemConsumer
	matches                []filesystemConsumerMatch

	mu              sync.Mutex
	prepared        bool
	runStarted      bool
	activeConsumers int
	closed          bool
	runDone         chan struct{}

	roots               []string
	rootInterestMasks   map[string]uint8
	partitionAliases    map[string]struct{}
	partitionIDsByInode map[uint64][]filesystemDirectoryID
	timelineScope       filesystemTimelineScope
	sourceEntries       int
	progress            atomic.Int64 // live copy of sourceEntries for the progress display
	sourceDirectories   int
}

func newFilesystemResource(ctx context.Context, request filesystemRequest) (liveSource, collection.RunOption, error) {
	source, handles, err := newFilesystemSource(
		ctx,
		request,
		defaultFilesystemRoots,
		parallelFilesystemWalkDir,
		filesystemQueueCapacity,
		filesystemIssueLimit,
	)
	if err != nil {
		return nil, nil, err
	}
	if slices.Contains(request.interests, collection.FilesystemInterestNPMManifests) {
		source.discoverNPMRoots = defaultNPMFilesystemRoots
	}
	source.walkDir = func(ctx context.Context, root string, fn fs.WalkDirFunc) error {
		return parallelFilesystemWalkDirWithOptions(ctx, root, fn, filesystemWalkOptions{
			admitTransition: func(path string) bool { return source.anyActiveInterestDescends(root, path) },
		})
	}
	option, err := collection.WithFilesystemHandles(handles)
	if err != nil {
		_ = source.Close()
		return nil, nil, fmt.Errorf("install shared filesystem handles: %w", err)
	}
	return source, option, nil
}

func newFilesystemSource(
	ctx context.Context,
	request filesystemRequest,
	discoverRoots filesystemRootDiscovery,
	walkDir filesystemWalkDir,
	queueCapacity int,
	issueLimit int,
) (*filesystemSource, map[string]collection.FilesystemHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if discoverRoots == nil {
		return nil, nil, fmt.Errorf("filesystem root discovery is required")
	}
	if walkDir == nil {
		return nil, nil, fmt.Errorf("filesystem walker is required")
	}
	if queueCapacity <= 0 {
		return nil, nil, fmt.Errorf("filesystem queue capacity must be positive")
	}
	if issueLimit <= 0 {
		return nil, nil, fmt.Errorf("filesystem issue limit must be positive")
	}
	if len(request.interests) == 0 {
		return nil, nil, fmt.Errorf("filesystem source requires at least one interest")
	}
	if len(request.consumers) == 0 {
		return nil, nil, fmt.Errorf("filesystem source requires at least one consumer")
	}
	if err := validateFilesystemInterests(request.interests); err != nil {
		return nil, nil, err
	}

	sourceCtx, cancel := context.WithCancelCause(ctx)
	source := &filesystemSource{
		ctx:                    sourceCtx,
		cancel:                 cancel,
		interests:              slices.Clone(request.interests),
		discoverRoots:          discoverRoots,
		discoverTimelineScope:  defaultFilesystemTimelineScope,
		walkDir:                walkDir,
		observePartition:       lstatFilesystemCandidate,
		canonicalRoot:          canonicalFilesystemRoot,
		rootWithFullDiskAccess: collection.RootWithFullDiskAccess,
		issueLimit:             issueLimit,
		byModule:               make(map[string]*filesystemConsumer, len(request.consumers)),
		matches:                make([]filesystemConsumerMatch, 0, len(request.consumers)),
		activeConsumers:        len(request.consumers),
		runDone:                make(chan struct{}),
	}
	handles := make(map[string]collection.FilesystemHandle, len(request.consumers))
	for _, requested := range request.consumers {
		if requested.moduleName == "" {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("filesystem consumer module name must not be empty")
		}
		if _, exists := source.byModule[requested.moduleName]; exists {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("duplicate filesystem consumer %q", requested.moduleName)
		}
		if err := validateFilesystemInterests(requested.filesystemInterests); err != nil {
			cancel(context.Canceled)
			return nil, nil, fmt.Errorf("filesystem consumer %q: %w", requested.moduleName, err)
		}
		for _, interest := range requested.filesystemInterests {
			if !slices.Contains(request.interests, interest) {
				cancel(context.Canceled)
				return nil, nil, fmt.Errorf(
					"filesystem consumer %q requests interest %s outside the source union",
					requested.moduleName,
					interest,
				)
			}
		}
		consumer := &filesystemConsumer{
			moduleName: requested.moduleName,
			interests:  slices.Clone(requested.filesystemInterests),
			queue:      make(chan filesystemDelivery, queueCapacity),
			done:       make(chan struct{}),
		}
		source.consumers = append(source.consumers, consumer)
		source.byModule[consumer.moduleName] = consumer
		handles[consumer.moduleName] = &filesystemHandle{consumer: consumer}
	}
	return source, handles, nil
}

func validateFilesystemInterests(interests []collection.FilesystemInterest) error {
	if len(interests) == 0 {
		return fmt.Errorf("at least one filesystem interest is required")
	}
	for _, interest := range interests {
		if interest != collection.FilesystemInterestGitHooks &&
			interest != collection.FilesystemInterestNPMManifests &&
			interest != collection.FilesystemInterestIDEArtifacts &&
			interest != collection.FilesystemInterestTimeline {
			return fmt.Errorf("unsupported interest %s", interest)
		}
	}
	return nil
}

func (s *filesystemSource) Prepare(ctx context.Context) error {
	s.mu.Lock()
	if s.prepared {
		s.mu.Unlock()
		return nil
	}
	s.prepared = true
	s.mu.Unlock()

	// A Prepare that fails only because the caller or the collection context
	// is cancelled is not a source failure (R12). Return the cancellation,
	// not a PrepareError.
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if cause := context.Cause(s.ctx); cause != nil && !errors.Is(cause, errFilesystemLastRelease) {
		return cause
	}
	if err := context.Cause(s.ctx); err != nil {
		summary := collection.FilesystemSummary{
			QueueCapacity: cap(s.consumers[0].queue),
			PrepareError:  err.Error(),
		}
		s.finishConsumers(summary)
		return &collection.FilesystemSourceError{
			Phase: collection.FilesystemErrorPrepare,
			Err:   err,
		}
	}
	return nil
}

func (s *filesystemSource) Run(ctx context.Context) error {
	s.mu.Lock()
	if !s.prepared {
		s.mu.Unlock()
		return errFilesystemNotPrepared
	}
	if s.runStarted {
		s.mu.Unlock()
		return errFilesystemRunRepeated
	}
	s.runStarted = true
	s.mu.Unlock()
	defer close(s.runDone)

	stopRunCancellation := context.AfterFunc(ctx, func() {
		s.cancel(context.Cause(ctx))
	})
	defer stopRunCancellation()
	if s.noConsumers() {
		return nil
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if cause := context.Cause(s.ctx); cause != nil {
		if s.noConsumers() && errors.Is(cause, errFilesystemLastRelease) {
			return nil
		}
		return cause
	}

	selectedMask := filesystemInterestMask(s.interests)
	timelineMask := filesystemInterestBit(collection.FilesystemInterestTimeline) & selectedMask
	if timelineMask != 0 {
		// Mount and firmlink control data is small and is read once before the
		// walk. It defines scope only; it does not enrich entry records.
		var discoveryIssues []collection.FilesystemIssue
		s.timelineScope, discoveryIssues = s.discoverTimelineScope(s.ctx)
		for _, issue := range discoveryIssues {
			s.addIssueForInterest(collection.FilesystemInterestTimeline, issue)
		}
	}

	var baseRoots []string
	if selectedMask&^timelineMask != 0 {
		// The source context also stops base-root discovery when the last
		// consumer releases its handle. A timeline-only run needs only `/` and
		// must not inherit user-root discovery failures.
		var discoveryIssues []collection.FilesystemIssue
		baseRoots, discoveryIssues = s.discoverRoots(s.ctx)
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if cause := context.Cause(s.ctx); cause != nil {
			if s.noConsumers() && errors.Is(cause, errFilesystemLastRelease) {
				return nil
			}
			return cause
		}
		for _, issue := range discoveryIssues {
			s.addIssueForNonTimelineConsumers(issue)
		}
	}
	var npmRoots []string
	if s.discoverNPMRoots != nil {
		// The source context also stops npm subprocess and filesystem discovery
		// when the last consumer releases its handle.
		var npmDiscoveryIssues []collection.FilesystemIssue
		npmRoots, npmDiscoveryIssues = s.discoverNPMRoots(s.ctx, baseRoots)
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if cause := context.Cause(s.ctx); cause != nil {
			if s.noConsumers() && errors.Is(cause, errFilesystemLastRelease) {
				return nil
			}
			return cause
		}
		for _, issue := range npmDiscoveryIssues {
			s.addIssueForInterest(collection.FilesystemInterestNPMManifests, issue)
		}
	}
	uncertainTimelineRoots := make(map[string]bool)
	if timelineMask != 0 {
		// Normalize stored case and ancestor symlinks before registering
		// partitions. The native lookup does not follow a final symlink.
		resolveRoot := func(root string) string {
			if validateFilesystemRoot(root) != nil || context.Cause(s.ctx) != nil {
				// Root admission or the cancellation path reports this failure.
				return root
			}
			root = s.timelineScope.logicalRoutingRoot(root)
			resolved, err := s.canonicalRoot(root)
			if err != nil {
				uncertainTimelineRoots[root] = true
				s.addIssueForInterest(collection.FilesystemInterestTimeline, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueRootDiscovery,
					Path:  root,
					Error: fmt.Sprintf("resolve timeline root spelling: %v", err),
				})
				return root
			}
			return s.timelineScope.logicalRoutingRoot(resolved)
		}
		for index, root := range baseRoots {
			baseRoots[index] = resolveRoot(root)
		}
		baseRoots = dedupeFilesystemRoots(baseRoots)
		for index, root := range npmRoots {
			npmRoots[index] = resolveRoot(root)
		}
		npmRoots = dedupeFilesystemRoots(npmRoots)
	}

	// Each nested root is a separate partition of the walk. The broad root is
	// Git and/or timeline only, so it cannot expand the narrower IDE or npm
	// search policies.
	s.rootInterestMasks = make(map[string]uint8, len(baseRoots)+len(npmRoots)+1)
	addRoots := func(roots []string, interestMask uint8) {
		if interestMask == 0 {
			return
		}
		for _, root := range roots {
			if err := validateFilesystemRoot(root); err != nil {
				s.addIssueForMask(interestMask, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueRootDiscovery,
					Path:  root,
					Error: err.Error(),
				})
				continue
			}
			if _, exists := s.rootInterestMasks[root]; !exists {
				s.roots = append(s.roots, root)
			}
			rootMask := interestMask
			if uncertainTimelineRoots[root] {
				rootMask &^= timelineMask
			}
			s.rootInterestMasks[root] |= rootMask
		}
	}
	addRoots(baseRoots, selectedMask)
	gitHooksMask := filesystemInterestBit(collection.FilesystemInterestGitHooks) & selectedMask
	if broadMask := gitHooksMask | timelineMask; broadMask != 0 {
		addRoots([]string{string(filepath.Separator)}, broadMask)
	}
	npmMask := filesystemInterestBit(collection.FilesystemInterestNPMManifests) & selectedMask
	addRoots(npmRoots, npmMask|gitHooksMask|timelineMask)
	slices.Sort(s.roots)
	// Keep one small boundary set for the configured partition spellings and
	// their resolved spellings. For example, Darwin resolves /var/root to
	// /private/var/root; the broad partition must not walk that tree first.
	s.partitionAliases = make(map[string]struct{}, len(s.roots)*2)
	s.partitionIDsByInode = make(map[uint64][]filesystemDirectoryID, len(s.roots))
	for _, root := range s.roots {
		s.partitionAliases[root] = struct{}{}
		resolved, err := filepath.EvalSymlinks(root)
		if err == nil {
			s.partitionAliases[filepath.Clean(resolved)] = struct{}{}
		}
		// A Darwin path can use different case while naming the same directory.
		// Observe the small partition set once in the logical stat identity domain.
		// A later bulk inode match can use this identity for a rare alias check.
		metadata, mode, err := s.observePartition(root)
		if err == nil && mode.IsDir() {
			if id, ok := filesystemDirectoryIDFromMetadata(metadata); ok {
				ids := s.partitionIDsByInode[id.inode]
				if !slices.Contains(ids, id) {
					s.partitionIDsByInode[id.inode] = append(ids, id)
				}
			}
		}
	}
	for _, root := range s.roots {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if cause := context.Cause(s.ctx); cause != nil {
			if s.noConsumers() && errors.Is(cause, errFilesystemLastRelease) {
				return nil
			}
			return cause
		}
		if err := s.walkRoot(ctx, root); err != nil {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			if s.noConsumers() && errors.Is(context.Cause(s.ctx), errFilesystemLastRelease) {
				return nil
			}
			if cause := context.Cause(s.ctx); cause != nil {
				return cause
			}
			wrapped := fmt.Errorf("walk %q: %w", root, err)
			summary := s.baseSummary()
			summary.WalkError = wrapped.Error()
			s.finishConsumers(summary)
			return &collection.FilesystemSourceError{
				Phase: collection.FilesystemErrorWalk,
				Path:  root,
				Err:   wrapped,
			}
		}
	}

	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if cause := context.Cause(s.ctx); cause != nil {
		if s.noConsumers() && errors.Is(cause, errFilesystemLastRelease) {
			return nil
		}
		return cause
	}
	s.finishConsumers(s.baseSummary())
	return nil
}

func validateFilesystemRoot(root string) error {
	if root == "" {
		return fmt.Errorf("filesystem root must not be empty")
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("filesystem root %q must be absolute", root)
	}
	if filepath.Clean(root) != root {
		return fmt.Errorf("filesystem root %q must be canonical", root)
	}
	return nil
}

// Progress returns the number of filesystem entries walked so far.
func (s *filesystemSource) Progress() int64 { return s.progress.Load() }

func (s *filesystemSource) walkRoot(ctx context.Context, root string) error {
	rootInterestMask := s.rootInterestMasks[root]
	return s.walkDir(s.ctx, root, func(path string, entry fs.DirEntry, walkErr error) error {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if cause := context.Cause(s.ctx); cause != nil {
			return cause
		}
		var classificationErr *filesystemClassificationError
		if walkErr != nil && !errors.As(walkErr, &classificationErr) {
			kind := collection.FilesystemIssueWalk
			var openErr *filesystemDirectoryOpenError
			if errors.As(walkErr, &openErr) {
				kind = s.walkDenialKind(entry, walkErr)
			}
			s.addWalkIssue(root, path, entry, rootInterestMask, collection.FilesystemIssue{
				Kind:  kind,
				Path:  path,
				Error: walkErr.Error(),
			})
			return nil
		}
		if entry == nil {
			return fmt.Errorf("filesystem walker returned a nil entry for %q without an error", path)
		}
		if s.isNestedPartition(root, path, entry) {
			return filepath.SkipDir
		}

		s.sourceEntries++
		s.progress.Add(1)
		anyInterestDescends := false
		if entry.IsDir() {
			s.sourceDirectories++
			for _, consumer := range s.consumers {
				if consumer.released.Load() {
					continue
				}
				consumerDescends := s.filesystemAnyInterestDescends(root, path, consumer.interests, rootInterestMask)
				anyInterestDescends = anyInterestDescends || consumerDescends
				if s.filesystemPruneBoundary(root, path, consumer.interests, rootInterestMask, consumerDescends) {
					consumer.stats.prunedDirectories++
				}
				if rootInterestMask&filesystemInterestBit(collection.FilesystemInterestTimeline) != 0 &&
					slices.Contains(consumer.interests, collection.FilesystemInterestTimeline) {
					observes, descends, boundaryKind := s.timelineScope.disposition(path)
					if observes && !descends {
						switch boundaryKind {
						case filesystemTimelineBoundaryMount:
							consumer.stats.mountBoundaries++
						case filesystemTimelineBoundaryFirmlink:
							consumer.stats.firmlinkDuplicates++
						}
					}
				}
			}
		}

		s.matches = s.matches[:0]
		for _, consumer := range s.consumers {
			if consumer.released.Load() {
				continue
			}
			interestMask := s.filesystemMatchedInterestMask(root, path, entry, consumer.interests, rootInterestMask)
			if interestMask != 0 {
				s.matches = append(s.matches, filesystemConsumerMatch{
					consumer:     consumer,
					interestMask: interestMask,
				})
			}
		}
		if classificationErr != nil {
			s.addUnroutedClassificationIssues(root, path, rootInterestMask, classificationErr)
		}

		entryType := entry.Type()
		if entryType&fs.ModeSymlink != 0 {
			s.captureSymlinkNotFollowed(root, path, rootInterestMask)
		}
		if len(s.matches) == 0 {
			if entry.IsDir() && !anyInterestDescends {
				return filepath.SkipDir
			}
			return nil
		}

		metadata := collection.FilesystemMetadata{}
		var metadataErr error
		if observedEntry, ok := entry.(filesystemObservedDirEntry); ok {
			metadata = observedEntry.filesystemMetadata()
			if observationError := observedEntry.filesystemObservationError(); observationError != "" {
				metadataErr = errors.New(observationError)
			}
		} else {
			observedMetadata, observedType, statErr := lstatFilesystemCandidate(path)
			if statErr != nil {
				metadataErr = fmt.Errorf("lstat: %w", statErr)
			} else {
				entryType = observedType
				metadata = observedMetadata
			}
		}
		isSymlink := entryType&fs.ModeSymlink != 0
		if isSymlink && entry.Type()&fs.ModeSymlink == 0 {
			s.captureSymlinkNotFollowed(root, path, rootInterestMask)
		}

		var symlinkTarget string
		var readlinkErr error
		if isSymlink {
			symlinkTarget, readlinkErr = os.Readlink(path)
		}
		var matchedInterests [collection.FilesystemInterestTimeline]collection.FilesystemInterest
		for _, match := range s.matches {
			consumer := match.consumer
			var observationErr error
			var candidateIssues []collection.FilesystemIssue
			if metadataErr != nil {
				observationErr = errors.Join(observationErr, metadataErr)
				candidateIssues = append(candidateIssues, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueStat,
					Path:  path,
					Error: metadataErr.Error(),
				})
			}
			if readlinkErr != nil {
				observationErr = errors.Join(observationErr, fmt.Errorf("readlink: %w", readlinkErr))
				candidateIssues = append(candidateIssues, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueReadlink,
					Path:  path,
					Error: readlinkErr.Error(),
				})
			}

			observationError := ""
			if observationErr != nil {
				observationError = observationErr.Error()
			}
			candidate, err := collection.NewFilesystemCandidateWithMetadata(
				root,
				path,
				entryType,
				metadata,
				symlinkTarget,
				observationError,
				filesystemInterestsFromMask(match.interestMask, matchedInterests[:0]),
			)
			if err != nil {
				return fmt.Errorf("create filesystem candidate for %q: %w", path, err)
			}
			if readlinkErr != nil {
				candidate = candidate.WithSymlinkTargetError(readlinkErr.Error())
			}
			if err := s.sendCandidate(ctx, consumer, candidate); err != nil {
				if errors.Is(err, errFilesystemReleased) {
					continue
				}
				return err
			}
			consumer.stats.routedCandidates++
			for _, issue := range candidateIssues {
				s.addIssue(
					consumer,
					issue,
					&candidate,
					match.interestMask&filesystemInterestBit(collection.FilesystemInterestTimeline) != 0,
				)
			}
		}
		if entry.IsDir() && !anyInterestDescends {
			return filepath.SkipDir
		}
		return nil
	})
}

// walkDenialKind classifies an error from the open or fstat of a directory
// (filesystemDirectoryOpenError). macOS protects a data vault (UF_DATAVAULT
// flag in the bulk listing of the parent) and some other directories also
// from root with Full Disk Access. Their entry stays in the stream; the
// walker only does not enter them. collection.MacOSProtectionFor accepts
// only EPERM; other errors stay walk issues.
func (s *filesystemSource) walkDenialKind(entry fs.DirEntry, walkErr error) collection.FilesystemIssueKind {
	protection, ok := collection.MacOSProtectionFor(walkErr, func() (uint32, error) {
		return filesystemEntryFlags(entry)
	}, s.rootWithFullDiskAccess)
	if !ok {
		return collection.FilesystemIssueWalk
	}
	return protection.Kind
}

// filesystemEntryFlags returns the file flags that the bulk listing of the
// parent gave for entry.
func filesystemEntryFlags(entry fs.DirEntry) (uint32, error) {
	observed, ok := entry.(filesystemObservedDirEntry)
	if !ok || !observed.filesystemMetadata().Has(collection.FilesystemMetadataFlags) {
		return 0, errors.New("the walker has no file flags for the entry")
	}
	return observed.filesystemMetadata().Identity().Flags, nil
}

func (s *filesystemSource) isNestedPartition(root, path string, entry fs.DirEntry) bool {
	if path == root || !entry.IsDir() {
		return false
	}
	if _, isPartition := s.partitionAliases[path]; isPartition {
		return true
	}
	observedEntry, ok := entry.(filesystemObservedDirEntry)
	if !ok {
		return false
	}
	bulkMetadata := observedEntry.filesystemMetadata()
	if !bulkMetadata.Has(collection.FilesystemMetadataInode) {
		return false
	}
	expectedIDs := s.partitionIDsByInode[bulkMetadata.Identity().Inode]
	if len(expectedIDs) == 0 {
		return false
	}

	// The bulk inode is a cheap prefilter. Do not compare its physical
	// FSOPT_RETURN_REALDEV device with a logical stat device. Only a rare inode
	// hit gets one lstat so the final device and inode comparison uses the same
	// source domain on both sides. Failure keeps the subtree instead of risking
	// a false partition match.
	metadata, mode, err := s.observePartition(path)
	if err != nil || !mode.IsDir() {
		return false
	}
	id, ok := filesystemDirectoryIDFromMetadata(metadata)
	return ok && slices.Contains(expectedIDs, id)
}

func filesystemDirectoryIDFromMetadata(metadata collection.FilesystemMetadata) (filesystemDirectoryID, bool) {
	if !metadata.Has(collection.FilesystemMetadataDevice | collection.FilesystemMetadataInode) {
		return filesystemDirectoryID{}, false
	}
	identity := metadata.Identity()
	return filesystemDirectoryID{device: identity.Device, inode: identity.Inode}, true
}

// lstatFilesystemCandidate is an lstat that repeats after EINTR (sysretry).
// Its callers have no context, so only sysretry.Limit stops the repeats.
func lstatFilesystemCandidate(path string) (collection.FilesystemMetadata, fs.FileMode, error) {
	var stat unix.Stat_t
	if err := sysretry.Fstatat(context.Background(), unix.AT_FDCWD, path, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return collection.FilesystemMetadata{}, 0, err
	}
	metadata, err := filesystemMetadataFromStat(stat, "lstat")
	if err != nil {
		return collection.FilesystemMetadata{}, 0, err
	}
	return metadata, filesystemModeFromUnix(stat.Mode), nil
}

func filesystemModeFromUnix(mode uint16) fs.FileMode {
	var result fs.FileMode
	switch uint32(mode) & unix.S_IFMT {
	case unix.S_IFBLK:
		result = fs.ModeDevice
	case unix.S_IFCHR:
		result = fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFDIR:
		result = fs.ModeDir
	case unix.S_IFIFO:
		result = fs.ModeNamedPipe
	case unix.S_IFLNK:
		result = fs.ModeSymlink
	case unix.S_IFSOCK:
		result = fs.ModeSocket
	}
	return result
}

func (s *filesystemSource) captureSymlinkNotFollowed(root, path string, rootInterestMask uint8) {
	for _, consumer := range s.consumers {
		if consumer.released.Load() ||
			!s.filesystemAnyInterestObservesEntry(root, path, false, consumer.interests, rootInterestMask) {
			continue
		}
		// Kangal does not follow a symlink, by design. The link stays a
		// candidate or timeline event. The walker only counts it. It is not
		// an issue.
		consumer.stats.symlinksExcluded++
	}
}

func filesystemMatchedInterestMask(
	root string,
	path string,
	entry fs.DirEntry,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
) uint8 {
	var mask uint8
	for _, interest := range interests {
		if rootInterestMask&filesystemInterestBit(interest) == 0 {
			continue
		}
		if filesystemInterestMatchesEntry(root, path, entry, interest) {
			mask |= filesystemInterestBit(interest)
		}
	}
	return mask
}

func (s *filesystemSource) filesystemMatchedInterestMask(
	root string,
	path string,
	entry fs.DirEntry,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
) uint8 {
	var mask uint8
	for _, interest := range interests {
		if rootInterestMask&filesystemInterestBit(interest) == 0 {
			continue
		}
		if interest == collection.FilesystemInterestTimeline {
			observes, _, _ := s.timelineScope.disposition(path)
			if observes {
				mask |= filesystemInterestBit(interest)
			}
			continue
		}
		if filesystemInterestMatchesEntry(root, path, entry, interest) {
			mask |= filesystemInterestBit(interest)
		}
	}
	return mask
}

func filesystemInterestMask(interests []collection.FilesystemInterest) uint8 {
	var mask uint8
	for _, interest := range interests {
		mask |= filesystemInterestBit(interest)
	}
	return mask
}

func filesystemInterestBit(interest collection.FilesystemInterest) uint8 {
	return 1 << (interest - 1)
}

func filesystemInterestsFromMask(mask uint8, interests []collection.FilesystemInterest) []collection.FilesystemInterest {
	for interest := collection.FilesystemInterestGitHooks; interest <= collection.FilesystemInterestTimeline; interest++ {
		if mask&(1<<(interest-1)) != 0 {
			interests = append(interests, interest)
		}
	}
	return interests
}

func filesystemInterestMatchesEntry(
	root string,
	path string,
	entry fs.DirEntry,
	interest collection.FilesystemInterest,
) bool {
	switch interest {
	case collection.FilesystemInterestGitHooks:
		return strings.EqualFold(entry.Name(), ".git") &&
			filesystemInterestObservesEntry(root, path, entry.IsDir(), interest)
	case collection.FilesystemInterestNPMManifests:
		return filesystemNPMMatchesEntry(root, path, entry) &&
			filesystemInterestObservesEntry(root, path, entry.IsDir(), interest)
	case collection.FilesystemInterestIDEArtifacts:
		name := entry.Name()
		return (name == "hooks.json" || name == "tasks.json") &&
			filesystemInterestObservesEntry(root, path, entry.IsDir(), interest)
	case collection.FilesystemInterestTimeline:
		return true
	default:
		return false
	}
}

func (s *filesystemSource) filesystemAnyInterestDescends(
	root string,
	path string,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
) bool {
	for _, interest := range interests {
		if rootInterestMask&filesystemInterestBit(interest) == 0 {
			continue
		}
		if interest == collection.FilesystemInterestTimeline {
			_, descends, _ := s.timelineScope.disposition(path)
			if descends {
				return true
			}
			continue
		}
		if filesystemInterestDescends(root, path, interest) {
			return true
		}
	}
	return false
}

func (s *filesystemSource) anyActiveInterestDescends(root, path string) bool {
	rootInterestMask := s.rootInterestMasks[root]
	if rootInterestMask == 0 {
		rootInterestMask = filesystemInterestMask(s.interests)
	}
	for _, consumer := range s.consumers {
		if !consumer.released.Load() &&
			s.filesystemAnyInterestDescends(root, path, consumer.interests, rootInterestMask) {
			return true
		}
	}
	return false
}

func (s *filesystemSource) filesystemAnyInterestObservesEntry(
	root string,
	path string,
	pathIsDirectory bool,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
) bool {
	for _, interest := range interests {
		if rootInterestMask&filesystemInterestBit(interest) == 0 {
			continue
		}
		if interest == collection.FilesystemInterestTimeline {
			observes, _, _ := s.timelineScope.disposition(path)
			if observes {
				return true
			}
			continue
		}
		if filesystemInterestObservesEntry(root, path, pathIsDirectory, interest) {
			return true
		}
	}
	return false
}

func filesystemInterestDescends(root, path string, interest collection.FilesystemInterest) bool {
	switch interest {
	case collection.FilesystemInterestGitHooks:
		return filesystemGitHooksPathReachable(root, path, true)
	case collection.FilesystemInterestNPMManifests:
		return filesystemNPMPathReachable(root, path, true)
	case collection.FilesystemInterestIDEArtifacts:
		return filesystemIDEPathReachable(root, path, true)
	case collection.FilesystemInterestTimeline:
		return true
	default:
		return false
	}
}

func filesystemInterestObservesEntry(
	root string,
	path string,
	pathIsDirectory bool,
	interest collection.FilesystemInterest,
) bool {
	switch interest {
	case collection.FilesystemInterestGitHooks:
		return filesystemGitHooksObservesEntry(root, path, pathIsDirectory)
	case collection.FilesystemInterestNPMManifests:
		return filesystemNPMPathReachable(root, path, pathIsDirectory)
	case collection.FilesystemInterestIDEArtifacts:
		return filesystemIDEPathReachable(root, path, pathIsDirectory)
	case collection.FilesystemInterestTimeline:
		return true
	default:
		return false
	}
}

func filesystemGitHooksObservesEntry(root, path string, pathIsDirectory bool) bool {
	if pathIsDirectory && strings.EqualFold(filepath.Base(path), ".git") {
		// A .git directory is itself evidence even though Git discovery does not
		// enter its potentially large objects and refs subtrees.
		if path == root {
			return true
		}
		return filesystemGitHooksPathReachable(root, filepath.Dir(path), true)
	}
	return filesystemGitHooksPathReachable(root, path, pathIsDirectory)
}

func filesystemGitHooksPathReachable(root, path string, pathIsDirectory bool) bool {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	directoryPath := path
	if !pathIsDirectory {
		directoryPath = filepath.Dir(path)
	}
	if root == string(filepath.Separator) && filesystemGitHooksPrunesDirectory(directoryPath) {
		return false
	}

	directoryRelative, err := filepath.Rel(root, directoryPath)
	if err != nil || directoryRelative == ".." || strings.HasPrefix(directoryRelative, ".."+string(filepath.Separator)) {
		return false
	}
	if directoryRelative == "." {
		return true
	}
	for _, name := range strings.Split(directoryRelative, string(filepath.Separator)) {
		if strings.EqualFold(name, ".git") {
			return false
		}
	}
	return true
}

func filesystemGitHooksPrunesDirectory(path string) bool {
	path = filepath.Clean(path)
	for _, boundary := range filesystemGitHooksPrunedDirectories {
		if path == boundary || strings.HasPrefix(path, boundary+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func filesystemNPMMatchesEntry(root, path string, entry fs.DirEntry) bool {
	if !collection.NPMNodeModulesName(filepath.Base(root)) && !filesystemNPMPathHasNodeModulesSegment(path) {
		return false
	}
	parts, ok := filesystemNPMPathParts(root, path)
	if !ok || len(parts) == 0 {
		return false
	}

	current := len(parts) - 1
	lastNodeModules := -1
	for index := current; index >= 0; index-- {
		if collection.NPMNodeModulesName(parts[index]) {
			lastNodeModules = index
			break
		}
	}
	if lastNodeModules == current {
		// The first node_modules below a home root is a local-project anchor.
		for _, part := range parts[:current] {
			if collection.NPMNodeModulesName(part) {
				return false
			}
		}
		return path != root
	}
	if lastNodeModules < 0 {
		return false
	}

	slot := parts[lastNodeModules+1:]
	if len(slot) == 1 {
		return collection.NPMPackageSlotName(slot[0]) ||
			filesystemNPMMatchesNonDirectoryScopeContainer(slot[0], entry)
	}
	return len(slot) == 2 && collection.NPMScopeName(slot[0]) && collection.NPMPackageSlotName(slot[1])
}

// filesystemNPMPathHasNodeModulesSegment reports whether path has a
// node_modules component in any letter case. It checks the exact name first,
// so the usual layout costs one search, as before.
func filesystemNPMPathHasNodeModulesSegment(path string) bool {
	segment := string(filepath.Separator) + collection.NPMNodeModulesDirName
	if strings.HasSuffix(path, segment) || strings.Contains(path, segment+string(filepath.Separator)) {
		return true
	}
	for index := strings.IndexByte(path, filepath.Separator); index >= 0; {
		start := index + 1
		next := strings.IndexByte(path[start:], filepath.Separator)
		end := len(path)
		if next >= 0 {
			end = start + next
		}
		if collection.NPMNodeModulesName(path[start:end]) {
			return true
		}
		if next < 0 {
			break
		}
		index = end
	}
	return false
}

func filesystemNPMMatchesNonDirectoryScopeContainer(name string, entry fs.DirEntry) bool {
	return collection.NPMScopeName(name) && !entry.IsDir()
}

func filesystemNPMPathReachable(root, path string, pathIsDirectory bool) bool {
	parts, ok := filesystemNPMPathParts(root, path)
	if !ok {
		return false
	}
	if !pathIsDirectory && len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	// The home-relative Go package cache is a fixed, documented boundary. The GOPATH
	// environment variable is not read: under sudo -E it is the analyst's value, and it
	// must not change what Kangal collects (pitfall C1).
	if !collection.NPMNodeModulesName(filepath.Base(root)) && len(parts) >= 2 && parts[0] == "go" && parts[1] == "pkg" {
		return false
	}

	lastNodeModules := -1
	for index, part := range parts {
		if collection.NPMNodeModulesName(part) {
			// node_modules, or the hoisted .pnpm/node_modules.
			lastNodeModules = index
			continue
		}
		if lastNodeModules < 0 {
			if filesystemNPMPrunesLocalDirectory(part) {
				return false
			}
			continue
		}

		// The names come from the shared npm layout predicates in
		// internal/collection, which npm_packages also uses to read the pnpm
		// store location of the paths routed here
		// (internal/collection/npmlayouttest has the shared table).
		slot := parts[lastNodeModules+1 : index+1]
		switch len(slot) {
		case 1:
			if collection.NPMScopeName(part) || collection.NPMPackageSlotName(part) || collection.PNPMStoreName(part) {
				continue
			}
			return false
		case 2:
			if collection.NPMScopeName(slot[0]) && collection.NPMPackageSlotName(part) {
				continue
			}
			if collection.PNPMStoreName(slot[0]) && collection.PNPMStoreEntryName(part) {
				// A pnpm store entry, such as .pnpm/<name>@<version>.
				continue
			}
			return false
		case 3:
			// The loop handles each node_modules part above, so a third
			// component below node_modules is never a layout step.
			return false
		default:
			return false
		}
	}
	return true
}

func filesystemNPMPathParts(root, path string) ([]string, bool) {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, false
	}
	parts := make([]string, 0, 8)
	if collection.NPMNodeModulesName(filepath.Base(root)) {
		parts = append(parts, filepath.Base(root))
	}
	if relative != "." {
		parts = append(parts, strings.Split(relative, string(filepath.Separator))...)
	}
	return parts, true
}

func filesystemNPMPrunesLocalDirectory(name string) bool {
	if strings.HasPrefix(name, ".") && name != ".config" {
		return true
	}
	switch name {
	case "Library", "Applications", "Movies", "Music", "Pictures", "Public", "Downloads", "__pycache__":
		return true
	default:
		return false
	}
}

func (s *filesystemSource) filesystemPruneBoundary(
	root string,
	path string,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
	currentDescends bool,
) bool {
	if currentDescends || rootInterestMask&filesystemInterestMask(interests) == 0 {
		return false
	}
	if path == root {
		return true
	}
	return s.filesystemAnyInterestDescends(root, filepath.Dir(path), interests, rootInterestMask)
}

func filesystemIDEPathReachable(
	root string,
	path string,
	pathIsDirectory bool,
) bool {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	directories := []string{filepath.Base(root)}
	if relative != "." {
		parts := strings.Split(relative, string(filepath.Separator))
		if !pathIsDirectory {
			parts = parts[:len(parts)-1]
		}
		directories = append(directories, parts...)
	}
	for _, name := range directories {
		if filesystemIDEPrunesDirectoryName(name) {
			return false
		}
	}
	return true
}

func filesystemIDEPrunesDirectoryName(name string) bool {
	if strings.HasPrefix(name, ".") {
		switch name {
		case ".vscode", ".cursor", ".windsurf", ".claude", ".config":
		default:
			return true
		}
	}
	switch name {
	case "Library", "Applications", "System", "Volumes", "cores", "node_modules":
		return true
	default:
		return false
	}
}

func (s *filesystemSource) sendCandidate(
	ctx context.Context,
	consumer *filesystemConsumer,
	candidate collection.FilesystemCandidate,
) error {
	return s.sendDelivery(ctx, consumer, filesystemDelivery{candidate: candidate})
}

func (s *filesystemSource) sendCoverageError(
	ctx context.Context,
	consumer *filesystemConsumer,
	coverageError collection.FilesystemCoverageError,
) error {
	return s.sendDelivery(ctx, consumer, filesystemDelivery{
		coverageError: coverageError,
		coverage:      true,
	})
}

func (s *filesystemSource) sendDelivery(
	ctx context.Context,
	consumer *filesystemConsumer,
	delivery filesystemDelivery,
) error {
	if consumer.released.Load() {
		return errFilesystemReleased
	}
	select {
	case consumer.queue <- delivery:
		return nil
	case <-consumer.done:
		return errFilesystemReleased
	case <-ctx.Done():
		return context.Cause(ctx)
	default:
	}

	started := time.Now()
	consumer.stats.backpressureEvents++
	defer func() {
		consumer.stats.backpressureDuration += time.Since(started)
	}()
	if s.onBackpressure != nil {
		s.onBackpressure(consumer.moduleName)
	}
	select {
	case consumer.queue <- delivery:
		return nil
	case <-consumer.done:
		return errFilesystemReleased
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.ctx.Done():
		return context.Cause(s.ctx)
	}
}

func (s *filesystemSource) addIssueForNonTimelineConsumers(issue collection.FilesystemIssue) {
	for _, consumer := range s.consumers {
		if consumer.released.Load() {
			continue
		}
		for _, interest := range consumer.interests {
			if interest != collection.FilesystemInterestTimeline {
				s.addIssue(consumer, issue, nil, false)
				break
			}
		}
	}
}

func (s *filesystemSource) addIssueForMask(mask uint8, issue collection.FilesystemIssue) {
	streamCoverage := mask&filesystemInterestBit(collection.FilesystemInterestTimeline) != 0
	for _, consumer := range s.consumers {
		if consumer.released.Load() {
			continue
		}
		for _, interest := range consumer.interests {
			if mask&filesystemInterestBit(interest) != 0 {
				s.addIssue(consumer, issue, nil, streamCoverage)
				break
			}
		}
	}
}

func (s *filesystemSource) addIssueForInterest(
	interest collection.FilesystemInterest,
	issue collection.FilesystemIssue,
) {
	for _, consumer := range s.consumers {
		if consumer.released.Load() || !slices.Contains(consumer.interests, interest) {
			continue
		}
		s.addIssue(consumer, issue, nil, interest == collection.FilesystemInterestTimeline)
	}
}

func (s *filesystemSource) addWalkIssue(
	root string,
	path string,
	entry fs.DirEntry,
	rootInterestMask uint8,
	issue collection.FilesystemIssue,
) {
	for _, consumer := range s.consumers {
		if consumer.released.Load() ||
			!s.filesystemAnyInterestAffectedByWalkError(root, path, consumer.interests, rootInterestMask) {
			continue
		}
		timelineAffected := rootInterestMask&filesystemInterestBit(collection.FilesystemInterestTimeline) != 0 &&
			slices.Contains(consumer.interests, collection.FilesystemInterestTimeline)
		if timelineAffected {
			timelineAffected, _, _ = s.timelineScope.disposition(path)
		}
		// The timeline gets the observed entry with a coverage error. Every
		// consumer gets it with the exclusion of a path that macOS protects,
		// so the exclusion keeps the observed flags (FilesystemIssueExclusion).
		var candidate *collection.FilesystemCandidate
		switch {
		case timelineAffected:
			candidate = s.walkIssueCandidate(root, path, entry, consumer.interests, rootInterestMask)
		case collection.IssueKeepsEvidence(string(issue.Kind)):
			candidate = walkIssueObservation(root, path, entry, consumer.interests)
		}
		s.addIssue(consumer, issue, candidate, timelineAffected)
	}
}

// filesystemAnyInterestAffectedByWalkError includes a timeline boundary that
// the route must observe even though policy forbids descent through it. For
// paths below that boundary, both timeline results are false and a different
// selected interest must need the subtree before the error is retained.
func (s *filesystemSource) filesystemAnyInterestAffectedByWalkError(
	root string,
	path string,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
) bool {
	for _, interest := range interests {
		if rootInterestMask&filesystemInterestBit(interest) == 0 {
			continue
		}
		if interest == collection.FilesystemInterestTimeline {
			observes, descends, _ := s.timelineScope.disposition(path)
			if observes || descends {
				return true
			}
			continue
		}
		if filesystemInterestDescends(root, path, interest) {
			return true
		}
	}
	return false
}

// addUnroutedClassificationIssues preserves possible subtree loss for narrow
// consumers when an entry cannot be classified and does not match their
// artifact filter. A matched consumer receives the same failure later with its
// partial candidate, so adding it here would count one source failure twice.
func (s *filesystemSource) addUnroutedClassificationIssues(
	root string,
	path string,
	rootInterestMask uint8,
	classificationErr error,
) {
	for _, consumer := range s.consumers {
		if consumer.released.Load() ||
			!s.filesystemAnyInterestDescends(root, path, consumer.interests, rootInterestMask) {
			continue
		}
		matched := false
		for _, match := range s.matches {
			if match.consumer == consumer {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		s.addIssue(consumer, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueStat,
			Path:  path,
			Error: classificationErr.Error(),
		}, nil, false)
	}
}

// walkIssueCandidate preserves metadata that the bulk walker already observed
// before a child-directory open failed. It does not issue another metadata call
// or retain the earlier candidate after this delivery.
func (s *filesystemSource) walkIssueCandidate(
	root string,
	path string,
	entry fs.DirEntry,
	interests []collection.FilesystemInterest,
	rootInterestMask uint8,
) *collection.FilesystemCandidate {
	observedEntry, ok := entry.(filesystemObservedDirEntry)
	if !ok || !entry.IsDir() {
		return nil
	}
	interestMask := s.filesystemMatchedInterestMask(root, path, entry, interests, rootInterestMask)
	if interestMask&filesystemInterestBit(collection.FilesystemInterestTimeline) == 0 {
		return nil
	}
	var matchedInterests [collection.FilesystemInterestTimeline]collection.FilesystemInterest
	candidate, err := collection.NewFilesystemCandidateWithMetadata(
		root,
		path,
		entry.Type(),
		observedEntry.filesystemMetadata(),
		"",
		observedEntry.filesystemObservationError(),
		filesystemInterestsFromMask(interestMask, matchedInterests[:0]),
	)
	if err != nil {
		return nil
	}
	return &candidate
}

// walkIssueObservation returns the observed directory entry for the
// exclusion of a path that macOS protects, for a consumer whose timeline
// does not observe the path, or nil when the walker has no observation.
// The candidate interests are the consumer interests; only its metadata and
// observation go on the exclusion.
func walkIssueObservation(root, path string, entry fs.DirEntry, interests []collection.FilesystemInterest) *collection.FilesystemCandidate {
	observedEntry, ok := entry.(filesystemObservedDirEntry)
	if !ok || !entry.IsDir() {
		return nil
	}
	candidate, err := collection.NewFilesystemCandidateWithMetadata(root, path, entry.Type(), observedEntry.filesystemMetadata(), "",
		observedEntry.filesystemObservationError(), interests)
	if err != nil {
		return nil
	}
	return &candidate
}

func (s *filesystemSource) addIssue(
	consumer *filesystemConsumer,
	issue collection.FilesystemIssue,
	candidate *collection.FilesystemCandidate,
	streamCoverage bool,
) {
	consumer.stats.issueCount++
	// An issue that keeps evidence is not a coverage loss. When it is a path
	// that the walker excluded by design, the consumer gets it as one
	// exclusion, and Consume counts it when the module does not take it.
	if collection.IssueKeepsEvidence(string(issue.Kind)) {
		consumer.stats.keptEvidenceIssues++
		if exclusion, ok := collection.FilesystemIssueExclusion(issue, candidate); ok {
			_ = s.sendDelivery(s.ctx, consumer, filesystemDelivery{exclusion: exclusion, excluded: true})
		}
	} else if streamCoverage &&
		slices.Contains(consumer.interests, collection.FilesystemInterestTimeline) {
		coverageError := collection.NewFilesystemCoverageError(issue, candidate)
		// A detached consumer or canceled collection cannot accept more durable
		// output. The normal release path unblocks this bounded send.
		_ = s.sendCoverageError(s.ctx, consumer, coverageError)
	}
	if len(consumer.stats.issues) < s.issueLimit {
		consumer.stats.issues = append(consumer.stats.issues, issue)
	}
}

func (s *filesystemSource) baseSummary() collection.FilesystemSummary {
	return collection.FilesystemSummary{
		Roots:             slices.Clone(s.roots),
		SourceEntries:     s.sourceEntries,
		SourceDirectories: s.sourceDirectories,
	}
}

func (s *filesystemSource) finishConsumers(base collection.FilesystemSummary) {
	for _, consumer := range s.consumers {
		if consumer.released.Load() {
			continue
		}
		stats := consumer.stats
		summary := base.Clone()
		summary.RoutedCandidates = stats.routedCandidates
		summary.PrunedDirectories = stats.prunedDirectories
		summary.SymlinksExcluded = stats.symlinksExcluded
		summary.MountBoundariesNotDescended = stats.mountBoundaries
		summary.FirmlinkDuplicatesNotDescended = stats.firmlinkDuplicates
		summary.KeptEvidenceIssueCount = stats.keptEvidenceIssues
		summary.QueueCapacity = cap(consumer.queue)
		summary.BackpressureEvents = stats.backpressureEvents
		summary.BackpressureDuration = stats.backpressureDuration
		summary.IssueCount = stats.issueCount
		summary.Issues = slices.Clone(stats.issues)
		summary.IssuesTruncated = stats.issueCount > len(stats.issues)
		delivery := filesystemDelivery{terminal: true, summary: summary}

		select {
		case consumer.queue <- delivery:
			continue
		case <-consumer.done:
			continue
		default:
		}
		select {
		case consumer.queue <- delivery:
		case <-consumer.done:
		case <-s.ctx.Done():
		}
	}
}

func (s *filesystemSource) Release(moduleName string) {
	consumer := s.byModule[moduleName]
	if consumer == nil || !consumer.detach() {
		return
	}
	s.mu.Lock()
	s.activeConsumers--
	last := s.activeConsumers == 0
	s.mu.Unlock()
	if last {
		s.cancel(errFilesystemLastRelease)
	}
}

func (s *filesystemSource) noConsumers() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeConsumers == 0
}

func (s *filesystemSource) Close() error {
	s.mu.Lock()
	if s.closed {
		started := s.runStarted
		s.mu.Unlock()
		if started {
			<-s.runDone
		}
		return nil
	}
	s.closed = true
	started := s.runStarted
	s.mu.Unlock()

	for _, consumer := range s.consumers {
		s.Release(consumer.moduleName)
	}
	s.cancel(context.Canceled)
	if started {
		<-s.runDone
	}
	return nil
}

type filesystemRootOperations struct {
	geteuid     func() int
	readDir     func(string) ([]os.DirEntry, error)
	lstat       func(string) (os.FileInfo, error)
	userHomeDir func() (string, error)
}

type filesystemNPMRootOperations struct {
	lookPath      func(string) (string, error)
	commandOutput func(context.Context, string, ...string) ([]byte, error)
	readDir       func(string) ([]os.DirEntry, error)
	lstat         func(string) (os.FileInfo, error)
}

func defaultFilesystemRoots(ctx context.Context) ([]string, []collection.FilesystemIssue) {
	return discoverFilesystemRoots(ctx, filesystemRootOperations{
		geteuid:     os.Geteuid,
		readDir:     os.ReadDir,
		lstat:       os.Lstat,
		userHomeDir: os.UserHomeDir,
	})
}

func defaultNPMFilesystemRoots(
	ctx context.Context,
	homes []string,
) ([]string, []collection.FilesystemIssue) {
	return discoverNPMFilesystemRoots(ctx, homes, filesystemNPMRootOperations{
		lookPath: exec.LookPath,
		commandOutput: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		},
		readDir: os.ReadDir,
		lstat:   os.Lstat,
	})
}

func discoverNPMFilesystemRoots(
	ctx context.Context,
	homes []string,
	operations filesystemNPMRootOperations,
) ([]string, []collection.FilesystemIssue) {
	if context.Cause(ctx) != nil {
		return nil, nil
	}
	var roots []string
	var issues []collection.FilesystemIssue
	seen := make(map[string]struct{})

	addRoot := func(path string, required bool, source string) {
		if context.Cause(ctx) != nil {
			return
		}
		path = filepath.Clean(strings.TrimSpace(path))
		if err := validateFilesystemRoot(path); err != nil {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  path,
				Error: fmt.Sprintf("validate %s npm root: %v", source, err),
			})
			return
		}
		if _, exists := seen[path]; exists {
			return
		}
		seen[path] = struct{}{}
		info, err := operations.lstat(path)
		if context.Cause(ctx) != nil {
			return
		}
		if err != nil {
			if !required && errors.Is(err, fs.ErrNotExist) {
				return
			}
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  path,
				Error: fmt.Sprintf("inspect %s npm root without following its final entry: %v", source, err),
			})
			return
		}
		if info.Mode()&os.ModeSymlink != 0 {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  path,
				Error: fmt.Sprintf("%s npm root is a symlink; target was not followed", source),
			})
			return
		}
		if !info.IsDir() {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  path,
				Error: fmt.Sprintf("%s npm root is not a directory", source),
			})
			return
		}
		roots = append(roots, path)
	}

	if context.Cause(ctx) != nil {
		return nil, nil
	}
	npmPath, err := operations.lookPath("npm")
	if context.Cause(ctx) != nil {
		return nil, nil
	}
	if err == nil && npmPath != "" {
		output, commandErr := operations.commandOutput(ctx, npmPath, "root", "-g")
		if context.Cause(ctx) != nil {
			return nil, nil
		}
		if commandErr != nil {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  npmPath,
				Error: fmt.Sprintf("run npm root -g: %v", commandErr),
			})
		} else if root := strings.TrimSpace(string(output)); root == "" {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  npmPath,
				Error: "npm root -g returned an empty path",
			})
		} else {
			addRoot(root, true, "npm root -g")
			if context.Cause(ctx) != nil {
				return nil, nil
			}
		}
	} else if err != nil && !errors.Is(err, exec.ErrNotFound) {
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  "npm",
			Error: fmt.Sprintf("find npm executable: %v", err),
		})
	}

	for _, root := range []string{
		"/usr/local/lib/node_modules",
		"/opt/homebrew/lib/node_modules",
		"/usr/lib/node_modules",
	} {
		addRoot(root, false, "common")
		if context.Cause(ctx) != nil {
			return nil, nil
		}
	}

	for _, home := range homes {
		if context.Cause(ctx) != nil {
			return nil, nil
		}
		versionsDir := filepath.Join(home, ".nvm", "versions", "node")
		info, statErr := operations.lstat(versionsDir)
		if context.Cause(ctx) != nil {
			return nil, nil
		}
		if statErr != nil {
			if !errors.Is(statErr, fs.ErrNotExist) {
				issues = append(issues, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueRootDiscovery,
					Path:  versionsDir,
					Error: fmt.Sprintf("inspect NVM versions without following its final entry: %v", statErr),
				})
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  versionsDir,
				Error: "NVM versions directory is a symlink; target was not followed",
			})
			continue
		}
		if !info.IsDir() {
			issues = append(issues, collection.FilesystemIssue{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  versionsDir,
				Error: "NVM versions path is not a directory",
			})
			continue
		}
		entries, readErr := operations.readDir(versionsDir)
		if context.Cause(ctx) != nil {
			return nil, nil
		}
		if readErr != nil {
			if !errors.Is(readErr, fs.ErrNotExist) {
				issues = append(issues, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueRootDiscovery,
					Path:  versionsDir,
					Error: fmt.Sprintf("read NVM versions: %v", readErr),
				})
			}
			continue
		}
		for _, entry := range entries {
			if context.Cause(ctx) != nil {
				return nil, nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				versionPath := filepath.Join(versionsDir, entry.Name())
				issues = append(issues, collection.FilesystemIssue{
					Kind:  collection.FilesystemIssueRootDiscovery,
					Path:  versionPath,
					Error: "NVM version directory is a symlink; target was not followed",
				})
				continue
			}
			if !entry.IsDir() {
				continue
			}
			addRoot(filepath.Join(versionsDir, entry.Name(), "lib", "node_modules"), false, "NVM")
			if context.Cause(ctx) != nil {
				return nil, nil
			}
		}
	}

	return dedupeFilesystemRoots(roots), issues
}

func dedupeFilesystemRoots(roots []string) []string {
	seen := make(map[string]struct{}, len(roots))
	result := make([]string, 0, len(roots))
	for _, root := range roots {
		if _, exists := seen[root]; exists {
			continue
		}
		seen[root] = struct{}{}
		result = append(result, root)
	}
	slices.Sort(result)
	return result
}

func discoverFilesystemRoots(
	ctx context.Context,
	operations filesystemRootOperations,
) ([]string, []collection.FilesystemIssue) {
	if context.Cause(ctx) != nil {
		return nil, nil
	}
	isRoot := operations.geteuid() == 0
	if context.Cause(ctx) != nil {
		return nil, nil
	}
	if !isRoot {
		home, err := operations.userHomeDir()
		if context.Cause(ctx) != nil {
			return nil, nil
		}
		if err != nil {
			return nil, []collection.FilesystemIssue{{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Error: fmt.Sprintf("determine user home directory: %v", err),
			}}
		}
		if err := validateFilesystemRoot(home); err != nil {
			return nil, []collection.FilesystemIssue{{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  home,
				Error: fmt.Sprintf("validate user home: %v", err),
			}}
		}
		info, err := operations.lstat(home)
		if context.Cause(ctx) != nil {
			return nil, nil
		}
		if err != nil {
			return nil, []collection.FilesystemIssue{{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  home,
				Error: fmt.Sprintf("inspect user home without following its final entry: %v", err),
			}}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, []collection.FilesystemIssue{{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  home,
				Error: "user home is a symlink; target was not followed",
			}}
		}
		if !info.IsDir() {
			return nil, []collection.FilesystemIssue{{
				Kind:  collection.FilesystemIssueRootDiscovery,
				Path:  home,
				Error: "user home is not a directory",
			}}
		}
		return []string{home}, nil
	}

	var roots []string
	var issues []collection.FilesystemIssue
	entries, err := operations.readDir("/Users")
	if context.Cause(ctx) != nil {
		return nil, nil
	}
	if err != nil {
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  "/Users",
			Error: fmt.Sprintf("read user homes: %v", err),
		})
	} else {
		for _, entry := range entries {
			if context.Cause(ctx) != nil {
				return nil, nil
			}
			if !entry.IsDir() || entry.Name() == "Shared" || entry.Name() == "Guest" {
				continue
			}
			roots = append(roots, filepath.Join("/Users", entry.Name()))
		}
		slices.Sort(roots)
	}

	if context.Cause(ctx) != nil {
		return nil, nil
	}
	info, err := operations.lstat("/var/root")
	if context.Cause(ctx) != nil {
		return nil, nil
	}
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  "/var/root",
			Error: "root home is a symlink; target was not followed",
		})
	} else if err == nil && info.IsDir() {
		roots = append(roots, "/var/root")
	} else if err == nil {
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  "/var/root",
			Error: "root home is not a directory",
		})
	} else if err != nil {
		issues = append(issues, collection.FilesystemIssue{
			Kind:  collection.FilesystemIssueRootDiscovery,
			Path:  "/var/root",
			Error: fmt.Sprintf("inspect root home without following its final entry: %v", err),
		})
	}
	return roots, issues
}
