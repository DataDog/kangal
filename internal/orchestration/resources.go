// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package orchestration

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/DataDog/kangal/internal/collection"
)

// liveSource is collection infrastructure, not a module. Resource construction
// pre-registers consumer subscriptions. Prepare makes or verifies them as ready
// without walking or parsing the source. If it fails, every subscription must
// receive a terminal summary with that contextual error so dependent modules
// can still run and emit status evidence. The scheduler owns the provider's
// typed error. Run is the one explicit producer worker. Release must be safe to
// call concurrently, idempotent per module, and valid after Prepare returns an
// error.
type liveSource interface {
	Prepare(context.Context) error
	Run(context.Context) error
	Release(moduleName string)
	Close() error
}

type sourceConsumer struct {
	moduleName          string
	filesystemInterests []collection.FilesystemInterest
	unifiedLogInterests []collection.UnifiedLogInterest
}

type filesystemRequest struct {
	interests []collection.FilesystemInterest
	consumers []sourceConsumer
}

type unifiedLogRequest struct {
	interests []collection.UnifiedLogInterest
	consumers []sourceConsumer
	end       time.Time
}

type resourceProviders struct {
	filesystem     func(context.Context, filesystemRequest) (liveSource, collection.RunOption, error)
	unifiedLog     func(context.Context, unifiedLogRequest) (liveSource, collection.RunOption, error)
	sha1           lazyResourceFactory
	codeSigning    lazyResourceFactory
	notarization   lazyResourceFactory
	bundleMetadata lazyResourceFactory
}

type lazyResourceFactory func(context.Context, *securityToolLimiter) (io.Closer, collection.RunOption, error)

func defaultResourceProviders() resourceProviders {
	return resourceProviders{
		filesystem: newFilesystemResource,
		unifiedLog: newUnifiedLogResource,
		sha1: func(ctx context.Context, _ *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			return newSHA1Resource(ctx)
		},
		codeSigning:  newCodeSignResource,
		notarization: newNotarizationResource,
		bundleMetadata: func(ctx context.Context, _ *securityToolLimiter) (io.Closer, collection.RunOption, error) {
			return newBundleResource(ctx)
		},
	}
}

func (p resourceProviders) lazyFactory(service collection.LazyService) lazyResourceFactory {
	switch service {
	case collection.LazyServiceSHA1:
		return p.sha1
	case collection.LazyServiceCodeSign:
		return p.codeSigning
	case collection.LazyServiceNotarization:
		return p.notarization
	case collection.LazyServiceBundle:
		return p.bundleMetadata
	default:
		return nil
	}
}

type namedCloser struct {
	name   string
	closer io.Closer
}

type executionResources struct {
	filesystem *sourceState
	unifiedLog *sourceState
	lazy       []namedCloser
	runOptions []collection.RunOption
}

type resourceStatus uint8

const (
	resourcePreparing resourceStatus = iota
	resourceReady
	resourceFailed
	// resourceCancelled is a source whose Prepare or Run stopped only because
	// the collection was cancelled. It is not a failure.
	resourceCancelled
)

type sourceState struct {
	name    string
	source  liveSource
	status  resourceStatus
	started bool
}

func (p *Plan) instantiateResources(ctx context.Context, snapshot collection.Snapshot) (*executionResources, error) {
	resources := &executionResources{}
	securityLimiter := newSecurityToolLimiter(defaultSecurityToolConcurrency)
	closeOnError := func(cause error) error {
		return errorsJoin(cause, resources.close())
	}

	for _, service := range p.lazyServices {
		factory := p.providers.lazyFactory(service)
		closer, option, err := factory(ctx, securityLimiter)
		if err != nil {
			return nil, closeOnError(fmt.Errorf("construct shared %s service: %w", service, err))
		}
		if closer == nil {
			return nil, closeOnError(fmt.Errorf("construct shared %s service: provider returned nil", service))
		}
		resources.lazy = append(resources.lazy, namedCloser{name: service.String(), closer: closer})
		if option != nil {
			resources.runOptions = append(resources.runOptions, option)
		}
	}

	if len(p.filesystemInterests) > 0 {
		source, option, err := p.providers.filesystem(ctx, p.filesystemRequest())
		if err != nil {
			return nil, closeOnError(fmt.Errorf("construct filesystem source: %w", err))
		}
		if source == nil {
			return nil, closeOnError(fmt.Errorf("construct filesystem source: provider returned nil"))
		}
		resources.filesystem = &sourceState{name: "filesystem", source: source, status: resourcePreparing}
		if option != nil {
			resources.runOptions = append(resources.runOptions, option)
		}
	}
	if len(p.unifiedLogInterests) > 0 {
		source, option, err := p.providers.unifiedLog(ctx, p.unifiedLogRequest(snapshot.StartedAt()))
		if err != nil {
			return nil, closeOnError(fmt.Errorf("construct unified_log source: %w", err))
		}
		if source == nil {
			return nil, closeOnError(fmt.Errorf("construct unified_log source: provider returned nil"))
		}
		resources.unifiedLog = &sourceState{name: "unified_log", source: source, status: resourcePreparing}
		if option != nil {
			resources.runOptions = append(resources.runOptions, option)
		}
	}
	return resources, nil
}

func (p *Plan) filesystemRequest() filesystemRequest {
	request := filesystemRequest{interests: append([]collection.FilesystemInterest(nil), p.filesystemInterests...)}
	for _, module := range p.modules {
		if module.sources&sourceFilesystem == 0 {
			continue
		}
		request.consumers = append(request.consumers, sourceConsumer{
			moduleName:          module.name,
			filesystemInterests: append([]collection.FilesystemInterest(nil), module.plan.Filesystem...),
		})
	}
	return request
}

func (p *Plan) unifiedLogRequest(end time.Time) unifiedLogRequest {
	request := unifiedLogRequest{
		interests: append([]collection.UnifiedLogInterest(nil), p.unifiedLogInterests...),
		end:       end,
	}
	for _, module := range p.modules {
		if module.sources&sourceUnifiedLog == 0 {
			continue
		}
		request.consumers = append(request.consumers, sourceConsumer{
			moduleName:          module.name,
			unifiedLogInterests: append([]collection.UnifiedLogInterest(nil), module.plan.UnifiedLog...),
		})
	}
	return request
}

func (r *executionResources) source(mask sourceMask) *sourceState {
	switch mask {
	case sourceFilesystem:
		return r.filesystem
	case sourceUnifiedLog:
		return r.unifiedLog
	default:
		return nil
	}
}

func (r *executionResources) close() error {
	var errs []error
	if r.unifiedLog != nil {
		if err := r.unifiedLog.source.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close unified_log source: %w", err))
		}
	}
	if r.filesystem != nil {
		if err := r.filesystem.source.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close filesystem source: %w", err))
		}
	}
	for i := len(r.lazy) - 1; i >= 0; i-- {
		if err := r.lazy[i].closer.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close shared %s service: %w", r.lazy[i].name, err))
		}
	}
	return errorsJoin(errs...)
}
