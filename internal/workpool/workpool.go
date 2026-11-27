// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package workpool runs the slow part of a module loop, for example a
// codesign, spctl or launchctl run, on several items at the same time, and
// keeps the order of the serial loop for the records.
package workpool

import (
	"context"
	"sync"
)

// Workers is the number of items that a module loop checks at the same
// time (user decision: four). It is the size of the shared security tool
// limiter, which still bounds the codesign and spctl runs of all modules.
const Workers = 4

// Ordered calls work on each item with at most workers calls at the same
// time, and calls emit with each result in the order of items. At most
// 2*workers items are in flight, so a slow item holds back only a small
// window. emit runs on the calling goroutine only.
//
// Ordered stops at the first work or emit error in item order and returns
// it. It stops when ctx is done and returns context.Cause(ctx). Before it
// returns, it cancels the context of the work calls that are still in
// flight and waits for them.
func Ordered[T, R any](ctx context.Context, workers int, items []T, work func(context.Context, T) (R, error), emit func(T, R) error) error {
	type result struct {
		value R
		err   error
	}
	workers = max(workers, 1)
	workCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	slots := make(chan struct{}, workers)
	pending := make([]chan result, 0, 2*workers)
	next := 0
	// drain emits the oldest results until at most keep are in flight.
	drain := func(keep int) error {
		for len(pending) > keep {
			res := <-pending[0]
			pending = pending[1:]
			// A cancellation comes first: work often returns ctx.Err(),
			// which loses a custom cause.
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if res.err != nil {
				return res.err
			}
			if err := emit(items[next], res.value); err != nil {
				return err
			}
			next++
		}
		return nil
	}
	for _, item := range items {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		out := make(chan result, 1)
		pending = append(pending, out)
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-workCtx.Done():
				out <- result{err: context.Cause(workCtx)}
				return
			}
			defer func() { <-slots }()
			value, err := work(workCtx, item)
			out <- result{value: value, err: err}
		})
		if err := drain(2*workers - 1); err != nil {
			return err
		}
	}
	return drain(0)
}
