// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package workpool

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// reverseDelay makes the first items finish last.
func reverseDelay(n, i int) time.Duration {
	return time.Duration(n-i) * time.Millisecond
}

func TestOrderedEmitsInItemOrder(t *testing.T) {
	items := make([]int, 40)
	for i := range items {
		items[i] = i
	}
	var running, peak atomic.Int32
	var got []int
	err := Ordered(t.Context(), 4, items, func(ctx context.Context, i int) (int, error) {
		now := running.Add(1)
		defer running.Add(-1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(reverseDelay(8, i%8))
		return i * 10, nil
	}, func(i, r int) error {
		if r != i*10 {
			t.Errorf("emit(%d, %d), want result %d", i, r, i*10)
		}
		got = append(got, i)
		return nil
	})
	if err != nil {
		t.Fatalf("Ordered() error = %v", err)
	}
	if !slices.Equal(got, items) {
		t.Fatalf("emit order = %v, want %v", got, items)
	}
	if p := peak.Load(); p > 4 || p < 2 {
		t.Fatalf("peak concurrent work calls = %d, want 2..4", p)
	}
}

func TestOrderedStopsAtFirstErrorInItemOrder(t *testing.T) {
	stop := errors.New("stop")
	var emitted []int
	var calls atomic.Int32
	items := make([]int, 100)
	for i := range items {
		items[i] = i
	}
	err := Ordered(t.Context(), 4, items, func(ctx context.Context, i int) (int, error) {
		calls.Add(1)
		if i == 5 {
			return 0, stop
		}
		// Item 6 fails first in time; item 5 is first in item order.
		if i == 6 {
			return 0, errors.New("later item")
		}
		time.Sleep(time.Millisecond)
		return i, nil
	}, func(i, _ int) error {
		emitted = append(emitted, i)
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatalf("Ordered() error = %v, want %v", err, stop)
	}
	if !slices.Equal(emitted, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("emitted = %v, want items before the failed item", emitted)
	}
	if c := calls.Load(); c > 5+8 {
		t.Fatalf("work calls = %d, want at most the item window after the failure", c)
	}
}

func TestOrderedStopsAtEmitError(t *testing.T) {
	stop := errors.New("sink")
	var emits int
	err := Ordered(t.Context(), 4, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, func(ctx context.Context, i int) (int, error) {
		return i, nil
	}, func(i, _ int) error {
		emits++
		if i == 2 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || emits != 3 {
		t.Fatalf("Ordered() error = %v after %d emits, want %v after 3", err, emits, stop)
	}
}

func TestOrderedCancellationKeepsCause(t *testing.T) {
	stopErr := errors.New("user stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	var emits int
	items := make([]int, 50)
	for i := range items {
		items[i] = i
	}
	go func() {
		time.Sleep(5 * time.Millisecond)
		cancel(stopErr)
	}()
	err := Ordered(ctx, 4, items, func(ctx context.Context, i int) (int, error) {
		if i < 3 {
			return i, nil
		}
		<-ctx.Done()
		// The modules return ctx.Err(), not the cause.
		return 0, ctx.Err()
	}, func(int, int) error {
		emits++
		return nil
	})
	if !errors.Is(err, stopErr) {
		t.Fatalf("Ordered() error = %v, want %v", err, stopErr)
	}
	if emits > 3 {
		t.Fatalf("emits = %d, want at most the 3 items done before the cancellation", emits)
	}
}

func TestOrderedEmptyItems(t *testing.T) {
	err := Ordered(t.Context(), 4, []int(nil), func(context.Context, int) (int, error) {
		t.Fatal("work called for no items")
		return 0, nil
	}, func(int, int) error {
		t.Fatal("emit called for no items")
		return nil
	})
	if err != nil {
		t.Fatalf("Ordered() error = %v", err)
	}
}
