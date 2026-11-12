// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import "sync"

// authCaptureLimit bounds command buffering. Failure records retain a smaller
// 64 KiB prefix; both limits are fixed collection policy, not runtime knobs.
const authCaptureLimit = 1024 * 1024

// authCapture drains stdout/stderr without allocating in proportion to output.
// A shared writer preserves CombinedOutput-style ordering and observed length.
type authCapture struct {
	mu     sync.Mutex
	prefix []byte
	total  int
}

func (c *authCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += len(p)
	keep := min(len(p), authCaptureLimit-len(c.prefix))
	c.prefix = append(c.prefix, p[:keep]...)
	return len(p), nil
}

func (c *authCapture) snapshot() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.prefix...), c.total
}
