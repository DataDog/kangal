// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package upload

import (
	"context"
	"crypto/md5" //nolint:gosec // Test computes the Content-MD5 that S3 checks.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newTestPut returns an S3Put that sends to server. Tests skip the S3 host
// check, which NewS3Put does.
func newTestPut(t *testing.T, server *httptest.Server) *S3Put {
	t.Helper()
	u, err := url.Parse(server.URL + "/case/host.tar?X-Amz-Signature=" + testSignature)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.CheckRedirect = newHTTPClient().CheckRedirect
	p := newS3Put(u, client)
	p.backoff = 0
	return p
}

// openTestFile writes content to a new file and returns it open for reading.
func openTestFile(t *testing.T, content string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.tar")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestS3PutUploadsFileAndVerifiesETag(t *testing.T) {
	const content = "tar archive bytes"
	sum := md5.Sum([]byte(content)) //nolint:gosec // See the import comment.
	matching := `"` + hex.EncodeToString(sum[:]) + `"`
	tests := []struct {
		name         string
		etag         string
		wantVerified bool
	}{
		{name: "etag is the md5", etag: matching, wantVerified: true},
		{name: "etag is not the md5 (sse-kms)", etag: `"0123456789abcdef0123456789abcdef"`},
		{name: "no etag"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got struct {
				method, path, signature, contentMD5 string
				length                              int64
				body                                string
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				got.method, got.path, got.length, got.body = r.Method, r.URL.Path, r.ContentLength, string(body)
				got.signature = r.URL.Query().Get("X-Amz-Signature")
				got.contentMD5 = r.Header.Get("Content-MD5")
				if test.etag != "" {
					w.Header().Set("ETag", test.etag)
				}
			}))
			defer server.Close()

			verified, err := newTestPut(t, server).Upload(t.Context(), openTestFile(t, content))
			if err != nil {
				t.Fatalf("Upload() error = %v", err)
			}
			if verified != test.wantVerified {
				t.Errorf("verified = %v, want %v", verified, test.wantVerified)
			}
			if got.method != http.MethodPut || got.path != "/case/host.tar" || got.signature != testSignature {
				t.Errorf("request = %s %s signature %q", got.method, got.path, got.signature)
			}
			if got.length != int64(len(content)) || got.body != content {
				t.Errorf("body = %q (Content-Length %d), want %q", got.body, got.length, content)
			}
			// S3 rejects an unsigned Content-MD5 on a presigned URL.
			if got.contentMD5 != "" {
				t.Errorf("Content-MD5 = %q, want no header", got.contentMD5)
			}
		})
	}
}

func TestS3PutRetries(t *testing.T) {
	tests := []struct {
		name         string
		statuses     []int
		wantRequests int
		wantErr      string
	}{
		{name: "5xx then success", statuses: []int{503, 500, 200}, wantRequests: 3},
		{name: "429 then success", statuses: []int{429, 200}, wantRequests: 2},
		{name: "403 is not retried", statuses: []int{403}, wantRequests: 1, wantErr: "403 Forbidden: AccessDenied: Request has expired"},
		{name: "other 2xx is not success", statuses: []int{204}, wantRequests: 1, wantErr: "204"},
		{name: "gives up after three attempts", statuses: []int{503, 503, 503}, wantRequests: 3, wantErr: "attempt 3"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var mu sync.Mutex
			var bodies []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies = append(bodies, string(body))
				n := len(bodies)
				mu.Unlock()
				if n > len(test.statuses) {
					t.Errorf("unexpected request %d", n)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				status := test.statuses[n-1]
				w.WriteHeader(status)
				if status >= 300 && status != http.StatusNoContent {
					_, _ = io.WriteString(w, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Request has expired</Message><CanonicalRequest>X-Amz-Credential=AKIDSECRET</CanonicalRequest></Error>`)
				}
			}))
			defer server.Close()

			_, err := newTestPut(t, server).Upload(t.Context(), openTestFile(t, "data"))
			mu.Lock()
			defer mu.Unlock()
			if len(bodies) != test.wantRequests {
				t.Errorf("requests = %d, want %d", len(bodies), test.wantRequests)
			}
			for i := range bodies {
				if bodies[i] != "data" {
					t.Errorf("attempt %d sent body %q; want the same file each time", i+1, bodies[i])
				}
			}
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("Upload() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("Upload() error = %v, want %q", err, test.wantErr)
			}
			for _, secret := range []string{testSignature, "AKIDSECRET"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error contains %q: %v", secret, err)
				}
			}
		})
	}
}

// A followed 301, 302 or 303 would become a GET without a body. If that GET
// returned 200, the upload would look complete although nothing was stored.
func TestS3PutDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var puts, others atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/moved" {
					others.Add(1)
					return
				}
				puts.Add(1)
				w.Header().Set("Location", server.URL+"/moved")
				w.WriteHeader(status)
			}))
			defer server.Close()

			_, err := newTestPut(t, server).Upload(t.Context(), openTestFile(t, "data"))
			if err == nil || !strings.Contains(err.Error(), fmt.Sprint(status)) {
				t.Fatalf("Upload() error = %v, want status %d", err, status)
			}
			if puts.Load() != 1 || others.Load() != 0 {
				t.Errorf("requests: %d to the URL, %d to the redirect target; want 1 and 0", puts.Load(), others.Load())
			}
		})
	}
	if err := newHTTPClient().CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect() = %v, want http.ErrUseLastResponse", err)
	}
}

func TestS3PutNetworkErrorHidesSignature(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	p := newTestPut(t, server)
	server.Close()

	_, err := p.Upload(t.Context(), openTestFile(t, "data"))
	if err == nil {
		t.Fatal("Upload() error = nil, want a network error")
	}
	if strings.Contains(err.Error(), testSignature) {
		t.Errorf("error contains the signature: %v", err)
	}
	if !strings.Contains(err.Error(), "attempt 3") {
		t.Errorf("network error was not retried: %v", err)
	}
}

func TestS3PutRejectsFileOverLimit(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer server.Close()
	p := newTestPut(t, server)
	p.maxBytes = 3

	_, err := p.Upload(t.Context(), openTestFile(t, "four"))
	if err == nil || !strings.Contains(err.Error(), "at most 3 bytes") {
		t.Fatalf("Upload() error = %v, want size limit error", err)
	}
	if requests.Load() != 0 {
		t.Errorf("sent %d requests for a file over the limit", requests.Load())
	}
}

func TestS3PutAttemptTimeout(t *testing.T) {
	var requests atomic.Int32
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
		<-release // never answer during the test
	}))
	defer server.Close()
	defer close(release) // runs before server.Close
	p := newTestPut(t, server)
	p.baseTimeout = 50 * time.Millisecond

	_, err := p.Upload(t.Context(), openTestFile(t, "data"))
	if err == nil || !strings.Contains(err.Error(), "attempt 3") || !strings.Contains(err.Error(), "did not finish within") {
		t.Fatalf("Upload() error = %v, want a timeout on attempt 3", err)
	}
	if got := requests.Load(); got != 3 {
		t.Errorf("requests = %d, want 3", got)
	}
}

func TestS3PutStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var requests atomic.Int32
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
		cancel()
		<-release
	}))
	defer server.Close()
	defer close(release) // runs before server.Close

	_, err := newTestPut(t, server).Upload(ctx, openTestFile(t, "data"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Upload() error = %v, want context.Canceled", err)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("requests = %d, want 1 (no retry after cancel)", got)
	}
}
