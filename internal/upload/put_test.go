// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package upload

import (
	"context"
	"crypto/sha1" //nolint:gosec // Kangal's file hash convention.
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

func TestS3PutUploadsFileAndVerifiesChecksum(t *testing.T) {
	const content = "kangal header test\n"
	// x-amz-checksum-crc64nvme that S3 returned for this content.
	const s3CRC = "Mf36YbgvXF0="
	tests := []struct {
		name         string
		crc          string
		wantVerified bool
	}{
		{name: "checksum matches", crc: s3CRC, wantVerified: true},
		{name: "checksum differs", crc: "AAAAAAAAAAA="},
		{name: "no checksum header"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotBody, gotSignature string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				gotBody, gotSignature = string(body), r.URL.Query().Get("X-Amz-Signature")
				if test.crc != "" {
					w.Header().Set("x-amz-checksum-crc64nvme", test.crc)
				}
			}))
			defer server.Close()

			result, err := newTestPut(t, server).Upload(t.Context(), openTestFile(t, content))
			if err != nil {
				t.Fatalf("Upload() error = %v", err)
			}
			if wantSHA1 := fmt.Sprintf("%x", sha1.Sum([]byte(content))); result.SHA1 != wantSHA1 { //nolint:gosec // Kangal file hash convention.
				t.Errorf("SHA1 = %q, want %q", result.SHA1, wantSHA1)
			}
			if result.RemoteChecksum != test.crc {
				t.Errorf("Upload() RemoteChecksum = %q, want %q", result.RemoteChecksum, test.crc)
			}
			if result.LocalChecksum != s3CRC {
				t.Errorf("Upload() LocalChecksum = %q, want %q", result.LocalChecksum, s3CRC)
			}
			if result.Verified != test.wantVerified {
				t.Errorf("Verified = %v, want %v", result.Verified, test.wantVerified)
			}
			if gotBody != content || gotSignature != testSignature {
				t.Errorf("request body %q signature %q", gotBody, gotSignature)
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
		{name: "keeps the error of each attempt", statuses: []int{500, 503, 503}, wantRequests: 3, wantErr: "attempt 1: S3 returned 500"},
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
					_, _ = io.WriteString(w, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Request has expired for signature `+testSignature+`</Message><CanonicalRequest>X-Amz-Credential=AKIDSECRET</CanonicalRequest></Error>`)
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
			if strings.Contains(err.Error(), "\n") {
				t.Errorf("Upload() error has a newline; want one line: %q", err)
			}
			for _, secret := range []string{testSignature, "AKIDSECRET"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error contains %q: %v", secret, err)
				}
			}
		})
	}
}

// A followed 302 would become a GET without a body that can return 200
// although nothing was stored; a followed 307 would send the file elsewhere.
func TestS3PutDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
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

// A cancellation between attempts keeps the earlier attempt errors and the
// cancellation, on one line.
func TestS3PutCancelBetweenAttempts(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	p := newTestPut(t, server)
	p.backoff = time.Hour // the cancellation must end the wait
	p.client.Transport = cancelAfterResponse{next: p.client.Transport, cancel: cancel}

	_, err := p.Upload(ctx, openTestFile(t, "data"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Upload() error = %v, want context.Canceled", err)
	}
	if !strings.Contains(err.Error(), "attempt 1: S3 returned 503") {
		t.Errorf("Upload() error = %v, want the attempt 1 error", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("Upload() error has a newline; want one line: %q", err)
	}
}

// cancelAfterResponse cancels the upload context after the first response
// arrives, so the cancellation happens between attempts.
type cancelAfterResponse struct {
	next   http.RoundTripper
	cancel context.CancelFunc
}

func (c cancelAfterResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(r)
	c.cancel()
	return resp, err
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
