// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package upload

import (
	"context"
	"crypto/md5" //nolint:gosec // S3 uses MD5 (Content-MD5) for transfer integrity, not for security.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// maxPutBytes is the largest object that one S3 PUT request can create.
	maxPutBytes = 5 << 30
	// maxErrorBodyBytes bounds how much of an S3 error response is read.
	maxErrorBodyBytes = 4 << 10
	putAttempts       = 3
	putBackoff        = time.Second
	// An attempt fails when it takes longer than putBaseTimeout plus the time
	// to send the file at minPutBytesPerSecond, so a stalled connection
	// cannot stop Kangal from exiting. For a 5 GiB file, one attempt can take
	// about 11.4 hours.
	putBaseTimeout       = 5 * time.Minute
	minPutBytesPerSecond = 128 << 10
)

// S3Put uploads one file to an Amazon S3 presigned PUT URL.
type S3Put struct {
	url         *url.URL
	client      *http.Client
	maxBytes    int64
	backoff     time.Duration
	baseTimeout time.Duration
}

// NewS3Put checks that raw is a presigned PUT URL to an Amazon S3 endpoint
// that has not expired at now. The URL is a credential: S3Put never puts its
// query string in a log message or an error.
func NewS3Put(raw string, now time.Time) (*S3Put, error) {
	u, err := parseS3URL(raw)
	if err != nil {
		return nil, err
	}
	if err := checkPresignedQuery(u, now); err != nil {
		return nil, err
	}
	return newS3Put(u, newHTTPClient()), nil
}

func newS3Put(u *url.URL, client *http.Client) *S3Put {
	return &S3Put{url: u, client: client, maxBytes: maxPutBytes, backoff: putBackoff, baseTimeout: putBaseTimeout}
}

// newHTTPClient returns a client without a total timeout, because a large
// upload can take a long time. It does not follow redirects: S3 sends a
// redirect when the URL names the wrong region, and the body cannot be sent
// again to a new location.
func newHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 2 * time.Minute
	transport.ExpectContinueTimeout = 5 * time.Second
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Destination returns the upload URL without its query string.
func (p *S3Put) Destination() string { return Redact(p.url) }

// Upload sends f in one PUT request. It sends Content-MD5, so S3 rejects a
// body that changed in transit. It tries again after a network error or an
// S3 5xx or 429 response, up to three attempts in total. Each attempt has a
// time limit that grows with the file size.
func (p *S3Put) Upload(ctx context.Context, f *os.File) error {
	name := f.Name()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("upload %s: %w", name, err)
	}
	size := info.Size()
	if size > p.maxBytes {
		return fmt.Errorf("upload %s: file is %d bytes; one S3 PUT accepts at most %d bytes", name, size, p.maxBytes)
	}
	md5Hash, sha256Hash := md5.New(), sha256.New() //nolint:gosec // See the import comment.
	if _, err := io.Copy(io.MultiWriter(md5Hash, sha256Hash), io.NewSectionReader(f, 0, size)); err != nil {
		return fmt.Errorf("upload %s: hash file: %w", name, err)
	}
	contentMD5 := base64.StdEncoding.EncodeToString(md5Hash.Sum(nil))
	timeout := p.baseTimeout + time.Duration(size/minPutBytesPerSecond)*time.Second

	var lastErr error
	for attempt := 1; attempt <= putAttempts; attempt++ {
		if attempt > 1 {
			if err := sleep(ctx, p.backoff<<(attempt-2)); err != nil {
				lastErr = errors.Join(lastErr, err)
				break
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		etag, retry, err := p.put(attemptCtx, f, size, contentMD5)
		// put does not retry after its own context fails. A per-attempt
		// timeout (not a cancelled parent) can succeed on a new attempt.
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = fmt.Errorf("attempt did not finish within %s: %w", timeout, err)
			retry = true
		}
		cancel()
		if err == nil {
			log.Info().
				Str("upload_file", name).
				Str("upload_destination", p.Destination()).
				Int64("upload_bytes", size).
				Str("upload_sha256", hex.EncodeToString(sha256Hash.Sum(nil))).
				Str("upload_etag", etag).
				Int("upload_attempts", attempt).
				Msg("file uploaded")
			return nil
		}
		lastErr = fmt.Errorf("attempt %d: %w", attempt, err)
		if !retry || attempt == putAttempts {
			break
		}
		log.Warn().Err(err).Int("upload_attempt", attempt).Str("upload_destination", p.Destination()).Msg("upload failed; trying again")
	}
	return fmt.Errorf("upload %s to %s: %w", name, p.Destination(), lastErr)
}

// put sends one PUT request. retry reports whether a new attempt can succeed.
func (p *S3Put) put(ctx context.Context, f *os.File, size int64, contentMD5 string) (etag string, retry bool, err error) {
	var body io.Reader = http.NoBody
	if size > 0 {
		body = io.NewSectionReader(f, 0, size)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, p.url.String(), body)
	if err != nil {
		// The cause can quote the URL, which includes the signature.
		return "", false, errors.New("build request")
	}
	req.ContentLength = size
	if size > 0 {
		// GetBody lets the transport send the body again on a new
		// connection when a reused connection was closed.
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(io.NewSectionReader(f, 0, size)), nil
		}
	}
	req.Header.Set("Content-MD5", contentMD5)
	// S3 can reject the request (for example, an expired URL) before the
	// body is sent.
	req.Header.Set("Expect", "100-continue")

	resp, err := p.client.Do(req)
	if err != nil {
		// A *url.Error repeats the full request URL, which includes the
		// signature. Keep only the cause.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return "", ctx.Err() == nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return resp.Header.Get("ETag"), false, nil
	}
	retry = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
	return "", retry, s3ResponseError(resp)
}

// s3ResponseError describes a failed S3 response by its status and the Code
// and Message of the S3 error document. It does not copy other fields,
// because some of them repeat parts of the request.
func s3ResponseError(resp *http.Response) error {
	var doc struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	if xml.Unmarshal(data, &doc) == nil && doc.Code != "" {
		return fmt.Errorf("S3 returned %s: %s: %s", resp.Status, doc.Code, doc.Message)
	}
	return fmt.Errorf("S3 returned %s", resp.Status)
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
