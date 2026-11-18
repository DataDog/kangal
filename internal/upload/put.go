// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package upload

import (
	"context"
	"crypto/sha1" //nolint:gosec // SHA-1 is Kangal's file hash convention for evidence identity.
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/crc64"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/output"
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

// crc64NVME is the CRC-64/NVME table. S3 computes this full-object checksum
// for every upload and returns it in the x-amz-checksum-crc64nvme header.
var crc64NVME = crc64.MakeTable(0x9a6c9329ac4bc9b5)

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

// Upload sends f in one PUT request. It returns the SHA-1 of f, the
// CRC-64/NVME checksum of f, and the checksum that S3 returned. Verified is
// true when the two checksums match. A match proves that S3 stored the same
// bytes. It tries again after a network error or an
// S3 5xx or 429 response, up to three attempts in total. Each attempt has a
// time limit that grows with the file size.
func (p *S3Put) Upload(ctx context.Context, f *os.File) (output.UploadResult, error) {
	name, dest := f.Name(), Redact(p.url)
	info, err := f.Stat()
	if err != nil {
		return output.UploadResult{}, fmt.Errorf("upload %s: %w", name, err)
	}
	size := info.Size()
	if size > p.maxBytes {
		return output.UploadResult{}, fmt.Errorf("upload %s: file is %d bytes; one S3 PUT accepts at most %d bytes", name, size, p.maxBytes)
	}
	crcHash, sha1Hash := crc64.New(crc64NVME), sha1.New() //nolint:gosec // See the import comment.
	if _, err := io.Copy(io.MultiWriter(crcHash, sha1Hash), io.NewSectionReader(f, 0, size)); err != nil {
		return output.UploadResult{}, fmt.Errorf("upload %s: hash file: %w", name, err)
	}
	var crc [8]byte
	binary.BigEndian.PutUint64(crc[:], crcHash.Sum64())
	localCRC := base64.StdEncoding.EncodeToString(crc[:])
	timeout := p.baseTimeout + time.Duration(size/minPutBytesPerSecond)*time.Second

	var lastErr error
	for attempt := 1; attempt <= putAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return output.UploadResult{}, fmt.Errorf("upload %s to %s: %w", name, dest, errors.Join(lastErr, ctx.Err()))
			case <-time.After(p.backoff << (attempt - 2)):
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		remoteCRC, retry, err := p.put(attemptCtx, f, size)
		// put does not retry after its own context fails. A per-attempt
		// timeout (not a cancelled parent) can succeed on a new attempt.
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = fmt.Errorf("attempt did not finish within %s: %w", timeout, err)
			retry = true
		}
		cancel()
		if err == nil {
			result := output.UploadResult{
				SHA1:           hex.EncodeToString(sha1Hash.Sum(nil)),
				LocalChecksum:  localCRC,
				RemoteChecksum: remoteCRC,
				Verified:       remoteCRC == localCRC,
			}
			log.Debug().
				Str("upload_file", name).
				Str("upload_destination", dest).
				Int64("upload_bytes", size).
				Str("upload_sha1", result.SHA1).
				Str("upload_crc64nvme", localCRC).
				Str("s3_crc64nvme", remoteCRC).
				Bool("upload_verified", result.Verified).
				Int("upload_attempts", attempt).
				Msg("file uploaded")
			return result, nil
		}
		// Keep the error of each attempt: earlier attempts can give a
		// different reason than the last one. "; " keeps the error on one
		// line.
		if lastErr == nil {
			lastErr = fmt.Errorf("attempt %d: %w", attempt, err)
		} else {
			lastErr = fmt.Errorf("%w; attempt %d: %w", lastErr, attempt, err)
		}
		if !retry || attempt == putAttempts {
			break
		}
		log.Debug().Err(err).Int("upload_attempt", attempt).Str("upload_destination", dest).Msg("upload failed; trying again")
	}
	return output.UploadResult{}, fmt.Errorf("upload %s to %s: %w", name, dest, lastErr)
}

// put sends one PUT request. It returns the CRC-64/NVME checksum that S3
// reports, empty if S3 sends none. retry reports whether a new attempt can
// succeed.
func (p *S3Put) put(ctx context.Context, f *os.File, size int64) (remoteCRC string, retry bool, err error) {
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
		return resp.Header.Get("x-amz-checksum-crc64nvme"), false, nil
	}
	retry = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
	return "", retry, p.s3ResponseError(resp)
}

// s3ResponseError describes a failed S3 response by its status and the Code
// and Message of the S3 error document. It does not copy other fields,
// because some of them repeat parts of the request, and it removes the URL's
// query values (signature, credential, token) if the message repeats them.
func (p *S3Put) s3ResponseError(resp *http.Response) error {
	var doc struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	if xml.Unmarshal(data, &doc) == nil && doc.Code != "" {
		return fmt.Errorf("S3 returned %s: %s: %s", resp.Status, doc.Code, p.redactQueryValues(doc.Message))
	}
	return fmt.Errorf("S3 returned %s", resp.Status)
}

// redactQueryValues replaces each query value of the upload URL in s.
func (p *S3Put) redactQueryValues(s string) string {
	for _, values := range p.url.Query() {
		for _, v := range values {
			if len(v) >= 8 {
				s = strings.ReplaceAll(s, v, "<redacted>")
			}
		}
	}
	return s
}
