// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package upload sends finished collection output to remote storage.
package upload

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// s3HostPattern matches Amazon S3 endpoint host names: path style
// (s3.amazonaws.com, s3.<region>.amazonaws.com, s3-<region>.amazonaws.com),
// virtual-hosted style (<bucket>.s3...), and the dualstack, accelerate,
// access point and VPC endpoint forms, in the aws and aws-cn partitions.
var s3HostPattern = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*\.)?s3([.-][a-z0-9-]+)*\.amazonaws\.com(\.cn)?$`)

// parseS3URL parses raw and checks that it is an https URL to an Amazon S3
// endpoint. Errors never contain the query string, because a presigned URL
// carries its signature there.
func parseS3URL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		// url.Parse errors quote the whole input, including the signature.
		return nil, errors.New("not a valid URL")
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%s: scheme must be https", Redact(u))
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s: user information is not allowed", Redact(u))
	}
	if !s3HostPattern.MatchString(strings.ToLower(u.Hostname())) {
		return nil, fmt.Errorf("%s: host is not an Amazon S3 endpoint", Redact(u))
	}
	return u, nil
}

// maxPresignSeconds is the longest expiry that SigV4 allows (7 days).
const maxPresignSeconds = 7 * 24 * 60 * 60

// checkPresignedQuery checks that u is a presigned URL that has not expired
// at now. SigV4 URLs give their expiry as X-Amz-Date plus X-Amz-Expires.
// SigV2 URLs give it as Expires (Unix seconds). SigV2 is accepted with a
// warning: AWS deprecated it, and buckets created after June 2020 reject it,
// but some tools (boto3 with the global endpoint) still make it by default.
func checkPresignedQuery(u *url.URL, now time.Time) error {
	q := u.Query()
	var expires time.Time
	switch {
	case q.Get("X-Amz-Signature") != "":
		// AWS4-HMAC-SHA256 (SigV4) or AWS4-ECDSA-P256-SHA256 (SigV4a, used by
		// Multi-Region Access Points); S3 checks the rest.
		if !strings.HasPrefix(q.Get("X-Amz-Algorithm"), "AWS4-") || q.Get("X-Amz-Credential") == "" {
			return fmt.Errorf("%s: X-Amz-Algorithm or X-Amz-Credential is missing or not valid", Redact(u))
		}
		signed, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
		if err != nil {
			return fmt.Errorf("%s: X-Amz-Date is missing or not valid", Redact(u))
		}
		seconds, err := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
		if err != nil || seconds <= 0 || seconds > maxPresignSeconds {
			return fmt.Errorf("%s: X-Amz-Expires is missing or not between 1 and %d", Redact(u), maxPresignSeconds)
		}
		expires = signed.Add(time.Duration(seconds) * time.Second)
		// Kangal sends only the body; S3 rejects a URL that also signed
		// headers such as Content-Type, after the whole collection.
		if headers := strings.ToLower(q.Get("X-Amz-SignedHeaders")); headers != "host" {
			return fmt.Errorf("%s: the URL signs headers %q; make a URL that signs only host", Redact(u), headers)
		}
	case q.Get("Signature") != "":
		seconds, err := strconv.ParseInt(q.Get("Expires"), 10, 64)
		if err != nil || seconds <= 0 {
			return fmt.Errorf("%s: Expires is missing or not valid", Redact(u))
		}
		expires = time.Unix(seconds, 0)
		log.Warn().Str("upload_destination", Redact(u)).Msg("SigV2 presigned URL: S3 buckets created after June 2020 reject SigV2; if the upload fails, make a SigV4 URL")
	default:
		return fmt.Errorf("%s: not a presigned URL (no X-Amz-Signature or Signature query parameter)", Redact(u))
	}
	if !now.Before(expires) {
		return fmt.Errorf("%s: presigned URL expired at %s", Redact(u), expires.UTC().Format(time.RFC3339))
	}
	return nil
}

// Redact returns u without its query string, fragment and user information,
// so it is safe to log.
func Redact(u *url.URL) string {
	if u == nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
