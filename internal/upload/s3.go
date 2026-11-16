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

// checkPresignedQuery checks that u is a SigV4 presigned URL that has not
// expired at now. SigV2 URLs are rejected: SigV2 signs Content-MD5, so S3
// would reject the upload only after the whole collection.
func checkPresignedQuery(u *url.URL, now time.Time) error {
	q := u.Query()
	if q.Get("X-Amz-Signature") == "" {
		if q.Get("Signature") != "" {
			return fmt.Errorf("%s: SigV2 presigned URLs are not supported; make a SigV4 URL", Redact(u))
		}
		return fmt.Errorf("%s: not a presigned URL (no X-Amz-Signature query parameter)", Redact(u))
	}
	signed, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
	if err != nil {
		return fmt.Errorf("%s: X-Amz-Date is missing or not valid", Redact(u))
	}
	seconds, err := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
	if err != nil || seconds <= 0 || seconds > maxPresignSeconds {
		return fmt.Errorf("%s: X-Amz-Expires is missing or not between 1 and %d", Redact(u), maxPresignSeconds)
	}
	expires := signed.Add(time.Duration(seconds) * time.Second)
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
