// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package upload

import (
	"strings"
	"testing"
	"time"
)

const testSignature = "0123456789abcdefsecret"

func TestParseS3URLHost(t *testing.T) {
	tests := []struct {
		host string
		ok   bool
	}{
		{host: "s3.amazonaws.com", ok: true},
		{host: "bucket.s3.amazonaws.com", ok: true},
		{host: "my.bucket.s3.us-east-1.amazonaws.com", ok: true},
		{host: "s3-us-west-2.amazonaws.com", ok: true},
		{host: "bucket.s3.cn-north-1.amazonaws.com.cn", ok: true},
		{host: "mfzwi23gnjvgw.mrap.accesspoint.s3-global.amazonaws.com", ok: true},
		{host: "s3.amazonaws.com.evil.example", ok: false},
		{host: "evils3.amazonaws.com", ok: false},
		{host: "example.com", ok: false},
	}
	for _, test := range tests {
		t.Run(test.host, func(t *testing.T) {
			_, err := parseS3URL("https://" + test.host + "/key?X-Amz-Signature=" + testSignature)
			if (err == nil) != test.ok {
				t.Fatalf("parseS3URL(%s) error = %v, want ok %v", test.host, err, test.ok)
			}
			if err != nil && strings.Contains(err.Error(), testSignature) {
				t.Errorf("error contains the signature: %v", err)
			}
		})
	}
}

func TestParseS3URLRejects(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "http", raw: "http://bucket.s3.amazonaws.com/k?Signature=" + testSignature, wantErr: "https"},
		{name: "user info", raw: "https://u:p@bucket.s3.amazonaws.com/k?Signature=" + testSignature, wantErr: "user information"},
		{name: "bad url", raw: "https://bucket.s3.amazonaws.com/%zz?Signature=" + testSignature, wantErr: "not a valid URL"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseS3URL(test.raw)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("parseS3URL() error = %v, want %q", err, test.wantErr)
			}
			if strings.Contains(err.Error(), testSignature) || strings.Contains(err.Error(), "u:p") {
				t.Errorf("error contains secret query or user data: %v", err)
			}
		})
	}
}

func TestNewS3PutChecksSignatureAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	base := "https://bucket.s3.us-east-1.amazonaws.com/case/host.tar?"
	const v4 = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID%2F20261116%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-SignedHeaders=host&"
	tests := []struct {
		name    string
		query   string
		wantErr string
	}{
		{name: "sigv4 valid", query: v4 + "X-Amz-Date=20261116T110000Z&X-Amz-Expires=7200&X-Amz-Signature=" + testSignature},
		{name: "sigv4 expired", query: v4 + "X-Amz-Date=20261116T100000Z&X-Amz-Expires=3600&X-Amz-Signature=" + testSignature, wantErr: "expired at 2026-11-16T11:00:00Z"},
		{name: "sigv4 no date", query: v4 + "X-Amz-Expires=3600&X-Amz-Signature=" + testSignature, wantErr: "X-Amz-Date"},
		{name: "sigv4 signs content-type", query: "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID&X-Amz-Date=20261116T110000Z&X-Amz-Expires=7200&X-Amz-SignedHeaders=content-type%3Bhost&X-Amz-Signature=" + testSignature, wantErr: "signs only host"},
		{name: "sigv4a valid", query: "X-Amz-Algorithm=AWS4-ECDSA-P256-SHA256&X-Amz-Credential=AKID&X-Amz-Region-Set=%2A&X-Amz-SignedHeaders=host&X-Amz-Date=20261116T110000Z&X-Amz-Expires=7200&X-Amz-Signature=" + testSignature},
		{name: "sigv4 no credential", query: "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host&X-Amz-Date=20261116T110000Z&X-Amz-Expires=60&X-Amz-Signature=" + testSignature, wantErr: "X-Amz-Credential"},
		{name: "sigv4 expiry over 7 days", query: v4 + "X-Amz-Date=20261116T110000Z&X-Amz-Expires=604801&X-Amz-Signature=" + testSignature, wantErr: "not between 1 and 604800"},
		{name: "sigv2 valid", query: "AWSAccessKeyId=AKID&Expires=1794834000&Signature=" + testSignature},
		{name: "sigv2 expired", query: "AWSAccessKeyId=AKID&Expires=1794830400&Signature=" + testSignature, wantErr: "expired at 2026-11-16T12:00:00Z"},
		{name: "not presigned", query: "versionId=1", wantErr: "not a presigned URL"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, err := NewS3Put(base+test.query, now)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("NewS3Put() error = %v", err)
				}
				if got, want := Redact(p.url), "https://bucket.s3.us-east-1.amazonaws.com/case/host.tar"; got != want {
					t.Errorf("Redact() = %q, want %q", got, want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("NewS3Put() error = %v, want %q", err, test.wantErr)
			}
			if strings.Contains(err.Error(), testSignature) {
				t.Errorf("error contains the signature: %v", err)
			}
		})
	}
}
