// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNewUploader(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	const secret = "sigsecret"
	valid := "https://bucket.s3.us-east-1.amazonaws.com/case/a.tar?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID&X-Amz-SignedHeaders=host&X-Amz-Date=20261116T110000Z&X-Amz-Expires=7200&X-Amz-Signature=" + secret
	expired := "https://bucket.s3.us-east-1.amazonaws.com/case/a.tar?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID&X-Amz-SignedHeaders=host&X-Amz-Date=20261116T100000Z&X-Amz-Expires=60&X-Amz-Signature=" + secret
	tests := []struct {
		name       string
		opts       Opts
		wantUpload bool
		wantErr    string
	}{
		{name: "no upload"},
		{name: "url without flag does not upload", opts: Opts{S3PutURL: valid}},
		{name: "upload", opts: Opts{S3Upload: true, S3PutURL: valid}, wantUpload: true},
		{name: "upload with out", opts: Opts{S3Upload: true, S3PutURL: valid, OutPath: "x"}, wantUpload: true},
		{name: "flag without url", opts: Opts{S3Upload: true}, wantErr: "--s3-upload needs the presigned PUT URL in KANGAL_S3_PUT_URL"},
		{name: "keep local alone", opts: Opts{KeepLocal: true, S3PutURL: valid}, wantErr: "--keep-local needs --s3-upload"},
		{name: "with tcp", opts: Opts{S3Upload: true, S3PutURL: valid, TCPAddr: "127.0.0.1:9000"}, wantErr: "--tcp"},
		{name: "with no archive", opts: Opts{S3Upload: true, S3PutURL: valid, NoArchive: true}, wantErr: "--no-archive"},
		{name: "with split size", opts: Opts{S3Upload: true, S3PutURL: valid, SplitSize: 1 << 20}, wantErr: "--split-size"},
		{name: "expired url", opts: Opts{S3Upload: true, S3PutURL: expired}, wantErr: "KANGAL_S3_PUT_URL: https://bucket.s3.us-east-1.amazonaws.com/case/a.tar: presigned URL expired"},
		{name: "not s3", opts: Opts{S3Upload: true, S3PutURL: "https://example.com/a.tar?X-Amz-Signature=" + secret}, wantErr: "not an Amazon S3 endpoint"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			uploader, err := newUploader(test.opts, now)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("newUploader() error = %v, want %q", err, test.wantErr)
				}
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error contains the signature: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("newUploader() error = %v", err)
			}
			if (uploader != nil) != test.wantUpload {
				t.Errorf("uploader = %v, want set %v", uploader, test.wantUpload)
			}
		})
	}
}

func TestTakeS3PutURL(t *testing.T) {
	for _, value := range []string{"", "env-url"} {
		t.Setenv(s3PutURLEnv, value)
		if got := takeS3PutURL(); got != value {
			t.Errorf("takeS3PutURL() = %q, want %q", got, value)
		}
		// Commands that Kangal starts must not inherit the credential.
		if v, ok := os.LookupEnv(s3PutURLEnv); ok {
			t.Errorf("%s still set to %q after takeS3PutURL", s3PutURLEnv, v)
		}
	}
}

func TestUploadFlags(t *testing.T) {
	if collectCmd.Flags().Lookup("s3-put-url") != nil {
		t.Error("--s3-put-url exists; the URL must come only from KANGAL_S3_PUT_URL")
	}
	flag := collectCmd.Flags().Lookup("s3-upload")
	if flag == nil || flag.DefValue != "false" {
		t.Fatalf("--s3-upload = %v, want a boolean flag that defaults to false", flag)
	}
}

func TestRedactURLQueries(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "pflag error", in: `unknown shorthand flag: 's' in -s3-put-url=https://b.s3.amazonaws.com/k.tar?X-Amz-Signature=sigsecret&X-Amz-Date=1`, want: `unknown shorthand flag: 's' in -s3-put-url=https://b.s3.amazonaws.com/k.tar?<redacted>`},
		{name: "upper case scheme", in: `bad HTTPS://b.s3.amazonaws.com/k?X-Amz-Signature=sigsecret`, want: `bad HTTPS://b.s3.amazonaws.com/k?<redacted>`},
		{name: "quoted, two urls", in: `"https://a/x?sigsecret" and http://b/y?sigsecret`, want: `"https://a/x?<redacted>" and http://b/y?<redacted>`},
		{name: "apostrophe in path", in: `-s3-put-url=https://b.s3.amazonaws.com/host's.tar?X-Amz-Signature=sigsecret`, want: `-s3-put-url=https://b.s3.amazonaws.com/host's.tar?<redacted>`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := redactURLQueries(errors.New(test.in)).Error()
			if got != test.want {
				t.Errorf("redactURLQueries(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}
	plain := errors.New("no URL here")
	if redactURLQueries(plain) != plain {
		t.Error("redactURLQueries() changed an error without a URL query")
	}
	if redactURLQueries(nil) != nil {
		t.Error("redactURLQueries(nil) != nil")
	}
}

func TestNewUploaderSudoHint(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	for _, sudoUser := range []string{"", "analyst"} {
		t.Setenv("SUDO_USER", sudoUser)
		_, err := newUploader(Opts{S3Upload: true}, now)
		if err == nil {
			t.Fatal("newUploader() error = nil, want missing-URL error")
		}
		if got, want := strings.Contains(err.Error(), "sudo -E"), sudoUser != ""; got != want {
			t.Errorf("SUDO_USER=%q: error %q mentions sudo -E = %v, want %v", sudoUser, err, got, want)
		}
	}
}

func TestHighlightRespectsNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if got := highlight("note"); got != "note" {
		t.Errorf("highlight() = %q with NO_COLOR, want plain text", got)
	}
}
