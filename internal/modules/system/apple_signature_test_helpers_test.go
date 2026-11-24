// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

import (
	"context"
	"errors"

	"github.com/DataDog/kangal/internal/collection"
)

// The parent mock does not call the child-only Apple verification API.
func (*prefTestSign) VerifyAppleBundle(context.Context, string) (collection.AppleSignatureResult, error) {
	return collection.AppleSignatureResult{}, errors.New("unexpected parent Apple verification call")
}

func (*prefTestSign) VerifyAppleFile(context.Context, collection.FileReference) (collection.AppleSignatureResult, error) {
	return collection.AppleSignatureResult{}, errors.New("unexpected file Apple verification call")
}
