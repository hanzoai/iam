// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package server_test

import (
	"testing"

	iamserver "hanzo.ai/iam/server"
)

// Default CryptoPolicy is Pure-PQ MLDSA65 (AllowLegacyClassicalCrypto=false),
// and hosts may explicitly opt into legacy classical crypto during rotation.
func TestCryptoPolicy_DefaultAndExplicitOptIn(t *testing.T) {
	if got := iamserver.CurrentCryptoPolicy(); got.AllowLegacyClassicalCrypto {
		t.Fatal("default server CryptoPolicy must have AllowLegacyClassicalCrypto=false")
	}
	t.Cleanup(func() { iamserver.SetCryptoPolicy(iamserver.CryptoPolicy{}) })

	iamserver.SetCryptoPolicy(iamserver.CryptoPolicy{AllowLegacyClassicalCrypto: true})
	if got := iamserver.CurrentCryptoPolicy(); !got.AllowLegacyClassicalCrypto {
		t.Fatal("SetCryptoPolicy(AllowLegacyClassicalCrypto=true) did not take effect")
	}

	iamserver.SetCryptoPolicy(iamserver.CryptoPolicy{})
	if got := iamserver.CurrentCryptoPolicy(); got.AllowLegacyClassicalCrypto {
		t.Fatal("resetting CryptoPolicy to zero value did not disable legacy classical crypto")
	}
}

func TestReadBufferSize_AccommodatesMLDSA65Bearer(t *testing.T) {
	if iamserver.ReadBufferSize < 16*1024 {
		t.Fatalf("ReadBufferSize = %d, want >= 16384 for ML-DSA-65 bearer headers", iamserver.ReadBufferSize)
	}
}
