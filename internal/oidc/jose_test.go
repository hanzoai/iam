// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	policy "hanzo.ai/authz"

	"hanzo.ai/iam/pkg/schema"
)

// joseCert makes a Cert that holds its ML-DSA-65 key as an AKP JWK: the private JWK is
// what the deployment mounts, the public JWK is the row's published Certificate.
func joseCert(t *testing.T, name string) (*schema.Cert, *mldsa.PrivateKey) {
	t.Helper()
	sk, err := policy.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := json.Marshal(policy.PrivateJWK(name, sk))
	pub, _ := json.Marshal(policy.PublicJWK(name, sk.PublicKey()))
	c := &schema.Cert{Type: "jwk", CryptoAlgorithm: "ML-DSA-65", PrivateKey: string(priv), Certificate: string(pub)}
	c.Owner, c.Name = "admin", name
	return c, sk
}

func header(t *testing.T, tok string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(tok, ".", 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// A Cert that holds its key as an AKP JWK signs under the registered alg, publishes the
// registered JWK, and its tokens verify through the same path as every other cert; the
// first spelling keeps signing, publishing and verifying beside it.
func TestJOSECertSignsPublishesAndVerifiesBesideTheFirstSpelling(t *testing.T) {
	db := openTestDB(t)
	joseC, _ := joseCert(t, "cert-hanzo-pq")
	oldC := mldsaCert(t, "cert-hanzo")
	persistCert(t, db, joseC)
	persistCert(t, db, oldC)
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	mint := func(c *schema.Cert) string {
		s, err := NewSignerFromCert(c, testApp(), "https://hanzo.id")
		if err != nil {
			t.Fatal(err)
		}
		tok, err := s.Sign(testApp(), Identity{Id: "hanzo/alice", Email: "alice@hanzo.ai", Name: "alice"}, "openid", "", time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	jt, ot := mint(joseC), mint(oldC)
	if h := header(t, jt); h["alg"] != "ML-DSA-65" || h["kid"] != "cert-hanzo-pq" {
		t.Fatalf("registered token header = %v", h)
	}
	if h := header(t, ot); h["alg"] != "MLDSA65" || h["kid"] != "cert-hanzo" {
		t.Fatalf("first-spelling token header = %v", h)
	}
	for name, tok := range map[string]string{"registered": jt, "first spelling": ot} {
		if c, err := VerifyToken(context.Background(), db, tok); err != nil || c.Subject != "hanzo/alice" {
			t.Fatalf("%s token did not verify: %v", name, err)
		}
	}

	body, _, err := publish(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	var set struct{ Keys []map[string]any }
	if err := json.Unmarshal(body, &set); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, k := range set.Keys {
		kinds[k["kid"].(string)], _ = k["kty"].(string)
		for _, private := range []string{"priv", "d", "p", "q"} {
			if _, leaked := k[private]; leaked {
				t.Fatalf("the JWKS carries %q for %v", private, k["kid"])
			}
		}
	}
	if kinds["cert-hanzo-pq"] != "AKP" || kinds["cert-hanzo"] != "MLDSA" {
		t.Fatalf("published key types = %v", kinds)
	}
	for _, k := range set.Keys {
		if k["kid"] == "cert-hanzo-pq" && (k["alg"] != "ML-DSA-65" || k["use"] != "sig" || k["pub"] == "") {
			t.Fatalf("registered JWK = %v", k)
		}
	}
}

// A token's alg names the method that reads its key, and each method refuses the other
// spelling's key type: a registered-alg token under a first-spelling cert's kid, and the
// reverse, verify nothing.
func TestJOSEAndFirstSpellingKeysDoNotCross(t *testing.T) {
	db := openTestDB(t)
	joseC, joseKey := joseCert(t, "cert-hanzo-pq")
	oldC := mldsaCert(t, "cert-hanzo")
	persistCert(t, db, joseC)
	persistCert(t, db, oldC)
	now := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, now.Add(time.Minute))

	oldKey, err := parseMLDSA65PrivateKey(oldC.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*Signer{
		"registered alg under the first spelling's kid": {method: joseMethod, key: joseKey, kid: oldC.Name, alg: algJOSE, issuer: "https://hanzo.id"},
		"first spelling alg under the registered kid":   {method: SigningMethodMLDSA65, key: oldKey, kid: joseC.Name, alg: algMLDSA65, issuer: "https://hanzo.id"},
	} {
		tok, err := s.Sign(testApp(), Identity{Id: "hanzo/alice", Email: "alice@hanzo.ai", Name: "alice"}, "openid", "", time.Hour, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := VerifyToken(context.Background(), db, tok); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// The published half and the mounted half of a JOSE cert must describe one key.
func TestSigningHalvesAgreeForAJOSECert(t *testing.T) {
	c, _ := joseCert(t, "cert-hanzo-pq")
	if ok, err := SigningHalvesAgree(c); err != nil || !ok {
		t.Fatalf("a matching pair disagrees: %v", err)
	}
	other, _ := joseCert(t, "cert-hanzo-pq")
	c.PrivateKey = other.PrivateKey
	if ok, err := SigningHalvesAgree(c); ok || err != nil {
		t.Fatalf("a swapped private key agrees: ok=%v err=%v", ok, err)
	}
}
