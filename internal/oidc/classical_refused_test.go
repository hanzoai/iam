// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hanzo.ai/iam/internal/keyring"
	"hanzo.ai/iam/pkg/schema"
)

// Every token this IAM accepts is ML-DSA-65. A token under any other algorithm is
// refused before a key is looked up, however well the rest of it is formed and
// whichever real signing cert its kid names: this is the verifier a downgrade or an
// algorithm-confusion attack would have to get past.
func TestVerifyToken_RefusesEveryAlgorithmButMLDSA65(t *testing.T) {
	db := openTestDB(t)
	base := time.Unix(1_800_000_000, 0)
	nowFuncSet(t, base.Add(time.Minute))
	cert := mldsaCert(t, "cert-hanzo")
	persistCert(t, db, cert)

	claims := jwt.MapClaims{
		"sub": "admin/root", "iss": "https://hanzo.id", "aud": "hanzo-console", "tokenType": "access-token",
		"iat": base.Unix(), "exp": base.Add(time.Hour).Unix(),
	}
	signed := func(method jwt.SigningMethod, key any) string {
		tok := jwt.NewWithClaims(method, claims)
		tok.Header["kid"] = "cert-hanzo"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatalf("sign %s: %v", method.Alg(), err)
		}
		return s
	}
	pub, err := certPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}

	// The control: the same claims under the real key verify.
	good := signed(SigningMethodMLDSA65, sharedKeyOf(t, cert))
	if _, err := verifyToken(context.Background(), db, good); err != nil {
		t.Fatalf("the control token was refused: %v", err)
	}

	rsaKey := sharedKey(t)
	forged := map[string]string{
		"RS256 under an RSA key":       signed(jwt.SigningMethodRS256, rsaKey),
		"RS512 under an RSA key":       signed(jwt.SigningMethodRS512, rsaKey),
		"HS256 keyed by the pub bytes": signed(jwt.SigningMethodHS256, pub.Bytes()),
		"none":                         signed(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType),
	}
	// A header rewritten to the retired spelling, and to the right name in the wrong case.
	parts := strings.Split(good, ".")
	for _, alg := range []string{"MLDSA65", "ml-dsa-65", "ML-DSA-44", "ML-DSA-87"} {
		header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": "cert-hanzo"})
		forged["header "+alg] = base64.RawURLEncoding.EncodeToString(header) + "." + parts[1] + "." + parts[2]
	}
	// An HS256 token whose MAC is computed by hand over the header and claims.
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT", "kid": "cert-hanzo"})
	h := base64.RawURLEncoding.EncodeToString(hdr)
	mac := hmac.New(sha256.New, pub.Bytes())
	mac.Write([]byte(h + "." + parts[1]))
	forged["hand-built HS256"] = h + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	for name, tok := range forged {
		if _, err := verifyToken(context.Background(), db, tok); err == nil {
			t.Errorf("%s: a token under another algorithm was accepted", name)
		}
	}
}

// A cert row left from before the cutover — RS256, with a key mounted — is not a
// signing key: it is not in the JWKS, a token under its kid is refused, and nothing
// builds a Signer from it.
func TestStaleClassicalCertSignsAndPublishesNothing(t *testing.T) {
	app, db := newServer(t)
	seedMLDSACert(t, db, "cert-pq")

	stale := &schema.Cert{CryptoAlgorithm: "RS256", PrivateKey: rsaKeyToPEM(t, sharedKey(t))}
	stale.Owner, stale.Name = "admin", "cert-stale"
	persistCert(t, db, stale)
	t.Cleanup(func() { keyring.Forget("cert-stale") })

	_, body := do(t, app, formReqNoBody("GET", PathJWKS))
	if hasKid(t, body, "cert-stale") {
		t.Fatal("a classical cert is published in the JWKS")
	}
	if !hasKid(t, body, "cert-pq") {
		t.Fatal("the ML-DSA-65 cert is missing from the JWKS")
	}
	for _, banned := range []string{`"RSA"`, `"EC"`, `"x5c"`, `"RS256"`, `"ES256"`, `"MLDSA`} {
		if strings.Contains(string(body), banned) {
			t.Errorf("the JWKS carries %s", banned)
		}
	}
	if _, err := NewSignerFromCert(stale, "https://hanzo.id"); err == nil {
		t.Fatal("a signer was built from a classical cert")
	}
	if Publishes(stale) {
		t.Fatal("Publishes reports a classical cert")
	}
}

// sharedKeyOf reads back the ML-DSA-65 key a test cert holds.
func sharedKeyOf(t *testing.T, c *schema.Cert) any {
	t.Helper()
	k, err := parseMLDSAPrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
