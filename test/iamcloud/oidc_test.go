// Package iamcloud checks the live IAM-to-Cloud OIDC contract on loopback.
package iamcloud

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	policy "hanzo.ai/authz"
)

const (
	clientID     = "smoke-client"
	clientSecret = "smoke-client-secret"
	redirectURI  = "http://127.0.0.1:9876/callback"
)

var rawURL = base64.RawURLEncoding
var errExpiredToken = errors.New("access token has expired")
var errBadSignature = errors.New("access token signature does not verify")

type jwks struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	KID string `json:"kid"`
	KTY string `json:"kty"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`
}

func TestCloudKMSOIDC(t *testing.T) {
	iamURL, cloudURL := os.Getenv("IAM_SMOKE_URL"), os.Getenv("CLOUD_SMOKE_URL")
	signingKeyPath := os.Getenv("IAM_SMOKE_SIGNING_KEY")
	if iamURL == "" || cloudURL == "" || signingKeyPath == "" {
		t.Skip("set IAM_SMOKE_URL, CLOUD_SMOKE_URL and IAM_SMOKE_SIGNING_KEY for the live loopback test")
	}
	for _, origin := range []string{iamURL, cloudURL} {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" ||
			u.Port() == "" || origin != "http://"+u.Host {
			t.Fatalf("expected a loopback origin with a port, got %q", origin)
		}
	}

	client := &http.Client{
		Transport: &http.Transport{},
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	var discovery struct {
		Issuer string `json:"issuer"`
		JWKS   string `json:"jwks_uri"`
		Token  string `json:"token_endpoint"`
	}
	decode(t, request(t, client, "discovery", http.MethodGet, iamURL+"/.well-known/openid-configuration", "", "", "", 200), &discovery)
	if discovery.Issuer != iamURL || discovery.JWKS != iamURL+"/v1/iam/.well-known/jwks" ||
		discovery.Token != iamURL+"/v1/iam/oauth/token" {
		t.Fatalf("unexpected OIDC discovery: %+v", discovery)
	}
	t.Log("OIDC discovery returned the loopback issuer, JWKS and token endpoints")

	var keys jwks
	decode(t, request(t, client, "JWKS", http.MethodGet, discovery.JWKS, "", "", "", 200), &keys)

	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		t.Fatal(err)
	}
	verifier := rawURL.EncodeToString(entropy[:])
	challenge := sha256.Sum256([]byte(verifier))
	payload, err := json.Marshal(map[string]string{
		"type": "code", "organization": "smoke-org", "username": "smoke-user@example.test",
		"password": "local-fixture-password", "clientId": clientID, "redirectUri": redirectURI,
		"scope": "openid profile", "codeChallenge": rawURL.EncodeToString(challenge[:]),
		"codeChallengeMethod": "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	var login struct {
		Data   string `json:"data"`
		Status string `json:"status"`
	}
	decode(t, request(t, client, "PKCE login", http.MethodPost, iamURL+"/v1/iam/login", "application/json", string(payload), "", 200), &login)
	if login.Status != "ok" || login.Data == "" {
		t.Fatalf("PKCE login returned status %q and no usable authorization code", login.Status)
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {login.Data}, "client_id": {clientID},
		"client_secret": {clientSecret}, "redirect_uri": {redirectURI}, "code_verifier": {verifier},
	}
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	decode(t, request(t, client, "PKCE exchange", http.MethodPost, discovery.Token,
		"application/x-www-form-urlencoded", form.Encode(), "", 200), &tokens)

	now := time.Now()
	public, err := verifyAccessToken(tokens.AccessToken, keys, now)
	if err != nil {
		t.Fatalf("verify access token against the IAM JWKS: %v", err)
	}
	jwt := strings.Split(tokens.AccessToken, ".")

	var claims map[string]json.RawMessage
	decode(t, decodeSegment(t, jwt[1]), &claims)
	var issuer, subject string
	decode(t, claims["iss"], &issuer)
	decode(t, claims["sub"], &subject)
	if issuer != iamURL || subject != "smoke-org/smoke-user" {
		t.Fatalf("unexpected issuer or organization subject: %q, %q", issuer, subject)
	}
	t.Log("PKCE exchange minted an organization token that verifies against the published JWKS")

	kms := cloudURL + "/v1/kms/orgs/smoke-org/secrets"
	request(t, client, "valid token", http.MethodGet, kms, "", "", tokens.AccessToken, 200)

	// Sign the expired fixture with the same local key. Cloud must reject it
	// because of its expiry, independently of the invalid-signature case.
	keyBytes, err := os.ReadFile(signingKeyPath)
	if err != nil {
		t.Fatalf("read fixture signing key: %v", err)
	}
	fixture, err := policy.ParseJWK(keyBytes)
	if err != nil {
		t.Fatalf("parse fixture signing key: %v", err)
	}
	signingKey, err := fixture.PrivateKey()
	if err != nil || !public.Equal(signingKey.PublicKey()) {
		t.Fatal("fixture signing key does not match the IAM JWKS")
	}
	tampered, expired := rejectedTokenFixtures(t, tokens.AccessToken, signingKey, now)
	request(t, client, "tampered token", http.MethodGet, kms, "", "", tampered, 403)
	request(t, client, "expired token", http.MethodGet, kms, "", "", expired, 403)
}

func TestJWKSAccessTokenVerification(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	published := policy.PublicJWK("fixture", key.PublicKey())
	document := jwks{Keys: []jwk{{KID: published.Kid, KTY: published.Kty, Alg: published.Alg, Pub: published.Pub}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/jwks" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(document); err != nil {
			t.Errorf("serve JWKS: %v", err)
		}
	}))
	defer server.Close()

	var keys jwks
	decode(t, request(t, server.Client(), "fixture JWKS", http.MethodGet, server.URL+"/jwks", "", "", "", 200), &keys)
	now := time.Unix(1_800_000_000, 0)
	header := rawURL.EncodeToString([]byte(`{"alg":"ML-DSA-65","kid":"fixture"}`))
	claims, err := json.Marshal(map[string]int64{"exp": now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	valid := signToken(t, header, claims, key)
	public, err := verifyAccessToken(valid, keys, now)
	if err != nil {
		t.Fatalf("verify valid token: %v", err)
	}
	if !public.Equal(key.PublicKey()) {
		t.Fatal("verification selected the wrong key")
	}

	tampered, expired := rejectedTokenFixtures(t, valid, key, now)
	if _, err := verifyAccessToken(tampered, keys, now); !errors.Is(err, errBadSignature) {
		t.Errorf("tampered signature: got %v, want a signature failure", err)
	}
	if _, err := verifyAccessToken(expired, keys, now); !errors.Is(err, errExpiredToken) {
		t.Errorf("expired token: got %v, want expiry failure after signature verification", err)
	}
	// A token under any other algorithm header is refused before a key is read.
	for _, alg := range []string{"RS256", "ES256", "HS256", "none", "MLDSA65"} {
		other := rawURL.EncodeToString([]byte(`{"alg":"` + alg + `","kid":"fixture"}`))
		if _, err := verifyAccessToken(signToken(t, other, claims, key), keys, now); err == nil {
			t.Errorf("a token with alg %q was accepted", alg)
		}
	}
}

func verifyAccessToken(token string, keys jwks, now time.Time) (*mldsa.PublicKey, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("access token is not a compact JWT")
	}
	headerBytes, err := rawURL.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("parse JWT header: %w", err)
	}
	if header.Alg != policy.AlgMLDSA65 || header.KID == "" {
		return nil, errors.New("expected an ML-DSA-65 access token with a key ID")
	}
	var public *mldsa.PublicKey
	for _, key := range keys.Keys {
		if key.KID != header.KID {
			continue
		}
		public, err = policy.JWK{Kty: key.KTY, Alg: key.Alg, Pub: key.Pub}.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("read the JWKS key: %w", err)
		}
		break
	}
	if public == nil {
		return nil, errors.New("access token key is absent from JWKS")
	}
	signature, err := rawURL.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode JWT signature: %w", err)
	}
	if err := mldsa.Verify(public, []byte(parts[0]+"."+parts[1]), signature, nil); err != nil {
		return nil, errBadSignature
	}
	payload, err := rawURL.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT claims: %w", err)
	}
	var claims struct {
		ExpiresAt int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parse JWT claims: %w", err)
	}
	if claims.ExpiresAt <= now.Unix() {
		return nil, errExpiredToken
	}
	return public, nil
}

func rejectedTokenFixtures(t *testing.T, valid string, key *mldsa.PrivateKey, now time.Time) (string, string) {
	t.Helper()
	parts := strings.Split(valid, ".")
	signature := decodeSegment(t, parts[2])
	signature[0] ^= 1
	tampered := parts[0] + "." + parts[1] + "." + rawURL.EncodeToString(signature)

	var claims map[string]json.RawMessage
	decode(t, decodeSegment(t, parts[1]), &claims)
	for name, value := range map[string]int64{
		"exp": now.Add(-time.Hour).Unix(),
		"iat": now.Add(-2 * time.Hour).Unix(),
		"nbf": now.Add(-2 * time.Hour).Unix(),
	} {
		claims[name] = json.RawMessage(strconv.FormatInt(value, 10))
	}
	expiredClaims, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return tampered, signToken(t, parts[0], expiredClaims, key)
}

func signToken(t *testing.T, header string, claims []byte, key *mldsa.PrivateKey) string {
	t.Helper()
	body := header + "." + rawURL.EncodeToString(claims)
	signature, err := key.Sign(nil, []byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + rawURL.EncodeToString(signature)
}

func request(t *testing.T, client *http.Client, name, method, endpoint, contentType, body, bearer string, want int) []byte {
	t.Helper()
	req, err := http.NewRequest(method, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("%s: HTTP %d, want %d", name, resp.StatusCode, want)
	}
	t.Logf("%s: HTTP %d", name, resp.StatusCode)
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("%s: read response: %v", name, err)
	}
	return data
}

func decode(t *testing.T, input []byte, target any) {
	t.Helper()
	if err := json.NewDecoder(bytes.NewReader(input)).Decode(target); err != nil {
		t.Fatalf("decode response: %v", err)
	}
}

func decodeSegment(t *testing.T, input string) []byte {
	t.Helper()
	data, err := rawURL.DecodeString(input)
	if err != nil {
		t.Fatalf("decode base64url segment: %v", err)
	}
	return data
}
