// Package iamcloud checks the live IAM-to-Cloud OIDC contract on loopback.
package iamcloud

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	clientID     = "smoke-client"
	clientSecret = "smoke-client-secret"
	redirectURI  = "http://127.0.0.1:9876/callback"
)

var rawURL = base64.RawURLEncoding

func TestCloudKMSOIDC(t *testing.T) {
	iamURL, cloudURL := os.Getenv("IAM_SMOKE_URL"), os.Getenv("CLOUD_SMOKE_URL")
	if iamURL == "" && cloudURL == "" {
		t.Skip("set IAM_SMOKE_URL and CLOUD_SMOKE_URL for the live loopback test")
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

	var keys struct {
		Keys []struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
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

	jwt := strings.Split(tokens.AccessToken, ".")
	if len(jwt) != 3 {
		t.Fatal("access token is not a compact JWT")
	}
	var header struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	decode(t, decodeSegment(t, jwt[0]), &header)
	if header.Alg != "RS256" || header.KID == "" {
		t.Fatal("expected an RS256 access token with a key ID")
	}
	var public *rsa.PublicKey
	for _, key := range keys.Keys {
		if key.KID == header.KID && key.KTY == "RSA" {
			e := new(big.Int).SetBytes(decodeSegment(t, key.E))
			if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
				t.Fatal("invalid RSA exponent in JWKS")
			}
			public = &rsa.PublicKey{N: new(big.Int).SetBytes(decodeSegment(t, key.N)), E: int(e.Int64())}
			break
		}
	}
	if public == nil {
		t.Fatal("access token key is absent from JWKS")
	}
	digest := sha256.Sum256([]byte(jwt[0] + "." + jwt[1]))
	signature := decodeSegment(t, jwt[2])
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("verify access token against the IAM JWKS: %v", err)
	}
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
	signature[0] ^= 1
	tampered := jwt[0] + "." + jwt[1] + "." + rawURL.EncodeToString(signature)
	request(t, client, "tampered token", http.MethodGet, kms, "", "", tampered, 403)

	// Sign the expired fixture with the same local key. Cloud must reject it
	// because of its expiry, independently of the invalid-signature case.
	keyBytes, err := os.ReadFile(os.Getenv("IAM_SMOKE_SIGNING_KEY"))
	if err != nil {
		t.Fatalf("read fixture signing key: %v", err)
	}
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		t.Fatal("invalid fixture PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse fixture signing key: %v", err)
	}
	signingKey, ok := key.(*rsa.PrivateKey)
	if !ok || !public.Equal(&signingKey.PublicKey) {
		t.Fatal("fixture signing key does not match the IAM JWKS")
	}
	now := time.Now()
	for name, value := range map[string]int64{
		"exp": now.Add(-time.Hour).Unix(),
		"iat": now.Add(-2 * time.Hour).Unix(),
		"nbf": now.Add(-2 * time.Hour).Unix(),
	} {
		claims[name], err = json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
	}
	expiredClaims, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	expiredBody := jwt[0] + "." + rawURL.EncodeToString(expiredClaims)
	expiredDigest := sha256.Sum256([]byte(expiredBody))
	expiredSignature, err := rsa.SignPKCS1v15(rand.Reader, signingKey, crypto.SHA256, expiredDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	request(t, client, "expired token", http.MethodGet, kms, "", "",
		expiredBody+"."+rawURL.EncodeToString(expiredSignature), 403)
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
