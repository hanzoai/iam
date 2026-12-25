package oidc

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An issuer that serves no post-quantum group is refused, except GitHub's.
func TestKeySetKeyExchange(t *testing.T) {
	published := &fakeCluster{}
	published.publish(t, "k1")

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": published.keys})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := writeCA(t, srv.Certificate())

	for iss, accepted := range map[string]bool{
		githubIssuer: true,
		"https://kubernetes.default.svc.cluster.local": false,
		"https://token.example.com":                    false,
		githubIssuer + ".example.com":                  false,
	} {
		raw, err := json.Marshal(map[string]any{iss: map[string]string{"jwks_uri": srv.URL, "ca_file": ca}})
		if err != nil {
			t.Fatal(err)
		}
		set, err := buildClusters(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		_, err = set[iss].key("k1")
		if accepted && err != nil {
			t.Errorf("%s: %v", iss, err)
		}
		if !accepted && err == nil {
			t.Errorf("%s: read a key set over X25519", iss)
		}
	}
}
