package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialFileRequiresNativeReaderAndKeepsAssertionPrivate(t *testing.T) {
	cases := []struct {
		name   string
		issuer string
		role   string
		admit  bool
	}{
		{name: "reader_hanzo_ai", issuer: "https://hanzo.ai", role: "reader", admit: true},
		{name: "reader_legacy_hanzo_id", issuer: "https://hanzo.id", role: "reader", admit: true},
		{name: "machine_rejected", issuer: "https://hanzo.ai", role: "machine", admit: false},
		{name: "untrusted_issuer_rejected", issuer: "https://evil.example", role: "reader", admit: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.ParseForm()
				if r.Form.Get("assertion") != "projected.assertion" {
					t.Error("wrong assertion")
				}
				json.NewEncoder(w).Encode(map[string]any{"access_token": "eyNative.e30.signature", "expires_in": 3600})
			}))
			defer iam.Close()
			forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer eyNative.e30.signature" {
					t.Error("wrong bearer")
				}
				json.NewEncoder(w).Encode(map[string]any{"authority": "hanzo-iam", "issuer": tc.issuer, "credentialRole": tc.role})
			}))
			defer forge.Close()
			dir := t.TempDir()
			assertion := filepath.Join(dir, "assertion")
			os.WriteFile(assertion, []byte("projected.assertion"), 0600)
			t.Setenv("HANZO_SA_TOKEN", assertion)
			t.Setenv("HANZO_IAM_URL", iam.URL)
			out := filepath.Join(dir, "file", "token")
			cmd := workloadCredentialCmd()
			cmd.SetArgs([]string{"token", "--out", out, "--forge-reader", forge.URL})
			e := cmd.Execute()
			if !tc.admit {
				if e == nil {
					t.Fatalf("expected rejection for issuer=%q role=%q", tc.issuer, tc.role)
				}
				if _, e = os.Stat(out); !os.IsNotExist(e) {
					t.Fatal("refused bearer reached file")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			b, e := os.ReadFile(out)
			if e != nil || string(b) != "eyNative.e30.signature" {
				t.Fatal("wrong credential file")
			}
			st, _ := os.Stat(out)
			if st.Mode().Perm() != 0400 {
				t.Fatal("credential file is not owner read-only")
			}
		})
	}
}
