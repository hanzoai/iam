# Local IAM and Cloud KMS smoke test

This test uses a real IAM login and Cloud KMS endpoint on loopback. It exchanges
an S256 PKCE authorization code, verifies the access token against discovery and
JWKS, and checks that KMS rejects both a modified signature and a correctly
signed expired token. The Go tests use only the standard library. Run
`go test ./test/iamcloud` for the in-process JWKS verification test. The live
test requires all three fixture variables from Terminal 2.

The commands below use Linux amd64, Go 1.27.1, OpenSSL, curl and jq. Run
both terminals from the IAM repository root. All credentials and keys belong to
the disposable fixture.

## Terminal 1 — IAM

```sh
(
set -eu
fixture="$(mktemp -d)"
iam_pid=
cleanup() {
  if [ -n "$iam_pid" ]; then
    kill "$iam_pid" 2>/dev/null || true
    wait "$iam_pid" 2>/dev/null || true
  fi
  rm -rf "$fixture"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
CGO_ENABLED=0 go build -trimpath -o "$fixture/iam" .
mkdir "$fixture/keys"
printf 'dev %s\n' "$(openssl rand -base64 32)" > "$fixture/keys/seal"
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out "$fixture/keys/cert-dev"
cat > "$fixture/seed.json" <<'JSON'
{
  "organizations": [{"owner":"admin","name":"smoke-org"}],
  "certs": [{"owner":"admin","name":"cert-dev","cryptoAlgorithm":"RS256"}]
}
JSON

iam=http://127.0.0.1:18490
service_token="$(openssl rand -hex 32)"
IAM_ISSUER= IAM_ISSUER_MAP= IAM_DEV_HOST_RELATIVE=1 \
  IAM_SIGNING_KEYS="$fixture/keys" IAM_SERVICE_TOKEN="$service_token" \
  "$fixture/iam" serve --db "$fixture/iam.db" --http "$iam" \
  --zap 127.0.0.1:19653 --ops '' --init-data "$fixture/seed.json" &
iam_pid=$!

curl --fail --silent --show-error --retry 10 --retry-connrefused \
  "$iam/.well-known/openid-configuration" >/dev/null
curl -fsS -H "Authorization: Bearer $service_token" -H 'Content-Type: application/json' \
  -d '{"name":"smoke-client","clientId":"smoke-client","clientSecret":"smoke-client-secret","organization":"smoke-org","cert":"cert-dev","enablePassword":true,"redirectUris":["http://127.0.0.1:9876/callback"],"grantTypes":["authorization_code"]}' \
  "$iam/v1/iam/admin/applications/upsert" | jq -e '.status == "ok"'
curl -fsS -H "Authorization: Bearer $service_token" -H 'Content-Type: application/json' \
  -d '{"owner":"smoke-org","name":"smoke-user","email":"smoke-user@example.test","password":"local-fixture-password","isAdmin":true}' \
  "$iam/v1/iam/admin/users/upsert" | jq -e '.status == "ok"'
printf 'Signing key path: %s\n' "$fixture/keys/cert-dev"
# Keep the terminal open while running Terminal 2. Press Ctrl-C to clean up.
wait "$iam_pid"
)
```

## Terminal 2 — Cloud KMS and test

Use a fresh data directory for each run because Cloud encrypts it with the
generated master key. Set `IAM_SMOKE_SIGNING_KEY` to the path printed above.

```sh
export IAM_SMOKE_SIGNING_KEY=/path/printed/by/terminal-1/keys/cert-dev
export IAM_SMOKE_URL=http://127.0.0.1:18490
export CLOUD_SMOKE_URL=http://127.0.0.1:18491
cloud_dir="$(mktemp -d)"
release=https://github.com/hanzoai/cloud/releases/download/v1.801.574
archive=hanzo-cloud-linux-amd64.tar.gz
curl -fsSL "$release/$archive" -o "$cloud_dir/$archive"
curl -fsSL "$release/$archive.sha256" -o "$cloud_dir/$archive.sha256"
(cd "$cloud_dir" && sha256sum -c "$archive.sha256" && tar -xzf "$archive" hanzo-cloud)
CLOUD_KMS_MASTER_KEY_REF="$(openssl rand -base64 32)" \
  CLOUD_OIDC_DISCOVERY="$IAM_SMOKE_URL/.well-known/openid-configuration" \
  "$cloud_dir/hanzo-cloud" -enable kms -listen 127.0.0.1:18491 \
  -iam-issuer "$IAM_SMOKE_URL" -data-dir "$cloud_dir/data" &
cloud_pid=$!
trap 'kill "$cloud_pid" 2>/dev/null; wait "$cloud_pid" 2>/dev/null; rm -rf "$cloud_dir"' EXIT
curl --fail --silent --show-error --retry 10 --retry-connrefused \
  "$CLOUD_SMOKE_URL/v1/kms/health" >/dev/null
go test -race -count=3 -v ./test/iamcloud
```

The pinned Cloud release returns HTTP 200 for the valid token and HTTP 403 for
both rejected tokens at the organization-scoped KMS secrets endpoint.
