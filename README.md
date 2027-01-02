# Hanzo IAM

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/iam&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/iam&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/iam&ref=main&action=deploy)

**Identity & access for the Hanzo cloud — OpenID Connect / OAuth2 with PKCE, Pure-PQ TLS 1.3 (`MLKEM1024` + `ML-DSA-65`), and native binary ZAP over the `.zt` Zero-Trust fabric.**

[hanzo.ai/iam](https://hanzo.ai/iam) · [docs.hanzo.ai/docs/iam](https://docs.hanzo.ai/docs/iam) · [platform.hanzo.ai](https://platform.hanzo.ai)

![Go 1.27.1](https://img.shields.io/badge/Go-1.27.1-00ADD8) ![Standards](https://img.shields.io/badge/standards-OIDC%20%C2%B7%20OAuth2%20%C2%B7%20SCIM%202.0%20%C2%B7%20ML--DSA--65-informational) ![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

Hanzo IAM is the identity service behind every Hanzo sign-in: OpenID Connect
discovery, the authorize + token endpoints (authorization code + PKCE, refresh,
`client_credentials`, RFC 8693 token exchange, RFC 8628 device grant), UserInfo,
JWKS, SCIM 2.0 provisioning, MFA / WebAuthn, SSH Certificate Authority, service
accounts, and social federation (Google, GitHub, Apple).

It is a **clean-room, native rewrite** on the Hanzo stack — `zip` over
`hanzoai/orm`, **no legacy surface, no Beego, no xorm**. The retired legacy
Beego fork lives at `hanzoai/iam-v1`, archived and out of every graph.

Clients never hand-roll OAuth. They authenticate through the **`@hanzo/iam`
SDK** against the endpoints below — one way, no legacy paths (HIP-0111).

## Quickstart (Zero-Env Local Dev)

Requires Go 1.27.1+. Zero environment variables, no OpenSSL, and no manual
`init_data.json` are required for local development:

```sh
git clone https://github.com/hanzoai/iam && cd iam

# Boot local OIDC + JWKS on 127.0.0.1:8000 (embedded SQLite in .dev/iam.db,
# auto-generated durable FIPS 204 ML-DSA-65 signing key in .dev/keys/cert-local-dev)
make run
```

Or run the binary directly with zero env vars:

```sh
go run . serve --http http://127.0.0.1:8000 --zap 127.0.0.1:19653 --ops ''
```

Verify from a second terminal:

```sh
curl -sS http://127.0.0.1:8000/.well-known/openid-configuration
curl -sS http://127.0.0.1:8000/v1/iam/.well-known/jwks
```

Production deployments (containers, Kubernetes, non-SQLite stores, or any
explicit `IAM_ISSUER`/`IAM_SIGNING_KEYS`/`--init-data`) fail closed until
`IAM_ISSUER` and mounted signing keys (`IAM_SIGNING_KEYS`) are supplied.

[`hanzoai/cloud`](https://github.com/hanzoai/cloud) defaults
`CLOUD_IAM_ISSUER=http://127.0.0.1:8000` (with ZAP on `:9653`, which is why
`make run` binds IAM's ZAP port to `19653` when running both on one machine).
See the full **[Self-Hosting & Air-Gapped Deployment Guide](https://docs.hanzo.ai/docs/self-hosting)**.

The [IAM and Cloud KMS smoke test](test/iamcloud/README.md) exercises local PKCE,
JWKS verification, and KMS token acceptance and rejection.

## Debugging with Delve

From the IAM checkout, with Go 1.27.1+:

```sh
make debug                   # installs Delve if needed; launches standalone IAM (ML-DSA-65)
make debug-attach PID=12345  # attach to a running local IAM process
make debug-dap               # optional IDE DAP on 127.0.0.1:38697
make debug-test PKG=./server # debug package tests
```

`make debug` uses an isolated `.dev/iam-debug.db` SQLite store with the same
zero-env ML-DSA-65 local bootstrap under `.dev/keys/cert-local-dev`. IAM's HTTP
and ZAP listeners bind loopback only, on 8000 and 19653 respectively. Override
`DEBUG_HTTP_PORT`, `DEBUG_ZAP_PORT`, or `DEBUG_DAP_PORT` for a separate port
block. Never expose the unauthenticated DAP server publicly.

## Stack

| Concern | Component | Notes |
|---|---|---|
| HTTP | [`hanzoai/zip`](https://github.com/hanzoai/zip) | Typed `zip.Get[In,Out]` handlers on the Fiber v3 engine; specificity routing; OpenAPI 3.1 at the edge |
| Storage | [`hanzoai/orm`](https://github.com/hanzoai/orm) | Typed Go records + KV cache over one `orm.DB` abstraction. Embedded SQLite by default (`hanzoai/sqlite`, pure-Go, WAL) |
| OIDC / OAuth2 | in-tree | Post-quantum **ML-DSA-65** (FIPS 204 via Go 1.27 `crypto/mldsa`) default; legacy RS256/RS512 strictly opt-in; NIST ECDSA permanently disabled |
| Password verify | `internal/cred` | Algorithm resolved from the stored row — argon2id + bcrypt, verify-only, fail-closed |
| Authorization | [`hanzoai/authz`](https://github.com/hanzoai/authz) | One canonical policy engine; SuperAdmin ⟺ `owner == "admin"` |
| Inter-service | [`hanzoai/zap`](https://github.com/hanzoai/zap) | Native binary ZAP RPC (`zap+pq://iam.zt:9653`) over Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`, `/etc/hanzo/pki/ca.crt`). HTTPS is the external edge only |

## Endpoints — RFC / OIDC standard (no `/api/`, no vendor verbs)

The HTTP contract is RFC/OpenID-standard only. There are no legacy verb aliases
(`get-users`, `add-user`, `issue-user-token`, …) and no `/api/` prefix — `/v1/`
throughout. Paths are relative to the brand `serverUrl`.

| Capability | Standard | Endpoint |
|---|---|---|
| Discovery / AS metadata | RFC 8414 · OIDC Discovery | `/.well-known/openid-configuration` |
| JWKS | RFC 7517 · IETF AKP | `/v1/iam/.well-known/jwks` |
| Authorize | RFC 6749 (code + PKCE `S256`) | `/v1/iam/oauth/authorize` |
| Token | RFC 6749 (code, refresh, `client_credentials`, password) | `/v1/iam/oauth/token` |
| Token exchange / on-behalf-of | RFC 8693 | `/v1/iam/oauth/token` (`grant_type=…token-exchange`) |
| Device authorization | RFC 8628 | `/v1/iam/oauth/device` |
| Introspection / revocation | RFC 7662 / RFC 7009 | `/v1/iam/oauth/{introspect,revoke}` |
| UserInfo (account claims) | OIDC UserInfo | `/v1/iam/oauth/userinfo` |
| Logout | OIDC RP-initiated logout | `/v1/iam/oauth/logout` |
| Identity provisioning | SCIM 2.0 (RFC 7644 / 7643) | `/v1/iam/scim/v2/Users` |
| Social sign-in / federation | OIDC/OAuth2 Relying Party | `/v1/iam/oauth/authorize?provider=<name>` → `/v1/iam/oauth/callback` |
| Wallet sign-in / linking | CAIP-122 · EIP-4361 | `/v1/iam/web3/nonce` → `/v1/iam/web3/verify` |
| SSH Certificate Authority | OpenSSH User Certs | `GET /v1/iam/ssh/ca`, `POST /v1/iam/ssh/certificate` |
| Disconnect a sign-in method | — | `/v1/iam/unlink` |

A wallet linked here rides on every token as `wallets` —
`[{"chain":"evm","address":"0x…"}]`, the addresses whose CAIP-122 proof IAM
verified — beside `did`, the account's `did:lux:<subject>` identifier derived
from `sub`. UserInfo answers with both, read fresh. Neither is proof of PRESENT
control: the assertion is as fresh as the token, so anything authorizing a
payment takes its own signature. `LLM.md` has the derivation, the unlink rules,
and the optional on-chain anchor.

PKCE `S256` always; `client_secret_basic`; scopes `openid profile email`.
`client_id` is `<org>-<app>` (globally unique); `redirectUris` must be the
framework's exact callback.

**Brands** (set `serverUrl`): hanzo → `iam.hanzo.ai` · lux → `lux.id` ·
zoo → `zoo.id` · bootnode → `id.bootno.de` · pars → `pars.id`. Shared infra
white-labels by domain — never the Hanzo mark on a Lux or Zoo surface.

## Storage — one `orm.DB`, backend-pluggable

Every handler and the drift tool are written once against `orm.DB`, never a
driver. Pick the backend at boot with `--store`:

- `sqlite` (default) — embedded, pure-Go, WAL.
- `sql` — `hanzoai/sql` over Pure-PQ TLS 1.3 (`sql.zt:5432`, `sslmode=verify-full`, `sslrootcert=/etc/hanzo/pki/ca.crt`) or native binary ZAP (`zap+pq://sql.zt:9651`).
- `datastore` — `hanzoai/datastore` over native Pure-PQ binary ZAP (`zap+pq://datastore.zt:9996`).

## Build, Test & Production Run

```sh
make build      # go build ./...
make vet        # go vet ./...
make test       # zipdoc -check ./... && go test ./... -race -count=1 -timeout 20m (matches hanzo.yml CI)
make generate   # regenerate zipdoc_gen.go after editing handler doc comments
make fmt        # go fmt ./...
make run        # zero-env local dev server on 127.0.0.1:8000

# Production seed + serve (fails closed without $IAM_ISSUER and mounted $IAM_SIGNING_KEYS)
# $IAM_SIGNING_KEYS also holds `seal`: "<id> <base64 of 32 bytes>" per line, the first seals.
IAM_ISSUER=https://iam.example.com IAM_SIGNING_KEYS=/etc/iam/keys go run . serve --init-data /etc/iam/init_data.json

# ZAP-native persistence instead of embedded SQLite
IAM_ISSUER=https://iam.example.com IAM_SIGNING_KEYS=/etc/iam/keys go run . serve --store datastore --init-data /etc/iam/init_data.json

# Read-only v1 → v2 drift report (needs a `-tags migration` build)
go run . compare --legacy "sql://sql.zt:5432/iam?sslmode=verify-full&sslrootcert=/etc/hanzo/pki/ca.crt"

go run . version
```

`serve` flags: `--store` (`sqlite|sql|datastore`), `--db` (SQLite path),
`--zap` (ZAP listen), `--http` (HTTP edge), `--ops` (ops listener for
`/healthz`/`/readyz`/`/metrics`), `--init-data` (new-only seed; `${VAR}`
expands from env). Deploy env: `IAM_ISSUER=https://<brand-id>`;
`IAM_TOKEN_EXCHANGE_APPS` and `IAM_ADMIN_TOKEN_EXCHANGE_APPS` (by `client_id`);
`IAM_IMPERSONATION_APPS` (by `client_id`, unset = none);
`IAM_KEY_MINT_ALLOWED_APPS` (by application name); and `IAM_SSH_CA_PRIVATE_KEY`
/ `IAM_SSH_CA_PRIVATE_KEY_FILE` for SSH user-certificate issuance.

The service is embeddable via `server.NewApp` / `server.Route` and builds on
Hanzo CI (`ghcr.io/hanzoai/iam`, pulled as `oci.hanzo.ai/hanzoai/iam`).

## Client auth (HIP-0111)

Authenticate **only** through `@hanzo/iam` against the canonical OIDC endpoints —
no hand-rolled OAuth, no `genericOAuth({discoveryUrl})`, no per-app path strings,
no legacy paths. SDK subpaths cover every runtime: `@hanzo/iam/server`
(`validateToken` / `getServerSession`), `@hanzo/iam/betterauth`,
`@hanzo/iam/nextauth`, `@hanzo/iam/react` + `@hanzo/iam/browser` (SPA PKCE),
`@hanzo/iam/passport`. Keep `originFrontend` empty in prod so discovery is
host-relative.

## Status

OIDC/OAuth2 core is live and tested end to end (login → PKCE code → token →
ML-DSA-65 JWT): discovery + JWKS, credential login (argon2id / bcrypt), the
token endpoint, introspection / revocation, UserInfo, RFC 8693 token exchange,
RFC 8628 device grant, SCIM 2.0 provisioning, SSH CA issuance, and Google /
GitHub / Apple federation. Current release line: `v1.34.x`. See
[LLM.md](./LLM.md) for architecture details and the full RFC surface.

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE) at your option, as the OSS core tier of HIP-0130.

## Hanzo — the Open AI Cloud

Open source · every language · on-chain settlement. [hanzo.ai/iam](https://hanzo.ai/iam) · [docs.hanzo.ai/docs/iam](https://docs.hanzo.ai/docs/iam) · [platform.hanzo.ai](https://platform.hanzo.ai) · [Self-Hosting Guide](https://docs.hanzo.ai/docs/self-hosting)

**SDKs in every language** — [Python](https://github.com/hanzoai/python-sdk) (flagship) · [TypeScript](https://github.com/hanzoai/js-sdk) · [Go](https://github.com/hanzo-go/sdk) · [Rust](https://crates.io/crates/hanzo-client) · [C++](https://github.com/hanzo-cpp/sdk) · [Swift](https://github.com/hanzo-swift/sdk) · [Kotlin](https://github.com/hanzo-kt/sdk) · [umbrella](https://github.com/hanzoai/sdk)
