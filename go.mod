module hanzo.ai/iam

go 1.27.1

// This path carries two histories. Everything below v1.32.0 published the
// Casdoor-derived tree (Beego/xorm, controllers/); v1.32.0 and above publish
// this one (zip/orm, internal/). Same import path, no signal — which made
// `go get github.com/hanzoai/iam@v1.31.28` a lineage swap that still compiles.
//
// Those versions now live, byte-identical, at github.com/hanzoai/iam-v1.
// Deleting their tags here would not un-publish them: proxy.golang.org caches
// module versions immutably and already serves 506 of them. This retraction is
// therefore the only thing that reaches every resolver, proxied or direct.
retract [v1.0.0, v1.31.37] // Casdoor lineage; moved to github.com/hanzoai/iam-v1

retract v1.34.211 // superseded; use v1.34.212

// Hanzo IAM stack (MIGRATION.md §2) — no base, no consensus engine:
//
// Migration-only: linked solely in `go build -tags migration` so `iam compare`
// can read the legacy v1 Postgres/MySQL database. The default (serving) build
// never links these — it is SQLite/ZAP-only, no external SQL driver.
require (
	github.com/alexedwards/argon2id v1.0.0
	github.com/go-sql-driver/mysql v1.9.3
	github.com/go-webauthn/webauthn v0.17.4
	github.com/goccy/go-yaml v1.19.2
	github.com/golang-jwt/jwt/v5 v5.3.1
	github.com/google/uuid v1.6.1-0.20241114170450-2d3c2a9cc518
	github.com/hanzokv/go/v9 v9.22.0
	github.com/jackc/pgx/v5 v5.11.0
	github.com/luxwallet/connect/go v0.1.6
	github.com/mr-tron/base58 v1.3.0
	github.com/pquerna/otp v1.5.0
	github.com/spf13/cobra v1.10.2
	github.com/valyala/fasthttp v1.72.0
	golang.org/x/crypto v0.54.0
	golang.org/x/sync v0.22.0
	hanzo.ai/account v0.3.4
	hanzo.ai/authz v1.10.60-0.20261227084507-15fee48fc33c
	hanzo.ai/orm v0.6.59-0.20261227073853-ff67232c2916
	hanzo.ai/outbound v1.0.1
	lux.network/crypto v1.20.19-0.20261227084607-c7391f20e4e2
	zap-proto.io/fiber/v3 v3.4.2
	zap-proto.io/go v1.9.10
	zap-proto.io/http v0.3.14
	zap-proto.io/zip v1.37.51
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/andybalholm/brotli v1.2.1 // indirect
	github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc // indirect
	github.com/cenkalti/backoff v2.2.1+incompatible // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/dgryski/go-rendezvous v0.0.0-20200823014737-9f7001d12a5f // indirect
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/fasthttp/websocket v1.5.12 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/go-logr/logr v1.4.3 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.2.6 // indirect
	github.com/gofiber/schema v1.7.1 // indirect
	github.com/gofiber/utils/v2 v2.0.4 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/gorilla/rpc v1.2.1 // indirect
	github.com/grandcat/zeroconf v1.0.0 // indirect
	github.com/holiman/uint256 v1.3.2 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/klauspost/compress v1.18.6 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/miekg/dns v1.1.72 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/oasisprotocol/curve25519-voi v0.0.0-20251114093237-2ab5a27a1729 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.62.0 // indirect
	github.com/quic-go/webtransport-go v0.13.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/savsgio/gotils v0.0.0-20240704082632-aef3928b8a38 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.opentelemetry.io/auto/sdk v1.2.1 // indirect
	go.opentelemetry.io/otel v1.44.0 // indirect
	go.opentelemetry.io/otel/log v0.20.0 // indirect
	go.opentelemetry.io/otel/metric v1.44.0 // indirect
	go.opentelemetry.io/otel/sdk v1.44.0 // indirect
	go.opentelemetry.io/otel/sdk/log v0.20.0 // indirect
	go.opentelemetry.io/otel/trace v1.44.0 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/exp v0.0.0-20260529124908-c761662dc8c9 // indirect
	golang.org/x/mod v0.37.0 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	golang.org/x/tools v0.47.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
	gopkg.in/natefinch/lumberjack.v2 v2.2.1 // indirect
	hanzo.ai/csqlite v0.1.4 // indirect
	hanzo.ai/dbx v1.17.6 // indirect
	hanzo.ai/sqlcipher v0.1.2 // indirect
	hanzo.ai/sqlite v0.5.12 // indirect
	lux.network/accel v1.3.4 // indirect
	lux.network/cache v1.3.7 // indirect
	lux.network/container v0.2.7 // indirect
	lux.network/geth v1.20.7 // indirect
	lux.network/ids v1.3.6 // indirect
	lux.network/log v1.6.5 // indirect
	lux.network/math v1.5.6 // indirect
	lux.network/mdns v0.2.2 // indirect
	lux.network/metric v1.11.5 // indirect
	lux.network/mock v0.2.1 // indirect
	lux.network/zap v1.2.15-0.20261227074439-9babd1952550 // indirect
	modernc.org/libc v1.72.3 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
	modernc.org/sqlite v1.51.0 // indirect
	zap-proto.io/mcp v1.0.7 // indirect
)
