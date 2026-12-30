# Factory workload proof prerequisites

These operations are held unless the deployment independently sets
`IAM_FACTORY_WORKLOAD_ISSUER` to one exact canonical HTTPS cluster issuer.
The pin must already exist under that spelling in `IAM_CLUSTER_ISSUERS`.
No entries are installed by this policy. Duplicate normalized issuers must
be resolved before use. Never reuse signing keys across issuers. The
dedicated OCI puller still requires the issuer's audited JWKS binding.

The normal service account mapping in `IAM_WORKLOADS`, workload assertion
and declared application grants still apply. This policy accepts only an
ML-DSA-65 assertion for the single IAM issuer answering the call. The
resulting IAM credential is ML-DSA-65, capped by the remaining assertion
lifetime, the application's lifetime and five minutes. The client must ask
for exactly one authorized operation per credential.

| Application subject | Resource | Scope |
| --- | --- | --- |
| `hanzo/hanzo-cloud-puller` | `https://oci.hanzo.ai` | `oci:pull:hanzo-inc/cloud` |
| `hanzo/hanzo-cloud` | `hanzo-git` | `git_factory_release_source` |
| `hanzo/hanzo-cloud` | `hanzo-git` | Optional `git_factory_release_push` for one enrolled DMZ candidate |
| `hanzo/hanzo-cloud` | `hanzo-git` | Optional `git_factory_checks_claim` or `git_factory_checks_report` |
| `hanzo/hanzo-cloud` | `hanzo-git` | Optional `git_factory_checks_source` for one bound `hanzoai/git` task |
| `hanzo/hanzo-git` | `hanzo-cloud` | `platform_factory_release_submit` or `platform_factory_release_status` |

The organization and application owner must both be exactly `hanzo`, with
a single-organization application and exactly one explicit organization-wide
`member` grant in `hanzo`. No parent, sibling or child organization inherits
the grant. Project and workspace grants are checked before projection
into the coarse JWT membership list. These operations cannot be minted via
client credentials. Existing unrelated workload operations retain their
normal admission rules.

The puller additionally requires an empty client secret and only the exact
pull scope. Its application must be registered under owner `hanzo`. A
bootstrap record owned by `admin` yields a different subject. The workload
grant checks that both grant names are declared. With an empty secret the
client credentials flow cannot authenticate. Restrict the dedicated service
account to a trusted provider by independent namespace and workload admission
controls. A token for the same service account cannot distinguish two pods
allowed to use it. The application service account must never be reused here.

No principal, secret, workload mapping, signing key or permission is created
by this change. Before enabling receivers, upgrade all IAM issuers and
let any older tokens expire. Disable receiver bindings and drain grants
before rolling IAM back. Do not enable these scopes with a classical service
account issuer or without verified native PQ transport on every sensitive hop.

## Runner and publisher preflight

Before enabling the private listener, review the enrolled IDs with read-only
IAM access. Report counts and pass/fail only. Leave the listener disabled on
an unknown or ambiguous result.

1. Resolve `IAM_RUNNER_CLIENT` (default `hanzo-git`), the configured agent
   client, `FactoryExchangeConfig.GitClientID` and `CloudClientID`. All
   enabled client IDs must be distinct. For each ID, use
   `store.ListApplicationsByClientId` and require exactly one active row.
   A preferred match from `GetApplicationByClientId` can hide a collision.
2. Require the runner row to belong to `admin` or `built-in` and declare
   the JWT bearer grant. The runner only receives scope `runner`. Keep its
   job credential and org role out of release policy.
3. Check the two service rows against the exact subjects and grants above.
   For each subject, `store.MembershipsByUser` must return exactly one
   `hanzo` member row with empty workspace and project. Check the raw rows
   before projecting claims. Check the client ID pins on IAM, Git and
   Cloud against those same application IDs and workload mappings.
4. Require one exact `IAM_WORKLOADS` mapping per service. For example, the
   fixture uses `hanzo:git-factory` mapped to `hanzo`, client ID
   `hanzo-git-factory`, application subject `hanzo/hanzo-git` and resource
   `hanzo-cloud`. This preserves `hanzo-git` for the runner. The example
   creates no deployment grants. Keep the release identity off job pods.

Run the regression in an isolated checkout with the reviewed Factory module
pinned. It exercises both exchanges against one disposable IAM store and
requires each path to reject the other's assertions and access tokens.

```sh
go test -race -count=1 -run '^TestFactoryExchangeRunnerSeparation$' ./internal/oidc
```

## Private Factory exchange

The private Git and Cloud operations require a separate call over native
PQ ZAP to `iam-factory.zt:9653`, with the exact operation ID
`iam_factory_workload_exchange`. They are refused by ordinary grants,
including public assertion exchange. No route is mounted on the ordinary
listener. The standard IAM executable leaves the private listener disabled.

To compose a writer, pass a reviewed `server.FactoryExchangeConfig` to
`server.WithFactoryExchange` alongside the normal IAM service and keep
the database open until both listeners drain. Supply a dedicated private
bind address, an ML-DSA-65 certificate with the sole IAM service SAN,
client CA trust, both immutable application client IDs, and a resolver
for the cluster's pinned ML-DSA-65 public keys. These inputs grant nothing.
Startup checks the existing registration, membership and scope for both
applications. Provision no extra admin or caller credentials.

The resolver runs once with the exact configured workload issuer.
The private verifier copies the returned key set. It never consults
the ordinary discovery cache, follows aliases or fetches a key by URL.
Supply disjoint, complete `GitProjectionKeyIDs` and `CloudProjectionKeyIDs`.
Use separate KMS-backed ML-DSA-65 service signing handles. Never reuse TLS,
access-token or release-proof keys. Each immutable client ID must match one
unique `hanzo` service account under the existing `IAM_WORKLOADS` mapping.
Only `git-factory.zt` may submit or poll. Only `cloud-factory.zt` may
request source, checks or publication. IAM verifies the peer, service key,
current application, membership and exact operation on every exchange.

Use `factoryrelease.NewAssertionSource` to sign a fresh projection for
every call, including polls. Its only audience is `https://hanzo.id` and
its lifetime is at most 90 seconds. The signed `jti` equals a fresh
32-byte random challenge encoded as unpadded canonical base64url. The
`hanzo_factory_workload` claim binds the organization, service SAN, client
ID, scope and resource. A reusable projected Kubernetes token cannot supply
this binding. IAM spends the signed challenge atomically across replicas
after verification and holds it through expiry plus clock skew. IAM echoes
the challenge only on success. The remaining assertion lifetime caps the
issued access token.

Each Cloud submission also requires a separate one-use `factory:publish`
release proof for the enrolled repository, owner, service and protected
workflow. Never resubmit a build after an ambiguous handoff. Read the
existing receipt using a fresh status exchange.

The optional private publication operation requires `FactoryExchangeConfig.Push`
and its own declared scope. Git and IAM must pin the same numeric DMZ
repository ID, raw recipe digest and dedicated namespace. Only this
operation requires and accepts a signed `hanzo_factory_push` candidate.
The candidate binds the Git task, immutable build, exact image, architecture
or index phase, Job and Pod identities and manifest digest. Git verifies
the pending server assignment again. A lost publication response requires
a fresh grant for the identical candidate. No workflow or build worker
receives an OCI credential.

The optional checks pair requires `FactoryExchangeConfig.EnableChecks` and
both exact IAM scope declarations. Enable it only after enrolling the
private Git checks client and receiver. A release scope grants no checks
authority. Cloud requests one operation per exchange using
`NewChecksWorkloadToken`. Leave this disabled for release-only services.

### Single-use private checks source

This exchange is off by default. It requires an explicitly declared
`git_factory_checks_source` permission on the enrolled Cloud application
and a separate approval after the protected main assignment exists.
Neither the release source operation nor checks claim/report confers access.
No grants, listener, workload bindings or secrets are installed here.

Pin the complete approved `fr.ChecksSnapshot` in
`FactoryExchangeConfig.ChecksSource` and one absolute UTC
`ChecksSourceUntil` deadline on every issuer replica. The maximum
remaining approval window at startup is five minutes. Never recompute
or extend the deadline on restart. The snapshot binds the owner and
repository IDs, protected workflow blob, equal main and workflow
revisions, run, attempt ID and number, job, task, architecture and Job UID.
The private Cloud projection must carry the identical
`hanzo_factory_checks_source` object on the single scoped request.

IAM rechecks application permission and membership, then consumes both
the projection challenge and a separate repository/task claim in the
existing shared workload replay store before minting. The task claim
remains through the approval deadline plus clock skew. A lost response
never reopens the assignment. Require a new task and explicit enrollment
for a retry. The private IAM receipt expires within 90 seconds and no
later than either the original assertion or approval.

Git must independently consume both receipt ID and task once and verify
the current protected main, workflow, installation and assignment.
Cloud must recheck the owning Job and Pod, quarantine the source and
discard any partial or unverified result. Keep the IAM receipt inside
the private Cloud-to-Git channel. Stop on any uncertainty. Never pass
the receipt to a worker, issue a clone credential or fall back to the
ordinary release, registry or publishing paths. Remove both configuration
fields after the attempt and keep the shared replay store intact.

During key rotation, first roll all verifiers with the old and new
public keys. Check both paths and then switch issuance. Keep the old
public key until every previously issued projection has expired plus
clock skew, then roll the verifiers again to remove it. On failure stop
new dispatch, drain pending receipts and revert the issuing key while
both keys remain trusted. Never drop a key while it can still verify
a valid projection.
