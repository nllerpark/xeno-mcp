# XENO security contract

XENO is an original BSD-3-Clause project by Park Junhu. Its first service is Zotero; its primary deployment implementation is Cloudflare Workers with SQLite Durable Objects. Node.js with SQLite is the implemented independent local reference host. A deployment belongs to its operator, but that ownership is not a security premise.

## Status and precise claims

The initial four Lean files contain elementary conditional lemmas, not a certificate for a deployed MCP. They establish abstract reachability simulation, deterministic observation postprocessing, finite natural-weight attack scores, a risk-budget implication, and sequential code-consumption guards. The existence of these lemmas does not prove their hypotheses for TypeScript handlers, the host, the database, cryptography, or Zotero.

AtomicLedger.lean extends the model to a persistent abstract ledger and arbitrary serialized request histories. The ledger records spent identifiers and successful receipt identifiers. Induction proves the receipt list has no duplicates and that replay remains rejected after any intervening transactions. This is useful only when the concrete host refines one whole consume operation, including token issuance, at a linearization point. Split read/write operations are insufficient.

No empirical breach probability, universal security improvement, full Shannon-information result, or complete OAuth cryptographic proof is claimed. The finite risk-budget result assumes the budget inequality; it does not estimate that budget. API-key concealment does not by itself bound the authority of a stolen MCP token.

## Assets and attacker abilities

Protect provider API keys, OAuth consumer secrets, request-token secrets, owner enrollment credentials, authorization codes, access/refresh tokens, research-library confidentiality/integrity, and the user-approved operation scope. Model malicious MCP clients, concurrent/replayed requests, hostile websites and origins, invalid or mixed-up callbacks, attacker-controlled document content, untrusted upstream errors and redirects, and installer compromise.

An attacker may register a downstream OAuth client, submit arbitrary protocol messages, retry old messages, and induce concurrent requests. Client registration is not owner authorization. Library IDs, provider URLs, scopes, timestamps and client identity supplied in requests remain untrusted until validated.

Trusted external components are explicitly the host runtime and transaction implementation, the configured secret store, clock/randomness, WebCrypto/TLS, dependency and deployment integrity, and Zotero's authentication/API semantics. User ownership does not establish any of these. Host compromise, rollback, stolen administrative credentials, timing/availability and supply-chain behavior require separate analysis.

Service adapters are trusted application code in this version. The adapter interface receives the state store, secret store, crypto provider and owner credential ciphertext; it is not a sandbox for hostile plugins. A new adapter requires security review and its own fixed egress and authority rules. Host portability and adapter extensibility do not imply isolation between arbitrary third-party extensions.

## Concrete authorization obligations

1. Bind each code to the authenticated owner, exact client ID and registered redirect URI, canonical MCP resource, allowed scopes, library/service identity, expiry and revocation generation.
2. Compute S256 from a valid presented verifier; do not accept a client-supplied precomputed challenge as proof.
3. Atomically read, validate, mark consumed and persist minted token records. Failed checks do not consume a valid code. Retry after commit may fail safely; never mint twice.
4. Check every protected request against token expiry, current generation, correct resource/owner/library and required operation scope. Tool descriptions are not enforcement.
5. Return access tokens only through the protocol token endpoint, never URLs. Store hashes of opaque access tokens where practical. Provider keys stay server side.
6. A revocation decision takes effect for authorization checks linearized after its commit. It does not undo a completed operation or automatically cancel an already-authorized upstream request. Zotero-key revocation is separate.
   Pending browser consent and upstream reauthentication also carry the generation at which they began. Issuance must recheck that generation and session validity in the same transaction as minting; stamping a fresh generation onto a stale request would resurrect authority. Rotation uses the minimum of the requested lifetime and parent refresh deadline for both successor credentials; only fresh explicit authorization establishes a new grant deadline.
7. An administrative setup route must require an installer-created one-use credential or a pre-bound owner identity. Public first-visitor ownership is forbidden. Enrollment cannot silently rebind the owner.
8. Bind browser consent and provider callbacks to a one-use transaction, actual client/scopes, CSRF protection and an appropriate cookie. Display requesting client and scopes. No automatic public approval route.

## Credentials and outbound requests

The Zotero adapter may send provider credentials only to the fixed Zotero API origin and expected endpoints. OAuth signing credentials go only to the documented Zotero OAuth endpoints. Follow no credential-bearing redirect. Never accept a tool argument as an arbitrary credential-bearing URL.

Return generic structured failures without embedding request objects, headers, tokens or secret-bearing records. A document is untrusted data, not instructions or an authorization grant. Box integration, when added, requires an explicit separate adapter and authority.

## Host contract

A host must supply linearizable whole-ledger operations, acknowledged durable commits, non-rollback authority, isolated secrets, correct clock/randomness, HTTPS and constrained egress. Authentication-critical state needs a single authoritative ledger. Cloudflare uses SQLite Durable Object `transactionSync`, and Node uses file-backed SQLite WAL/FULL, `BEGIN IMMEDIATE` and savepoints. Both depend on SQLite/host semantics. In-memory stores and shims are test fixtures. Transaction success covers local records and does not establish external exactly-once writes.

`Hosting.Refines` assumes equality of decoded next state and complete modeled output for every host state and request. `run_refines` extends this to finite serialized traces. `substitution_preserves_outputs` additionally assumes two such laws for the same deterministic specification and equal decoded initial states with the same ordered inputs. Concrete host correspondence, crash/failure and concurrent schedules, clocks/randomness and external replies require explicit modeling and evidence. No concrete universal refinement proof or equality of cloud compromise risks, availability or timing security follows from the model.

- **Durability and revocation.** Acknowledged commits and spent identifiers must survive restart, eviction and restore. The store rejects generation regression below its live high-water mark or optional witness floor. Node's optional file witness supports the narrower cold-restart check if its floor survives independently. Same-generation rollback, loss/deletion/rollback of the witness, whole-host restoration and power-loss/multi-writer durability remain assumptions. The two writes are separate durability domains and the witness can advance before DB commit. A failure can lock the ledger fail-closed. Workers have no configured external witness. Ordinary revocation cannot cancel an upstream request already authorized or sent.
- **Crypto and secrets.** Both hosts use Web Crypto for CSPRNG, hashing, PKCE, HMAC and AES-GCM. The v2 credential envelope authenticates owner/connection/provider/subject AAD. Correct key custody, nonce safety and runtime cryptographic behavior remain trusted. JS equality fallback is not a constant-time proof. `SecretStore.get(..., { raw: true })` must preserve exact stored strings for raw Authorization. Redact secret data in both application and infrastructure logs, including errors generated outside XENO.
- **Egress.** Require approved HTTPS origins/paths, correct TLS verification, redirect refusal, bounded time/bytes and no hidden replay. Node selects a screened IP and relies on `node:https` honoring the injected lookup and validating the hostname. Workers use opaque platform DNS/TLS. A DNS pre-check cannot give the socket-pinning theorem. Both production hosts build per-connection transports from stored compiled rules; custom `HttpTransport` implementations, including token endpoint refresh, must uphold these rules. IP classification is relative to the implemented predicate and requires correct parsing/routing. The Node v26.5.0 scalar-versus-array callback compatibility gap has been corrected, with one selected address per callback and a fresh socket per send. Real local IPv4/IPv6 socket tests exercise both lookup shapes, hostname TLS verification and failure behavior. Production DNS, routing, trust and other runtime configurations remain host obligations. See [egress audit](HOST_CONTRACTS.md#egress-and-phase-2223-changes).
- **Dynamic registration.** Phase 22 raw Authorization uses an explicitly approved single API-key header scheme and exact validated value. Phase 23 inspection and registration require an authenticated, same-origin admin request and explicit destination/operation approval. Credentials are stored separately in the AAD-bound vault. Inspection/registration make no upstream call. Existing client grants do not automatically include newly registered connections. Managed Microsoft Graph authorization uses trusted To Do and OneNote profiles and binds credentials to the verified app, tenant, account and selected scope. Generic inspection identifies these profiles and directs the owner to that onboarding flow. See [compiler specification](COMPILER.md#7-direct-browser-registration-on-the-admin-control-plane).

[Cloud-neutral host contracts](HOST_CONTRACTS.md) lists the exact statements in both host Lean modules, concrete TCB boundaries, candidate-only platforms, and the extension acceptance checklist with test coverage. Cloudflare is the primary host and Node is the independent reference. VM/OCI containers, Akamai, Huawei, Tencent, AWS, OCI cloud, WASM and other serverless are candidates only.

## Deployment and fork independence

The default installation is self-hosted. The public site distributes static documentation. Neither the owner ledger nor provider credentials depend on a central installer or OAuth app. The operator sets a unique encryption key and an independent, one-time bootstrap token hash using the host secret store. The direct enrollment handler requires the currently configured hash, a valid storage key, same-origin form CSRF (or protected header submission), and the existing atomic token-consumption and independent owner-binding checks. It returns the recovery code in a no-store response. New installations begin with no owner or provider connections. Any interrupted enrollment must be recovered before binding by changing only the bootstrap hash; existing owner bindings cannot be replaced by enrollment.

Category selection in the import UI is explicit operation approval. All categories begin unchecked and DELETE requires a separate confirmation. The server still parses the original spec, verifies the destination and compiler allowlist, validates every write and destructive approval independently, and enforces separate downstream consent. Selection or classification changes never create automatic write grants. Spec-derived text is rendered as text in the browser.

Zotero OAuth owner/adapter enrollment, Cloudflare Access, admin Cloudflare OAuth and the legacy operator-owned installer have their existing separate credentials and prerequisites. They are optional for new independent owners. Pin dependencies and preserve instance secrets, exact origin and ledger namespace during upgrades. See [self-hosting](SELF_HOSTING.md) and [host contracts](HOST_CONTRACTS.md).

## Verification layers

- Lean: named statements about executable mathematical models, with assumptions and trusted axioms recorded.
- Conformance tests: matching concrete handler behavior, concurrency, restart and fault tests; not a mechanical refinement proof.
- Integration: mock-provider OAuth + actual MCP initialize/tools/read/write path.
- Deployment: provider registration, live host/account authorization and real ChatGPT/Claude calls; not complete until observed.

Do not combine these into a single claim that all implementation security is formally proved.

## Primary references

- https://www.zotero.org/support/dev/web_api/v3/oauth
- https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization
- https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices
- https://www.rfc-editor.org/rfc/rfc5849
- https://www.rfc-editor.org/rfc/rfc7636
- https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/
- https://developers.cloudflare.com/kv/concepts/how-kv-works/
- https://developers.cloudflare.com/workers/platform/deploy-buttons/

Host contract and Phase 22/23 verification updated 2026-12-22 (Asia/Seoul). See [current local results](../README.md#verified-local-status).

## Connection lifecycle audit

The [connection workflow](CONNECTION_LIFECYCLE.md) adds no database schema or migration. The audit considered the following boundaries.

- **Export and duplication.** Both routes use one release path. The generic allowlist omits credential and account fields, secret references, grants, OAuth state, vault envelopes, migration state and generations. The server validates the exact output with the same reader used on import and compares the rebuilt execution contract, including derived egress, approved scopes and the effective registered response schema. Unsupported or changed source connections fail closed. Managed releases use a fixed built-in profile projection independent of source account paths and credentials. Migration deduplication remains scoped to its existing receipt keys.
- **Credential coverage.** For a generic connection, inspect its stored API key, access token and refresh token when a vault envelope exists. Also read its nonreserved host binding through the dispatch lookup mode (raw for Authorization API keys), plus the raw form of normally trimmed bindings. Scan configured bindings even when a vault credential takes precedence. The reserved vault-only reference requires a readable vault credential, and a host-only connection requires an effective binding. Lookup and decryption errors become a fixed `409` response. The selected row's owner, status, generation and credential version are checked again before release. The host must supply faithful, stable binding reads for the request, and store mutations must advance the generation or credential version when changing the connection or its vault.
- **Literal scope.** Match nonempty known values against the JSON file and the derived review summary, including decoded string values and object keys and one pass of UTF-8 percent decoding (including mixed-case or partial percent encoding). The scan also covers the source connection ID, owner principal and provider subject as embedded literals. A match rejects the entire release, so even coincidental matches can block it. The output for a fixed clear contract is independent of the credential values among successful releases. The refusal bit and timing can depend on the known values, and Duplicate also returns an opaque session-bound review envelope.
- **Unknown secrets.** Paths, schema literals and IDs may contain any permitted text. The same literal and observable inventory can describe public data in one deployment and a secret in another, so no detector can both release every legitimate configuration and find every unknown secret. Coverage assumes the source's relevant credentials are available and their occurrences appear in a checked representation. It excludes untracked historical credentials, unrelated bindings and accounts, and arbitrary transforms such as base64, split fragments, multiple encoding layers or steganography. Keep secrets out of declarative data and inspect exports before sharing.
- **Hostile files.** The file limit is 512 KiB in UTF-8. The HTTP envelope is separately bounded to allow JSON escaping. Validate depth, nodes, duplicate JSON keys, version, closed fields, operation count (1–64), scheme, HTTPS destination and compiler policy. Recompile from declarative data and compare the resulting projection, including nested schemas. Reject extensions, secret references, runtime egress rules, annotations and noncanonical constraints. Display untrusted values as text. Opening a file performs no provider request.
- **Consent.** The short-lived encrypted review is bound to the owner generation and session with a distinct AAD namespace and the exact file digest. It carries no credentials and cannot grant MCP access. Registration checks the alias again in the SQLite transaction. The review can be reused during its lifetime, but each registration still requires a distinct available alias, fresh authentication where applicable and explicit approvals. OAuth callback state is consumed once.
- **Account continuity.** A user-entered subject alone previously sufficed on the generic reconnect route. Both key rotation routes now require independent provider evidence. Unsupported or unverifiable accounts fail closed. Graph uses the verified app, issuer, subject and profile. Zotero verifies library identity and permissions. No automatic duplicate is created on mismatch. Provider responses, TLS, DNS pinning and redirect refusal are part of the trusted host boundary.

The Lean model establishes operation-ID round trips under the normalization premise, coverage for inventoried credentials and scanned text, and payload independence conditional on successful release. The emitted guards run in the export, duplicate and file admission paths. Parser behavior, runtime contract extraction, snapshot and host coverage, encoding, HTTP routing and review sealing remain implementation refinement obligations. See the [coverage matrix](REFINEMENT_COVERAGE_MATRIX.md#managed-integration-release-boundary).
- **Races and revocation.** The final synchronous store transaction checks the live owner, session, reset lock, eligible status, pinned subject, scope ceiling, connection generation and credential version. A successful reconnect increments both counters. Existing generation-bound grants and migration previews cannot authorize the changed connection. An already dispatched request cannot be recalled. Disabled or deleted rows and stale callbacks cannot replace credentials.
- **Verification scope.** Lean models the reconnect decision and emits its guard and parameterized SQL. Account evidence extraction, UI, file handling, encryption, transport and actual database execution remain runtime obligations. The Node and workerd fixtures use synthetic providers. They do not establish live consent or test a real account.
