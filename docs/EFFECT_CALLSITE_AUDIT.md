# XENO / XENOMORPH — Production Effect Inventory and TCB Classification

Updated: 2026-12-22 (Asia/Seoul) · BSD-3-Clause · Park Junhu

This document records the original effect inventory and the managed integration, batch and contract revision deltas. The dated inventory is not a claim that every later callsite has been mechanically proved. It covers four effect families:
1. **Outbound HTTP (`fetch`, `http.send`)**
2. **Durable Storage (`driver.transaction`, `driver.run`)**
3. **Secrets & Cryptographic Key Material (`secrets.get`, `encryptSecret`, `decryptSecret`)**
4. **Local Filesystem Writes (`writeFileSync`)**

Each callsite is explicitly categorized into one of three assurance strata — never conflating them:
- **Verified-Core + Capability Gated**: Guarded directly by Lean-proved `src/verified/proved-core.ts` (emitted via `formal/VerifiedSyntax.lean`) and/or `DispatchCapabilityMachine` (`src/verified/effect-runtime.ts`, matching `formal/VerifiedEffects.lean`).
- **Internal Unproved Glue**: Imperative TypeScript/JS code written by hand (request parsing, HTML views, SQL parameter binding, URL assembly, file rendering) — tested but NOT mechanically refined from Lean.
- **Unavoidable External TCB**: Third-party runtime engines, OS/database primitives, cryptography, DNS/TLS, and npm packages outside Lean's kernel.

> **Honest completeness disclaimer**: Static grep inspection and runtime tests do **NOT** constitute a mathematical proof of complete mediation over arbitrary JavaScript/Node/`workerd` execution. Prototype pollution, compromised dependencies, malicious runtime extensions, or host compromise could bypass application-layer capabilities. Complete mediation is proved in `formal/VerifiedEffects.lean` strictly under the explicit `ExternalSqlContract`, `ExternalCryptoContract`, `ExternalHttpContract`, and `ExternalClockContract` assumptions.

---

## Batch and contract revision release

| Path | Effect and enforcement boundary |
| --- | --- |
| `src/compiler/batch-effect.ts`, `compile.ts`, `server/connection-config.ts` | Check the explicit effect, allowlist, destructive approval, route ambiguity and exact response contract. A portable review recompiles the declaration. The generic standalone adapter refuses it. |
| `src/server/provider-settings.ts`, `connection-onboarding.ts` | Seal the Zotero app pair separately from account credentials. Host configuration takes precedence. SQLite checks the current session and revision before OAuth dispatch and rejects stale local credential commits. In-flight HTTP requests cannot be recalled. |
| `src/services/batch/plan.ts` and `service.ts` | Compile a bounded operation DAG against the connection's existing approved IR. A plan pins its token, scopes, connection generation and credential lease. Preparing a write confirmation makes no provider request. |
| `src/services/batch/executor.ts` | Sends independent Graph reads in native envelopes and bounded Zotero and generic OpenAPI requests individually. Every outbound send performs preflight and a synchronous final authority check after DNS. The executor enforces request, deadline and response-size budgets, correlates per-item Graph results and preserves complete pages in partial results. |
| `src/core/batch-store.ts` | Uses parameterized Lean-emitted SQL and synchronous transactions for confirmations, admission, shared provider cooldowns and durable write claims. An intent is claimed before network I/O. A lost or invalid response does not release the claim for automatic replay. SQL placeholder arity is proved; database execution and crash durability remain host obligations. |
| `src/server/connection-contract.ts`, `control-plane-store.ts` and `connection-contract-ui.ts` | Review and apply an exact replacement contract under the current owner session. The atomic update preserves connection identity and current credential, advances revision and generation, and retains bounded history. Rollback creates a new revision. The review/apply routes make no provider request. |
| `src/core/runtime.ts`, `hosts/node/dns-pinned-fetch.ts` and `server/control-plane.ts` | Carry cancellation and response budgets into the transport. Pinned transports invoke the final hook after bounded DNS and immediately before dispatch. Ordinary calls and batch calls share persistent provider cooldowns. Contract edits invalidate authority held by an old adapter or plan. |

The batch theorem compares an abstract independent read wave with ordered reads under fixed guards, consistent responses and no dependency within the wave. It does not make the provider calls atomic or reduce the provider's per-operation quota. A batch acknowledgement records a successful validated response and ID; checking persisted fields requires a separate read. Node/workerd fixtures and browser tests check the concrete composition. See [batch limits](BOUNDED_BATCHES.md), [contract revisions](CONNECTION_CONTRACTS.md) and the [release record](BATCH_SAFETY.md).

## Managed integration release delta

| Path | Effect and enforcement boundary |
| --- | --- |
| `src/services/microsoft/graph-oauth.ts` | Token exchange/refresh and discovery/JWKS reads use configured Microsoft endpoints and bounded host transports. OIDC verification uses `jose` under pinned issuer, audience, tenant and algorithm rules. These authentication operations are tested imperative code; the library and provider remain external trust boundaries. |
| `src/server/connection-credentials.ts` and `control-plane.ts` | Dispatch and generic release share the host-binding lookup, including the raw Authorization mode. Owner-initiated rotation performs two bounded, pinned GETs to an approved provider account endpoint and compares numeric account IDs. |
| `src/server/app.ts`, `connection-lifecycle.ts` and `connection-config.ts` | Same-origin authenticated POST routes converge at one export/duplicate gate. It reads the stored connection, locally reconstructs and checks the contract, reads applicable vault and host credentials, scans the file and summary, and rechecks the source row. Duplicate seals a session-bound digest review after the checks. Export, duplicate and file review make no provider request. Registration and rotation use existing owner-checked transaction paths. App routing, store versioning, vault opening/sealing and host reads remain runtime boundaries. |
| `src/server/connection-lifecycle-ui.ts` | Same-origin admin POSTs, user-selected file reads, temporary Blob download and managed sign-in navigation. Browser behavior is covered by Firefox regressions. |
| `src/server/connection-onboarding.ts` | Saves and consumes connection flows, verifies the current owner/session and callback binding, and seals provider credentials in the existing vault. The final connection mutation rechecks live authority. |
| `src/services/zotero/personal-read.ts` | Performs key-info verification and bounded personal-library reads through pinned provider transport. Key-info values stay server-side; note permission and backoff checks are runtime obligations. |
| `src/services/migration/todo-migration.ts` | Reads source tasks, creates explicitly reviewed destination tasks, and performs bounded reconciliation reads. Dispatch uses the one-use capability machine and current session, connection, scope and expiry checks. Receipt verification compares returned fields without replaying or overwriting a destination task. |
| `src/core/todo-migration-store.ts` | Writes bounded previews and durable receipts through parameterized SQL and synchronous transactions. Preview and applied-draft contents use the existing encrypted vault helpers. This additional SQL is not Lean-emitted. Tests establish the exercised concurrency/restart behavior under the storage contract. |

The migration source has no write path. An uncertain destination write remains blocked when readback is empty, ambiguous or incomplete. Once a request has crossed the dispatch boundary, local revocation cannot undo an upstream effect already in flight. See [release acceptance](PROVIDER_SETUP_GUIDE.md) for current tests and live provider limits.

The following sections preserve the original inventory. Statements about a sole callsite or complete catalog apply to that original snapshot, with the additions above and later phase-specific host audits taking precedence.

## 1. Outbound HTTP Effect Callsites (`fetch` / `http.send`)

| Callsite | Effect | Verified Core / Capability Gate | External Contract / TCB |
| --- | --- | --- | --- |
| `src/core/runtime.ts` (`PinnedEgressTransport.send`) | **Sole `fetch(...)` call in `src/`** | Enforces pinned origin + exact/prefix path allowlist + `redirect: "manual"` + incremental byte cap + full-lifecycle body timeout | `ExternalHttpContract`: V8/undici/`workerd` `fetch`, TLS CA chain, DNS resolution (host runtime TCB; DNS rebinding below `fetch` is NOT prevented) |
| `src/compiler/runtime-adapter.ts` (`CompiledApiServiceAdapter`) | `context.http.send(...)` | **Gated by `DispatchCapabilityMachine.authorize` + `dispatchOnce` + `finalize`** (`verifyMediatedDispatch` + `verifyAuthorizeAccess` + `verifyMcpRequestGate`) | `PinnedEgressTransport`, `zod@4.6.7`, `@modelcontextprotocol/sdk@1.32.3` |
| `src/services/zotero/client.ts` (`ZoteroApiClient.sendWithBackoff`) | `this.http.send(...)` | **Gated by `DispatchCapabilityMachine.authorize` + `dispatchOnce` + `finalize`** (`verifyMediatedDispatch` + per-tool `verifyAuthorizeAccess`) | `PinnedEgressTransport`, Zotero Web API v3 semantics |
| `src/core/upstream-oauth2.ts` (`completeAuthorization`, `performSingleFlightRefresh`) | `this.http.send(...)` | **Gated by `verifyUpstreamCallback` / `verifyUpstreamRefreshCas` / `verifyTokenFreshWithSkew`** + dedicated `tokenEndpoint`-pinned `PinnedEgressTransport` | External IdP OAuth 2.0 compliance, TLS/DNS |
| `src/core/upstream-oauth1.ts` (`fetchRequestToken`, `exchangeAccessToken`) | `this.http.send(...)` | Gated by `verifyConsumeOAuth1Pending` / `verifyBindOwner` + exact OAuth 1.0a endpoint pinning in `ZOTERO_EGRESS_RULES` | External provider RFC 5849 compliance, TLS/DNS |

---

## 2. Durable Storage Effect Callsites (`driver.transaction` / `driver.run`)

| Callsite | Operations | Verified Core Gate | Internal Glue vs External TCB |
| --- | --- | --- | --- |
| `src/core/sql-store.ts` (`consumeCodeAndMintTokens`) | `UPDATE authorization_codes`, `INSERT access_tokens`, `INSERT refresh_tokens` | **`verifyConsumeCode`** (Lean-proved) inside single sync transaction | SQL string binding (internal glue); SQLite/DO `BEGIN IMMEDIATE`/`transactionSync` + `SELECT changes()` (external TCB) |
| `src/core/sql-store.ts` (`rotateRefreshToken`) | `UPDATE refresh_tokens`, `UPDATE access_tokens`, `INSERT` rotated pair | **`verifyRotateRefresh`** (Lean-proved: client isolation, replay family revoke, parent deadline cap) | SQL string binding (internal glue); SQLite/DO serializability (external TCB) |
| `src/core/sql-store.ts` (`authenticateAccessToken`) | Read `owner_binding` + `access_tokens` | **`verifyAuthorizeAccess`** (Lean-proved) | SQL row mapping (internal glue); SQLite snapshot isolation (external TCB) |
| `src/core/sql-store.ts` (`consumeConsentAndMintCode`) | `UPDATE consent_txs`, `INSERT authorization_codes` | **`verifyConsumeConsent`** (Lean-proved) | SQL string binding (internal glue); SQLite atomicity (external TCB) |
| `src/core/sql-store.ts` (`consumeOAuth1Pending`) | `UPDATE oauth1_pending` | **`verifyConsumeOAuth1Pending`** (Lean-proved) | SQL string binding (internal glue); SQLite atomicity (external TCB) |
| `src/core/sql-store.ts` (`consumeFormCsrf`) | `UPDATE form_csrf_txs` | **`verifyConsumeFormCsrf`** (Lean-proved) | SQL string binding (internal glue); SQLite atomicity (external TCB) |
| `src/core/sql-store.ts` (`bindOwnerFromOAuth1`) | `INSERT`/`UPDATE owner_binding`, `INSERT owner_sessions` | **`verifyBindOwner`** (Lean-proved) | SQL string binding (internal glue); SQLite atomicity (external TCB) |
| `src/core/sql-store.ts` (`revokeAllForOwner`) | `UPDATE owner_binding` + revoke all token/session/pending tables | **`verifyRevocationGenAdvance`** (Lean-proved `MAX_SAFE_INT` overflow guard) | SQL string binding (internal glue); SQLite durability/non-rollback (external TCB) |
| `src/core/sql-store.ts` (`saveFormCsrf`, `saveConsentTx`, `saveUpstreamOAuth2Pending`) | Evict expired rows + `INSERT` pending tx | **`verifyPendingCapacity`** (Lean-proved bounded growth cap) | SQL count & insert (internal glue); SQLite atomicity (external TCB) |
| `src/core/sql-store.ts` (`consumeUpstreamOAuth2Pending`, `commitUpstreamRefreshCas`, `invalidateUpstreamCredential`) | Upstream OAuth 2.0 pending consume & CAS credential update | **`verifyUpstreamCallback`**, **`verifyUpstreamRefreshCas`** (Lean-proved) | SQL string binding (internal glue); SQLite CAS atomicity (external TCB) |
| `src/core/sql-store.ts` (`consumeBootstrapToken`, `createClient`, `getActiveOwnerSession`, `bindOperatorOwner`, `createOwnerSessionForExistingOwner`, `revokeToken`, `saveUpstreamCredential`, `invalidateUpstreamCredential`) | Bootstrap, DCR, session, operator bind, recovery session, client-isolated revocation, upstream cred save/invalidation | **Phase 6 migrated**: gated by `verifyConsumeBootstrap`, `verifyRegisterClient`, `verifyActiveOwnerSession`, `verifyBindOperatorOwner`, `verifyCreateOwnerSession`, `verifyRevokeToken`, `verifySaveUpstreamCred`, `verifyInvalidateUpstreamCred` + `PROVED_SQL` / `bindProvedSql` (see `docs/PHASE6_REACHABILITY_AND_BYPASS_AUDIT.md` for remaining read/insert SQL glue) | SQLite / DO SQLite durability (external TCB) |

---

## 3. Secrets & Cryptography Callsites (`secrets.get`, `encryptSecret`, `decryptSecret`)

| Callsite | Secret / Key Accessed | Mediation / Boundary | External TCB |
| --- | --- | --- | --- |
| `src/server/app.ts` | `XENO_BOOTSTRAP_TOKEN_HASH`, `XENO_ADMIN_TOKEN_HASH`, `ZOTERO_CONSUMER_KEY/SECRET`, `XENO_STORAGE_KEY`; encrypt/decrypt OAuth 1.0a token secret & Zotero API key | Accessed ONLY on authenticated admin/enrollment/callback routes; never echoed in HTML/JSON/logs | Host `SecretStore` isolation, Web Crypto AES-256-GCM & SHA-256 |
| `src/services/zotero/adapter.ts` | `XENO_STORAGE_KEY`, `decryptSecret(owner.encryptedApiKey)` | Accessed ONLY after `verifyLiveAuthority` (`verifyAuthorizeAccess`) succeeds | Trusted `ServiceAdapter` boundary, Web Crypto |
| `src/compiler/runtime-adapter.ts` | Operator-declared `secretRef` (validated by `assertValidSecretRefName`) | Accessed ONLY after `verifyLiveAuthority` (`verifyAuthorizeAccess`) and strict Zod input validation; outbound header validated against CRLF/NUL | Trusted `ServiceAdapter` boundary, Host `SecretStore` |
| `src/core/upstream-oauth2.ts` | `XENO_STORAGE_KEY`, `clientIdSecretRef`, optional `clientSecretRef`; encrypt/decrypt PKCE verifier & upstream access/refresh tokens | Scoped strictly to `UpstreamOAuth2Manager`; client secrets restricted to `tokenEndpoint` egress rule | Host `SecretStore`, Web Crypto AES-256-GCM |

---

## 4. Local Filesystem Write Callsites (`scripts/`)

| Callsite | File Written | Verified Core Gate | External TCB |
| --- | --- | --- | --- |
| `scripts/setup-local.mjs` | Mode-`0600` `.env.local` (initial setup & `--rotate-bootstrap`) | **`verifySetupPolicy`** (Lean-proved: HTTPS/loopback separation, canonical origin, loopback bind, port `1..65535`, safe db path, 32-byte key, secret-preserving rotation) | Node `node:fs`, `node:crypto`, OS POSIX permissions |
| `scripts/compile-wizard.mjs` | `compiled-ir.json`, `node-entrypoint.mjs`, `worker-entrypoint.ts`, `wrangler.compiled.jsonc` | **`compileOpenApiToIR`** (`verifyCompileAdmissible`, `verifySchemaBounds`) + **`verifyWizardBundlePolicy`** (Lean-proved: `1..64` ops, zero KV, SQLite DO required, zero embedded secrets, write-approval consistency) | Node `node:fs`, generated template glue |
| `scripts/emit-verified-core.mjs` | `src/verified/proved-core.ts`, `src/verified/generated-core.ts` | Written directly by Lean 4 (`lean --run formal/VerifiedSyntax.lean` / `formal/VerifiedCore.lean`) | Lean 4.37.0 binary & local filesystem |
| `scripts/verify-local.mjs` | Verification log files in `docs/verification/` | Verification harness only (not production runtime) | Local Node/OS filesystem |

---

## 5. Summary: Internal Unproved Glue vs Unavoidable External TCB

| Category | Exact Scope |
| --- | --- |
| **Mechanically Proved in Lean 4 (13 modules)** | All 18 pure decision kernels (`CoreExpr`), lowering preservation (`lowerExpr_correct`), full concrete string expression printer/parser roundtrip (`parseJsString_renderJsString`), module-wrapper syntax roundtrip (`parseModuleLines_renderModuleLines` + `allPhase5Kernels_module_roundtrip`), guarded safe-int/bool evaluation & fail-closed rejection (`parsed_expr_eval_preserves_core`, `guarded_kernel_rejects_bad_param`), bridge input abstraction (`VerifiedEffects`), one-use dispatch & complete mediation state machine (`oneUseDispatch_at_most_once`, `complete_mediation_no_unmediated_effect`, `rejected_never_dispatches`), and finite-trace composition & dual-host substitution under explicit external contracts. |
| **Internal Unproved Glue (Engineering-Tested, NOT Proved)** | HTTP request/form/cookie parsing (`src/server/app.ts`, `src/core/validation.ts`), HTML template rendering (`src/server/html.ts`), SQL query text & row decoding (`src/core/sql-store.ts`), OpenAPI/Swagger structural traversal & regex screening (`src/compiler/compile.ts`, `swagger2.ts`, `schema.ts`), Zotero API v3 JSON mapping (`src/services/zotero/client.ts`), Node HTTP adapter (`src/hosts/node/server.ts`), and CLI template generation (`scripts/compile-wizard.mjs`). |
| **Unavoidable External TCB** | Lean 4.37.0 kernel, V8 / Node `v26.14.0` / Cloudflare `workerd` JS semantics, `node:sqlite` / libsqlite3 & Cloudflare DO SQLite linearizability/durability, Web Crypto & CSPRNG, OS filesystem/clock, HTTP/TLS/DNS stack, `yaml@2.9.1`, `zod@4.6.7`, `@modelcontextprotocol/sdk@1.32.3`, and upstream API providers. |
