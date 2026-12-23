# Canonical addresses and domain migration

Use **Domain setup** at `/domains` in either installer. The [visual guide](PROVIDER_SETUP_GUIDE.md#domain-setup-and-provider-settings) includes the [hosting choices](images/provider-setup/previews/domain-setup.html) and [address preview](images/provider-setup/previews/domain-preview.html). The installer plans a configuration. It has no DNS, deployment, ledger or signing authority.

## Choose a host and addresses

- With a Cloudflare account and an active zone in that account, choose a custom domain. The planner checks label boundaries for each hostname. The operator must verify the zone, account, Worker and route ownership in the host console.
- With an account and no active zone, use the exact assigned HTTPS `workers.dev` address for all roles or choose self-hosting. Without an account, choose self-hosting or return after creating an account.
- For Node and SQLite behind your own TLS proxy, use verified HTTPS hostnames. Forward the actual verified Host, reject ambiguous or client-controlled forwarding headers and protect the loopback backend. Keep the SQLite file on durable storage.

Choose **Existing installation** and supply the current five-field public document if you already have a deployment. Preview the differences. An address change downloads `xeno.domains.proposed.json`. A download never activates a change. Keep your active and proposed documents separate.

### The v1 file

See the [JSON schema](../xeno.domains.schema.json), [example](../xeno.domains.example.json) and [runtime parser](../src/core/domains.ts). These are illustrative addresses.

```json
{
  "version": 1,
  "publicOrigin": "https://example.invalid",
  "adminOrigin": "https://admin.example.invalid",
  "mcpOrigin": "https://mcp.example.invalid",
  "webAuthnRpId": "admin.example.invalid"
}
```

| Field | Authority |
| --- | --- |
| `publicOrigin` | Public deployment address. If separate, an explicit configuration serves public `GET /health` there. |
| `adminOrigin` | Owner UI and cookies, passkey origin, OAuth issuer, registration, consent, token and revocation endpoints, provider callbacks |
| `mcpOrigin` | `/mcp`, `/mcp/c/{connectionId}` and protected-resource metadata |
| `webAuthnRpId` | Exactly the admin hostname, without scheme or port |

All roles may share one address. The file has exactly five keys. Use bare, canonical, lowercase HTTPS DNS origins with no trailing slash, credentials, paths, fragments, query strings or explicit default port. The runtime enforces unique keys, the 4096-character input limit, DNS and port checks, URL serialization and the RP relationship beyond the schema. Do not put host IDs, secrets, token hashes, allowlists, verifier keys or browser assertions in this file.

For a **new** Node install run `npm run build` then `npm run setup:local -- --domains xeno.domains.json`. The helper records a file path. The Node CLI accepts `XENO_DOMAIN_CONFIG_FILE` or `XENO_DOMAIN_CONFIG` (JSON text), never both. Workers take `XENO_DOMAIN_CONFIG` as a string binding. Use compact, single-line JSON in environment files. Provision host secrets separately. See [self-hosting](SELF_HOSTING.md) for enrollment.

With no file the legacy public origin remains the default for admin, admin defaults MCP, and the admin hostname determines the RP ID. The legacy names are `XENO_PUBLIC_ORIGIN`, `XENO_ADMIN_ORIGIN`, `XENO_MCP_ORIGIN` and `XENO_WEBAUTHN_RP_ID`. Any supplied alongside a file must agree. The legacy loopback development mode remains separate from v1. Review `XENO_ALLOWED_MCP_ORIGINS` independently. It governs browser callers and never adds a resource alias.

## Move an existing instance

The reference path supports an enrolled independent owner on one Worker SQLite Durable Object or an exclusive, file-backed Node ledger. Keep the same owner mode, storage key, provider secrets, Worker, namespace, object identity and migration history or SQLite file. Stop competing writers, old versions and long-running jobs. Preserve access to the host even if all browser logins fail. Keep a protected, consistent backup and a tested recovery procedure. Never run fresh setup on the existing database.

Migration fails closed for unsupported hosts or identity policies such as custom service adapters, non-independent owners, Cloudflare Access or admin OAuth, bound Cloudflare identities, a Node external rollback witness or injected store. Do not remove security controls to make a migration pass. An ordinary `/admin/reset` preserves MCP authority and cannot perform a domain move.

### 1. Pin the unchanged deployment

First roll out the compatible runtime with **unchanged legacy origins and no domain file, target or verifier**. Exercise `GET /health` on the current admin host so the actual ledger opens. Verify enrollment and the existing issuer and resource. An additive `domain_pin` row records the effective configuration and a private nonce. First adoption trusts the operator to supply the original bindings. The historical address cannot be inferred from a request. A populated, unpinned ledger rejects first adoption via an explicit file. Staging requires an existing pin.

If already pinned, use the matching active configuration. An identical file can replace matching legacy bindings without a move. A different file or changed legacy settings alone fail on startup. Save the exact source as `from.json` and the reviewed destination as `to.json`.

### 2. Review and prepare both directions

Run from a built checkout. Use a private directory outside source control for key and recovery material. The following variables denote paths. `PRIVATE_DIR` must already exist with owner-only access. Use an existing authorized signer if available.

```sh
npm run domains -- preview from.json to.json
npm run domains -- keygen "$PRIVATE_DIR/migration.domain-key.pem"
```

The offline preview prints the addresses, callback templates, authority impact and an `approve-…` value for this direction. Key generation creates a new private P-256 file exclusively and prints the public `XENO_DOMAIN_VERIFIER_KEY`. Never send the private key to XENO. Obtain the deployment's unused reset authority in a private `operator-tokens.json`. If a new one is necessary, run `node scripts/generate-install-secrets.mjs --reset-only "$PRIVATE_DIR/new-reset"` and provision **only** the new `XENO_ADMIN_RESET_TOKEN_HASH` through authorized host access. Retain the associated private operator file. Never replace `XENO_STORAGE_KEY`.

Check every enabled provider against the target admin origin before signing. Retain old callbacks or arrange their restoration for reversal.

| Integration | Target registration |
| --- | --- |
| Zotero personal library | `/admin/connections/zotero/callback` |
| Microsoft browser OAuth | `/admin/connections/microsoft/callback` and matching `MS_GRAPH_REDIRECT_URI` on the host |
| Microsoft device sign-in | No browser redirect registration |
| Other enabled flows | Check each concrete callback against the preview and the existing provider configuration. Resolve placeholders to actual connection paths. |

Retain both sets of DNS names, certificates and routes on the **same** ledger. Verify provider-console ownership and that no unrelated site uses the prospective route. Rehearse the reverse path. Do not disclose request bodies, credentials or recovery files to logs.

### 3. Stage, then explicitly apply

Only after the first pin, start the same runtime with the **current** origins, plus `XENO_DOMAIN_TARGET` containing the proposed JSON text and `XENO_DOMAIN_VERIFIER_KEY` containing the public key. Keep the original host reachable. During staging the inactive route answers migration probes and reports `standby` on health. Privileged requests to an inactive-only origin fail. Neither a working certificate nor a successful health request activates the target.

Quiesce client traffic. Set `APPROVAL` to the exact preview confirmation, `RESET_JSON` to the private operator-token path and use a new, nonexistent recovery output path. The following is the **mutating** operator step. It consumes the reset token on success.

```sh
npm run domains -- apply from.json to.json "$APPROVAL" "$PRIVATE_DIR/migration.domain-key.pem" "$RESET_JSON" "$PRIVATE_DIR/forward.domain-recovery.json"
```

- The Node verifier resolves each distinct source and destination origin and connects to a validated public address over hostname-checked TLS. A fresh challenge at `/.well-known/xeno-domain-migration` binds the plan, epoch and origin to the ledger nonce. The server recomputes the route proofs. This observes routing through the configured resolver, trusted proxy, TLS and the same ledger secret. It cannot prove registrar ownership, detect a cloned ledger secret or guarantee future routing.
- The verifier writes, syncs and reads back a fresh mode-0600 one-use recovery file before signing. The signature binds the ordered observations, review digest, epoch, challenge, time and reset and recovery digests. Provider callback registration, backup quality and reverse-route readiness are **signed operator attestations**. XENO does not inspect those external systems. The operator must verify them. The verifier and host clocks must agree within the five-minute validity window. Future approvals are rejected.
- The verifier submits the signed request and raw reset token over HTTPS to the current admin `POST /admin/domain-migration`. Browser submissions and readiness flags cannot authorize the transition. The router checks for concurrent requests, authenticates encrypted connection payloads and resolves the effective configured Zotero pair locally. This does not test provider access.
- One transaction checks the current pin, generation and one-use reset, advances the generation and switches the pin. It revokes owner sessions, access and refresh tokens, spends codes, consents and form grants, removes client registrations, pending OAuth and device grants, WebAuthn challenges, outstanding batch approvals and migration previews, aborts open uploads and replaces recovery authority. It preserves the owner, connections, encrypted credentials, provider settings and write receipts. Already dispatched provider effects cannot be recalled. Check uncertain outcomes before retrying.

### 4. Owner login and client reauthorization

1. Check the returned count against the pre-move inventory. In a private browser at the **new** admin `/admin/login`, use the private file's `recoveryCode` once. A changed RP removes old passkey registrations and locks normal administration and new consent. Register a replacement passkey on `/admin` with your authenticator. A same-RP move keeps existing keys and any prior enrollment lock. Confirm a fresh passkey login in a separate session and generate a new offline recovery code under **Security**.
2. Compare every connection with the pre-move inventory and verify each using an authorized read. Under **Provider settings** verify with a passkey and privately enter the Zotero app key and secret if needed. Host-managed pairs take precedence. Saving the app pair alone leaves existing credentials intact. Complete browser consent for a new or reconnecting Zotero authorization if required. Keep the original account binding. See [provider settings](PROVIDER_SETUP_GUIDE.md#domain-setup-and-provider-settings).
3. Check the admin `/.well-known/oauth-authorization-server` issuer and MCP `/.well-known/oauth-protected-resource` resource and authorization server. For one connection check `/.well-known/oauth-protected-resource/mcp/c/{connectionId}`. Each AI app must use the final URL for the same resource, register again and initiate a new authorization. Review the client, resource and scopes and explicitly approve the minimum intended access. Verify a read-only MCP call. [XENO client access](PROVIDER_SETUP_GUIDE.md#reconnect-an-mcp-client-to-xeno) explains how to resume an expired approval.
4. **Keep both routes** until the operator has verified new login, provider access, metadata and freshly authorized MCP. Then persist only the destination file or matching bindings, remove the target and verifier, retire spent reset authority and review callback and browser allowlists. Restart against the same ledger and repeat the checks. Only the infrastructure operator can retire a confirmed obsolete XENO-only temporary route. Keep any canonical or shared routes, Worker, namespace, data and unrelated DNS entries intact.

### Failure, lost responses and reversal

Before commit, a rejected migration leaves the original pin and authority intact. If the result is uncertain, retain both routes and any recovery file. Check the current issuer, resource metadata and standby health before taking further action. Do not blindly retry or overwrite a recovery file.

**A committed migration spends the deployment reset token. Recovery login spends the new recovery code.** A lost recovery-login response with no working session or passkey requires retained host deployment access. Generate a **fresh, distinct** reset token using `--reset-only`, provision its hash, then use the active admin `/admin/reset` procedure and register the replacement passkey. Neither the consumed reset token nor a consumed recovery code can be used again.

To reverse a committed move keep both routes and the staged verifier available, restore callback readiness, provide a fresh distinct reset authority and preview `to.json from.json`. Apply with those swapped inputs, its own approval and a fresh recovery output path. If finalized, first stage the reverse target from the current pin. A reversal advances the generation again and requires the same login, RP replacement if changed, and client verification. Never roll the ledger back to resurrect old sessions or credentials. If routing, storage or trust cannot be recovered, stop and use controlled infrastructure recovery.

## Proof and test boundary

[VerifiedDomains.lean](../formal/VerifiedDomains.lean) models canonical inputs and an evidence predicate. `requires_every_check`, `pin_cannot_switch`, `legacy_first`, `missing_evidence_unchanged` and `change_requires_current_review` cover admission. `identity_preserved`, `invalidates_old_authority`, `rp_change_requires_enrollment`, `same_rp_preserves_keys` and `unlock_requires_verified_enrollment` cover the abstract transition. `stale_review_rejected`, `reverse_never_restores_epoch`, `epoch_monotone`, `trace_preserves_ledger` and `earlier_review_never_replays` cover generations and traces. `domain_sql_arity` checks placeholder counts.

The [generated guards](../src/verified/proved-domains.ts) and SQL catalog are checked for drift. These results assume truthful evidence and correct host, storage and WebAuthn verification. They do not prove DNS, TLS, signature implementation, provider consoles, real passkey custody, backup restoration, SQL execution, deployment atomicity or a TypeScript-to-Lean refinement. [Domain tests](../tests/domains.test.ts) exercise synthetic SQLite and local Worker migrations. [Client recovery tests](../tests/client-reauth.test.ts) exercise OAuth and MCP responses. Real operator and owner checks remain necessary.
