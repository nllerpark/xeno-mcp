# Connectivity repair: formal verification scope

This release builds on public main `98ccad5cfb5120fb79252c63e4fce929badd048e`. That baseline contains **43 Lean modules** and **28 registered generated TypeScript artifacts**. The connectivity contract adds one module, bringing the formal source inventory to **44 modules**.

The connectivity repair contains handwritten TypeScript. Existing Lean models and generated authorization kernels do not automatically prove that new code correct. The new `formal/ConnectivityContracts.lean` adds executable models of specific projection, receipt and contract-selection rules. It does not claim a complete TypeScript refinement proof.

## Reproducible gates

```bash
npm run verify:lean
node scripts/verify-lean.mjs --self-test
npm run check:verified
npm run build
npm test
```

`bash formal/verify.sh` delegates to the same `verify:lean` implementation, so the shell and npm entry points no longer have different acceptance rules.

The Lean gate resolves the repository from its own location, checks the installed Lean version against `lean-toolchain`, recursively discovers all `formal/**/*.lean` files, and rejects an empty inventory or a symlink. For every module it:

1. Conservatively rejects source tokens for unfinished proofs or custom declarations.
2. Compiles the original source with warnings treated as errors.
3. Checks every explicit `#print axioms` report against the permitted foundations.
4. Compiles a separate in-memory audit copy and inspects the current module's elaborated declarations. Every local theorem, including private theorems and anonymous examples, has its transitive dependencies checked with Lean's `collectAxioms`. Any local custom axiom declaration is rejected, including an unused declaration.
5. Requires exactly one successful audit receipt. A missing receipt or compiler failure is a failure, not an empty successful result.

The audit copy imports Lean's inspection API and appends a command after the source. The original source is independently compiled first. The gate does not rewrite source files, generated TypeScript or repository configuration, and does not execute module `main` functions.

The permitted foundational names are exactly `propext`, `Classical.choice` and `Quot.sound`. The self-test has one positive fixture and five negative fixtures: two unfinished-proof/custom-declaration token checks, an elaborated custom declaration, a compiler-trusting proof, and an unexpected printed dependency. The positive fixture must itself be counted as an audited theorem. The inspection uses [Lean's dependency collector](https://github.com/leanprover/lean4/blob/master/src/Lean/Util/CollectAxioms.lean). This check still trusts the pinned Lean implementation and its standard library. It is not independent kernel reimplementation or a proof about the operating system.

`check:verified` separately regenerates the 28 registered existing artifacts into temporary storage and compares bytes. Matching bytes establishes artifact consistency. It does not establish the semantics of arbitrary handwritten TypeScript, V8, Zod, DNS, TLS or the provider APIs.

## New executable models

| Model | What its theorems establish | Remaining implementation obligations |
| --- | --- | --- |
| `projectCitation` and `projectRow` | Successful projection has at most 100 rows, accepts a supplied encoded-byte measurement only up to 256 KiB, retains every accepted row, preserves matching item key/version, accepts at most 50 creators, checks an optional source library and requested key, and removes fields outside the fixed bibliography allowlist. Oversized input returns no result. | Zod parsing and every individual string/creator constraint; correspondence of JavaScript arrays to model lists; actual UTF-8 JSON measurement; identifier parsing; exact built-in-policy recognition; integration into the response path. |
| `attachCitation` | The separate citation sidecar preserves the original data value and all modeled scope, grant, generation, credential-version and contract-revision fields. | The actual control-plane code must use the sidecar after validating the saved data schema and must not update persisted authority. |
| `updateReceipt` | A bodyless write receipt always has no verified new item version. Its response version is only a separately retained observation, and values above JavaScript's safe-integer bound are discarded. | ASCII decimal header parsing; authenticated HTTP response selection; provider semantics; a later explicitly authorized item read when a fresh precondition is needed. |
| `classifyAuth` and `planAuthentication` | Only the five explicitly registered auth kinds have handlers. An unknown kind cannot produce any operation dispatch plan, even when the authority context is otherwise permissive. An anonymous handler requires the exact explicit `none` kind. An unapproved operation has no plan. Positive witnesses accept registered handlers. | Faithful classification of persisted JSON, registration and live authority checks, credential retrieval and validation, exception handling, and placing the guard before actual HTTP dispatch. |
| `selectClickUpSchema` | An upgrade requires the fixed origin/base path, explicit raw Authorization auth policy, fixed scheme and vault reference, GET/read, no extension or input body/parameters, matching operation/path, and the exact legacy schema signature. Current and custom signatures retain the original schema. A changed schema must have matched one of the registered legacy signatures. Unsupported auth or a foreign/nonread context also preserves the original schema; the separate generic auth gate rejects unsupported dispatch plans. | Construction of the trusted signature registry, canonical JSON serialization, Zod validator correctness, safe diagnostic projection, and using the original validator when the exact legacy upgrade does not apply. |

The citation model's `encodedBytes` input is a measurement supplied by the host. Its theorem is deliberately a bound on that measurement; it is not a proof of `JSON.stringify` or `TextEncoder`. Creator values and bibliography values are represented abstractly. Individual string bounds remain runtime checks.

The stock ClickUp signature registry is an explicit model input. The selection function compares against it rather than accepting a precomputed `isKnown` assertion. Correct construction of that registry is still a separate TypeScript obligation. The model's rejection properties must not be described as proof that every possible imported schema is serialized correctly.

The existing `ScholarlyPolicy.lean` also contains abstract Zotero version-conditional update rules. Those rules assume the provider performs an atomic expected/current comparison. They do not identify a `Last-Modified-Version` response header with the version in a later item's JSON. The new receipt model preserves that distinction.

## Relationship to executable TypeScript

Public main already includes explicit raw-Authorization compiler modeling and refresh-snapshot guards. Those existing models are retained. The connectivity model adds a focused contract rather than replacing or reducing the baseline formal inventory.

The actual MCP and SQLite regression in [`tests/connection-unknown-auth.test.ts`](../tests/connection-unknown-auth.test.ts) exercises unified and isolated connection endpoints. It checks that an unsupported saved auth kind returns `unsupported_outbound_auth` before the connection transport factory or outbound dispatch is reached. The six existing cases in [`tests/raw-authorization-api-key.test.ts`](../tests/raw-authorization-api-key.test.ts) separately exercise explicit raw-Authorization compilation, header validation, pinned MCP transport, credential isolation and reconnect scope checks. These executable tests complement the model; they are finite observations, not a theorem that the TypeScript implementation refines the model for every input.

The Zotero runtime checks remain covered by [`tests/zotero-citation-projection.test.ts`](../tests/zotero-citation-projection.test.ts) and [`tests/zotero-update-version-receipts.test.ts`](../tests/zotero-update-version-receipts.test.ts). They exercise the actual projection and receipt functions. The formal model separately states their intended invariants and the unproved integration boundaries.

## Validation receipts

The following checks ran on macOS M3 Ultra on 2026-12-29. Lean reported version `4.37.0` with commit `8ace68f13a4e75a6379035dc8cb6366221ca8c1d`. The source and test receipts describe local validation; they do not assert that this release has been deployed.

Receipt filenames below refer to local logs under the ignored `docs/verification/` directory. These logs are retained with the release audit rather than published as repository files. The commands above reproduce the checks; `node scripts/verify-local.mjs` runs the complete local gate sequence and writes fresh local receipts.

| Check | Observed result | Receipt |
| --- | --- | --- |
| Original-source compilation and dependency audit | **44 modules**, **6,322 local theorem declarations**, exit 0 | `connectivity-formal-gates.txt` |
| New connectivity model | 23 named theorems, one private helper theorem and nine examples; the audit checks 116 elaborated local theorem declarations including generated auxiliary declarations | [ConnectivityContracts.lean](../formal/ConnectivityContracts.lean) and the formal gate receipt |
| Lean gate self-test | One positive and five negative fixtures, exit 0 | `connectivity-formal-gates.txt` |
| Registered generated artifacts | 28 artifacts matched their Lean output, exit 0 | `release-extra-gates.json` |
| TypeScript suite | **66 test files, 470 tests passed** | `integration-full-tests.txt` |
| Build, typecheck and dependency checks | Exit 0 | `integration-build.txt` and `release-extra-gates.json` |
| Python diagnostic fixtures | **38 tests passed** | `release-diagnostics.txt` |
| Templates, branding and Worker dry run | Exit 0; 13 template files checked | `release-extra-gates.json` |
| Public diagnostic mode | HTTP 200, matching resource and 10 advertised scopes; token authentication and serving-source identity remain unproved | `release-public-diagnostic.txt` |

The declaration count includes Lean-generated auxiliary theorems. It is not a count of independently stated application requirements. The handwritten implementation remains covered by the linked executable tests and the explicit refinement obligations above.
