# Connectivity contracts: formal verification scope

This release builds on public main `4f94402b5198d72f21c1b8638342beb4ecef0c7d`. That baseline contains **44 Lean modules** and **28 registered generated TypeScript artifacts**. The service-ensemble policy adds one module and one generated guard, bringing the source inventory to **45 modules** and **29 registered artifacts**.

The connectivity implementation contains handwritten TypeScript. Existing Lean models and generated authorization kernels do not automatically prove that new code correct. `formal/ConnectivityContracts.lean` contains executable models of specific projection, receipt and contract-selection rules. It does not claim a complete TypeScript refinement proof.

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

`check:verified` separately regenerates the 29 registered artifacts into temporary storage and compares bytes. Matching bytes establishes artifact consistency. It does not establish the semantics of arbitrary handwritten TypeScript, V8, Zod, DNS, TLS or the provider APIs.

## New executable models

| Model | What its theorems establish | Remaining implementation obligations |
| --- | --- | --- |
| `projectCitation` and `projectRow` | Successful projection has at most 100 rows, accepts a supplied encoded-byte measurement only up to 256 KiB, retains every accepted row, preserves matching item key/version, accepts at most 50 creators, checks an optional source library and requested key, and removes fields outside the fixed bibliography allowlist. Oversized input returns no result. | Zod parsing and every individual string/creator constraint; correspondence of JavaScript arrays to model lists; actual UTF-8 JSON measurement; identifier parsing; exact built-in-policy recognition; integration into the response path. |
| `attachCitation` | The separate citation sidecar preserves the original data value and all modeled scope, grant, generation, credential-version and contract-revision fields. | The actual control-plane code must use the sidecar after validating the saved data schema and must not update persisted authority. |
| `updateReceipt` | A bodyless write receipt always has no verified new item version. Its response version is only a separately retained observation, and values above JavaScript's safe-integer bound are discarded. | ASCII decimal header parsing; authenticated HTTP response selection; provider semantics; a later explicitly authorized item read when a fresh precondition is needed. |
| `classifyAuth` and `planAuthentication` | Only the five explicitly registered auth kinds have handlers. An unknown kind cannot produce any operation dispatch plan, even when the authority context is otherwise permissive. An anonymous handler requires the exact explicit `none` kind. An unapproved operation has no plan. Positive witnesses accept registered handlers. | Faithful classification of persisted JSON, registration and live authority checks, credential retrieval and validation, exception handling, and placing the guard before actual HTTP dispatch. |
| Registered response-schema selection | An upgrade requires the registered origin/base path and auth policy, fixed scheme and vault reference, GET/read, no extension or input body/parameters, matching operation/path, and the exact legacy schema signature. Current and custom signatures retain the original schema. A changed schema must have matched a registered legacy signature. Unsupported auth or a foreign/nonread context also preserves the original schema; the separate generic auth gate rejects unsupported dispatch plans. | Construction of the trusted signature registry, canonical JSON serialization, Zod validator correctness, safe diagnostic projection, and using the original validator when the exact legacy upgrade does not apply. |
| `ServiceEnsemble.referenceWriteAllowed` | Acceptance requires all five supplied observations: canonical locator, registered field, exact literal body equality, metadata-disclosure approval and absence of a simultaneous transfer. Any failed observation rejects. Evaluation and TypeScript emission traverse the same complete, duplicate-free check table. | Correct construction of the observations; strict reference kind; URL parsing and canonical bytes; operation-catalog provenance; current batch authority; JSON serialization and the final transport-boundary check. Source ACLs, destination visibility, recipient access and account plans are not established. |

The citation model's `encodedBytes` input is a measurement supplied by the host. Its theorem is deliberately a bound on that measurement; it is not a proof of `JSON.stringify` or `TextEncoder`. Creator values and bibliography values are represented abstractly. Individual string bounds remain runtime checks.

The signature registry is an explicit model input. The selection function compares against it rather than accepting a precomputed `isKnown` assertion. Correct construction of that registry is still a separate TypeScript obligation. The model's rejection properties must not be described as proof that every possible imported schema is serialized correctly. Examples use synthetic services.

The reference model is also deliberately narrow. It proves a conjunction of five host observations and emits the guard called by the runtime. It does not prove that a URL parser computes the intended observation, that recipients have source permission, or that an arbitrary composition preserves confidentiality. The [service-ensemble contract](SERVICE_ENSEMBLES.md) documents these boundaries and the separate authority and receipt checks.

The existing `ScholarlyPolicy.lean` also contains abstract Zotero version-conditional update rules. Those rules assume the provider performs an atomic expected/current comparison. They do not identify a `Last-Modified-Version` response header with the version in a later item's JSON. The new receipt model preserves that distinction.

## Relationship to executable TypeScript

Public main already includes explicit raw-Authorization compiler modeling and refresh-snapshot guards. Those existing models are retained. The connectivity model adds a focused contract rather than replacing or reducing the baseline formal inventory.

The actual MCP and SQLite regression in [`tests/connection-unknown-auth.test.ts`](../tests/connection-unknown-auth.test.ts) exercises unified and isolated connection endpoints. It checks that an unsupported saved auth kind returns `unsupported_outbound_auth` before the connection transport factory or outbound dispatch is reached. The six existing cases in [`tests/raw-authorization-api-key.test.ts`](../tests/raw-authorization-api-key.test.ts) separately exercise explicit raw-Authorization compilation, header validation, pinned MCP transport, credential isolation and reconnect scope checks. These executable tests complement the model; they are finite observations, not a theorem that the TypeScript implementation refines the model for every input.

The Zotero runtime checks remain covered by [`tests/zotero-citation-projection.test.ts`](../tests/zotero-citation-projection.test.ts) and [`tests/zotero-update-version-receipts.test.ts`](../tests/zotero-update-version-receipts.test.ts). They exercise the actual projection and receipt functions. The formal model separately states their intended invariants and the unproved integration boundaries.

[`tests/reference-ensemble.test.ts`](../tests/reference-ensemble.test.ts) exercises the registered MCP preparation tool, existing execution tool and durable SQLite receipt path with synthetic credentials and transports. It covers zero provider I/O during preparation, one reviewed destination write, changed plans and authority, uncertain responses, partial success and replay refusal. Additional transport-boundary cases reject changed URLs, methods, metadata and wire bodies, including byte arrays or streams containing the same JSON. These tests do not contact a live source service or establish recipient access.

## Validation receipts

The following checks ran on macOS M3 Ultra on 2026-12-29. The complete local runner started at 14:57:07 KST and finished at 14:59:39 KST, with all 11 stages exiting 0. Node reported `v26.5.0`; Lean reported version `4.37.0` with commit `8ace68f13a4e75a6379035dc8cb6366221ca8c1d`. These source and test receipts describe local validation; they do not assert that this release has been deployed.

Receipt filenames below refer to local logs under the ignored `docs/verification/` directory. These logs are retained with the release audit rather than published as repository files. The commands above reproduce the checks; `node scripts/verify-local.mjs` runs the complete local gate sequence and writes fresh local receipts.

| Check | Observed result | Receipt |
| --- | --- | --- |
| Complete local runner | **11 stages passed**, exit 0 | `summary.json` |
| Original-source compilation and dependency audit | **45 modules**, **6,380 local theorem declarations**, exit 0 | `formal.txt` |
| Connectivity model | 27 named theorems, one private helper theorem and 11 examples; the audit checks 145 elaborated local theorem declarations including generated auxiliary declarations | [ConnectivityContracts.lean](../formal/ConnectivityContracts.lean) and `formal.txt` |
| Reference policy model | 11 named theorems and six examples; the audit checks 29 elaborated local theorem declarations | [ServiceEnsemble.lean](../formal/ServiceEnsemble.lean) and `formal.txt` |
| Lean gate self-test | One positive and five negative fixtures, exit 0 | `formal-gate-selftest.txt` |
| Registered generated artifacts | **29 artifacts** matched their Lean output, exit 0 | `generated.txt` |
| TypeScript suite | **67 test files, 493 tests passed**, including 23 reference-path tests | `tests.txt` |
| Focused batch integration | Three test files, 41 tests passed | `ensemble-focused.txt` |
| Build, typecheck and dependency checks | Exit 0 | `build.txt`, `typecheck.txt`, `dependencies.txt` |
| Python diagnostic fixtures | **38 tests passed** | `diagnostics.txt` |
| Templates, branding and Worker dry run | Exit 0; 13 template files checked | `templates.txt`, `branding.txt`, `worker-dry-run.txt` |

The declaration count includes Lean-generated auxiliary theorems. It is not a count of independently stated application requirements. The handwritten implementation remains covered by the linked executable tests and the explicit refinement obligations above.
