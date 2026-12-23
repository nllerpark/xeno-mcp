# What the batch proofs establish

[VerifiedBatch.lean](../formal/VerifiedBatch.lean) models dispatch, dependency resolution, receipts and costs. [VerifiedProviderSettings.lean](../formal/VerifiedProviderSettings.lean) models owner settings and callback admission. The [batch guide](BOUNDED_BATCHES.md) describes the wire protocol. All examples below use synthetic providers and records.

## Authority and information flow

- `no_authority_amplification` quantifies over every binding in every request of an admitted wave. It derives current authority, consent, operation policy and credential scope for each binding. `dependent_revocation_blocks` excludes a wave containing a revoked binding. The concrete scheduler checks each group independently, including its transitive predecessors. An unrelated group can still run.
- `exact_effect_binding`, `reserve_requires_review` and `pending_binds_receipt_status` require an exact reviewed candidate with the approved status, a declared method/kind pair and current authority at claim time. Opaque identities model the full IR, authority, arguments and plan. Equality in the model relies in production on faithful serialization, digest binding, unique connection identities and correct SQL predicates. A client with both prepare and execute privileges can perform both calls. The theorem does not attest to a human decision.
- `other_credentials_noninterference` holds public payloads, routing and selected lease versions fixed. Changing other vault entries leaves these modeled requests unchanged. `credential_isolation` attributes a header to its own connection and pinned destination assuming distinct credential values across connections. This attribution fails for shared tokens. The trusted host must authenticate vault metadata, select only that connection's credential, keep headers out of public data and send only to the pinned destination. Node pins resolved addresses. Worker DNS and TLS depend on the platform.
- `echo_counterexample` illustrates why provider behavior matters. A provider that reflects its authorization header distinguishes two credentials. The runtime checks literal reflection and suppresses generic response bodies on writes. Transformed leaks, timing, logs outside the trusted host and independently supplied client values are outside this result. Correct operator review of provider routing, schema semantics, side effects and hidden routes is essential.
- `typed_dependency_preserved` requires a successful, correctly typed predecessor. `different_connection_requires_opt_in` and `transfer_only_reviewed_value` constrain transfers. A Zotero title equal to the literal “Field notes” can satisfy a declared transfer. A different title cannot change the approved request. An ordering edge still conveys success or failure, and an agent can independently re-enter data it already read. These controls do not prove confidentiality across separate client calls.

## Receipts, failures and retries

One slot models one owner's generic intent. Serialization of competing claims gives a total order of local transitions. The winning admission creates a durable in-flight receipt and a private one-use send capability. `dispatch_requires_receipt` requires both. `safe_step` preserves the slot invariant, and `no_replay` bounds the send count over any finite interleaving, including repeated reservations, crashes and settlement attempts. `no_recovery_send` discards volatile authority on restart. `acknowledgement_requires_evidence` requires an in-flight receipt, one send, the approved status and valid evidence.

A crash before the send and a crash after the provider applies the write can leave identical local evidence. An uncertain receipt therefore proves neither success nor failure. The model assumes durable, serializable commit before external release, no ledger rollback or deletion, and a transport that invokes final admission before sending exactly the authorized request at most once. Node uses synchronous SQLite transactions with file-backed WAL and full synchronization. The Durable Object implementation relies on transaction serialization and the platform's output gate. Tests exercise interrupted settlement, store reconstruction and reopening a file-backed Node ledger. They do not simulate a platform durability failure. A revocation ordered after final admission cannot prevent an already authorized external effect.

`verb_alone_insufficient` exhibits a PUT that increments a counter twice. `repeat_under_provider_guarantee` proves equality for positive repetitions only under a fixed-point law for the identical operation on the modeled state. Even a stable record can generate a second notification, charge or audit event. A future retry protocol would need provider-specific evidence covering those effects, key binding and lifetime, intervening writers, concurrency, authority and response recovery. No such provider guarantee is enabled. A fresh intent denotes a different slot. Two distinct intents can conflict and the DAG provides no cross-plan serialization of provider resources.

## Scheduling and efficiency

Use the same successful logical work, pages and provider observations for both executions. Count an agent round trip as one MCP tool call. Exclude discovery from both sides or charge it to both.

| Quantity | Separate calls | One batch |
| --- | --- | --- |
| Agent round trips for n reads | n | 1 |
| Agent round trips for n nodes including writes | n | 2 + q, with q receipt queries |
| Logical provider operations including pages | L | L |
| HTTP sends for those operations | L for one request per operation | At most L under the grouping model |
| Service work with the same per-item costs | Sum of costs | Same sum plus any coordination overhead |
| Service span | Sum of costs | Sum of group maxima if each group runs in parallel |

`bounded_schedule` proves the positive-size groups fit the 32-request budget and their count cannot exceed logical work. `scans_bound` and `bounded_dependency_work` bound a shrinking pending-list scan with at most n dependency checks per visited node. The bound of n³ covers one dependency pass. The executor tests both blocking and readiness, so use twice that bound for both passes. This counts abstract checks, excluding validation, transitive closure construction, database work and provider time.

`read_wave_matches_sequence` assumes no intra-wave dependencies, stable guards and consistent per-ID responses. `correlate_matching_report` requires a matching report and agreement among all reports with that ID. An intervening provider mutation, quota change or cancellation can invalidate equivalence. Generic calls execute serially. Only compatible ready Microsoft reads share an envelope, and the provider can serialize them internally. `span_bound` gives the group-max bound under the parallel-service assumption. `serial_span_counterexample` shows equal span for two singleton groups.

`read_round_trips` and `write_round_trips` give strict savings for two or more reads, or at least q + 3 nodes with writes. For example, four synthetic reads across two Microsoft accounts and Zotero can cost one MCP call while still requiring multiple provider exchanges. One write needs two MCP calls even without a receipt lookup. `efficiency` and `strict_work_saving` compare modeled total cost when coordination overhead fits within saved round-trip cost. They give no unconditional wall-clock speedup or CPU saving. Sequential calls that also require per-item review would have a different baseline.

## Theorem inventory

The following tables enumerate the theorem declarations in the two named modules. Prefix a name with the indicated namespace for its fully qualified Lean name. They cover abstract states and traces. The [executor](../src/services/batch/executor.ts) awaits one ordinary operation or one compatible Graph group at a time.

### Xeno.VerifiedBatch

| Theorems | Result and assumptions |
| --- | --- |
| `only_declared_kinds`, `permits_implies_authority_and_schema` | Declared kind and method membership and the supplied live token, owner, connection, contract, credential, scope, schema and active predicates |
| `ready_dependencies_succeeded`, `other_node_unchanged`, `separate_results_commute`, `candidate_dependency_unchanged` | Readiness and point updates. Commutation uses distinct IDs with fixed outcomes. Readiness is unchanged when the updated ID is absent from the dependency list. |
| `resolve_typed_success`, `different_connection_requires_opt_in`, `local_reference_cannot_cross`, `transfer_only_reviewed_value`, `typed_dependency_preserved` | Successful typed values, explicit cross-connection permission and equality to the reviewed transfer under the modeled dependency checks |
| `claim_records_inflight`, `settled_claim_cannot_replay`, `cancelled_cannot_start`, `claimed_write_cannot_start` | Claim and start guards for a single modeled receipt |
| `read_wave_matches_sequence`, `missing_dependency_blocks_read`, `correlate_matching_report` | Read equivalence for independent nodes with the same readiness at entry, fixed gates and responses. Matching reports must be present and consistent. |
| `no_authority_amplification`, `dependent_revocation_blocks` | All supplied bindings pass. The caller must include every required transitive binding. |
| `other_credentials_noninterference`, `credential_isolation`, `echo_counterexample` | Fixed public inputs and routing, distinct credentials for attribution, and a counterexample to unconditional secrecy |
| `exact_effect_binding`, `pending_binds_receipt_status`, `reserve_requires_review`, `dispatch_requires_receipt`, `no_recovery_send` | Exact candidate, status and review checks on an admitted reservation. Sending requires the private pending capability. |
| `safe_step`, `arbitrary_interleavings_at_most_one`, `no_replay`, `acknowledgement_requires_evidence` | From a safe slot under serialized transitions, at most one modeled send per intent. A new acknowledgement requires a matching status and evidence-validity input. |
| `repeat_under_provider_guarantee`, `verb_alone_insufficient` | Positive repetitions require a provider fixed point. The method name alone gives no idempotence guarantee. |
| `dispatch_bounded`, `bounded_schedule` | An accepted dispatch has positive cost, no cancellation and used + cost ≤ 32. For a fitting schedule starting at used ≤ 32 with group sizes 1–20, group count ≤ sum of sizes and used + sum ≤ 32. Include pages as further work. |
| `span_bound`, `efficiency` | For nonnegative natural costs, sum of group maxima ≤ flattened sum. Both modeled comparisons assume overhead + calls × latency ≤ nodes × latency for the efficiency result. |
| `separate_calls_count`, `read_round_trips`, `write_round_trips` | One separate MCP call per node. One read call with zero receipt queries saves calls for n ≥ 2. Two calls plus q receipt queries save calls exactly when n ≥ q + 3. |
| `scans_bound`, `bounded_dependency_work` | At most n² visits in the modeled scan. With n ≤ 20, scans × n ≤ 20³ checks per pass. |
| `strict_work_saving`, `serial_span_counterexample`, `singleton_write_overhead` | Strict modeled savings require overhead below saved calls times latency. Two singleton groups can tie serial span. One write can increase the call count. |
| `batch_sql_parameter_arity` | SQL placeholders agree with parameter counts. SQL behavior needs independent review. |

### Xeno.VerifiedEffects

See [VerifiedEffects.lean](../formal/VerifiedEffects.lean).

| Theorems | Result and assumptions |
| --- | --- |
| `scopeSubset_iff`, `scopeSubset_trans` | List membership inclusion and transitivity |
| `abstractCode_accept_iff` | Owner and unspent, unexpired code exist and match principal, generation, client, redirect URI, resource and challenge digest |
| `abstractRefresh_wrong_client_no_revoke`, `abstractRefresh_deadlines_capped` | A wrong client cannot redeem or revoke the family. Effective child deadlines are capped by the parent refresh deadline. |
| `abstractAccess_accept_iff` | An unrevoked, unexpired token matches owner, account, library, generation, resource and required scope |
| `abstractEffectOutcome_write_timeout_unknown`, `abstractEffectOutcome_bad_schema_fails_closed` | A permitted write disconnect yields an unknown outcome. The bad-schema result here covers a permitted **non-write** with a 2xx response. |
| `initDispatchCap_safe`, `stepDispatchCap_preserves_safe`, `runDispatchCap_preserves_safe` | Safety at initialization, one transition and a finite action list |
| `oneUseDispatch_at_most_once`, `complete_mediation_no_unmediated_effect`, `rejected_never_dispatches` | One abstract capability from initialization. An effect implies a verified permit. Initial rejection prevents all later dispatches on that capability. |
| `composed_step_refines_under_contracts`, `composed_trace_refines_under_contracts`, `dual_host_substitution_under_contracts` | Projection to direct state and output for a step or finite trace. Two hosts agree on outputs given identical direct starting state, HTTP model and input trace. SQL satisfies the supplied serialization equation and HTTP exposes a pinned-origin send operation. |

These composition theorems take modeled permits and external contracts as inputs. The separate digest and clock contract declarations do not establish real cryptography or clock correctness. Related [VerifiedCore](../formal/VerifiedCore.lean) results are `composed_dispatch_at_most_one_attempt`, `composed_rejection_preserves_provider_state`, `composed_timeout_on_write_yields_unknown_without_replay`, `composed_response_schema_mismatch_fails_closed`, `composed_host_step_refines`, `composed_host_run_refines` and `composed_hosting_substitution_preserves_outputs`. They concern lowered expressions or the modeled direct host step. [Compiler](../formal/Compiler.lean) includes `dispatched_implies_full_authority` for its gated invocation. [TrustedExtensions](../formal/TrustedExtensions.lean) includes `no_auto_replay_at_most_one_dispatch`, `blocked_write_zero_dispatches` and `timeout_after_dispatch_yields_unknown_without_retry` for a modeled write and transport event.

There is no general Brent scheduler theorem, processor-count bound, optimality result or unconditional runtime speedup here. No theorem bounds end-to-end wall time, real CPU or memory costs, queueing, provider throttling, retry or pagination counts outside the charged schedule, or total network exchanges including discovery, sign-in, consent and recovery. The MCP call comparison assumes the stated protocol and q. A concrete implementation-to-model cost refinement and evidence about actual group parallelism would be needed for stronger claims.

## Refinement and release checks

The method compatibility table, limits, guards, SQL text and parameter metadata are emitted from Lean. Placeholder counts are checked. Emission drift tests compare bytes. The proofs do not verify the entire TypeScript implementation, JavaScript parser or runtime, SQLite driver, browser, OAuth provider, network or upstream service. The model consumes approval-start and evidence-validity flags. The runtime must consume the approval exactly once, construct the correct dependency lists and grant evidence, verify schemas, enforce limits and correlate replies.

Provider settings proofs require a live owner, one-use step-up and CSRF evidence, matching revision and no host override for a vault write. They model preserved connection authority and rejection of stale callbacks. SQLite checks session and settings revision at personal OAuth dispatch and compares revision at persistence. Host configuration is assumed stable within a request. A changed host pair between requests invalidates the encrypted client binding. Vault stores must implement read, write and dispatch checks together. Legacy stores without settings hooks support only host-managed credentials and rely on host session enforcement.

Run `npm run build`, `npm test`, `bash formal/verify.sh`, `npm run check:verified`, `npm run templates:check`, `npm run branding:check` and `npm run worker:dry-run`. Tests use simulated credentials and providers. Review any deployment-specific egress, storage, restore and credential rotation assumptions separately before enabling writes.
