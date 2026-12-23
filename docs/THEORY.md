# XENO: Security of mediated external operations

This note describes exactly what the Lean models establish. Application-level tests and provider integration are separate evidence. Reproduce with `bash formal/verify.sh` and inspect `docs/FORMAL_VALIDATION.txt`.

For the API–MCP semantic contract, XENOMORPH design principle, complete theorem inventory and adapter correspondence, see [Mathematical Foundations](MATHEMATICAL_FOUNDATIONS.md). The existing results below remain the mathematical basis; no unconditional equivalence is assumed.

## 1. Direct and mediated transitions

Let D be a direct system and M a mediated system, with initial predicates and step relations. A map p from M-states to D-states preserves initial states. Suppose every M-step either leaves p unchanged or maps to one allowed D-step. Induction on the construction of a reachable M-state proves that its image is reachable in D.

This is `Xeno.mediation`. It transfers state invariants from the direct system; it does not by itself characterize request-authority labels, complete observations, timing, or liveness. The concrete adapter must establish the step relation, rather than declare every real operation safe by definition.

## 2. Observations and key exposure

If the mediated observation factors as X = f composed with D, any key guesser g for X can be simulated on D by g composed with f. Thus their finite weighted success scores are equal for that pair of guessers. Every upper bound for all D-guessers consequently also bounds all X-guessers.

The natural-weight model uses a finite list of worlds. Divide scores by the same positive total weight to obtain probabilities; a zero-total model has no probability interpretation. The uniform-bit example has direct score 2 and concealed score 1, so its normalized optimal success probabilities are 1 and 1/2.

Factorization is an obligation, not a consequence of storing a key in a Worker. Include errors, headers, logs, setup output, document responses and any side channels relevant to the threat model. The file does not prove Shannon mutual-information inequalities for arbitrary stochastic channels.

## 3. Authority and risk comparison

Recovering a provider key and exercising delegated authority are distinct attacker successes. The preliminary Boolean model permits a raw-key route or a stolen-token route with valid scope and lifetime. Consequently, hidden raw keys do not imply safe delegation.

For finite weighted events, actual attack success A contained in residual R union new risk N gives mass(A) <= mass(R) + mass(N), without independence. If that sum is at most the baseline B, then mass(A) <= mass(B). This is a sufficient-condition theorem. No XENO file estimates real compromise probabilities or establishes that budget for Cloudflare.

## 4. Persistent one-time codes

`Xeno.AtomicLedger.State` contains a permanent spent map and a receipt history. The consume operation checks an externally computed permitted decision and an unspent identifier. On acceptance, it marks the identifier spent and appends one receipt as one transition.

Invariant: (i) receipt IDs are pairwise distinct; (ii) every receipt ID is spent.

Proof: an unspent ID cannot already occur in a covered history. Marking preserves all earlier spent IDs. Hence each accepted step adds a fresh ID and preserves coverage. A rejected step changes nothing. Induction over any finite request sequence preserves both properties. Every later replay of a spent ID is rejected, including after intervening requests.

Runtime consequence: at most one successful grant per code, **provided** the full validation/consumption/token-write step is linearizable and durable, state is not rolled back, and code identifiers are not reused. A concurrency test provides implementation evidence; it does not prove the database implementation. The receipt history is a proof device and need not be an unbounded secret-bearing runtime log.

## 5. Constructive capability confinement

A credential carries principal, client, service, library, resource, generation, expiry, and scope. A request is accepted precisely when bindings agree, the credential generation equals the authoritative registry, current time is before expiry, and the operation is allowed.

Different principal or library implies rejection by equality projection. Scope restriction is constructed as intersection; expiry restriction is constructed as minimum. Therefore every accepted child request is accepted by its parent. The theorem does not assume a subset relation as its desired conclusion.

Revocation increases a generation for a principal/service/library authority. Credentials issued at or before the old generation remain invalid as later generations increase. Unrelated authority roots retain exactly the same guard result.

The model begins AFTER token authentication. The implementation must not trust a caller's asserted credential structure or epoch registry. Canonicalization, token lookup/authentication, overflow-safe counters and consistently read state remain concrete obligations.

## 6. Hosting substitution and the messenger analogy

`Xeno.Hosting.Refines` relates one complete concrete host transaction to a common abstract transaction, including both resulting state and output. Induction proves refinement for an arbitrary finite request sequence. Two hosts refining the same machine from equivalent initial states therefore produce the same modeled output trace.

A concrete witness pairs the machine state with private bookkeeping. Its transition applies the specified operation to the public machine state and independently updates private bookkeeping. Projection immediately establishes one-step refinement. The trace theorem then proves that adding that private bookkeeping cannot change modeled replies.

This is the precise limited form of the messenger idea: a well-specified mediator can preserve observable permitted behavior. Ownership is not an assumption that proves the refinement law. If private bookkeeping is later logged to the attacker, those logs must become Output and the law must be rechecked. Equal output traces do not establish equal host-compromise probability, availability or timing security.

Cloudflare Workers + SQLite Durable Objects are the primary deployment implementation; Node + SQLite is the local reference host. The common deterministic specification, complete decoded state/output law, equal initial decoded state and same finite ordered inputs are the precise premises for substitution. Actual hosts must justify decoding, failure models, serialization, cryptographic/environment inputs and non-rollback durable commits. No universal concrete host law has been mechanized. See [cloud-neutral host contracts](HOST_CONTRACTS.md) for the detailed theorem and interface audit, candidate status and conformance evidence.

## 7. Implementation bridge

| Model obligation | Required implementation evidence |
| --- | --- |
| Persistent consume | One DB transaction validates, consumes code, writes resulting tokens; race/restart/fault tests |
| Binding equality | Validated client registry, exact redirect and resource; server-derived principal and library |
| Scope intersection | Issued scope is bounded by explicit user consent and provider grant |
| Epoch monotonicity | Durable authoritative counter; no rollback/reuse; every later dispatch revalidates |
| Observation confinement | Keys excluded from all outputs/errors/logs; explicit allowlisted egress |
| Host refinement | Audited SQLite/DO adapters, serialized transaction API and equivalent behavioral tests |
| Provider flow | Correct OAuth signatures, callback/CSRF binding and exact owner enrollment |

Cryptographic primitives, runtime correctness, TLS, provider behavior and deployment integrity remain explicit trusted assumptions. The project must not present these model proofs as a verification of every TypeScript instruction or of a cloud provider.

## Validation

The pinned version is Lean 4.37.0. The current verification script scans source for unfinished-proof/custom-axiom declarations, then compiles all modules with stop-on-error. `#print axioms` records selected central theorem dependencies. Standard Lean axioms may appear; no custom axiom or proof hole is permitted. Compilation failures are failures even if diagnostic output shows a partially elaborated declaration.

Author: Park Junhu. Original XENO project, BSD-3-Clause.
