import Std

/-
Original XENO / XENOMORPH mechanized executable core, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Architecture:
  1. Total first-order expression IR (`CoreExpr`) with formal big-step semantics (`evalCore`).
  2. Restricted pure ECMAScript AST (`JsExpr`) with explicit safe-int/bool semantics (`evalJs`).
  3. Verified compiler pass (`lowerExpr : CoreExpr -> JsExpr`) with mechanized preservation proof
     (`lowerExpr_correct : ∀ env e, evalJs env (lowerExpr e) = evalCore env e`).
  4. All 7 production XENO decision kernels written directly in `CoreExpr`:
       - verifyConsumeCode (OAuth 2.1 atomic code redemption)
       - verifyRotateRefresh (OAuth 2.1 refresh rotation, client isolation, family revocation, deadline cap)
       - verifyAuthorizeAccess (live MCP capability & scope authorization)
       - verifyCompileAdmissible (OpenAPI compiler allowlist, origin, schema, write & trusted extension gate)
       - verifyUpstreamCallback (upstream OAuth 2.0 PKCE, RFC 9207 issuer mix-up, per-flow scope bound)
       - verifyUpstreamRefreshCas (upstream refresh CAS commit, cross-isolate adoption, fail-closed invalidation)
       - verifyMediatedDispatch (full composed two-link dispatch, backoff, timeout unknown-outcome, response schema)
  5. Mechanized forward simulation, ledger uniqueness, capability soundness, and full composed
     pipeline refinement proofs (zero unfinished proofs, standard Lean kernel foundations only).
  6. Deterministic ESM TypeScript emitter (`lean --run formal/VerifiedCore.lean`) producing
     `src/verified/generated-core.ts` consumed directly by Node.js and Cloudflare Workers paths.

Honest TCB boundary (NOT mechanized in Lean):
  - `renderJsExpr` structural syntax printer (~45 lines)
  - Agreement of V8/Node/workerd JS evaluation with `evalJs` on booleans & safe integers `0..2^53-1`
  - External Web Crypto, SQLite/DO SQLite linearizability, HTTP/TLS/DNS, YAML, Zod, MCP SDK, and glue.
-/
namespace Xeno.VerifiedCore

/-! ## 1. Core IR and Formal Big-Step Semantics -/

inductive Val where
  | bool (b : Bool)
  | nat (n : Nat)
  deriving DecidableEq, Repr

def Val.asBool : Val → Bool
  | .bool b => b
  | .nat _ => false

def Val.asNat : Val → Nat
  | .nat n => n
  | .bool _ => 0

@[simp] theorem Val.asBool_bool (b : Bool) : (Val.bool b).asBool = b := rfl
@[simp] theorem Val.asNat_nat (n : Nat) : (Val.nat n).asNat = n := rfl
@[simp] theorem Val.asBool_nat (n : Nat) : (Val.nat n).asBool = false := rfl
@[simp] theorem Val.asNat_bool (b : Bool) : (Val.bool b).asNat = 0 := rfl

private theorem ite_nat_beq_false {p : Prop} [Decidable p] (k m : Nat) (rest : Val)
    (hk : k ≠ m) (hr : (rest.asNat == m) = false) :
    ((if p then Val.nat k else rest).asNat == m) = false := by
  by_cases hp : p
  · simp [hp, beq_false_of_ne hk]
  · simp [hp, hr]

abbrev Env := String → Val

inductive CoreExpr where
  | bLit (b : Bool)
  | nLit (n : Nat)
  | bVar (name : String)
  | nVar (name : String)
  | not (e : CoreExpr)
  | and (a b : CoreExpr)
  | or (a b : CoreExpr)
  | lt (a b : CoreExpr)
  | le (a b : CoreExpr)
  | eqNat (a b : CoreExpr)
  | minNat (a b : CoreExpr)
  | ite (cond tBranch fBranch : CoreExpr)
  deriving DecidableEq, Repr

def evalCore (env : Env) : CoreExpr → Val
  | .bLit b => .bool b
  | .nLit n => .nat n
  | .bVar name => .bool (env name).asBool
  | .nVar name => .nat (env name).asNat
  | .not e => .bool (!(evalCore env e).asBool)
  | .and a b => .bool ((evalCore env a).asBool && (evalCore env b).asBool)
  | .or a b => .bool ((evalCore env a).asBool || (evalCore env b).asBool)
  | .lt a b => .bool (decide ((evalCore env a).asNat < (evalCore env b).asNat))
  | .le a b => .bool (decide ((evalCore env a).asNat ≤ (evalCore env b).asNat))
  | .eqNat a b => .bool ((evalCore env a).asNat == (evalCore env b).asNat)
  | .minNat a b => .nat (Nat.min (evalCore env a).asNat (evalCore env b).asNat)
  | .ite c t f => if (evalCore env c).asBool then evalCore env t else evalCore env f

/-! ## 2. Restricted Pure JS AST, Explicit JS Semantics, and Verified Lowering -/

inductive JsExpr where
  | jsBool (b : Bool)
  | jsNat (n : Nat)
  | jsBoolId (name : String)
  | jsNatId (name : String)
  | jsBang (e : JsExpr)
  | jsAnd (a b : JsExpr)
  | jsOr (a b : JsExpr)
  | jsLt (a b : JsExpr)
  | jsLe (a b : JsExpr)
  | jsEqNat (a b : JsExpr)
  | jsMathMin (a b : JsExpr)
  | jsTernary (c t f : JsExpr)
  deriving DecidableEq, Repr

def evalJs (env : Env) : JsExpr → Val
  | .jsBool b => .bool b
  | .jsNat n => .nat n
  | .jsBoolId name => .bool (env name).asBool
  | .jsNatId name => .nat (env name).asNat
  | .jsBang e => .bool (!(evalJs env e).asBool)
  | .jsAnd a b => .bool ((evalJs env a).asBool && (evalJs env b).asBool)
  | .jsOr a b => .bool ((evalJs env a).asBool || (evalJs env b).asBool)
  | .jsLt a b => .bool (decide ((evalJs env a).asNat < (evalJs env b).asNat))
  | .jsLe a b => .bool (decide ((evalJs env a).asNat ≤ (evalJs env b).asNat))
  | .jsEqNat a b => .bool ((evalJs env a).asNat == (evalJs env b).asNat)
  | .jsMathMin a b => .nat (Nat.min (evalJs env a).asNat (evalJs env b).asNat)
  | .jsTernary c t f => if (evalJs env c).asBool then evalJs env t else evalJs env f

def lowerExpr : CoreExpr → JsExpr
  | .bLit b => .jsBool b
  | .nLit n => .jsNat n
  | .bVar name => .jsBoolId name
  | .nVar name => .jsNatId name
  | .not e => .jsBang (lowerExpr e)
  | .and a b => .jsAnd (lowerExpr a) (lowerExpr b)
  | .or a b => .jsOr (lowerExpr a) (lowerExpr b)
  | .lt a b => .jsLt (lowerExpr a) (lowerExpr b)
  | .le a b => .jsLe (lowerExpr a) (lowerExpr b)
  | .eqNat a b => .jsEqNat (lowerExpr a) (lowerExpr b)
  | .minNat a b => .jsMathMin (lowerExpr a) (lowerExpr b)
  | .ite c t f => .jsTernary (lowerExpr c) (lowerExpr t) (lowerExpr f)

/-- Mechanized semantic preservation of `CoreExpr -> JsExpr` lowering. -/
theorem lowerExpr_correct (env : Env) (e : CoreExpr) :
    evalJs env (lowerExpr e) = evalCore env e := by
  induction e with
  | bLit b => rfl
  | nLit n => rfl
  | bVar name => rfl
  | nVar name => rfl
  | not e ih => simp [lowerExpr, evalJs, evalCore, ih]
  | and a b iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | or a b iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | lt a b iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | le a b iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | eqNat a b iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | minNat a b iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | ite c t f ihc iht ihf => simp [lowerExpr, evalJs, evalCore, ihc, iht, ihf]

/-! ## 3. The 7 Production Decision Kernels in `CoreExpr` -/

inductive ParamTy where
  | bool
  | nat
  deriving DecidableEq, Repr

structure CoreKernel where
  name : String
  params : List (String × ParamTy)
  outputs : List (String × ParamTy × CoreExpr)

/-! ### Kernel 1: OAuth 2.1 Authorization Code Consumption (`verifyConsumeCode`) -/

def exprConsumeCodeStatus : CoreExpr :=
  .ite (.not (.bVar "ownerExists")) (.nLit 1)
  (.ite (.not (.bVar "codeExists")) (.nLit 2)
  (.ite (.bVar "spent") (.nLit 3)
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.nLit 4)
  (.ite (.not (.bVar "ownerMatch")) (.nLit 1)
  (.ite (.not (.bVar "genMatch")) (.nLit 5)
  (.ite (.not (.bVar "clientMatch")) (.nLit 6)
  (.ite (.not (.bVar "redirectMatch")) (.nLit 7)
  (.ite (.not (.bVar "resourceMatch")) (.nLit 8)
  (.ite (.not (.bVar "pkceMatch")) (.nLit 9)
  (.nLit 0))))))))))

def exprConsumeCodeAccept : CoreExpr :=
  .eqNat exprConsumeCodeStatus (.nLit 0)

def kernelConsumeCode : CoreKernel := {
  name := "verifyConsumeCode"
  params := [
    ("ownerExists", .bool),
    ("codeExists", .bool),
    ("spent", .bool),
    ("nowMs", .nat),
    ("expiresAtMs", .nat),
    ("ownerMatch", .bool),
    ("genMatch", .bool),
    ("clientMatch", .bool),
    ("redirectMatch", .bool),
    ("resourceMatch", .bool),
    ("pkceMatch", .bool)
  ]
  outputs := [
    ("status", .nat, exprConsumeCodeStatus),
    ("accept", .bool, exprConsumeCodeAccept),
    ("markSpent", .bool, exprConsumeCodeAccept)
  ]
}

/-! ### Kernel 2: OAuth 2.1 Refresh Token Rotation (`verifyRotateRefresh`) -/

def exprRotateRefreshStatus : CoreExpr :=
  .ite (.not (.bVar "ownerExists")) (.nLit 1)
  (.ite (.not (.bVar "tokenExists")) (.nLit 2)
  (.ite (.not (.bVar "ownerMatch")) (.nLit 1)
  (.ite (.not (.bVar "clientMatch")) (.nLit 3)
  (.ite (.not (.bVar "resourceMatch")) (.nLit 4)
  (.ite (.bVar "spent") (.nLit 5)
  (.ite (.bVar "revoked") (.nLit 6)
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "parentExpiresAtMs"))) (.nLit 7)
  (.ite (.not (.bVar "genMatch")) (.nLit 8)
  (.ite (.not (.bVar "scopeSubset")) (.nLit 9)
  (.nLit 0))))))))))

def exprRotateRefreshAccept : CoreExpr :=
  .eqNat exprRotateRefreshStatus (.nLit 0)

def exprRotateRefreshRevokeFamily : CoreExpr :=
  .eqNat exprRotateRefreshStatus (.nLit 5)

def exprRotateEffectiveAccessExp : CoreExpr :=
  .minNat (.nVar "reqAccessExpiresAtMs") (.nVar "parentExpiresAtMs")

def exprRotateEffectiveRefreshExp : CoreExpr :=
  .minNat (.nVar "reqRefreshExpiresAtMs") (.nVar "parentExpiresAtMs")

def kernelRotateRefresh : CoreKernel := {
  name := "verifyRotateRefresh"
  params := [
    ("ownerExists", .bool),
    ("tokenExists", .bool),
    ("ownerMatch", .bool),
    ("clientMatch", .bool),
    ("resourceMatch", .bool),
    ("spent", .bool),
    ("revoked", .bool),
    ("nowMs", .nat),
    ("parentExpiresAtMs", .nat),
    ("genMatch", .bool),
    ("scopeSubset", .bool),
    ("reqAccessExpiresAtMs", .nat),
    ("reqRefreshExpiresAtMs", .nat)
  ]
  outputs := [
    ("status", .nat, exprRotateRefreshStatus),
    ("accept", .bool, exprRotateRefreshAccept),
    ("revokeFamily", .bool, exprRotateRefreshRevokeFamily),
    ("effectiveAccessExpiresAtMs", .nat, exprRotateEffectiveAccessExp),
    ("effectiveRefreshExpiresAtMs", .nat, exprRotateEffectiveRefreshExp)
  ]
}

/-! ### Kernel 3: Live MCP Capability Authorization (`verifyAuthorizeAccess`) -/

def exprAuthorizeAccess : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and (.bVar "tokenExists")
  (.and (.not (.bVar "revoked"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
  (.and (.bVar "resourceMatch")
  (.and (.bVar "ownerMatch")
  (.and (.bVar "accountMatch")
  (.and (.bVar "libraryMatch")
  (.and (.bVar "genMatch")
        (.bVar "scopeAllowed")))))))))

def kernelAuthorizeAccess : CoreKernel := {
  name := "verifyAuthorizeAccess"
  params := [
    ("ownerExists", .bool),
    ("tokenExists", .bool),
    ("revoked", .bool),
    ("nowMs", .nat),
    ("expiresAtMs", .nat),
    ("resourceMatch", .bool),
    ("ownerMatch", .bool),
    ("accountMatch", .bool),
    ("libraryMatch", .bool),
    ("genMatch", .bool),
    ("scopeAllowed", .bool)
  ]
  outputs := [
    ("accept", .bool, exprAuthorizeAccess)
  ]
}

/-! ### Kernel 4: Compiler Admissibility & Trusted Extension Gate (`verifyCompileAdmissible`) -/

def exprCompileStatus : CoreExpr :=
  .ite (.not (.bVar "allowlisted")) (.nLit 1)
  (.ite (.not (.bVar "originPinned")) (.nLit 2)
  (.ite (.not (.bVar "supportedSchema")) (.nLit 3)
  (.ite (.not (.bVar "localRefsOnly")) (.nLit 4)
  (.ite (.not (.and (.bVar "supportedAuth") (.bVar "authMatchesPolicy"))) (.nLit 5)
  (.ite (.and (.bVar "methodMutating") (.not (.bVar "isWrite"))) (.nLit 6)
  (.ite (.and (.bVar "isWrite") (.not (.and (.bVar "allowWrite") (.bVar "explicitWriteApproval")))) (.nLit 7)
  (.ite (.and (.bVar "hasExtension") (.not (.and (.bVar "isWrite") (.and (.bVar "extensionTrusted") (.bVar "extensionSpecMatches"))))) (.nLit 8)
  (.nLit 0))))))))

def exprCompileAdmissible : CoreExpr :=
  .eqNat exprCompileStatus (.nLit 0)

def kernelCompileAdmissible : CoreKernel := {
  name := "verifyCompileAdmissible"
  params := [
    ("allowlisted", .bool),
    ("originPinned", .bool),
    ("supportedSchema", .bool),
    ("localRefsOnly", .bool),
    ("supportedAuth", .bool),
    ("authMatchesPolicy", .bool),
    ("isWrite", .bool),
    ("methodMutating", .bool),
    ("allowWrite", .bool),
    ("explicitWriteApproval", .bool),
    ("hasExtension", .bool),
    ("extensionTrusted", .bool),
    ("extensionSpecMatches", .bool)
  ]
  outputs := [
    ("status", .nat, exprCompileStatus),
    ("admissible", .bool, exprCompileAdmissible)
  ]
}

/-! ### Kernel 5: Upstream OAuth 2.0 PKCE + RFC 9207 Callback Gate (`verifyUpstreamCallback`) -/

def exprUpstreamCallbackStatus : CoreExpr :=
  .ite (.not (.bVar "pendingExists")) (.nLit 1)
  (.ite (.bVar "spent") (.nLit 2)
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.nLit 3)
  (.ite (.not (.bVar "providerMatch")) (.nLit 4)
  (.ite (.not (.bVar "issuerMatch")) (.nLit 5)
  (.ite (.not (.bVar "cookieMatch")) (.nLit 6)
  (.ite (.not (.bVar "genMatch")) (.nLit 7)
  (.ite (.not (.bVar "issParamOk")) (.nLit 8)
  (.ite (.not (.bVar "scopeWithinRequested")) (.nLit 9)
  (.nLit 0)))))))))

def exprUpstreamCallbackAccept : CoreExpr :=
  .eqNat exprUpstreamCallbackStatus (.nLit 0)

def kernelUpstreamCallback : CoreKernel := {
  name := "verifyUpstreamCallback"
  params := [
    ("pendingExists", .bool),
    ("spent", .bool),
    ("nowMs", .nat),
    ("expiresAtMs", .nat),
    ("providerMatch", .bool),
    ("issuerMatch", .bool),
    ("cookieMatch", .bool),
    ("genMatch", .bool),
    ("issParamOk", .bool),
    ("scopeWithinRequested", .bool)
  ]
  outputs := [
    ("status", .nat, exprUpstreamCallbackStatus),
    ("accept", .bool, exprUpstreamCallbackAccept),
    ("markSpent", .bool, exprUpstreamCallbackAccept)
  ]
}

/-! ### Kernel 6: Upstream Refresh CAS / Cross-Isolate Adoption / Fail-Closed (`verifyUpstreamRefreshCas`) -/

-- action: 0 = commit_cas, 1 = adopt_latest, 2 = invalidate_and_fail, 3 = fail_closed_no_mutation
def exprUpstreamRefreshAction : CoreExpr :=
  .ite (.not (.bVar "credExists")) (.nLit 3)
  (.ite (.not (.bVar "active")) (.nLit 3)
  (.ite (.not (.bVar "upstreamOk"))
    (.ite (.and (.bVar "otherIsolateRotated") (.bVar "latestActiveAndFresh")) (.nLit 1) (.nLit 2))
  (.ite (.not (.bVar "scopeWithinGranted")) (.nLit 2)
  (.ite (.not (.bVar "versionMatch"))
    (.ite (.bVar "latestActiveAndFresh") (.nLit 1) (.nLit 3))
  (.nLit 0)))))

def kernelUpstreamRefreshCas : CoreKernel := {
  name := "verifyUpstreamRefreshCas"
  params := [
    ("credExists", .bool),
    ("active", .bool),
    ("versionMatch", .bool),
    ("scopeWithinGranted", .bool),
    ("upstreamOk", .bool),
    ("otherIsolateRotated", .bool),
    ("latestActiveAndFresh", .bool)
  ]
  outputs := [
    ("action", .nat, exprUpstreamRefreshAction),
    ("commitCas", .bool, .eqNat exprUpstreamRefreshAction (.nLit 0)),
    ("adoptLatest", .bool, .eqNat exprUpstreamRefreshAction (.nLit 1)),
    ("shouldInvalidate", .bool, .eqNat exprUpstreamRefreshAction (.nLit 2))
  ]
}

/-! ### Kernel 7: Composed Mediated Dispatch & Outcome Kernel (`verifyMediatedDispatch`) -/

def exprPreDispatchPermit : CoreExpr :=
  .and (.bVar "compiledAdmissible")
  (.and (.bVar "downstreamAuthorized")
  (.and (.bVar "inputSchemaValid")
  (.and (.not (.bVar "backoffActive"))
  (.and (.bVar "upstreamCredActive")
  (.and (.bVar "upstreamIssuerMatch")
  (.and (.lt (.nVar "upstreamNowMs") (.nVar "upstreamExpiresAtMs"))
        (.bVar "upstreamScopeOk")))))))

def exprDispatchCount : CoreExpr :=
  .ite exprPreDispatchPermit (.nLit 1) (.nLit 0)

def exprIsHttp2xx : CoreExpr :=
  .and (.le (.nLit 200) (.nVar "httpStatus")) (.lt (.nVar "httpStatus") (.nLit 300))

-- outcomeCode:
--   0 = rejected_before_dispatch (provider state unchanged)
--   1 = ok_normalized
--   2 = write_outcome_unknown (post-dispatch timeout/disconnect on write; never retry)
--   3 = upstream_conflict_412
--   4 = upstream_locked_409
--   5 = response_schema_mismatch
--   6 = upstream_error
def exprDispatchOutcome : CoreExpr :=
  .ite (.not exprPreDispatchPermit) (.nLit 0)
  (.ite (.bVar "transportTimedOut")
    (.ite (.bVar "isWrite") (.nLit 2) (.nLit 6))
  (.ite (.eqNat (.nVar "httpStatus") (.nLit 412)) (.nLit 3)
  (.ite (.eqNat (.nVar "httpStatus") (.nLit 409)) (.nLit 4)
  (.ite exprIsHttp2xx
    (.ite (.bVar "responseSchemaValid") (.nLit 1) (.nLit 5))
  (.nLit 6)))))

def kernelMediatedDispatch : CoreKernel := {
  name := "verifyMediatedDispatch"
  params := [
    ("compiledAdmissible", .bool),
    ("downstreamAuthorized", .bool),
    ("inputSchemaValid", .bool),
    ("backoffActive", .bool),
    ("upstreamCredActive", .bool),
    ("upstreamIssuerMatch", .bool),
    ("upstreamNowMs", .nat),
    ("upstreamExpiresAtMs", .nat),
    ("upstreamScopeOk", .bool),
    ("isWrite", .bool),
    ("transportTimedOut", .bool),
    ("httpStatus", .nat),
    ("responseSchemaValid", .bool)
  ]
  outputs := [
    ("preDispatchPermit", .bool, exprPreDispatchPermit),
    ("dispatchCount", .nat, exprDispatchCount),
    ("outcomeCode", .nat, exprDispatchOutcome)
  ]
}

def allKernels : List CoreKernel := [
  kernelConsumeCode,
  kernelRotateRefresh,
  kernelAuthorizeAccess,
  kernelCompileAdmissible,
  kernelUpstreamCallback,
  kernelUpstreamRefreshCas,
  kernelMediatedDispatch
]

/-! ## 4. Mechanized Forward Simulation, Ledger, Capability & Composed Refinement Proofs -/

/-! ### 4.1 Code Consumption Refines AtomicLedger (No Duplicate Receipts & No Failed-Check Spend) -/

structure LedgerState where
  spent : Nat → Bool
  receipts : List Nat

def Fresh (k : Nat) : List Nat → Prop
  | [] => True
  | h :: t => k ≠ h ∧ Fresh k t

def Unique : List Nat → Prop
  | [] => True
  | h :: t => Fresh h t ∧ Unique t

def Covers (spent : Nat → Bool) : List Nat → Prop
  | [] => True
  | h :: t => spent h = true ∧ Covers spent t

def SafeLedger (s : LedgerState) : Prop :=
  Unique s.receipts ∧ Covers s.spent s.receipts

def markKey (spent : Nat → Bool) (k : Nat) : Nat → Bool :=
  fun x => if x = k then true else spent x

def withSpent (env : Env) (isSpent : Bool) : Env :=
  fun name => if name = "spent" then .bool isSpent else env name

theorem consumeCode_spent_rejected (env : Env)
    (hspent : (env "spent").asBool = true) :
    (evalCore env exprConsumeCodeAccept).asBool = false := by
  unfold exprConsumeCodeAccept exprConsumeCodeStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hspent, ite_true]
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 2 0 _ (by decide)
  decide

theorem consumeCode_expired_rejected (env : Env)
    (hexp : (env "expiresAtMs").asNat ≤ (env "nowMs").asNat) :
    (evalCore env exprConsumeCodeAccept).asBool = false := by
  have hnotlt : ¬ ((env "nowMs").asNat < (env "expiresAtMs").asNat) := Nat.not_lt.mpr hexp
  unfold exprConsumeCodeAccept exprConsumeCodeStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hnotlt, decide_false, Bool.not_false, ite_true]
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 2 0 _ (by decide)
  apply ite_nat_beq_false 3 0 _ (by decide)
  decide

theorem consumeCode_pkce_mismatch_rejected (env : Env)
    (hpkce : (env "pkceMatch").asBool = false) :
    (evalCore env exprConsumeCodeAccept).asBool = false := by
  unfold exprConsumeCodeAccept exprConsumeCodeStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hpkce, Bool.not_false, ite_true]
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 2 0 _ (by decide)
  apply ite_nat_beq_false 3 0 _ (by decide)
  apply ite_nat_beq_false 4 0 _ (by decide)
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 5 0 _ (by decide)
  apply ite_nat_beq_false 6 0 _ (by decide)
  apply ite_nat_beq_false 7 0 _ (by decide)
  apply ite_nat_beq_false 8 0 _ (by decide)
  decide

/-- Concrete ledger transition driven directly by lowered `exprConsumeCodeAccept`. -/
def ledgerStep (s : LedgerState) (codeId : Nat) (env : Env) : LedgerState :=
  let runEnv := withSpent env (s.spent codeId)
  if (evalJs runEnv (lowerExpr exprConsumeCodeAccept)).asBool then
    { spent := markKey s.spent codeId, receipts := codeId :: s.receipts }
  else
    s

theorem fresh_of_unspent_key (spent : Nat → Bool) (k : Nat) (log : List Nat)
    (hfree : spent k = false) (hcov : Covers spent log) : Fresh k log := by
  induction log with
  | nil => trivial
  | cons h t ih =>
    change spent h = true ∧ Covers spent t at hcov
    change k ≠ h ∧ Fresh k t
    constructor
    · intro heq; subst h; exact Bool.false_ne_true (hfree.symm.trans hcov.1)
    · exact ih hcov.2

theorem markKey_preserves (spent : Nat → Bool) (k x : Nat) (h : spent x = true) :
    markKey spent k x = true := by
  by_cases hkx : x = k <;> simp [markKey, hkx, h]

theorem markKey_covers (spent : Nat → Bool) (k : Nat) (log : List Nat) (h : Covers spent log) :
    Covers (markKey spent k) log := by
  induction log with
  | nil => trivial
  | cons hd tl ih =>
    change spent hd = true ∧ Covers spent tl at h
    exact ⟨markKey_preserves spent k hd h.1, ih h.2⟩

theorem ledgerStep_preserves_safe (s : LedgerState) (codeId : Nat) (env : Env)
    (hsafe : SafeLedger s) : SafeLedger (ledgerStep s codeId env) := by
  dsimp only [ledgerStep]
  rw [lowerExpr_correct]
  split
  next hacc =>
    have hunspent : s.spent codeId = false := by
      cases hs : s.spent codeId with
      | false => rfl
      | true =>
        have hrej := consumeCode_spent_rejected (withSpent env true) (by simp [withSpent, Val.asBool])
        rw [hs] at hacc
        rw [hrej] at hacc
        contradiction
    exact ⟨⟨fresh_of_unspent_key s.spent codeId s.receipts hunspent hsafe.2, hsafe.1⟩,
           ⟨by simp [markKey], markKey_covers s.spent codeId s.receipts hsafe.2⟩⟩
  next _ => exact hsafe

def ledgerRun (s : LedgerState) : List (Nat × Env) → LedgerState
  | [] => s
  | (codeId, env) :: rest => ledgerRun (ledgerStep s codeId env) rest

theorem lowered_consumeCode_no_duplicate_receipts (trace : List (Nat × Env)) :
    Unique (ledgerRun { spent := fun _ => false, receipts := [] } trace).receipts := by
  have go : ∀ (ts : List (Nat × Env)) (s : LedgerState), SafeLedger s → SafeLedger (ledgerRun s ts) := by
    intro ts
    induction ts with
    | nil => intro s hs; exact hs
    | cons hd tl ih =>
      intro s hs
      exact ih (ledgerStep s hd.1 hd.2) (ledgerStep_preserves_safe s hd.1 hd.2 hs)
  exact (go trace { spent := fun _ => false, receipts := [] } ⟨True.intro, True.intro⟩).1

/-! ### 4.2 Refresh Rotation: Client Isolation, Family Revocation & Absolute Parent Deadline Cap -/

theorem lowered_rotateRefresh_wrong_client_no_family_revoke (env : Env)
    (hcli : (env "clientMatch").asBool = false) :
    (evalJs env (lowerExpr exprRotateRefreshAccept)).asBool = false ∧
    (evalJs env (lowerExpr exprRotateRefreshRevokeFamily)).asBool = false := by
  rw [lowerExpr_correct, lowerExpr_correct]
  unfold exprRotateRefreshAccept exprRotateRefreshRevokeFamily exprRotateRefreshStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hcli, Bool.not_false, ite_true]
  constructor
  · apply ite_nat_beq_false 1 0 _ (by decide)
    apply ite_nat_beq_false 2 0 _ (by decide)
    apply ite_nat_beq_false 1 0 _ (by decide)
    decide
  · apply ite_nat_beq_false 1 5 _ (by decide)
    apply ite_nat_beq_false 2 5 _ (by decide)
    apply ite_nat_beq_false 1 5 _ (by decide)
    decide

theorem lowered_rotateRefresh_same_client_replay_revokes_family (env : Env)
    (ho : (env "ownerExists").asBool = true)
    (ht : (env "tokenExists").asBool = true)
    (hom : (env "ownerMatch").asBool = true)
    (hc : (env "clientMatch").asBool = true)
    (hr : (env "resourceMatch").asBool = true)
    (hsp : (env "spent").asBool = true) :
    (evalJs env (lowerExpr exprRotateRefreshRevokeFamily)).asBool = true ∧
    (evalJs env (lowerExpr exprRotateRefreshAccept)).asBool = false := by
  rw [lowerExpr_correct, lowerExpr_correct]
  unfold exprRotateRefreshRevokeFamily exprRotateRefreshAccept exprRotateRefreshStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, ho, ht, hom, hc, hr, hsp,
             Bool.not_true, Bool.false_eq_true, ite_false, ite_true]
  exact ⟨by decide, by decide⟩

theorem lowered_rotateRefresh_caps_deadlines_at_parent (env : Env) :
    (evalJs env (lowerExpr exprRotateEffectiveAccessExp)).asNat ≤ (env "parentExpiresAtMs").asNat ∧
    (evalJs env (lowerExpr exprRotateEffectiveRefreshExp)).asNat ≤ (env "parentExpiresAtMs").asNat := by
  rw [lowerExpr_correct, lowerExpr_correct]
  unfold exprRotateEffectiveAccessExp exprRotateEffectiveRefreshExp
  simp only [evalCore, Val.asNat_nat]
  exact ⟨Nat.min_le_right _ _, Nat.min_le_right _ _⟩

/-! ### 4.3 Live Capability Authorization Soundness -/

theorem lowered_authorizeAccess_sound (env : Env)
    (hacc : (evalJs env (lowerExpr exprAuthorizeAccess)).asBool = true) :
    (env "ownerExists").asBool = true ∧
    (env "tokenExists").asBool = true ∧
    (env "revoked").asBool = false ∧
    (env "nowMs").asNat < (env "expiresAtMs").asNat ∧
    (env "resourceMatch").asBool = true ∧
    (env "ownerMatch").asBool = true ∧
    (env "accountMatch").asBool = true ∧
    (env "libraryMatch").asBool = true ∧
    (env "genMatch").asBool = true ∧
    (env "scopeAllowed").asBool = true := by
  rw [lowerExpr_correct] at hacc
  unfold exprAuthorizeAccess at hacc
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, Bool.and_eq_true, Bool.not_eq_true'] at hacc
  rcases hacc with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩
  exact ⟨h1, h2, h3, of_decide_eq_true h4, h5, h6, h7, h8, h9, h10⟩

/-! ### 4.4 Compiler Admissibility & Trusted Extension Soundness -/

theorem lowered_compile_readonly_rejects_write (env : Env)
    (hro : (env "allowWrite").asBool = false)
    (hw : (env "isWrite").asBool = true) :
    (evalJs env (lowerExpr exprCompileAdmissible)).asBool = false := by
  rw [lowerExpr_correct]
  unfold exprCompileAdmissible exprCompileStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hro, hw,
             Bool.false_and, Bool.not_false, Bool.not_true, Bool.and_true, Bool.and_false,
             Bool.false_eq_true, ite_true, ite_false]
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 2 0 _ (by decide)
  apply ite_nat_beq_false 3 0 _ (by decide)
  apply ite_nat_beq_false 4 0 _ (by decide)
  apply ite_nat_beq_false 5 0 _ (by decide)
  decide

theorem lowered_compile_mutating_read_rejected (env : Env)
    (hm : (env "methodMutating").asBool = true)
    (hw : (env "isWrite").asBool = false) :
    (evalJs env (lowerExpr exprCompileAdmissible)).asBool = false := by
  rw [lowerExpr_correct]
  unfold exprCompileAdmissible exprCompileStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hm, hw,
             Bool.not_false, Bool.true_and, ite_true]
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 2 0 _ (by decide)
  apply ite_nat_beq_false 3 0 _ (by decide)
  apply ite_nat_beq_false 4 0 _ (by decide)
  apply ite_nat_beq_false 5 0 _ (by decide)
  decide

theorem lowered_compile_untrusted_extension_rejected (env : Env)
    (hext : (env "hasExtension").asBool = true)
    (huntrusted : (env "extensionTrusted").asBool = false) :
    (evalJs env (lowerExpr exprCompileAdmissible)).asBool = false := by
  rw [lowerExpr_correct]
  unfold exprCompileAdmissible exprCompileStatus
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hext, huntrusted,
             Bool.false_and, Bool.and_false, Bool.not_false, Bool.true_and, ite_true]
  apply ite_nat_beq_false 1 0 _ (by decide)
  apply ite_nat_beq_false 2 0 _ (by decide)
  apply ite_nat_beq_false 3 0 _ (by decide)
  apply ite_nat_beq_false 4 0 _ (by decide)
  apply ite_nat_beq_false 5 0 _ (by decide)
  apply ite_nat_beq_false 6 0 _ (by decide)
  apply ite_nat_beq_false 7 0 _ (by decide)
  decide

/-! ### 4.5 Upstream OAuth 2.0 Callback & Cross-Isolate Refresh CAS Invariants -/

theorem lowered_upstreamCallback_mixup_or_escalation_rejected (env : Env)
    (hbad : (env "issuerMatch").asBool = false ∨
            (env "issParamOk").asBool = false ∨
            (env "scopeWithinRequested").asBool = false) :
    (evalJs env (lowerExpr exprUpstreamCallbackAccept)).asBool = false := by
  rw [lowerExpr_correct]
  unfold exprUpstreamCallbackAccept exprUpstreamCallbackStatus
  rcases hbad with h1 | h2 | h3
  · simp only [evalCore, Val.asBool_bool, Val.asNat_nat, h1, Bool.not_false, ite_true]
    apply ite_nat_beq_false 1 0 _ (by decide)
    apply ite_nat_beq_false 2 0 _ (by decide)
    apply ite_nat_beq_false 3 0 _ (by decide)
    apply ite_nat_beq_false 4 0 _ (by decide)
    decide
  · simp only [evalCore, Val.asBool_bool, Val.asNat_nat, h2, Bool.not_false, ite_true]
    apply ite_nat_beq_false 1 0 _ (by decide)
    apply ite_nat_beq_false 2 0 _ (by decide)
    apply ite_nat_beq_false 3 0 _ (by decide)
    apply ite_nat_beq_false 4 0 _ (by decide)
    apply ite_nat_beq_false 5 0 _ (by decide)
    apply ite_nat_beq_false 6 0 _ (by decide)
    apply ite_nat_beq_false 7 0 _ (by decide)
    decide
  · simp only [evalCore, Val.asBool_bool, Val.asNat_nat, h3, Bool.not_false, ite_true]
    apply ite_nat_beq_false 1 0 _ (by decide)
    apply ite_nat_beq_false 2 0 _ (by decide)
    apply ite_nat_beq_false 3 0 _ (by decide)
    apply ite_nat_beq_false 4 0 _ (by decide)
    apply ite_nat_beq_false 5 0 _ (by decide)
    apply ite_nat_beq_false 6 0 _ (by decide)
    apply ite_nat_beq_false 7 0 _ (by decide)
    apply ite_nat_beq_false 8 0 _ (by decide)
    decide

theorem lowered_upstreamRefresh_cross_isolate_adopts_winner (env : Env)
    (he : (env "credExists").asBool = true)
    (ha : (env "active").asBool = true)
    (hfail : (env "upstreamOk").asBool = false)
    (hrot : (env "otherIsolateRotated").asBool = true)
    (hfresh : (env "latestActiveAndFresh").asBool = true) :
    (evalJs env (lowerExpr exprUpstreamRefreshAction)).asNat = 1 := by
  rw [lowerExpr_correct]
  unfold exprUpstreamRefreshAction
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, he, ha, hfail, hrot, hfresh,
             Bool.not_true, Bool.not_false, Bool.true_and, Bool.false_eq_true, ite_false, ite_true]

theorem lowered_upstreamRefresh_escalation_invalidates (env : Env)
    (he : (env "credExists").asBool = true)
    (ha : (env "active").asBool = true)
    (hok : (env "upstreamOk").asBool = true)
    (hesc : (env "scopeWithinGranted").asBool = false) :
    (evalJs env (lowerExpr exprUpstreamRefreshAction)).asNat = 2 := by
  rw [lowerExpr_correct]
  unfold exprUpstreamRefreshAction
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, he, ha, hok, hesc,
             Bool.not_true, Bool.not_false, Bool.false_eq_true, ite_false, ite_true]

/-! ### 4.6 Full Composed End-to-End Pipeline & Hosting Trace Refinement -/

/--
Whole-transaction mediated step combining the lowered `verifyMediatedDispatch` kernel
with an abstract direct provider transition and private host bookkeeping (logs/counters).
-/
def composedHostStep {DState Local : Type}
    (directStep : DState → Env → DState)
    (bookkeeping : Local → Env → Local)
    (host : DState × Local) (env : Env) : (DState × Local) × Nat :=
  let permitted := (evalJs env (lowerExpr exprPreDispatchPermit)).asBool
  let outcome := (evalJs env (lowerExpr exprDispatchOutcome)).asNat
  let nextDirect := if permitted then directStep host.1 env else host.1
  ((nextDirect, bookkeeping host.2 env), outcome)

def normalizedDirectSpec {DState : Type}
    (directStep : DState → Env → DState)
    (ds : DState) (env : Env) : DState × Nat :=
  let permitted := (evalCore env exprPreDispatchPermit).asBool
  let outcome := (evalCore env exprDispatchOutcome).asNat
  let nextDirect := if permitted then directStep ds env else ds
  (nextDirect, outcome)

def runMachine {S I O : Type} (step : S → I → S × O) (s : S) : List I → S × List O
  | [] => (s, [])
  | x :: xs =>
    let r := step s x
    let tail := runMachine step r.1 xs
    (tail.1, r.2 :: tail.2)

theorem composed_dispatch_at_most_one_attempt (env : Env) :
    (evalJs env (lowerExpr exprDispatchCount)).asNat ≤ 1 := by
  rw [lowerExpr_correct]
  unfold exprDispatchCount
  simp only [evalCore]
  split <;> simp [Val.asNat]

theorem composed_rejection_preserves_provider_state {DState Local : Type}
    (directStep : DState → Env → DState)
    (bookkeeping : Local → Env → Local)
    (host : DState × Local) (env : Env)
    (hrej : (evalJs env (lowerExpr exprPreDispatchPermit)).asBool = false) :
    (composedHostStep directStep bookkeeping host env).1.1 = host.1 ∧
    (composedHostStep directStep bookkeeping host env).2 = 0 ∧
    (evalJs env (lowerExpr exprDispatchCount)).asNat = 0 := by
  have hrejCore : (evalCore env exprPreDispatchPermit).asBool = false := by
    rwa [lowerExpr_correct] at hrej
  unfold composedHostStep
  rw [lowerExpr_correct, lowerExpr_correct, lowerExpr_correct]
  unfold exprDispatchOutcome exprDispatchCount
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hrejCore,
             Bool.not_false, Bool.false_eq_true, ite_true, ite_false]
  exact ⟨trivial, trivial, trivial⟩

theorem composed_timeout_on_write_yields_unknown_without_replay (env : Env)
    (hperm : (evalJs env (lowerExpr exprPreDispatchPermit)).asBool = true)
    (hw : (env "isWrite").asBool = true)
    (htimeout : (env "transportTimedOut").asBool = true) :
    (evalJs env (lowerExpr exprDispatchCount)).asNat = 1 ∧
    (evalJs env (lowerExpr exprDispatchOutcome)).asNat = 2 := by
  rw [lowerExpr_correct] at hperm
  rw [lowerExpr_correct, lowerExpr_correct]
  unfold exprDispatchCount exprDispatchOutcome
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hperm, hw, htimeout,
             Bool.not_true, Bool.false_eq_true, ite_true, ite_false]
  exact ⟨trivial, trivial⟩

theorem composed_response_schema_mismatch_fails_closed (env : Env)
    (hperm : (evalJs env (lowerExpr exprPreDispatchPermit)).asBool = true)
    (hnotto : (env "transportTimedOut").asBool = false)
    (h200 : 200 ≤ (env "httpStatus").asNat)
    (h300 : (env "httpStatus").asNat < 300)
    (hbadSchema : (env "responseSchemaValid").asBool = false) :
    (evalJs env (lowerExpr exprDispatchOutcome)).asNat = 5 := by
  rw [lowerExpr_correct] at hperm
  rw [lowerExpr_correct]
  have hne412 : ((env "httpStatus").asNat == 412) = false := by
    have : (env "httpStatus").asNat ≠ 412 := by omega
    exact beq_false_of_ne this
  have hne409 : ((env "httpStatus").asNat == 409) = false := by
    have : (env "httpStatus").asNat ≠ 409 := by omega
    exact beq_false_of_ne this
  unfold exprDispatchOutcome exprIsHttp2xx
  simp only [evalCore, Val.asBool_bool, Val.asNat_nat, hperm, hnotto, hne412, hne409,
             h200, h300, hbadSchema, decide_true, Bool.not_true, Bool.true_and,
             Bool.false_eq_true, ite_true, ite_false]

/-- Single-transaction forward simulation from lowered JS core to normalized direct spec. -/
theorem composed_host_step_refines {DState Local : Type}
    (directStep : DState → Env → DState)
    (bookkeeping : Local → Env → Local)
    (host : DState × Local) (env : Env) :
    ((composedHostStep directStep bookkeeping host env).1.1,
     (composedHostStep directStep bookkeeping host env).2) =
    normalizedDirectSpec directStep host.1 env := by
  unfold composedHostStep normalizedDirectSpec
  rw [lowerExpr_correct, lowerExpr_correct]

/-- Finite-trace hosting refinement (inductive over arbitrary serialized request lists). -/
theorem composed_host_run_refines {DState Local : Type}
    (directStep : DState → Env → DState)
    (bookkeeping : Local → Env → Local)
    (trace : List Env) (host : DState × Local) :
    ((runMachine (composedHostStep directStep bookkeeping) host trace).1.1,
     (runMachine (composedHostStep directStep bookkeeping) host trace).2) =
    runMachine (normalizedDirectSpec directStep) host.1 trace := by
  induction trace generalizing host with
  | nil => rfl
  | cons req rest ih =>
    have h1 := composed_host_step_refines directStep bookkeeping host req
    have hs := congrArg Prod.fst h1
    have ho := congrArg Prod.snd h1
    dsimp [runMachine]
    rw [← hs, ← ho]
    have hrest := ih (composedHostStep directStep bookkeeping host req).1
    exact congrArg (fun p : DState × List Nat => (p.1, (composedHostStep directStep bookkeeping host req).2 :: p.2)) hrest

/-- Two hosts (e.g. Node SQLite and Cloudflare DO SQLite) produce identical output traces. -/
theorem composed_hosting_substitution_preserves_outputs {DState Local₁ Local₂ : Type}
    (directStep : DState → Env → DState)
    (book₁ : Local₁ → Env → Local₁)
    (book₂ : Local₂ → Env → Local₂)
    (ds : DState) (l₁ : Local₁) (l₂ : Local₂) (trace : List Env) :
    (runMachine (composedHostStep directStep book₁) (ds, l₁) trace).2 =
    (runMachine (composedHostStep directStep book₂) (ds, l₂) trace).2 := by
  have h1 := congrArg Prod.snd (composed_host_run_refines directStep book₁ trace (ds, l₁))
  have h2 := congrArg Prod.snd (composed_host_run_refines directStep book₂ trace (ds, l₂))
  exact h1.trans h2.symm

#print axioms lowerExpr_correct
#print axioms lowered_consumeCode_no_duplicate_receipts
#print axioms lowered_rotateRefresh_wrong_client_no_family_revoke
#print axioms lowered_rotateRefresh_same_client_replay_revokes_family
#print axioms lowered_rotateRefresh_caps_deadlines_at_parent
#print axioms lowered_authorizeAccess_sound
#print axioms lowered_compile_readonly_rejects_write
#print axioms lowered_compile_mutating_read_rejected
#print axioms lowered_compile_untrusted_extension_rejected
#print axioms lowered_upstreamCallback_mixup_or_escalation_rejected
#print axioms lowered_upstreamRefresh_cross_isolate_adopts_winner
#print axioms lowered_upstreamRefresh_escalation_invalidates
#print axioms composed_dispatch_at_most_one_attempt
#print axioms composed_rejection_preserves_provider_state
#print axioms composed_timeout_on_write_yields_unknown_without_replay
#print axioms composed_response_schema_mismatch_fails_closed
#print axioms composed_host_run_refines
#print axioms composed_hosting_substitution_preserves_outputs

/-! ## 5. Minimal Structural Syntax Printer & Deterministic TypeScript Emitter -/

def renderJsExpr : JsExpr → String
  | .jsBool true => "true"
  | .jsBool false => "false"
  | .jsNat n => toString n
  | .jsBoolId name => s!"v_{name}"
  | .jsNatId name => s!"v_{name}"
  | .jsBang e => s!"(!{renderJsExpr e})"
  | .jsAnd a b => s!"({renderJsExpr a} && {renderJsExpr b})"
  | .jsOr a b => s!"({renderJsExpr a} || {renderJsExpr b})"
  | .jsLt a b => s!"({renderJsExpr a} < {renderJsExpr b})"
  | .jsLe a b => s!"({renderJsExpr a} <= {renderJsExpr b})"
  | .jsEqNat a b => s!"({renderJsExpr a} === {renderJsExpr b})"
  | .jsMathMin a b => s!"Math.min({renderJsExpr a}, {renderJsExpr b})"
  | .jsTernary c t f => s!"({renderJsExpr c} ? {renderJsExpr t} : {renderJsExpr f})"

def tsTypeOf : ParamTy → String
  | .bool => "boolean"
  | .nat => "number"

def guardOf (name : String) : ParamTy → String
  | .bool => s!"  const v_{name} = assertSafeBool(input.{name}, \"{name}\");"
  | .nat => s!"  const v_{name} = assertSafeNat(input.{name}, \"{name}\");"

def renderKernel (k : CoreKernel) : String :=
  let inFields := String.intercalate "\n" (k.params.map fun (n, t) => s!"  readonly {n}: {tsTypeOf t};")
  let outFields := String.intercalate "\n" (k.outputs.map fun (n, t, _) => s!"  readonly {n}: {tsTypeOf t};")
  let guards := String.intercalate "\n" (k.params.map fun (n, t) => guardOf n t)
  let outExprs := String.intercalate ",\n" (k.outputs.map fun (n, _, e) =>
    s!"    {n}: {renderJsExpr (lowerExpr e)}")
  s!"export interface {k.name}Input \{\n{inFields}\n}\n\n" ++
  s!"export interface {k.name}Output \{\n{outFields}\n}\n\n" ++
  s!"export function {k.name}(input: {k.name}Input): {k.name}Output \{\n" ++
  s!"{guards}\n" ++
  s!"  return \{\n{outExprs}\n  };\n}\n"

def renderVerifiedModule : String :=
  let header :=
    "/**\n" ++
    " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedCore.lean`). DO NOT EDIT BY HAND.\n" ++
    " * Original XENO / XENOMORPH verified pure decision core, BSD-3-Clause, Copyright (c) 2026 Park Junhu.\n" ++
    " *\n" ++
    " * Lowered from `Xeno.VerifiedCore.CoreExpr` via mechanized `lowerExpr_correct` proof.\n" ++
    " * Fail-closed safe-boolean and safe-nonnegative-integer guards enforce the domain of `evalJs`.\n" ++
    " */\n\n" ++
    "function assertSafeBool(value: unknown, field: string): boolean {\n" ++
    "  if (typeof value !== \"boolean\") {\n" ++
    "    throw new Error(`Verified core input '${field}' must be boolean`);\n" ++
    "  }\n" ++
    "  return value;\n" ++
    "}\n\n" ++
    "function assertSafeNat(value: unknown, field: string): number {\n" ++
    "  if (typeof value !== \"number\" || !Number.isSafeInteger(value) || value < 0) {\n" ++
    "    throw new Error(`Verified core input '${field}' must be a safe non-negative integer`);\n" ++
    "  }\n" ++
    "  return value;\n" ++
    "}\n\n"
  header ++ String.intercalate "\n" (allKernels.map renderKernel)

end Xeno.VerifiedCore

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedCore.renderVerifiedModule
  | _ => IO.print Xeno.VerifiedCore.renderVerifiedModule
