import Std

/-
Original XENO / XENOMORPH specification, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Extends XENO's chain theory with abstract compiler authority, allowlist confinement,
origin pinning, read-only default / explicit write approval, and fail-closed rejection
invariants. These are mathematical properties of an abstract compiler and dispatch model;
they do not mechanically certify TypeScript parsing, YAML decoding, or network stacks.
Compile with the repository's pinned Lean toolchain (`bash formal/verify.sh`).
-/
namespace Xeno.Compiler

/-! ## 1. Finite-chain stuttering simulation closure -/

inductive Reach {S : Type} (init : S → Prop) (step : S → S → Prop) : S → Prop
  | base {s} : init s → Reach init step s
  | next {s t} : Reach init step s → step s t → Reach init step t

def SimStep {A B : Type} (sa : A → A → Prop) (sb : B → B → Prop) (f : A → B) : Prop :=
  ∀ x y, sa x y → f x = f y ∨ sb (f x) (f y)

theorem sim_comp {A B C : Type}
    {sa : A → A → Prop} {sb : B → B → Prop} {sc : C → C → Prop}
    {f : A → B} {g : B → C}
    (hf : SimStep sa sb f) (hg : SimStep sb sc g) :
    SimStep sa sc (fun x => g (f x)) := by
  intro x y hxy
  rcases hf x y hxy with heq | hstep
  · exact Or.inl (congrArg g heq)
  · exact hg (f x) (f y) hstep

theorem reach_transfer {A B : Type}
    {ia : A → Prop} {sa : A → A → Prop}
    {ib : B → Prop} {sb : B → B → Prop}
    {f : A → B}
    (hinit : ∀ x, ia x → ib (f x))
    (hsim : SimStep sa sb f)
    {x : A} (hr : Reach ia sa x) : Reach ib sb (f x) := by
  induction hr with
  | base h => exact Reach.base (hinit _ h)
  | next _ hstep ih =>
    rcases hsim _ _ hstep with heq | hstep'
    · rw [← heq]; exact ih
    · exact Reach.next ih hstep'

/-- Inductive finite chain of forward stuttering simulations (arbitrary finite length). -/
inductive SimChain :
    (A : Type) → (A → Prop) → (A → A → Prop) →
    (B : Type) → (B → Prop) → (B → B → Prop) → Type 1
  | refl (A : Type) (ia : A → Prop) (sa : A → A → Prop) :
      SimChain A ia sa A ia sa
  | link {A B C : Type}
      {ia : A → Prop} {sa : A → A → Prop}
      {ib : B → Prop} {sb : B → B → Prop}
      {ic : C → Prop} {sc : C → C → Prop}
      (f : A → B)
      (hinit : ∀ x, ia x → ib (f x))
      (hsim : SimStep sa sb f)
      (rest : SimChain B ib sb C ic sc) :
      SimChain A ia sa C ic sc

def chainMap {A B : Type} {ia sa ib sb} :
    SimChain A ia sa B ib sb → A → B
  | .refl _ _ _ => id
  | .link f _ _ rest => fun x => chainMap rest (f x)

theorem chain_init {A B : Type} {ia sa ib sb}
    (c : SimChain A ia sa B ib sb) :
    ∀ x, ia x → ib (chainMap c x) := by
  induction c with
  | refl _ _ _ => intro x hx; exact hx
  | link f hinit _ rest ih =>
    intro x hx
    exact ih (f x) (hinit x hx)

theorem chain_simulates {A B : Type} {ia sa ib sb}
    (c : SimChain A ia sa B ib sb) :
    SimStep sa sb (chainMap c) := by
  induction c with
  | refl _ _ _ =>
    intro x y hxy
    exact Or.inr hxy
  | link f _ hsim rest ih =>
    exact sim_comp (f := f) (g := chainMap rest) hsim ih

theorem chain_reach {A B : Type} {ia sa ib sb}
    (c : SimChain A ia sa B ib sb) {x : A} (hr : Reach ia sa x) :
    Reach ib sb (chainMap c x) :=
  reach_transfer (chain_init c) (chain_simulates c) hr

/-! ## 2. Compiler allowlist, origin pinning, auth, and read-only default invariants -/

inductive Effect where
  | read
  | write
  deriving DecidableEq

inductive AuthKind where
  | none
  | bearerSecretRef
  | apiKeyHeaderSecretRef
  | apiKeyAuthorizationSecretRef
  | unsupportedAuth
  deriving DecidableEq

def isSupportedAuth : AuthKind → Bool
  | .none => true
  | .bearerSecretRef => true
  | .apiKeyHeaderSecretRef => true
  | .apiKeyAuthorizationSecretRef => true
  | .unsupportedAuth => false

structure SpecOp where
  id : Nat
  origin : Nat
  effect : Effect
  supportedSchema : Bool
  localRefsOnly : Bool
  methodMatchesEffect : Bool
  authKind : AuthKind
  deriving DecidableEq

structure Policy where
  pinnedOrigin : Nat
  allowWrite : Bool
  approvedOp : Nat → Bool
  approvedWrite : Nat → Bool
  approvedAuth : AuthKind

def writeAllowed (p : Policy) (op : SpecOp) : Bool :=
  match op.effect with
  | .read => true
  | .write => p.allowWrite && p.approvedWrite op.id

def admissible (p : Policy) (op : SpecOp) : Bool :=
  p.approvedOp op.id &&
  (op.origin == p.pinnedOrigin) &&
  op.supportedSchema &&
  op.localRefsOnly &&
  op.methodMatchesEffect &&
  isSupportedAuth op.authKind &&
  (op.authKind == p.approvedAuth) &&
  writeAllowed p op

def compileOp (p : Policy) (op : SpecOp) : Option SpecOp :=
  if admissible p op then some op else none

def compileSpec (p : Policy) (ops : List SpecOp) : List SpecOp :=
  ops.filter (admissible p)

theorem compileOp_sound (p : Policy) (op compiled : SpecOp)
    (h : compileOp p op = some compiled) :
    compiled = op ∧ admissible p op = true := by
  unfold compileOp at h
  cases ha : admissible p op with
  | false => simp [ha] at h
  | true =>
    simp [ha] at h
    exact ⟨h.symm, rfl⟩

theorem admissible_implies_allowlisted (p : Policy) (op : SpecOp)
    (h : admissible p op = true) : p.approvedOp op.id = true := by
  unfold admissible at h
  cases h1 : p.approvedOp op.id <;> simp_all

theorem admissible_implies_origin_pinned (p : Policy) (op : SpecOp)
    (h : admissible p op = true) : op.origin = p.pinnedOrigin := by
  unfold admissible at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact h.1.1.1.1.1.1.2

theorem admissible_implies_local_refs (p : Policy) (op : SpecOp)
    (h : admissible p op = true) : op.localRefsOnly = true := by
  unfold admissible at h
  simp only [Bool.and_eq_true] at h
  exact h.1.1.1.1.2

theorem admissible_implies_supported_schema (p : Policy) (op : SpecOp)
    (h : admissible p op = true) : op.supportedSchema = true := by
  unfold admissible at h
  simp only [Bool.and_eq_true] at h
  exact h.1.1.1.1.1.2

theorem admissible_implies_supported_auth (p : Policy) (op : SpecOp)
    (h : admissible p op = true) :
    isSupportedAuth op.authKind = true ∧ op.authKind = p.approvedAuth := by
  unfold admissible at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨h.1.1.2, h.1.2⟩

theorem unapproved_op_rejected (p : Policy) (op : SpecOp)
    (h : p.approvedOp op.id = false) : compileOp p op = none := by
  simp [compileOp, admissible, h]

theorem wrong_origin_rejected (p : Policy) (op : SpecOp)
    (h : op.origin ≠ p.pinnedOrigin) : compileOp p op = none := by
  have hb : (op.origin == p.pinnedOrigin) = false := beq_false_of_ne h
  simp [compileOp, admissible, hb]

theorem remote_ref_rejected (p : Policy) (op : SpecOp)
    (h : op.localRefsOnly = false) : compileOp p op = none := by
  simp [compileOp, admissible, h]

theorem unsupported_schema_rejected (p : Policy) (op : SpecOp)
    (h : op.supportedSchema = false) : compileOp p op = none := by
  simp [compileOp, admissible, h]

theorem unsupported_auth_rejected (p : Policy) (op : SpecOp)
    (h : op.authKind = .unsupportedAuth) : compileOp p op = none := by
  simp [compileOp, admissible, isSupportedAuth, h]

theorem raw_authorization_requires_explicit_auth_approval (p : Policy) (op : SpecOp)
    (h : op.authKind = .apiKeyAuthorizationSecretRef)
    (hm : p.approvedAuth ≠ .apiKeyAuthorizationSecretRef) : compileOp p op = none := by
  have hb : (op.authKind == p.approvedAuth) = false := beq_false_of_ne (by intro he; exact hm (he.symm.trans h))
  simp [compileOp, admissible, hb]

#print axioms raw_authorization_requires_explicit_auth_approval

theorem readonly_default_rejects_write (p : Policy) (op : SpecOp)
    (hro : p.allowWrite = false) (hw : op.effect = .write) :
    compileOp p op = none := by
  simp [compileOp, admissible, writeAllowed, hro, hw]

theorem unapproved_write_rejected (p : Policy) (op : SpecOp)
    (hunapp : p.approvedWrite op.id = false) (hw : op.effect = .write) :
    compileOp p op = none := by
  simp [compileOp, admissible, writeAllowed, hunapp, hw]

theorem compileSpec_all_admissible (p : Policy) (ops : List SpecOp) (op : SpecOp)
    (hmem : op ∈ compileSpec p ops) : admissible p op = true := by
  simp [compileSpec, List.mem_filter] at hmem
  exact hmem.2

theorem compileSpec_readonly_no_writes (p : Policy) (ops : List SpecOp)
    (hro : p.allowWrite = false) (op : SpecOp)
    (hmem : op ∈ compileSpec p ops) : op.effect = .read := by
  have hadm := compileSpec_all_admissible p ops op hmem
  cases he : op.effect with
  | read => rfl
  | write =>
    simp [admissible, writeAllowed, hro, he] at hadm

/-! ## 3. Fail-closed mediated dispatch and provider-state preservation -/

structure CallInput where
  op : SpecOp
  schemaValid : Bool
  authorized : Bool
  payload : Nat

inductive CallOutcome (Out : Type) where
  | ok (result : Out)
  | rejected
  deriving DecidableEq

def gatePermits (p : Policy) (req : CallInput) : Bool :=
  admissible p req.op && req.schemaValid && req.authorized

/--
Deterministic mediated transaction combining compiler admissibility, runtime schema check,
live capability authorization, single direct dispatch (no replay), and private local bookkeeping.
-/
def compiledStep {DState Local DReq DOut MOut : Type}
    (p : Policy)
    (encode : CallInput → DReq)
    (directStep : DState → DReq → DState × DOut)
    (normalize : DOut → MOut)
    (logStep : Local → CallInput → Local)
    (state : DState × Local) (req : CallInput) :
    (DState × Local) × CallOutcome MOut :=
  if gatePermits p req then
    let directRes := directStep state.1 (encode req)
    ((directRes.1, logStep state.2 req), .ok (normalize directRes.2))
  else
    ((state.1, logStep state.2 req), .rejected)

/-- Normalized direct specification on MCP inputs (rejections leave direct state unchanged). -/
def normalizedDirectStep {DState DReq DOut MOut : Type}
    (p : Policy)
    (encode : CallInput → DReq)
    (directStep : DState → DReq → DState × DOut)
    (normalize : DOut → MOut)
    (ds : DState) (req : CallInput) :
    DState × CallOutcome MOut :=
  if gatePermits p req then
    let directRes := directStep ds (encode req)
    (directRes.1, .ok (normalize directRes.2))
  else
    (ds, .rejected)

theorem rejected_preserves_provider_state {DState Local DReq DOut MOut : Type}
    (p : Policy)
    (encode : CallInput → DReq)
    (directStep : DState → DReq → DState × DOut)
    (normalize : DOut → MOut)
    (logStep : Local → CallInput → Local)
    (state : DState × Local) (req : CallInput)
    (hrej : gatePermits p req = false) :
    (compiledStep p encode directStep normalize logStep state req).1.1 = state.1 ∧
    (compiledStep p encode directStep normalize logStep state req).2 = .rejected := by
  simp [compiledStep, hrej]

theorem dispatched_implies_full_authority {DState Local DReq DOut MOut : Type}
    (p : Policy)
    (encode : CallInput → DReq)
    (directStep : DState → DReq → DState × DOut)
    (normalize : DOut → MOut)
    (logStep : Local → CallInput → Local)
    (state : DState × Local) (req : CallInput) (out : MOut)
    (hok : (compiledStep p encode directStep normalize logStep state req).2 = .ok out) :
    admissible p req.op = true ∧ req.schemaValid = true ∧ req.authorized = true := by
  unfold compiledStep at hok
  cases hg : gatePermits p req with
  | false => simp [hg] at hok
  | true =>
    unfold gatePermits at hg
    simp only [Bool.and_eq_true] at hg
    exact ⟨hg.1.1, hg.1.2, hg.2⟩

theorem compiled_step_refines_normalized {DState Local DReq DOut MOut : Type}
    (p : Policy)
    (encode : CallInput → DReq)
    (directStep : DState → DReq → DState × DOut)
    (normalize : DOut → MOut)
    (logStep : Local → CallInput → Local)
    (state : DState × Local) (req : CallInput) :
    ((compiledStep p encode directStep normalize logStep state req).1.1,
     (compiledStep p encode directStep normalize logStep state req).2) =
    normalizedDirectStep p encode directStep normalize state.1 req := by
  unfold compiledStep normalizedDirectStep
  cases gatePermits p req <;> rfl

/-! Browser-import binding and the fixed server-managed DELETE header. The
    concrete index construction and request parsing remain TypeScript glue. -/

def resolveImportSelector (byMethodPath byOperationId : Option Nat) : Option Nat :=
  match byMethodPath, byOperationId with
  | some pathId, some opId => if pathId = opId then some pathId else none
  | some pathId, none => some pathId
  | none, _ => none

theorem import_selector_cannot_rebind (pathId opId resolved : Nat)
    (h : resolveImportSelector (some pathId) (some opId) = some resolved) :
    pathId = resolved ∧ opId = resolved := by
  by_cases same : pathId = opId
  · simp [resolveImportSelector, same] at h
    exact ⟨same.trans h, h⟩
  · simp [resolveImportSelector, same] at h

def importVaultCredential (vault : Option String) (scopeApproved : Bool) : Option String :=
  if scopeApproved then vault else none

theorem import_vault_no_host_fallback (scopeApproved : Bool) :
    importVaultCredential none scopeApproved = none := by
  cases scopeApproved <;> rfl

theorem import_vault_requires_scope (vault : Option String) :
    importVaultCredential vault false = none := rfl

/-- Header value is fixed by the compiler, irrespective of MCP arguments. -/
def fixedDeleteContentType (declaredFixedJson : Bool) : Option (String × String) :=
  if declaredFixedJson then some ("Content-Type", "application/json") else none

theorem fixed_delete_header_exact (declared : Bool) (header : String × String)
    (h : fixedDeleteContentType declared = some header) :
    declared = true ∧ header = ("Content-Type", "application/json") := by
  cases declared <;> simp [fixedDeleteContentType] at h ⊢
  exact h.symm

#print axioms import_selector_cannot_rebind
#print axioms import_vault_no_host_fallback
#print axioms import_vault_requires_scope
#print axioms fixed_delete_header_exact
#print axioms chain_reach
#print axioms compileOp_sound
#print axioms unapproved_op_rejected
#print axioms wrong_origin_rejected
#print axioms remote_ref_rejected
#print axioms unsupported_auth_rejected
#print axioms readonly_default_rejects_write
#print axioms compileSpec_readonly_no_writes
#print axioms rejected_preserves_provider_state
#print axioms dispatched_implies_full_authority
#print axioms compiled_step_refines_normalized
end Xeno.Compiler
