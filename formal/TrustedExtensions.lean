import Std

/-
Original XENO / XENOMORPH specification, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Abstract invariants for closed-enum typed trusted write extensions, optimistic concurrency
version preconditions, uncertain/unknown write outcomes, single-attempt no-auto-replay
dispatch, and per-flow upstream scope non-escalation. These are abstract mathematical
statements about the model, not a mechanized TypeScript-to-Lean refinement proof.
Compile with the repository's pinned Lean toolchain (`bash formal/verify.sh`).
-/
namespace Xeno.TrustedExtensions

/-! ## 1. Closed typed trusted extension gate (no arbitrary execution) -/

inductive ExtensionKind where
  | none
  | zoteroBatchCreateItem
  | zoteroBatchCreateNote
  | zoteroVersionedUpdateItem
  | zoteroVersionedUpdateNote
  | arbitraryUnverified
  deriving DecidableEq

def isTrustedExtension : ExtensionKind → Bool
  | .none => true
  | .zoteroBatchCreateItem => true
  | .zoteroBatchCreateNote => true
  | .zoteroVersionedUpdateItem => true
  | .zoteroVersionedUpdateNote => true
  | .arbitraryUnverified => false

structure WriteGate where
  allowWrite : Bool
  explicitWriteApproval : Bool
  ext : ExtensionKind
  specMatchesExtension : Bool

def extensionPermitted (g : WriteGate) : Bool :=
  g.allowWrite && g.explicitWriteApproval && isTrustedExtension g.ext && g.specMatchesExtension

theorem arbitrary_extension_rejected (g : WriteGate)
    (harb : g.ext = .arbitraryUnverified) : extensionPermitted g = false := by
  simp [extensionPermitted, isTrustedExtension, harb]

theorem mismatched_spec_rejected (g : WriteGate)
    (hmis : g.specMatchesExtension = false) : extensionPermitted g = false := by
  simp [extensionPermitted, hmis]

theorem unapproved_extension_write_rejected (g : WriteGate)
    (hunapp : g.explicitWriteApproval = false) : extensionPermitted g = false := by
  simp [extensionPermitted, hunapp]

/-! ## 2. Optimistic concurrency version precondition -/

structure VersionedResource where
  version : Nat
  payload : Nat
  deriving DecidableEq

inductive VersionedWriteResult where
  | committed (newVersion : Nat)
  | versionConflict (currentVersion : Nat)
  | libraryLocked
  deriving DecidableEq

def applyVersionedPatch (res : VersionedResource) (locked : Bool)
    (expectedVersion newPayload : Nat) : VersionedResource × VersionedWriteResult :=
  if locked then
    (res, .libraryLocked)
  else if res.version == expectedVersion then
    ({ version := res.version + 1, payload := newPayload }, .committed (res.version + 1))
  else
    (res, .versionConflict res.version)

theorem locked_leaves_state_unchanged (res : VersionedResource)
    (expectedVersion newPayload : Nat) :
    applyVersionedPatch res true expectedVersion newPayload = (res, .libraryLocked) := by
  simp [applyVersionedPatch]

theorem stale_version_leaves_state_unchanged (res : VersionedResource)
    (expectedVersion newPayload : Nat)
    (hstale : res.version ≠ expectedVersion) :
    applyVersionedPatch res false expectedVersion newPayload =
      (res, .versionConflict res.version) := by
  have hb : (res.version == expectedVersion) = false := beq_false_of_ne hstale
  simp [applyVersionedPatch, hb]

theorem matching_version_advances_monotonically (res : VersionedResource)
    (newPayload : Nat) :
    let out := applyVersionedPatch res false res.version newPayload
    out.1.version = res.version + 1 ∧ out.2 = .committed (res.version + 1) := by
  simp [applyVersionedPatch]

/-! ## 3. Single-attempt no-auto-replay & uncertain post-dispatch timeout outcomes -/

inductive TransportEvent where
  | responseOk (newVer : Nat)
  | responseConflict (curVer : Nat)
  | responseLocked
  | timeoutAfterDispatch
  deriving DecidableEq

inductive MediatedWriteOutcome where
  | ok (newVer : Nat)
  | conflict (curVer : Nat)
  | locked
  | unknownOutcome
  | blocked
  deriving DecidableEq

structure AttemptTrace where
  dispatches : Nat
  outcome : MediatedWriteOutcome
  deriving DecidableEq

/-- Models single-attempt mediated write: dispatches at most once; never auto-replays. -/
def mediatedWriteOnce (permitted : Bool) (ev : TransportEvent) : AttemptTrace :=
  if permitted then
    match ev with
    | .responseOk v => { dispatches := 1, outcome := .ok v }
    | .responseConflict v => { dispatches := 1, outcome := .conflict v }
    | .responseLocked => { dispatches := 1, outcome := .locked }
    | .timeoutAfterDispatch => { dispatches := 1, outcome := .unknownOutcome }
  else
    { dispatches := 0, outcome := .blocked }

theorem no_auto_replay_at_most_one_dispatch (permitted : Bool) (ev : TransportEvent) :
    (mediatedWriteOnce permitted ev).dispatches ≤ 1 := by
  cases permitted <;> cases ev <;> simp [mediatedWriteOnce]

theorem blocked_write_zero_dispatches (ev : TransportEvent) :
    (mediatedWriteOnce false ev).dispatches = 0 ∧
    (mediatedWriteOnce false ev).outcome = .blocked := by
  simp [mediatedWriteOnce]

theorem timeout_after_dispatch_yields_unknown_without_retry :
    mediatedWriteOnce true .timeoutAfterDispatch =
      { dispatches := 1, outcome := .unknownOutcome } := rfl

/-! ## 4. Per-flow upstream scope non-escalation (initial grant + refresh chain) -/

def scopeBound (allowed requested returned : Nat → Bool) : Nat → Bool :=
  fun s => allowed s && requested s && returned s

theorem flow_scope_bounded_by_requested (allowed requested returned : Nat → Bool) (s : Nat)
    (h : scopeBound allowed requested returned s = true) :
    allowed s = true ∧ requested s = true := by
  unfold scopeBound at h
  simp only [Bool.and_eq_true] at h
  exact ⟨h.1.1, h.1.2⟩

theorem refresh_chain_never_escalates (allowed requested grant₁ grant₂ : Nat → Bool) (s : Nat)
    (h : (scopeBound allowed requested grant₁ s && grant₂ s) = true) :
    allowed s = true ∧ requested s = true ∧ grant₁ s = true := by
  unfold scopeBound at h
  simp only [Bool.and_eq_true] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2⟩

#print axioms arbitrary_extension_rejected
#print axioms mismatched_spec_rejected
#print axioms unapproved_extension_write_rejected
#print axioms locked_leaves_state_unchanged
#print axioms stale_version_leaves_state_unchanged
#print axioms matching_version_advances_monotonically
#print axioms no_auto_replay_at_most_one_dispatch
#print axioms blocked_write_zero_dispatches
#print axioms timeout_after_dispatch_yields_unknown_without_retry
#print axioms flow_scope_bounded_by_requested
#print axioms refresh_chain_never_escalates
end Xeno.TrustedExtensions
