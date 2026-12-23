import Std

/-
Original XENO / XENOMORPH specification, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Abstract credential-acquisition, CAS refresh-rotation, fail-closed invalidation, and
two-link downstream/upstream chain invariants. These statements formalize properties
of the abstract state machine; cryptographic primitives, TLS, DNS, and concrete SQLite
engines remain explicit runtime assumptions.
Compile with the repository's pinned Lean toolchain (`bash formal/verify.sh`).
-/
namespace Xeno.UpstreamAuth

/-! ## 1. Single-use upstream OAuth 2.0 PKCE + issuer/cookie callback binding -/

structure PendingState where
  provider : Nat
  issuer : Nat
  cookieHash : Nat
  challenge : Nat
  expires : Nat
  spent : Bool
  deriving DecidableEq

structure CallbackReq where
  provider : Nat
  issuer : Nat
  cookieHash : Nat
  challenge : Nat
  scopeWithinAllowed : Bool
  now : Nat

def completeCallback (s : PendingState) (c : CallbackReq) : Option PendingState :=
  if !s.spent &&
     (s.provider == c.provider) &&
     (s.issuer == c.issuer) &&
     (s.cookieHash == c.cookieHash) &&
     (s.challenge == c.challenge) &&
     c.scopeWithinAllowed &&
     decide (c.now < s.expires)
  then some { s with spent := true }
  else none

theorem callback_marks_spent (s : PendingState) (c : CallbackReq) (s' : PendingState)
    (h : completeCallback s c = some s') : s'.spent = true := by
  unfold completeCallback at h
  split at h
  · cases h; rfl
  · contradiction

theorem callback_no_replay (s : PendingState) (c₁ c₂ : CallbackReq) (s' : PendingState)
    (h : completeCallback s c₁ = some s') : completeCallback s' c₂ = none := by
  simp [completeCallback, callback_marks_spent s c₁ s' h]

theorem callback_issuer_mixup_rejected (s : PendingState) (c : CallbackReq)
    (h : s.issuer ≠ c.issuer) : completeCallback s c = none := by
  have hb : (s.issuer == c.issuer) = false := beq_false_of_ne h
  simp [completeCallback, hb]

theorem callback_cookie_mismatch_rejected (s : PendingState) (c : CallbackReq)
    (h : s.cookieHash ≠ c.cookieHash) : completeCallback s c = none := by
  have hb : (s.cookieHash == c.cookieHash) = false := beq_false_of_ne h
  simp [completeCallback, hb]

theorem callback_challenge_mismatch_rejected (s : PendingState) (c : CallbackReq)
    (h : s.challenge ≠ c.challenge) : completeCallback s c = none := by
  have hb : (s.challenge == c.challenge) = false := beq_false_of_ne h
  simp [completeCallback, hb]

theorem callback_scope_escalation_rejected (s : PendingState) (c : CallbackReq)
    (h : c.scopeWithinAllowed = false) : completeCallback s c = none := by
  simp [completeCallback, h]

theorem callback_expired_rejected (s : PendingState) (c : CallbackReq)
    (h : s.expires ≤ c.now) : completeCallback s c = none := by
  simp [completeCallback, Nat.not_lt.mpr h]

/-! ## 2. Durable upstream credential vault: CAS refresh rotation & fail-closed invalidation -/

structure VaultState where
  version : Nat
  active : Bool
  issuer : Nat
  allowedScope : Nat → Bool
  grantedScope : Nat → Bool
  expires : Nat

/--
Constructive CAS refresh commit: intersects returned scopes with `allowedScope`,
requires active vault and exact version match, and strictly advances version.
-/
def refreshCommit (v : VaultState) (expectedVersion : Nat)
    (returnedScope : Nat → Bool) (returnedWithinAllowed : Bool)
    (newExpires : Nat) : Option VaultState :=
  if v.active && (v.version == expectedVersion) && returnedWithinAllowed then
    some {
      v with
      version := v.version + 1
      grantedScope := fun sc => v.allowedScope sc && returnedScope sc
      expires := newExpires
    }
  else
    none

def invalidateOnFailure (v : VaultState) : VaultState :=
  { v with
    version := v.version + 1
    active := false
    grantedScope := fun _ => false
    expires := 0 }

def canUseToken (v : VaultState) (expectedIssuer opScope now : Nat) : Bool :=
  v.active &&
  (v.issuer == expectedIssuer) &&
  decide (now < v.expires) &&
  v.grantedScope opScope &&
  v.allowedScope opScope

theorem refresh_cas_stale_rejected (v : VaultState) (expectedVersion : Nat)
    (ret : Nat → Bool) (bounded : Bool) (newExp : Nat)
    (hstale : v.version ≠ expectedVersion) :
    refreshCommit v expectedVersion ret bounded newExp = none := by
  have hb : (v.version == expectedVersion) = false := beq_false_of_ne hstale
  simp [refreshCommit, hb]

theorem refresh_inactive_rejected (v : VaultState) (expectedVersion : Nat)
    (ret : Nat → Bool) (bounded : Bool) (newExp : Nat)
    (hinactive : v.active = false) :
    refreshCommit v expectedVersion ret bounded newExp = none := by
  simp [refreshCommit, hinactive]

theorem refresh_scope_escalation_rejected (v : VaultState) (expectedVersion : Nat)
    (ret : Nat → Bool) (newExp : Nat) :
    refreshCommit v expectedVersion ret false newExp = none := by
  simp [refreshCommit]

theorem refresh_version_strictly_increases (v v' : VaultState) (expectedVersion : Nat)
    (ret : Nat → Bool) (bounded : Bool) (newExp : Nat)
    (h : refreshCommit v expectedVersion ret bounded newExp = some v') :
    v'.version = v.version + 1 := by
  unfold refreshCommit at h
  split at h
  · cases h; rfl
  · contradiction

theorem refresh_preserves_scope_confinement (v v' : VaultState) (expectedVersion : Nat)
    (ret : Nat → Bool) (bounded : Bool) (newExp sc : Nat)
    (h : refreshCommit v expectedVersion ret bounded newExp = some v')
    (hgranted : v'.grantedScope sc = true) :
    v.allowedScope sc = true := by
  unfold refreshCommit at h
  split at h
  · cases h
    cases ha : v.allowedScope sc with
    | false => simp [ha] at hgranted
    | true => rfl
  · contradiction

theorem invalidate_fails_closed (v : VaultState) (expectedIssuer opScope now : Nat) :
    canUseToken (invalidateOnFailure v) expectedIssuer opScope now = false := by
  simp [canUseToken, invalidateOnFailure]

theorem expired_token_rejected (v : VaultState) (expectedIssuer opScope now : Nat)
    (hexp : v.expires ≤ now) :
    canUseToken v expectedIssuer opScope now = false := by
  simp [canUseToken, Nat.not_lt.mpr hexp]

theorem wrong_issuer_token_rejected (v : VaultState) (expectedIssuer opScope now : Nat)
    (hiss : v.issuer ≠ expectedIssuer) :
    canUseToken v expectedIssuer opScope now = false := by
  have hb : (v.issuer == expectedIssuer) = false := beq_false_of_ne hiss
  simp [canUseToken, hb]

/-- The post-resolution gate compares the exact snapshot supplied by the host.
DNS, current reads, and dispatch are external to this model. -/
structure RefreshSnapshot where
  id : Nat
  owner : Nat
  ownerGeneration : Nat
  connectionGeneration : Nat
  contractRevision : Nat
  credentialVersion : Nat
  deriving DecidableEq

def refreshAdmitted (expected current : RefreshSnapshot) (active unlocked : Bool) : Bool :=
  active && unlocked && decide (expected = current)

theorem refresh_dispatch_requires_live_snapshot (expected current : RefreshSnapshot)
    (active unlocked : Bool) (admitted : refreshAdmitted expected current active unlocked = true) :
    active = true ∧ unlocked = true ∧ expected = current := by
  simpa [refreshAdmitted, and_assoc] using admitted

theorem refresh_rotation_after_resolution_blocks (expected current : RefreshSnapshot)
    (active unlocked : Bool) (different : expected.credentialVersion ≠ current.credentialVersion) :
    refreshAdmitted expected current active unlocked = false := by
  have stale : expected ≠ current := fun eq => different (congrArg RefreshSnapshot.credentialVersion eq)
  simp [refreshAdmitted, stale]

/-! ## 3. Downstream/upstream separation and two-link mediated chain invariant -/

def twoLinkPermitted (downstreamAuth compiledAdmissible : Bool)
    (v : VaultState) (expectedIssuer opScope now : Nat) : Bool :=
  downstreamAuth && compiledAdmissible && canUseToken v expectedIssuer opScope now

inductive DispatchResult (Out : Type) where
  | dispatched (out : Out)
  | blocked
  deriving DecidableEq

def twoLinkStep {DState Out : Type}
    (directStep : DState → DState × Out)
    (downstreamAuth compiledAdmissible : Bool)
    (v : VaultState) (expectedIssuer opScope now : Nat)
    (ds : DState) : DState × DispatchResult Out :=
  if twoLinkPermitted downstreamAuth compiledAdmissible v expectedIssuer opScope now then
    let res := directStep ds
    (res.1, .dispatched res.2)
  else
    (ds, .blocked)

theorem two_link_requires_all_three (downstreamAuth compiledAdmissible : Bool)
    (v : VaultState) (expectedIssuer opScope now : Nat)
    (h : twoLinkPermitted downstreamAuth compiledAdmissible v expectedIssuer opScope now = true) :
    downstreamAuth = true ∧
    compiledAdmissible = true ∧
    v.active = true ∧
    v.issuer = expectedIssuer ∧
    now < v.expires ∧
    v.allowedScope opScope = true := by
  unfold twoLinkPermitted canUseToken at h
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  exact ⟨h.1.1, h.1.2, h.2.1.1.1.1, h.2.1.1.1.2, h.2.1.1.2, h.2.2⟩

theorem two_link_invalidated_upstream_blocks {DState Out : Type}
    (directStep : DState → DState × Out)
    (downstreamAuth compiledAdmissible : Bool)
    (v : VaultState) (expectedIssuer opScope now : Nat) (ds : DState) :
    twoLinkStep directStep downstreamAuth compiledAdmissible
      (invalidateOnFailure v) expectedIssuer opScope now ds = (ds, .blocked) := by
  simp [twoLinkStep, twoLinkPermitted, invalidate_fails_closed]

theorem two_link_revoked_downstream_blocks {DState Out : Type}
    (directStep : DState → DState × Out)
    (compiledAdmissible : Bool)
    (v : VaultState) (expectedIssuer opScope now : Nat) (ds : DState) :
    twoLinkStep directStep false compiledAdmissible v expectedIssuer opScope now ds =
      (ds, .blocked) := by
  simp [twoLinkStep, twoLinkPermitted]

#print axioms callback_no_replay
#print axioms callback_issuer_mixup_rejected
#print axioms callback_cookie_mismatch_rejected
#print axioms callback_scope_escalation_rejected
#print axioms refresh_cas_stale_rejected
#print axioms refresh_version_strictly_increases
#print axioms refresh_preserves_scope_confinement
#print axioms invalidate_fails_closed
#print axioms two_link_requires_all_three
#print axioms two_link_invalidated_upstream_blocks
#print axioms two_link_revoked_downstream_blocks
end Xeno.UpstreamAuth
