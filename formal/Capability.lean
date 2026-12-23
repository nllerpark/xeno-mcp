import Std

/-
Original XENO specification, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Nat identifiers stand for already validated, canonical identities. A runtime
adapter must supply the registry from trusted storage, not request parameters.
This model does not authenticate the credential or prove cryptographic security.
It describes the authorization decision AFTER successful token authentication.
Compile with the repository's pinned Lean toolchain before relying on it.
-/
namespace Xeno.Capability

structure Binding where
  principal : Nat
  client : Nat
  service : Nat
  library : Nat
  resource : Nat
  deriving DecidableEq

structure EpochKey where
  principal : Nat
  service : Nat
  library : Nat
  deriving DecidableEq

def root (binding : Binding) : EpochKey :=
  ⟨binding.principal, binding.service, binding.library⟩

abbrev Registry := EpochKey → Nat

structure Credential where
  binding : Binding
  generation : Nat
  expires : Nat
  scope : Nat → Bool

structure Request where
  binding : Binding
  operation : Nat
  now : Nat

abbrev Checks (c : Credential) (r : Request) (epochs : Registry) : Prop :=
  c.binding = r.binding ∧
  c.generation = epochs (root c.binding) ∧
  r.now < c.expires ∧
  c.scope r.operation = true

def authorize (c : Credential) (r : Request) (epochs : Registry) : Bool :=
  decide (Checks c r epochs)

theorem authorize_sound (c : Credential) (r : Request) (epochs : Registry)
    (accepted : authorize c r epochs = true) : Checks c r epochs := by
  exact of_decide_eq_true accepted

-- One binding equality covers principal, client, service, library and audience.
theorem wrong_binding_rejected (c : Credential) (r : Request) (epochs : Registry)
    (different : c.binding ≠ r.binding) : authorize c r epochs = false := by
  simp [authorize, Checks, different]

theorem cross_principal_rejected (c : Credential) (r : Request) (epochs : Registry)
    (different : c.binding.principal ≠ r.binding.principal) :
    authorize c r epochs = false := by
  apply wrong_binding_rejected
  intro same
  exact different (congrArg Binding.principal same)

theorem cross_library_rejected (c : Credential) (r : Request) (epochs : Registry)
    (different : c.binding.library ≠ r.binding.library) :
    authorize c r epochs = false := by
  apply wrong_binding_rejected
  intro same
  exact different (congrArg Binding.library same)

-- A child is constructed by intersection; no subset relation is assumed.
def restrict (c : Credential) (limit : Nat → Bool) (deadline : Nat) : Credential :=
  { c with
    scope := fun operation => c.scope operation && limit operation
    expires := Nat.min c.expires deadline }

theorem restriction_nonamplifying (c : Credential) (limit : Nat → Bool)
    (deadline : Nat) (r : Request) (epochs : Registry)
    (accepted : authorize (restrict c limit deadline) r epochs = true) :
    authorize c r epochs = true := by
  have checked := authorize_sound (restrict c limit deadline) r epochs accepted
  rcases checked with ⟨binding, generation, lifetime, operation⟩
  change (c.scope r.operation && limit r.operation) = true at operation
  have parentOperation : c.scope r.operation = true := by
    cases hs : c.scope r.operation with
    | false => simp [hs] at operation
    | true => rfl
  have parentLifetime : r.now < c.expires :=
    Nat.lt_of_lt_of_le lifetime (Nat.min_le_left c.expires deadline)
  have parentChecked : Checks c r epochs :=
    ⟨binding, generation, parentLifetime, parentOperation⟩
  simp [authorize, parentChecked]

-- Revocation covers every client and audience under this service/library root.
def revoke (epochs : Registry) (key : EpochKey) : Registry :=
  fun other => if other = key then epochs other + 1 else epochs other

theorem revoke_monotone (epochs : Registry) (key other : EpochKey) :
    epochs other ≤ revoke epochs key other := by
  by_cases same : other = key
  · simp [revoke, same]
  · simp [revoke, same]

-- Tokens issued at or before the old epoch remain invalid at every later epoch.
theorem revocation_persists (c : Credential) (r : Request)
    (before after : Registry)
    (issued : c.generation ≤ before (root c.binding))
    (advanced : before (root c.binding) + 1 ≤ after (root c.binding)) :
    authorize c r after = false := by
  have stale : c.generation ≠ after (root c.binding) := by omega
  simp [authorize, Checks, stale]

theorem revoked_rejected (c : Credential) (r : Request) (epochs : Registry)
    (issued : c.generation ≤ epochs (root c.binding)) :
    authorize c r (revoke epochs (root c.binding)) = false := by
  apply revocation_persists c r epochs _ issued
  simp [revoke]

-- Revoking one authority root does not change another root's guard result.
theorem revoke_other_unchanged (c : Credential) (r : Request) (epochs : Registry)
    (key : EpochKey) (different : root c.binding ≠ key) :
    authorize c r (revoke epochs key) = authorize c r epochs := by
  simp [authorize, Checks, revoke, different]

#print axioms restriction_nonamplifying
#print axioms revocation_persists
#print axioms revoke_other_unchanged
end Xeno.Capability
