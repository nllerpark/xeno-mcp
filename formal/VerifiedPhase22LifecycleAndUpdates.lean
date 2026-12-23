/- Abstract transaction and authorization models. Cryptographic verification, host routing,
   persistence and provider activation are assumptions discharged by implementation checks. -/
namespace Xeno.Phase22

structure Enrollment where
  enrolled : Bool
  bootstrapSpent : Bool
  resetSpent : Bool
  data : Nat
  deriving DecidableEq

def bootstrap (s : Enrollment) (valid : Bool) : Enrollment :=
  if valid && !s.enrolled && !s.bootstrapSpent then
    { s with enrolled := true, bootstrapSpent := true }
  else s

def reset (s : Enrollment) (valid : Bool) : Enrollment :=
  if valid && s.enrolled && !s.resetSpent then { s with resetSpent := true }
  else s

theorem bootstrap_replay (s : Enrollment) (v : Bool) :
    bootstrap (bootstrap s v) v = bootstrap s v := by
  cases s with | mk e b r d => cases e <;> cases b <;> cases v <;> rfl

theorem reset_preserves_owner_data_bootstrap (s : Enrollment) (v : Bool) :
    (reset s v).enrolled = s.enrolled ∧ (reset s v).data = s.data ∧
    (reset s v).bootstrapSpent = s.bootstrapSpent := by
  unfold reset
  split <;> simp

theorem reset_replay (s : Enrollment) (v : Bool) : reset (reset s v) v = reset s v := by
  cases s with | mk e b r d => cases e <;> cases r <;> cases v <;> rfl

inductive Route where | admin | resource deriving DecidableEq

def allowed (route : Route) (origin admin mcp : Nat) : Bool :=
  match route with | .admin => origin == admin | .resource => origin == mcp

theorem distinct_mcp_cannot_serve_admin (a m : Nat) (h : m ≠ a) :
    allowed .admin m a m = false := by simp [allowed, h]

structure Review where
  signed : Bool
  digest : Bool
  compatible : Bool
  target : Bool
  session : Bool
  sameOrigin : Bool
  confirmed : Bool
  stepUp : Bool
  sameReview : Bool
  grantSpent : Bool
  candidate : Nat
  floor : Nat

def permit (r : Review) : Bool :=
  r.signed && r.digest && r.compatible && r.target && r.session && r.sameOrigin &&
  r.confirmed && r.stepUp && r.sameReview && !r.grantSpent && (r.floor < r.candidate)

theorem install_requires_review (r : Review) (h : permit r = true) :
    r.signed = true ∧ r.digest = true ∧ r.compatible = true ∧ r.target = true ∧
    r.session = true ∧ r.sameOrigin = true ∧ r.confirmed = true ∧ r.stepUp = true ∧
    r.sameReview = true ∧ r.grantSpent = false ∧ r.floor < r.candidate := by
  simpa [permit, Bool.and_eq_true, and_assoc] using h

theorem spent_grant_denied (r : Review) : permit { r with grantSpent := true } = false := by
  simp [permit]

theorem rollback_denied (r : Review) (h : r.candidate ≤ r.floor) : permit r = false := by
  simp [permit, Nat.not_lt.mpr h]
end Xeno.Phase22
