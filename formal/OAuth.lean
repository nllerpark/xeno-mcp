import Std
namespace Xeno
structure Code where
  client : Nat
  redirect : Nat
  challenge : Nat
  expires : Nat
  spent : Bool
  deriving DecidableEq
structure Request where
  client : Nat
  redirect : Nat
  challenge : Nat
  now : Nat
def redeem (c : Code) (r : Request) : Option Code :=
  if !c.spent && c.client == r.client && c.redirect == r.redirect &&
      c.challenge == r.challenge && r.now < c.expires
  then some { c with spent := true } else none

theorem redeemSpent (c : Code) (r : Request) (d : Code)
    (h : redeem c r = some d) : d.spent = true := by
  unfold redeem at h
  split at h
  · cases h; rfl
  · contradiction

theorem noReplay (c : Code) (r r' : Request) (d : Code)
    (h : redeem c r = some d) : redeem d r' = none := by
  simp [redeem, redeemSpent c r d h]

theorem wrongClient (c : Code) (r : Request) (h : c.client ≠ r.client) :
    redeem c r = none := by simp [redeem, h]

theorem wrongRedirect (c : Code) (r : Request) (h : c.redirect ≠ r.redirect) :
    redeem c r = none := by simp [redeem, h]

theorem wrongChallenge (c : Code) (r : Request) (h : c.challenge ≠ r.challenge) :
    redeem c r = none := by simp [redeem, h]

theorem expired (c : Code) (r : Request) (h : c.expires ≤ r.now) :
    redeem c r = none := by simp [redeem, Nat.not_lt.mpr h]

#print axioms noReplay
#print axioms wrongClient
#print axioms wrongRedirect
#print axioms wrongChallenge
#print axioms expired
end Xeno
