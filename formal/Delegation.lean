import Std
namespace Xeno
-- Model the ability to execute unauthorized operations, not merely recover a key.
def effective (raw token scope live : Bool) : Bool :=
  raw || (token && scope && live)

theorem noNewAuthority (raw token scope live baseline : Bool)
    (hr : raw = true → baseline = true)
    (ht : token = true → scope = true → live = true → baseline = true)
    (h : effective raw token scope live = true) : baseline = true := by
  cases raw <;> cases token <;> cases scope <;> cases live <;> simp_all [effective]

theorem tokenRevocation (raw token scope : Bool) :
    effective raw token scope false = raw := by
  simp [effective]

theorem scopeConfinement (token live : Bool) :
    effective false token false live = false := by
  simp [effective]

-- A hidden upstream key does not imply safe delegation.
theorem bearerCounterexample :
    effective false true true true = true := rfl

-- Union bound without assuming independent compromise events.
def mass {W : Type} (ws : List W) (weight : W → Nat) (event : W → Bool) : Nat :=
  (ws.map fun w => if event w then weight w else 0).sum

theorem unionBound {W : Type} (ws : List W) (weight : W → Nat)
    (a b : W → Bool) :
    mass ws weight (fun w => a w || b w) ≤ mass ws weight a + mass ws weight b := by
  induction ws with
  | nil => simp [mass]
  | cons w ws ih =>
    cases ha : a w <;> cases hb : b w <;> simp [mass, ha, hb] at * <;> omega

theorem monotoneMass {W : Type} (ws : List W) (weight : W → Nat)
    (a b : W → Bool) (h : ∀ w, a w = true → b w = true) :
    mass ws weight a ≤ mass ws weight b := by
  induction ws with
  | nil => simp [mass]
  | cons w ws ih =>
    have hw := h w
    cases ha : a w <;> cases hb : b w <;> simp [mass, ha, hb] at * <;> omega

-- Sufficient risk-budget condition: removed exposure pays for all new risks.
theorem riskBudget {W : Type} (ws : List W) (weight : W → Nat)
    (residual added baseline actual : W → Bool)
    (cover : ∀ w, actual w = true → (residual w || added w) = true)
    (budget : mass ws weight residual + mass ws weight added ≤ mass ws weight baseline) :
    mass ws weight actual ≤ mass ws weight baseline :=
  Nat.le_trans (monotoneMass ws weight actual _ cover)
    (Nat.le_trans (unionBound ws weight residual added) budget)

#print axioms noNewAuthority
#print axioms tokenRevocation
#print axioms scopeConfinement
#print axioms bearerCounterexample
#print axioms unionBound
#print axioms monotoneMass
#print axioms riskBudget
end Xeno
