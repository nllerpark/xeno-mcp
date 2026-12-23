import Std
namespace Xeno
-- Finite weighted worlds, deterministic observations, arbitrary key guessers.
def score {W K O : Type} [DecidableEq K] (worlds : List W)
    (weight : W → Nat) (key : W → K) (obs : W → O) (guess : O → K) : Nat :=
  (worlds.map fun w => if guess (obs w) = key w then weight w else 0).sum

theorem guessingReduction {W K D X : Type} [DecidableEq K]
    (worlds : List W) (weight : W → Nat) (key : W → K)
    (direct : W → D) (mediated : W → X) (post : D → X)
    (factor : ∀ w, mediated w = post (direct w)) (guess : X → K) :
    score worlds weight key mediated guess =
      score worlds weight key direct (guess ∘ post) := by
  simp [score, factor]

theorem optimalBound {W K D X : Type} [DecidableEq K]
    (worlds : List W) (weight : W → Nat) (key : W → K)
    (direct : W → D) (mediated : W → X) (post : D → X)
    (factor : ∀ w, mediated w = post (direct w)) (bound : Nat)
    (upper : ∀ g : D → K, score worlds weight key direct g ≤ bound)
    (g : X → K) : score worlds weight key mediated g ≤ bound := by
  rw [guessingReduction worlds weight key direct mediated post factor g]
  exact upper _

-- Uniform bit secret: direct exposure versus constant observation.
theorem strictExample (g : Unit → Bool) :
    score [false, true] (fun _ => 1) id (fun _ => ()) g <
      score [false, true] (fun _ => 1) id id id := by
  cases h : g () <;> simp [score, h]

-- A newly exposed bit defeats the direct observation bound.
theorem newLeak :
    score [false, true] (fun _ => 1) id (fun _ => ()) (fun _ => false) <
      score [false, true] (fun _ => 1) id id id := by decide

#print axioms guessingReduction
#print axioms optimalBound
#print axioms strictExample
#print axioms newLeak
end Xeno
