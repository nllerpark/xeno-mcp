namespace Xeno
inductive Reach {S : Type} (init : S → Prop) (step : S → S → Prop) : S → Prop
  | base {s} : init s → Reach init step s
  | next {s t} : Reach init step s → step s t → Reach init step t

theorem mediation {D M : Type} (di : D → Prop) (ds : D → D → Prop)
    (mi : M → Prop) (ms : M → M → Prop) (p : M → D)
    (initial : ∀ s, mi s → di (p s))
    (simulate : ∀ s t, ms s t → p s = p t ∨ ds (p s) (p t))
    {s : M} (h : Reach mi ms s) : Reach di ds (p s) := by
  induction h with
  | base h => exact Reach.base (initial _ h)
  | next _ h ih =>
    rcases simulate _ _ h with e | e
    · rw [← e]; exact ih
    · exact Reach.next ih e

theorem confidentiality {S O V : Type} (direct : S → O)
    (mediated : S → V) (render : O → V)
    (factor : ∀ s, mediated s = render (direct s))
    {s t : S} (h : direct s = direct t) : mediated s = mediated t := by
  rw [factor s, factor t, h]

theorem compose {A B C : Type} (ab : A → B) (bc : B → C)
    (sa : A → A → Prop) (sb : B → B → Prop) (sc : C → C → Prop)
    (h₁ : ∀ x y, sa x y → ab x = ab y ∨ sb (ab x) (ab y))
    (h₂ : ∀ x y, sb x y → bc x = bc y ∨ sc (bc x) (bc y))
    {x y : A} (h : sa x y) :
    bc (ab x) = bc (ab y) ∨ sc (bc (ab x)) (bc (ab y)) := by
  rcases h₁ x y h with e | e
  · exact Or.inl (congrArg bc e)
  · exact h₂ _ _ e

def authorize {P : Type} (grant scope : P → Bool) (live : Bool) (p : P) : Bool :=
  live && grant p && scope p

theorem nonAmplification {P : Type} (g s : P → Bool) (l : Bool) (p : P)
    (h : authorize g s l p = true) : g p = true := by
  cases l <;> cases hg : g p <;> cases hs : s p <;> simp_all [authorize]

theorem revoked {P : Type} (g s : P → Bool) (p : P) :
    authorize g s false p = false := rfl

theorem ownershipInsufficient :
    ∃ direct : Bool → Unit, ∃ mediated : Bool → Bool,
      direct false = direct true ∧ mediated false ≠ mediated true :=
  ⟨fun _ => (), id, rfl, by decide⟩

#print axioms mediation
#print axioms confidentiality
#print axioms compose
#print axioms nonAmplification
#print axioms revoked
#print axioms ownershipInsufficient
end Xeno
