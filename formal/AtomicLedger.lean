import Std

/-
Original XENO specification, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

This model proves uniqueness in a serialized, non-rollback ledger. It does not
prove that a particular database is linearizable, that identifiers never collide,
or that the `permitted` predicate correctly implements cryptography. A host must
refine one whole `consume` step at one linearization point. Split get/put calls do
not satisfy that requirement. Compile with the repository's pinned Lean toolchain before relying on it.
-/
namespace Xeno.AtomicLedger

structure Request where
  code : Nat
  permitted : Bool

structure State where
  spent : Nat → Bool
  receipts : List Nat

def Fresh (key : Nat) : List Nat → Prop
  | [] => True
  | head :: tail => key ≠ head ∧ Fresh key tail

def Unique : List Nat → Prop
  | [] => True
  | head :: tail => Fresh head tail ∧ Unique tail

def Covers (spent : Nat → Bool) : List Nat → Prop
  | [] => True
  | head :: tail => spent head = true ∧ Covers spent tail

def mark (spent : Nat → Bool) (key : Nat) : Nat → Bool :=
  fun other => if other = key then true else spent other

def consume (s : State) (r : Request) : State :=
  if r.permitted = true ∧ s.spent r.code = false then
    { spent := mark s.spent r.code, receipts := r.code :: s.receipts }
  else s

def Safe (s : State) : Prop :=
  Unique s.receipts ∧ Covers s.spent s.receipts

def empty : State := { spent := fun _ => false, receipts := [] }

theorem fresh_of_unspent (spent : Nat → Bool) (key : Nat)
    (log : List Nat) (free : spent key = false)
    (covered : Covers spent log) : Fresh key log := by
  induction log with
  | nil => trivial
  | cons head tail ih =>
    change spent head = true ∧ Covers spent tail at covered
    change key ≠ head ∧ Fresh key tail
    constructor
    · intro same
      subst head
      have impossible : false = true := free.symm.trans covered.1
      cases impossible
    · exact ih covered.2

theorem mark_preserves (spent : Nat → Bool) (key other : Nat)
    (wasSpent : spent other = true) : mark spent key other = true := by
  by_cases same : other = key
  · simp [mark, same]
  · simp [mark, same, wasSpent]

theorem mark_covers (spent : Nat → Bool) (key : Nat) (log : List Nat)
    (covered : Covers spent log) : Covers (mark spent key) log := by
  induction log with
  | nil => trivial
  | cons head tail ih =>
    change spent head = true ∧ Covers spent tail at covered
    change mark spent key head = true ∧ Covers (mark spent key) tail
    exact ⟨mark_preserves spent key head covered.1, ih covered.2⟩

theorem consume_safe (s : State) (r : Request) (safe : Safe s) :
    Safe (consume s r) := by
  unfold consume
  split
  next accepted =>
    change (Fresh r.code s.receipts ∧ Unique s.receipts) ∧
      (mark s.spent r.code r.code = true ∧
       Covers (mark s.spent r.code) s.receipts)
    exact ⟨⟨fresh_of_unspent s.spent r.code s.receipts accepted.2 safe.2,
             safe.1⟩,
           ⟨by simp [mark], mark_covers s.spent r.code s.receipts safe.2⟩⟩
  next rejected => exact safe

theorem consume_preserves_spent (s : State) (r : Request) (key : Nat)
    (wasSpent : s.spent key = true) : (consume s r).spent key = true := by
  unfold consume
  split
  · exact mark_preserves s.spent r.code key wasSpent
  · exact wasSpent

theorem spent_rejected (s : State) (r : Request)
    (wasSpent : s.spent r.code = true) : consume s r = s := by
  simp [consume, wasSpent]

theorem unpermitted_rejected (s : State) (r : Request)
    (denied : r.permitted = false) : consume s r = s := by
  simp [consume, denied]

def run (s : State) : List Request → State
  | [] => s
  | r :: rs => run (consume s r) rs

theorem run_safe (requests : List Request) (s : State) (safe : Safe s) :
    Safe (run s requests) := by
  induction requests generalizing s with
  | nil => exact safe
  | cons r rs ih => exact ih (consume s r) (consume_safe s r safe)

theorem run_preserves_spent (requests : List Request) (s : State) (key : Nat)
    (wasSpent : s.spent key = true) : (run s requests).spent key = true := by
  induction requests generalizing s with
  | nil => exact wasSpent
  | cons r rs ih =>
    exact ih (consume s r) (consume_preserves_spent s r key wasSpent)

theorem no_duplicate_receipts (requests : List Request) :
    Unique (run empty requests).receipts := by
  exact (run_safe requests empty ⟨True.intro, True.intro⟩).1

theorem delayed_replay_rejected (requests : List Request) (s : State)
    (r : Request) (wasSpent : s.spent r.code = true) :
    consume (run s requests) r = run s requests := by
  exact spent_rejected _ r (run_preserves_spent requests s r.code wasSpent)

#print axioms no_duplicate_receipts
#print axioms delayed_replay_rejected
end Xeno.AtomicLedger
