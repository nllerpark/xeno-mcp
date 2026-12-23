import Std

/-
Original XENO specification, BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Conditional trace-refinement theorem for deterministic transactional machines.
An adapter must prove/audit its per-operation refinement law, including outputs.
This is NOT equality of host-compromise risks. Timing, availability and side
channels are covered only if explicitly represented in Output and transition
semantics. The concrete pairedHost witness adds private bookkeeping without
changing modeled replies; it is not a proof about any cloud implementation.
Compile with the repository's pinned Lean toolchain before relying on it.
-/
namespace Xeno.Hosting

def run {State Input Output : Type}
    (step : State → Input → State × Output) (s : State) :
    List Input → State × List Output
  | [] => (s, [])
  | request :: rest =>
    let next := step s request
    let tail := run step next.1 rest
    (tail.1, next.2 :: tail.2)

-- A law about one complete transaction, not separate reads and writes.
def Refines {Host State Input Output : Type}
    (implementation : Host → Input → Host × Output)
    (specification : State → Input → State × Output)
    (decode : Host → State) : Prop :=
  ∀ host request,
    (decode (implementation host request).1, (implementation host request).2) =
      specification (decode host) request

theorem run_refines {Host State Input Output : Type}
    (implementation : Host → Input → Host × Output)
    (specification : State → Input → State × Output)
    (decode : Host → State)
    (law : Refines implementation specification decode)
    (requests : List Input) (host : Host) :
    (decode (run implementation host requests).1,
      (run implementation host requests).2) =
      run specification (decode host) requests := by
  induction requests generalizing host with
  | nil => rfl
  | cons request rest ih =>
    have one := law host request
    have stateStep := congrArg Prod.fst one
    have outputStep := congrArg Prod.snd one
    change decode (implementation host request).1 =
      (specification (decode host) request).1 at stateStep
    change (implementation host request).2 =
      (specification (decode host) request).2 at outputStep
    change (decode (run implementation (implementation host request).1 rest).1,
      (implementation host request).2 ::
        (run implementation (implementation host request).1 rest).2) =
      ((run specification (specification (decode host) request).1 rest).1,
        (specification (decode host) request).2 ::
          (run specification (specification (decode host) request).1 rest).2)
    rw [← stateStep, ← outputStep]
    exact congrArg
      (fun result : State × List Output =>
        (result.1, (implementation host request).2 :: result.2))
      (ih (implementation host request).1)

theorem substitution_preserves_outputs {Host₁ Host₂ State Input Output : Type}
    (implementation₁ : Host₁ → Input → Host₁ × Output)
    (implementation₂ : Host₂ → Input → Host₂ × Output)
    (specification : State → Input → State × Output)
    (decode₁ : Host₁ → State) (decode₂ : Host₂ → State)
    (law₁ : Refines implementation₁ specification decode₁)
    (law₂ : Refines implementation₂ specification decode₂)
    (host₁ : Host₁) (host₂ : Host₂)
    (sameInitial : decode₁ host₁ = decode₂ host₂) (requests : List Input) :
    (run implementation₁ host₁ requests).2 =
      (run implementation₂ host₂ requests).2 := by
  have first := congrArg Prod.snd
    (run_refines implementation₁ specification decode₁ law₁ requests host₁)
  have second := congrArg Prod.snd
    (run_refines implementation₂ specification decode₂ law₂ requests host₂)
  calc
    (run implementation₁ host₁ requests).2 =
      (run specification (decode₁ host₁) requests).2 := first
    _ = (run specification (decode₂ host₂) requests).2 := by rw [sameInitial]
    _ = (run implementation₂ host₂ requests).2 := second.symm

-- Constructive example: private bookkeeping cannot alter specified replies.
def pairedHost {State Private Input Output : Type}
    (specification : State → Input → State × Output)
    (bookkeeping : Private → Input → Private)
    (host : State × Private) (request : Input) : (State × Private) × Output :=
  let next := specification host.1 request
  ((next.1, bookkeeping host.2 request), next.2)

theorem pairedHost_refines {State Private Input Output : Type}
    (specification : State → Input → State × Output)
    (bookkeeping : Private → Input → Private) :
    Refines (pairedHost specification bookkeeping) specification Prod.fst := by
  intro host request
  rfl

#print axioms run_refines
#print axioms substitution_preserves_outputs
#print axioms pairedHost_refines
end Xeno.Hosting
