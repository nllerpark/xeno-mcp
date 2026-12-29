import Std

/-!
A narrow policy for placing an existing locator into an exactly reviewed
destination body through the standard API path. The host computes the five
observations below; this model does not parse URLs, JSON or provider contracts.

A passing guard does not establish source access, recipient access, subscription
features, or continued remote availability. It neither authorizes source reads
nor creates a share link. The host must separately enforce the strict reference
kind, registered destination write, field catalog, current batch authority and
durable single-attempt receipt. Existing batch receipt semantics are unchanged.
-/
namespace Xeno.ServiceEnsemble

inductive ReferenceCheck where
  | canonicalLocator
  | catalogFieldMatches
  | literalBodyMatches
  | metadataDisclosureApproved
  | transferAbsent
  deriving DecidableEq, Repr

structure ReferenceInput where
  canonicalLocator : Bool
  catalogFieldMatches : Bool
  literalBodyMatches : Bool
  metadataDisclosureApproved : Bool
  transferAbsent : Bool
  deriving DecidableEq, Repr

def ReferenceCheck.read (input : ReferenceInput) : ReferenceCheck → Bool
  | .canonicalLocator => input.canonicalLocator
  | .catalogFieldMatches => input.catalogFieldMatches
  | .literalBodyMatches => input.literalBodyMatches
  | .metadataDisclosureApproved => input.metadataDisclosureApproved
  | .transferAbsent => input.transferAbsent

def ReferenceCheck.argumentName : ReferenceCheck → String
  | .canonicalLocator => "canonicalLocator"
  | .catalogFieldMatches => "catalogFieldMatches"
  | .literalBodyMatches => "literalBodyMatches"
  | .metadataDisclosureApproved => "metadataDisclosureApproved"
  | .transferAbsent => "transferAbsent"

/-- Evaluation and TypeScript emission traverse this same ordered requirement
    table. The model does not accept a separate precomputed overall approval. -/
def requiredChecks : List ReferenceCheck :=
  [.canonicalLocator, .catalogFieldMatches, .literalBodyMatches,
   .metadataDisclosureApproved, .transferAbsent]

def referenceWriteAllowed (input : ReferenceInput) : Bool :=
  requiredChecks.all (ReferenceCheck.read input)

theorem required_checks_complete (check : ReferenceCheck) : check ∈ requiredChecks := by
  cases check <;> simp [requiredChecks]

theorem required_checks_unique : requiredChecks.Nodup := by decide

theorem emitted_argument_names_unique :
    (requiredChecks.map ReferenceCheck.argumentName).Nodup := by decide

theorem allowed_requires_check (input : ReferenceInput) (check : ReferenceCheck)
    (allowed : referenceWriteAllowed input = true) : ReferenceCheck.read input check = true := by
  exact List.all_eq_true.mp allowed check (required_checks_complete check)

theorem allowed_requires_all_observations (input : ReferenceInput)
    (allowed : referenceWriteAllowed input = true) :
    input.canonicalLocator = true ∧ input.catalogFieldMatches = true ∧
      input.literalBodyMatches = true ∧ input.metadataDisclosureApproved = true ∧
      input.transferAbsent = true := by
  exact ⟨allowed_requires_check input .canonicalLocator allowed,
    allowed_requires_check input .catalogFieldMatches allowed,
    allowed_requires_check input .literalBodyMatches allowed,
    allowed_requires_check input .metadataDisclosureApproved allowed,
    allowed_requires_check input .transferAbsent allowed⟩

theorem failed_check_blocks (input : ReferenceInput) (check : ReferenceCheck)
    (failed : ReferenceCheck.read input check = false) : referenceWriteAllowed input = false := by
  cases result : referenceWriteAllowed input with
  | false => rfl
  | true =>
    have passed := allowed_requires_check input check result
    rw [failed] at passed
    contradiction

theorem noncanonical_locator_blocks (input : ReferenceInput)
    (failed : input.canonicalLocator = false) : referenceWriteAllowed input = false :=
  failed_check_blocks input .canonicalLocator failed

theorem unmatched_catalog_field_blocks (input : ReferenceInput)
    (failed : input.catalogFieldMatches = false) : referenceWriteAllowed input = false :=
  failed_check_blocks input .catalogFieldMatches failed

theorem changed_literal_body_blocks (input : ReferenceInput)
    (failed : input.literalBodyMatches = false) : referenceWriteAllowed input = false :=
  failed_check_blocks input .literalBodyMatches failed

theorem missing_disclosure_approval_blocks (input : ReferenceInput)
    (failed : input.metadataDisclosureApproved = false) : referenceWriteAllowed input = false :=
  failed_check_blocks input .metadataDisclosureApproved failed

theorem simultaneous_transfer_blocks (input : ReferenceInput)
    (failed : input.transferAbsent = false) : referenceWriteAllowed input = false :=
  failed_check_blocks input .transferAbsent failed

-- One accepted witness and one independently rejected witness per requirement.
example : referenceWriteAllowed ⟨true, true, true, true, true⟩ = true := by decide
example : referenceWriteAllowed ⟨false, true, true, true, true⟩ = false := by decide
example : referenceWriteAllowed ⟨true, false, true, true, true⟩ = false := by decide
example : referenceWriteAllowed ⟨true, true, false, true, true⟩ = false := by decide
example : referenceWriteAllowed ⟨true, true, true, false, true⟩ = false := by decide
example : referenceWriteAllowed ⟨true, true, true, true, false⟩ = false := by decide

/-- Byte comparison of this output with the checked-in file establishes artifact
    consistency. Host observation construction and TypeScript execution semantics
    remain separate implementation obligations. -/
def emitReferenceTs : String :=
  "// AUTO-GENERATED BY LEAN 4. DO NOT EDIT.\n" ++
  "// Observations are computed by the host; source and recipient access are not established here.\n" ++
  "export function referenceWriteAllowedProved(\n  " ++
  String.intercalate ",\n  " (requiredChecks.map fun check => check.argumentName ++ ": boolean") ++
  "\n): boolean {\n  return " ++
  String.intercalate " && " (requiredChecks.map ReferenceCheck.argumentName) ++ ";\n}\n"

#print axioms allowed_requires_all_observations
#print axioms failed_check_blocks

end Xeno.ServiceEnsemble

def main (args : List String) : IO Unit := do
  match args with
  | [file] => IO.FS.writeFile file Xeno.ServiceEnsemble.emitReferenceTs
  | _ => IO.print Xeno.ServiceEnsemble.emitReferenceTs
