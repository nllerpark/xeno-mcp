import Std

/-!
  XENO connection format v1. The compiler, canonicalization, credential reads,
  output projection and construction of scanned text are refinement obligations.
  Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
-/
namespace Xeno.VerifiedConnectionPortability

def encodeOperationId (methodPath id : String) : Option String :=
  if id = methodPath then none else some id

def compileOperationId (normalize : String → String) (methodPath : String) : Option String → String
  | none => methodPath
  | some id => normalize id

theorem operation_id_round_trip (normalize : String → String) (methodPath id : String)
    (h : id = methodPath ∨ normalize id = id) :
    compileOperationId normalize methodPath (encodeOperationId methodPath id) = id := by
  by_cases eq : id = methodPath
  · simp [encodeOperationId, compileOperationId, eq]
  · simp [encodeOperationId, compileOperationId, eq, h.resolve_left eq]

theorem canonical_operation_id_round_trip (normalize : String → String) (methodPath : String)
    (field : Option String)
    (canonical : ∀ id, field = some id → normalize id = id ∧ id ≠ methodPath) :
    encodeOperationId methodPath (compileOperationId normalize methodPath field) = field := by
  cases field with
  | none => simp [compileOperationId, encodeOperationId]
  | some id =>
    obtain ⟨fixed, distinct⟩ := canonical id rfl
    simp [compileOperationId, encodeOperationId, fixed, distinct]

structure Operation (Contract : Type) where
  methodPath : String
  id : String
  contract : Contract

def rebuildOperation (normalize : String → String) (op : Operation Contract) : Operation Contract :=
  { op with id := compileOperationId normalize op.methodPath (encodeOperationId op.methodPath op.id) }

theorem operation_list_round_trip (normalize : String → String) (ops : List (Operation Contract))
    (canonical : ∀ op ∈ ops, op.id = op.methodPath ∨ normalize op.id = op.id) :
    ops.map (rebuildOperation normalize) = ops := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    have head := operation_id_round_trip normalize op.methodPath op.id (canonical op (by simp))
    have tail := ih (by intro x hx; exact canonical x (List.mem_cons_of_mem _ hx))
    simp [rebuildOperation, head, tail]

def matchingContract (original rebuilt : String) : Bool := original == rebuilt

theorem matching_contract_preserves_semantics (interpret : String → Contract) {original rebuilt : String}
    (matched : matchingContract original rebuilt = true) : interpret original = interpret rebuilt := by
  have eq : original = rebuilt := by simpa [matchingContract] using matched
  rw [eq]

inductive CredentialRead where
  | absent
  | unavailable
  | read (values : List String)

structure CredentialSource where
  required : Bool
  result : CredentialRead

def CredentialSource.ready (source : CredentialSource) : Bool :=
  match source.result with
  | .read _ => true
  | .absent => !source.required
  | .unavailable => false

def CredentialSource.values (source : CredentialSource) : List String :=
  match source.result with
  | .read values => values
  | _ => []

def collectCredentials (sources : List CredentialSource) : Option (List String) :=
  if sources.all CredentialSource.ready then some (sources.flatMap CredentialSource.values) else none

theorem unavailable_source_blocks_collection {sources : List CredentialSource} {source : CredentialSource}
    (listed : source ∈ sources) (unready : source.ready = false) : collectCredentials sources = none := by
  have blocked : sources.all CredentialSource.ready = false := by
    cases h : sources.all CredentialSource.ready
    · rfl
    · exact absurd (List.all_eq_true.mp h source listed) (by simp [unready])
  simp [collectCredentials, blocked]

def clearOfCredentials (texts values : List String) : Bool :=
  values.all fun value => value == "" || texts.all fun text => !(text.contains value)

def release (projected : Payload) (compatible : Bool) (sources : List CredentialSource)
    (texts : List String) : Option Payload := do
  let values ← collectCredentials sources
  if compatible && clearOfCredentials texts values then some projected else none

theorem unavailable_source_blocks_release {sources : List CredentialSource} {source : CredentialSource}
    (listed : source ∈ sources) (unready : source.ready = false) (projected : Payload) (compatible texts) :
    release projected compatible sources texts = none := by
  simp [release, unavailable_source_blocks_collection listed unready]

private theorem release_conditions {projected output : Payload} {compatible sources texts}
    (published : release projected compatible sources texts = some output) :
    output = projected ∧ compatible = true ∧
      clearOfCredentials texts (sources.flatMap CredentialSource.values) = true := by
  unfold release collectCredentials at published
  split at published
  · change (if compatible && clearOfCredentials texts (sources.flatMap CredentialSource.values)
        then some projected else none) = some output at published
    split at published
    · rename_i ok
      exact ⟨(Option.some.inj published).symm, by simpa using ok⟩
    · contradiction
  · contradiction

theorem released_credentials_absent {projected output : Payload} {compatible sources texts}
    {effectiveCredentials : List String} {credential text : String}
    (published : release projected compatible sources texts = some output)
    (complete : ∀ value ∈ effectiveCredentials, ∃ source ∈ sources, value ∈ CredentialSource.values source)
    (effective : credential ∈ effectiveCredentials) (nonempty : credential ≠ "")
    (visible : text ∈ texts) : text.contains (credential : String) = false := by
  obtain ⟨source, listed, captured⟩ := complete credential effective
  have gathered := List.mem_flatMap.mpr ⟨source, listed, captured⟩
  have clear := List.all_eq_true.mp (release_conditions published).2.2 credential gathered
  have noLiteral : texts.all (fun t => !(t.contains credential)) = true := by
    simpa [nonempty] using clear
  simpa using List.all_eq_true.mp noLiteral text visible

-- Publication is conditional. The accept/reject bit may depend on the credentials.
theorem successful_releases_same_payload {projected one two : Payload} {compatible first second texts}
    (published₁ : release projected compatible first texts = some one)
    (published₂ : release projected compatible second texts = some two) : one = two :=
  (release_conditions published₁).1.trans (release_conditions published₂).1.symm

-- With the same text and no inventory entry, release cannot infer whether a literal is private.
theorem unlisted_literal_can_be_released :
    release "prefix-example-literal" true [] ["prefix-example-literal"] = some "prefix-example-literal" ∧
    "prefix-example-literal".contains ("example-literal" : String) = true := by
  refine ⟨rfl, String.contains_string_iff.mpr ?_⟩
  exact ⟨"prefix-".toList, [], rfl⟩

end Xeno.VerifiedConnectionPortability

def main (args : List String) : IO Unit := do
  let path := args.headD "src/verified/proved-connection-portability.ts"
  IO.FS.writeFile path (String.intercalate "\n" [
    "// Generated by formal/VerifiedConnectionPortability.lean. Do not edit.",
    "",
    "export function encodePortableOperationIdProved(methodPath: string, id: string): string | undefined {",
    "  return id === methodPath ? undefined : id;",
    "}",
    "",
    "export function matchingPortableContractProved(original: string, rebuilt: string): boolean {",
    "  return original === rebuilt;",
    "}",
    "",
    "export type PortableCredentialSource = { status: \"absent\" | \"unavailable\"; required: boolean }",
    "  | { status: \"read\"; required: boolean; values: readonly string[] };",
    "",
    "export function collectPortableCredentialsProved(sources: readonly PortableCredentialSource[]): string[] | null {",
    "  if (!sources.every(source => source.status === \"read\" || (source.status === \"absent\" && !source.required))) return null;",
    "  return sources.flatMap(source => source.status === \"read\" ? source.values : []);",
    "}",
    "",
    "export function clearOfPortableCredentialsProved(texts: readonly string[], values: readonly string[]): boolean {",
    "  return values.every(value => value === \"\" || texts.every(text => !text.includes(value)));",
    "}",
    ""
  ])
