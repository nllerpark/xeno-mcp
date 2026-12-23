/-
  XENO / XENOMORPH — Formal Least-Privilege & Isolation Obligations for Reference Examples
  (Zotero, Microsoft To Do, Microsoft OneNote).
  BSD-3-Clause, Copyright (c) 2026 Park Junhu.

  Proves:
    1. All three default read-only profiles have `allowWrite = false` and zero write operations.
    2. Microsoft To Do requests ONLY `Tasks.Read` / `Tasks.ReadWrite`, never over-privileged
       Microsoft Graph scopes (`Mail.*`, `Files.*`, `Notes.*`, `User.Read.All`).
    3. Microsoft OneNote requests ONLY `Notes.Read` / `Notes.Create`, never `Notes.ReadWrite.All`,
       `Tasks.*`, or `Mail.*`.
    4. Non-JSON media types (`text/html`, `multipart/form-data`, e.g., OneNote HTML page creation)
       are rejected fail-closed by the compiler media-type admissibility predicate.
    5. Cross-provider credential isolation: a credential issued for provider `p1` never permits
       dispatch to a distinct provider `p2 ≠ p1`.
    6. Egress origin confinement & zero automatic write replay across all six reference profiles.
-/

namespace Xeno.ReferenceExamples

inductive ProviderId where
  | zotero
  | msTodo
  | msOneNote
  deriving DecidableEq, Repr

inductive RefEffect where
  | read
  | write
  deriving DecidableEq, Repr

inductive MediaKind where
  | none
  | applicationJson
  | textHtml
  | multipartFormData
  deriving DecidableEq, Repr

structure RefOpSpec where
  opId : String
  effect : RefEffect
  explicitWriteApproval : Bool
  noAutoReplay : Bool
  requestMedia : MediaKind
  requiredUpstreamScopes : List String
  deriving DecidableEq, Repr

structure RefProfile where
  provider : ProviderId
  pinnedOrigin : String
  allowWrite : Bool
  allowedUpstreamScopes : List String
  ops : List RefOpSpec
  deriving DecidableEq, Repr

def mediaSupported : MediaKind → Bool
  | .none => true
  | .applicationJson => true
  | .textHtml => false
  | .multipartFormData => false

def opAdmissible (p : RefProfile) (op : RefOpSpec) : Bool :=
  mediaSupported op.requestMedia &&
  (match op.effect with
   | .read => true
   | .write => p.allowWrite && op.explicitWriteApproval && op.noAutoReplay) &&
  op.requiredUpstreamScopes.all (fun s => p.allowedUpstreamScopes.contains s)

def startsWithChars : List Char → List Char → Bool
  | [], _ => true
  | p :: ps, x :: xs => (p == x) && startsWithChars ps xs
  | _ :: _, [] => false

def profileAdmissible (p : RefProfile) : Bool :=
  startsWithChars "https://".toList p.pinnedOrigin.toList &&
  p.ops.all (opAdmissible p)

/-! ## Concrete Reference Profiles (Zotero, Microsoft To Do, Microsoft OneNote) -/

def zoteroReadProfile : RefProfile := {
  provider := .zotero
  pinnedOrigin := "https://api.zotero.org"
  allowWrite := false
  allowedUpstreamScopes := []
  ops := [
    { opId := "searchItems", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := [] },
    { opId := "listCollections", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := [] },
    { opId := "getItem", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := [] }
  ]
}

def zoteroFullProfile : RefProfile := {
  provider := .zotero
  pinnedOrigin := "https://api.zotero.org"
  allowWrite := true
  allowedUpstreamScopes := []
  ops := zoteroReadProfile.ops ++ [
    { opId := "createItem", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := [] },
    { opId := "updateItem", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := [] },
    { opId := "createNote", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := [] },
    { opId := "updateNote", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := [] }
  ]
}

def msTodoReadProfile : RefProfile := {
  provider := .msTodo
  pinnedOrigin := "https://graph.microsoft.com"
  allowWrite := false
  allowedUpstreamScopes := ["Tasks.Read"]
  ops := [
    { opId := "listTaskLists", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := ["Tasks.Read"] },
    { opId := "listTasks", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := ["Tasks.Read"] },
    { opId := "getTask", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := ["Tasks.Read"] }
  ]
}

def msTodoWriteProfile : RefProfile := {
  provider := .msTodo
  pinnedOrigin := "https://graph.microsoft.com"
  allowWrite := true
  allowedUpstreamScopes := ["Tasks.Read", "Tasks.ReadWrite"]
  ops := msTodoReadProfile.ops ++ [
    { opId := "createTask", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := ["Tasks.ReadWrite"] },
    { opId := "updateTask", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := ["Tasks.ReadWrite"] }
  ]
}

def msOneNoteReadProfile : RefProfile := {
  provider := .msOneNote
  pinnedOrigin := "https://graph.microsoft.com"
  allowWrite := false
  allowedUpstreamScopes := ["Notes.Read"]
  ops := [
    { opId := "listNotebooks", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := ["Notes.Read"] },
    { opId := "listSections", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := ["Notes.Read"] },
    { opId := "listPages", effect := .read, explicitWriteApproval := false, noAutoReplay := true,
      requestMedia := .none, requiredUpstreamScopes := ["Notes.Read"] }
  ]
}

def msOneNoteWriteProfile : RefProfile := {
  provider := .msOneNote
  pinnedOrigin := "https://graph.microsoft.com"
  allowWrite := true
  allowedUpstreamScopes := ["Notes.Read", "Notes.Create"]
  ops := msOneNoteReadProfile.ops ++ [
    { opId := "createSection", effect := .write, explicitWriteApproval := true, noAutoReplay := true,
      requestMedia := .applicationJson, requiredUpstreamScopes := ["Notes.Create"] }
  ]
}

def allRefProfiles : List RefProfile := [
  zoteroReadProfile,
  zoteroFullProfile,
  msTodoReadProfile,
  msTodoWriteProfile,
  msOneNoteReadProfile,
  msOneNoteWriteProfile
]

def readDefaultProfiles : List RefProfile := [
  zoteroReadProfile,
  msTodoReadProfile,
  msOneNoteReadProfile
]

def forbiddenOverBroadGraphScopes : List String := [
  "Mail.Read", "Mail.ReadWrite", "Mail.Send",
  "Files.ReadWrite.All", "Directory.Read.All",
  "User.Read.All", "Notes.ReadWrite.All", "*"
]

/-! ## Formal Security Theorems -/

theorem all_ref_profiles_admissible :
    allRefProfiles.all profileAdmissible = true := by
  decide

theorem read_defaults_have_no_writes :
    ∀ p ∈ readDefaultProfiles,
      p.allowWrite = false ∧ ∀ op ∈ p.ops, op.effect = .read := by
  intro p hp
  simp only [readDefaultProfiles, List.mem_cons, List.not_mem_nil, or_false] at hp
  rcases hp with rfl | rfl | rfl <;> decide

theorem ms_todo_excludes_overbroad_and_onenote_scopes :
    ∀ s ∈ forbiddenOverBroadGraphScopes ++ ["Notes.Read", "Notes.Create"],
      !(msTodoReadProfile.allowedUpstreamScopes.contains s) ∧
      !(msTodoWriteProfile.allowedUpstreamScopes.contains s) := by
  intro s hs
  simp only [forbiddenOverBroadGraphScopes, List.cons_append, List.nil_append,
             List.mem_cons, List.not_mem_nil, or_false] at hs
  rcases hs with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem ms_onenote_excludes_overbroad_and_todo_scopes :
    ∀ s ∈ forbiddenOverBroadGraphScopes ++ ["Tasks.Read", "Tasks.ReadWrite"],
      !(msOneNoteReadProfile.allowedUpstreamScopes.contains s) ∧
      !(msOneNoteWriteProfile.allowedUpstreamScopes.contains s) := by
  intro s hs
  simp only [forbiddenOverBroadGraphScopes, List.cons_append, List.nil_append,
             List.mem_cons, List.not_mem_nil, or_false] at hs
  rcases hs with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem onenote_html_and_multipart_rejected (p : RefProfile) (op : RefOpSpec)
    (hmedia : op.requestMedia = .textHtml ∨ op.requestMedia = .multipartFormData) :
    opAdmissible p op = false := by
  rcases hmedia with h | h <;> simp [opAdmissible, mediaSupported, h]

structure ProviderCredential where
  ownerProvider : ProviderId
  grantedScopes : List String
  active : Bool
  deriving DecidableEq, Repr

def dispatchWithCredential (p : RefProfile) (op : RefOpSpec) (cred : ProviderCredential) : Bool :=
  profileAdmissible p &&
  opAdmissible p op &&
  cred.active &&
  (cred.ownerProvider == p.provider) &&
  op.requiredUpstreamScopes.all (fun s => cred.grantedScopes.contains s)

theorem cross_provider_credential_isolation
    (p : RefProfile) (op : RefOpSpec) (cred : ProviderCredential)
    (hdiff : cred.ownerProvider ≠ p.provider) :
    dispatchWithCredential p op cred = false := by
  have hbeq : (cred.ownerProvider == p.provider) = false := by
    cases h : (cred.ownerProvider == p.provider) with
    | false => rfl
    | true => exact absurd (eq_of_beq h) hdiff
  simp [dispatchWithCredential, hbeq]

theorem all_ref_writes_forbid_auto_replay :
    ∀ p ∈ allRefProfiles, ∀ op ∈ p.ops,
      op.effect = .write → op.explicitWriteApproval = true ∧ op.noAutoReplay = true := by
  intro p hp op hop hwr
  have hall := all_ref_profiles_admissible
  have hpadm := List.all_eq_true.mp hall p hp
  unfold profileAdmissible at hpadm
  simp only [Bool.and_eq_true, List.all_eq_true] at hpadm
  have hopadm := hpadm.2 op hop
  unfold opAdmissible at hopadm
  rw [hwr] at hopadm
  simp only [Bool.and_eq_true] at hopadm
  exact ⟨hopadm.1.2.1.2, hopadm.1.2.2⟩

#print axioms all_ref_profiles_admissible
#print axioms read_defaults_have_no_writes
#print axioms ms_todo_excludes_overbroad_and_onenote_scopes
#print axioms ms_onenote_excludes_overbroad_and_todo_scopes
#print axioms onenote_html_and_multipart_rejected
#print axioms cross_provider_credential_isolation
#print axioms all_ref_writes_forbid_auto_replay

end Xeno.ReferenceExamples
