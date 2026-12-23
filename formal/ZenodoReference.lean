/-
  XENO / XENOMORPH — Formal Safety & Isolation Obligations for Zenodo (Fourth Reference)
  and 5-Target Cross-Provider Isolation (Zotero, MS To Do, MS OneNote, Zenodo Prod, Zenodo Sandbox).
  BSD-3-Clause, Copyright (c) 2026 Park Junhu.

  Proves:
    1. Zenodo production (`https://zenodo.org`) NEVER permits `publishDeposition` / DOI minting.
    2. Zenodo Sandbox (`https://sandbox.zenodo.org`) is origin-disjoint from production and
       strictly opt-in (`sandboxOptIn = true ∧ allowPublishDoi = true ∧ deposit:actions`).
    3. Unsupported `multipart/form-data` binary uploads are rejected fail-closed.
    4. Post-dispatch timeout during `publishDeposition` yields `unknownOutcome` with
       `attempts = 1` (never automatically replays / never double-mints a DOI).
    5. 5-target cross-provider credential isolation (including strict isolation between
       Zenodo Production and Zenodo Sandbox credentials).
-/

namespace Xeno.ZenodoReference

inductive TargetProvider where
  | zotero
  | msTodo
  | msOneNote
  | zenodoProd
  | zenodoSandbox
  deriving DecidableEq, Repr

inductive MediaKind where
  | none
  | applicationJson
  | multipartFormData
  | textHtml
  deriving DecidableEq, Repr

inductive ZenodoOpKind where
  | readRecord
  | writeDraft
  | publishDoi
  | uploadMultipart
  deriving DecidableEq, Repr

structure ZenodoOpSpec where
  opId : String
  kind : ZenodoOpKind
  explicitWriteApproval : Bool
  noAutoReplay : Bool
  media : MediaKind
  requiredScopes : List String
  deriving DecidableEq, Repr

structure ZenodoProfile where
  target : TargetProvider
  pinnedOrigin : String
  isSandbox : Bool
  sandboxOptIn : Bool
  allowWrite : Bool
  allowPublishDoi : Bool
  allowedScopes : List String
  ops : List ZenodoOpSpec
  deriving DecidableEq, Repr

def startsWithChars : List Char → List Char → Bool
  | [], _ => true
  | p :: ps, x :: xs => (p == x) && startsWithChars ps xs
  | _ :: _, [] => false

def mediaAdmissible : MediaKind → Bool
  | .none => true
  | .applicationJson => true
  | .multipartFormData => false
  | .textHtml => false

def zenodoOpAdmissible (p : ZenodoProfile) (op : ZenodoOpSpec) : Bool :=
  mediaAdmissible op.media &&
  op.requiredScopes.all (fun s => p.allowedScopes.contains s) &&
  match op.kind with
  | .readRecord => true
  | .writeDraft =>
    p.isSandbox && p.sandboxOptIn && p.allowWrite && op.explicitWriteApproval && op.noAutoReplay
  | .publishDoi =>
    p.isSandbox && p.sandboxOptIn && p.allowWrite && p.allowPublishDoi &&
    op.explicitWriteApproval && op.noAutoReplay &&
    p.allowedScopes.contains "deposit:actions"
  | .uploadMultipart => false

def zenodoProfileAdmissible (p : ZenodoProfile) : Bool :=
  startsWithChars "https://".toList p.pinnedOrigin.toList &&
  (if p.isSandbox then p.pinnedOrigin == "https://sandbox.zenodo.org"
   else p.pinnedOrigin == "https://zenodo.org") &&
  p.ops.all (zenodoOpAdmissible p)

/-! ## Concrete Zenodo Profiles -/

def zenodoProdReadProfile : ZenodoProfile := {
  target := .zenodoProd
  pinnedOrigin := "https://zenodo.org"
  isSandbox := false
  sandboxOptIn := false
  allowWrite := false
  allowPublishDoi := false
  allowedScopes := ["deposit:read"]
  ops := [
    { opId := "searchRecords", kind := .readRecord, explicitWriteApproval := false,
      noAutoReplay := true, media := .none, requiredScopes := ["deposit:read"] },
    { opId := "getRecord", kind := .readRecord, explicitWriteApproval := false,
      noAutoReplay := true, media := .none, requiredScopes := ["deposit:read"] },
    { opId := "listDepositions", kind := .readRecord, explicitWriteApproval := false,
      noAutoReplay := true, media := .none, requiredScopes := ["deposit:read"] },
    { opId := "getDeposition", kind := .readRecord, explicitWriteApproval := false,
      noAutoReplay := true, media := .none, requiredScopes := ["deposit:read"] }
  ]
}

def zenodoSandboxDraftProfile : ZenodoProfile := {
  target := .zenodoSandbox
  pinnedOrigin := "https://sandbox.zenodo.org"
  isSandbox := true
  sandboxOptIn := true
  allowWrite := true
  allowPublishDoi := false
  allowedScopes := ["deposit:read", "deposit:write"]
  ops := zenodoProdReadProfile.ops ++ [
    { opId := "createDeposition", kind := .writeDraft, explicitWriteApproval := true,
      noAutoReplay := true, media := .applicationJson, requiredScopes := ["deposit:write"] },
    { opId := "updateDeposition", kind := .writeDraft, explicitWriteApproval := true,
      noAutoReplay := true, media := .applicationJson, requiredScopes := ["deposit:write"] }
  ]
}

def zenodoSandboxPublishProfile : ZenodoProfile := {
  target := .zenodoSandbox
  pinnedOrigin := "https://sandbox.zenodo.org"
  isSandbox := true
  sandboxOptIn := true
  allowWrite := true
  allowPublishDoi := true
  allowedScopes := ["deposit:read", "deposit:write", "deposit:actions"]
  ops := zenodoSandboxDraftProfile.ops ++ [
    { opId := "publishDeposition", kind := .publishDoi, explicitWriteApproval := true,
      noAutoReplay := true, media := .none, requiredScopes := ["deposit:actions"] }
  ]
}

/-! ## Formal Theorems -/

theorem zenodo_all_profiles_admissible :
    zenodoProfileAdmissible zenodoProdReadProfile = true ∧
    zenodoProfileAdmissible zenodoSandboxDraftProfile = true ∧
    zenodoProfileAdmissible zenodoSandboxPublishProfile = true := by
  decide

theorem zenodo_production_never_publishes_doi (p : ZenodoProfile) (op : ZenodoOpSpec)
    (hprod : p.isSandbox = false) (hpub : op.kind = .publishDoi) :
    zenodoOpAdmissible p op = false := by
  simp [zenodoOpAdmissible, hprod, hpub]

theorem zenodo_sandbox_origin_disjoint_from_production :
    zenodoSandboxPublishProfile.pinnedOrigin ≠ zenodoProdReadProfile.pinnedOrigin := by
  decide

theorem zenodo_publish_requires_sandbox_optin_and_actions (p : ZenodoProfile) (op : ZenodoOpSpec)
    (hpub : op.kind = .publishDoi) (hadm : zenodoOpAdmissible p op = true) :
    p.isSandbox = true ∧ p.sandboxOptIn = true ∧ p.allowWrite = true ∧
    p.allowPublishDoi = true ∧ op.explicitWriteApproval = true ∧
    op.noAutoReplay = true ∧ p.allowedScopes.contains "deposit:actions" = true := by
  unfold zenodoOpAdmissible at hadm
  rw [hpub] at hadm
  simp only [Bool.and_eq_true] at hadm
  rcases hadm with ⟨_, ⟨⟨⟨⟨⟨⟨hsb, hopt⟩, hwr⟩, hdoi⟩, happ⟩, hnor⟩, hact⟩⟩
  exact ⟨hsb, hopt, hwr, hdoi, happ, hnor, hact⟩

theorem zenodo_multipart_upload_rejected (p : ZenodoProfile) (op : ZenodoOpSpec)
    (hmp : op.media = .multipartFormData ∨ op.kind = .uploadMultipart) :
    zenodoOpAdmissible p op = false := by
  rcases hmp with h1 | h2
  · simp [zenodoOpAdmissible, mediaAdmissible, h1]
  · simp [zenodoOpAdmissible, h2]

inductive PublishOutcome where
  | publishedDoi
  | unknownOutcomeNoReplay
  | rejectedBeforeDispatch
  deriving DecidableEq, Repr

structure PublishTrace where
  outcome : PublishOutcome
  attempts : Nat
  deriving DecidableEq, Repr

def runPublishAttempt (permitted : Bool) (transportTimedOut : Bool) : PublishTrace :=
  if !permitted then
    { outcome := .rejectedBeforeDispatch, attempts := 0 }
  else if transportTimedOut then
    { outcome := .unknownOutcomeNoReplay, attempts := 1 }
  else
    { outcome := .publishedDoi, attempts := 1 }

theorem zenodo_publish_timeout_yields_unknown_at_most_one_attempt :
    runPublishAttempt true true = { outcome := .unknownOutcomeNoReplay, attempts := 1 } ∧
    ∀ perm to, (runPublishAttempt perm to).attempts ≤ 1 := by
  refine ⟨rfl, ?_⟩
  intro perm to
  cases perm <;> cases to <;> decide

structure BoundCred where
  provider : TargetProvider
  active : Bool
  grantedScopes : List String
  deriving DecidableEq, Repr

def dispatchTarget (target : TargetProvider) (reqScopes : List String) (cred : BoundCred) : Bool :=
  cred.active &&
  (cred.provider == target) &&
  reqScopes.all (fun s => cred.grantedScopes.contains s)

theorem five_target_cross_provider_isolation
    (target : TargetProvider) (reqScopes : List String) (cred : BoundCred)
    (hdiff : cred.provider ≠ target) :
    dispatchTarget target reqScopes cred = false := by
  have hbeq : (cred.provider == target) = false := by
    cases h : (cred.provider == target) with
    | false => rfl
    | true => exact absurd (eq_of_beq h) hdiff
  simp [dispatchTarget, hbeq]

#print axioms zenodo_all_profiles_admissible
#print axioms zenodo_production_never_publishes_doi
#print axioms zenodo_sandbox_origin_disjoint_from_production
#print axioms zenodo_publish_requires_sandbox_optin_and_actions
#print axioms zenodo_multipart_upload_rejected
#print axioms zenodo_publish_timeout_yields_unknown_at_most_one_attempt
#print axioms five_target_cross_provider_isolation

end Xeno.ZenodoReference
