/-
  XENO / XENOMORPH — Phase 13 Zero-CLI Installation, Automatic Ownership Handoff & Browser CSRF Policy.
  Self-contained Lean 4 module (Module 28, Emitter 15) proving:
    1. Browser Referrer-Policy + Same-Origin CSRF correspondence:
       - `Referrer-Policy: same-origin` prevents cross-origin Referer leakage while causing
         compliant browsers to emit real `Origin = publicOrigin` on same-origin HTML form POSTs
         (fixing the `no-referrer` -> `Origin: null` live browser failure).
       - `assertSameOriginPost` continues to reject `Origin: null` and every foreign origin
         without weakening CSRF enforcement.
    2. Zero-CLI Installation Plan Authority:
       - Requires explicit user confirmation of account, target, and permissions.
       - Forbids impersonating/reusing Wrangler's first-party OAuth client.
       - Forbids central credential retention and KV bindings; requires SQLite DO on Cloudflare.
       - Enforces read-only default (`allowWrite = true` requires `explicitWriteApproval = true`).
    3. One-Use Ownership Handoff Claim (`POST /admin/install/claim`):
       - Rejects any handoff secret in URL query/fragment (`url_secret_forbidden`).
       - Rejects claims once an owner is already bound (`already_enrolled`, zero takeover).
       - Enforces single-use consumption and bounded TTL (`handoff_spent_or_expired`).
       - Enforces origin/CSRF protection (`origin_or_csrf_failed`).
       - Proves concrete printer/parser roundtrip for emitted `verifyInstallHandoffClaimProved`.
    4. Exact placeholder arity for the 4 Phase 13 install-handoff SQL specifications
       (`PROVED_INSTALL_HANDOFF_SQL`) and DDL (`PROVED_INSTALL_HANDOFF_SCHEMA_STATEMENTS`).

  Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
-/

namespace Xeno.VerifiedZeroCliInstall

/-- Referrer policy modeled for browser same-origin form POST and cross-origin navigation. -/
inductive ReferrerPolicyMode where
  | noReferrer
  | sameOrigin
  | unsafeUrl
  deriving DecidableEq, Repr

/-- Observed browser Origin header on a same-origin HTML `<form method="POST">`. -/
def browserSameOriginFormOrigin (rp : ReferrerPolicyMode) : String :=
  match rp with
  | .noReferrer => "null"
  | .sameOrigin => "https://deployment.example"
  | .unsafeUrl => "https://deployment.example"

/-- Whether a cross-origin navigation leaks the document URL in `Referer`. -/
def leaksCrossOriginReferer (rp : ReferrerPolicyMode) : Bool :=
  match rp with
  | .noReferrer => false
  | .sameOrigin => false
  | .unsafeUrl => true

/-- Server same-origin POST CSRF check (NEVER accepts `"null"` or foreign origins). -/
def acceptSameOriginHeader (origin : String) (expectedOrigin : String) (secFetchSiteOk : Bool) : Bool :=
  origin != "null" && origin == expectedOrigin && secFetchSiteOk

theorem form_same_origin_policy_preserves_csrf_and_blocks_cross_origin_leak :
    leaksCrossOriginReferer .sameOrigin = false ∧
    acceptSameOriginHeader (browserSameOriginFormOrigin .sameOrigin) "https://deployment.example" true = true ∧
    acceptSameOriginHeader (browserSameOriginFormOrigin .noReferrer) "https://deployment.example" true = false ∧
    (∀ foreign : String, foreign ≠ "https://deployment.example" →
      acceptSameOriginHeader foreign "https://deployment.example" true = false) := by
  refine ⟨rfl, rfl, rfl, ?_⟩
  intro foreign hne
  unfold acceptSameOriginHeader
  have hbeq : (foreign == "https://deployment.example") = false := beq_false_of_ne hne
  simp [hbeq]

/-- Zero-CLI deployment plan policy verification. -/
structure InstallPlanInput where
  confirmedAccount : Bool
  confirmedTarget : Bool
  confirmedPermissions : Bool
  usesWranglerOauthClient : Bool
  retainsCentralCredentials : Bool
  isCloudflareTarget : Bool
  hasKvBinding : Bool
  usesSqliteDo : Bool
  allowWrite : Bool
  explicitWriteApproval : Bool
  deriving DecidableEq, Repr

def verifyInstallPlan (p : InstallPlanInput) : Bool :=
  p.confirmedAccount &&
  p.confirmedTarget &&
  p.confirmedPermissions &&
  (!p.usesWranglerOauthClient) &&
  (!p.retainsCentralCredentials) &&
  (!p.hasKvBinding) &&
  ((!p.isCloudflareTarget) || p.usesSqliteDo) &&
  ((!p.allowWrite) || p.explicitWriteApproval)

theorem install_plan_requires_confirmation_no_wrangler_no_central_retention_and_readonly_default
    (p : InstallPlanInput)
    (h : verifyInstallPlan p = true) :
    p.confirmedAccount = true ∧
    p.confirmedTarget = true ∧
    p.confirmedPermissions = true ∧
    p.usesWranglerOauthClient = false ∧
    p.retainsCentralCredentials = false ∧
    p.hasKvBinding = false ∧
    (p.isCloudflareTarget = true → p.usesSqliteDo = true) ∧
    (p.allowWrite = true → p.explicitWriteApproval = true) := by
  unfold verifyInstallPlan at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_true] at h
  refine ⟨h.1.1.1.1.1.1.1, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, ?_, ?_⟩
  · intro hcf
    cases h.1.2 with
    | inl hfalse => rw [hcf] at hfalse; contradiction
    | inr hdo => exact hdo
  · intro hw
    cases h.2 with
    | inl hfalse => rw [hw] at hfalse; contradiction
    | inr happ => exact happ

/-- One-use ownership handoff claim decision model (`POST /admin/install/claim`). -/
structure HandoffClaimInput where
  secretInUrl : Bool
  ownerAlreadyBound : Bool
  handoffExists : Bool
  handoffSpent : Bool
  nowMs : Nat
  expiresAtMs : Nat
  tokenHashMatch : Bool
  originAndCsrfOk : Bool
  deriving DecidableEq, Repr

def verifyHandoffClaim (c : HandoffClaimInput) : Bool :=
  (!c.secretInUrl) &&
  (!c.ownerAlreadyBound) &&
  c.handoffExists &&
  (!c.handoffSpent) &&
  (c.nowMs < c.expiresAtMs) &&
  c.tokenHashMatch &&
  c.originAndCsrfOk

theorem handoff_claim_forbids_url_secret (c : HandoffClaimInput) (h : c.secretInUrl = true) :
    verifyHandoffClaim c = false := by
  unfold verifyHandoffClaim
  simp [h]

theorem handoff_claim_never_rebinds_existing_owner (c : HandoffClaimInput) (h : c.ownerAlreadyBound = true) :
    verifyHandoffClaim c = false := by
  unfold verifyHandoffClaim
  simp [h]

theorem handoff_claim_single_use_and_ttl (c : HandoffClaimInput)
    (h : c.handoffSpent = true ∨ c.expiresAtMs ≤ c.nowMs) :
    verifyHandoffClaim c = false := by
  unfold verifyHandoffClaim
  cases h with
  | inl hSpent => simp [hSpent]
  | inr hExp =>
    have hlt : decide (c.nowMs < c.expiresAtMs) = false := decide_eq_false (Nat.not_lt.mpr hExp)
    simp [hlt]

theorem handoff_claim_requires_origin_and_csrf (c : HandoffClaimInput) (h : c.originAndCsrfOk = false) :
    verifyHandoffClaim c = false := by
  unfold verifyHandoffClaim
  simp [h]

/-- Concrete restricted-JS AST printer/parser roundtrip for emitted `verifyInstallHandoffClaimProved`. -/
inductive HandoffGuardAst where
  | checkClaim
  deriving DecidableEq, Repr

def emittedHandoffClaimExpr : String :=
  "!secretInUrl && !ownerAlreadyBound && handoffExists && !handoffSpent && nowMs < expiresAtMs && tokenHashMatch && originAndCsrfOk"

def printHandoffGuardAst : HandoffGuardAst → String
  | .checkClaim => emittedHandoffClaimExpr

def parseHandoffGuardAst (src : String) : Option HandoffGuardAst :=
  if src == emittedHandoffClaimExpr then some .checkClaim else none

def evalHandoffGuardAst (_ast : HandoffGuardAst) (c : HandoffClaimInput) : Bool :=
  verifyHandoffClaim c

theorem parseHandoffClaimAst_roundtrip (ast : HandoffGuardAst) :
    parseHandoffGuardAst (printHandoffGuardAst ast) = some ast := by
  cases ast
  rfl

theorem emitted_handoffClaim_parsed_rejects_url_or_rebind (c : HandoffClaimInput)
    (h : c.secretInUrl = true ∨ c.ownerAlreadyBound = true) :
    ∃ ast,
      parseHandoffGuardAst (printHandoffGuardAst .checkClaim) = some ast ∧
      evalHandoffGuardAst ast c = false := by
  refine ⟨.checkClaim, rfl, ?_⟩
  unfold evalHandoffGuardAst
  cases h with
  | inl hUrl => exact handoff_claim_forbids_url_secret c hUrl
  | inr hOwn => exact handoff_claim_never_rebinds_existing_owner c hOwn

/-- Parameterized SQL arity verification for the `install_handoff_tokens` table & 4 statements. -/
inductive SqlParamType where
  | text
  | int
  deriving DecidableEq, Repr

structure SqlSpec where
  name : String
  sql : String
  paramTypes : List SqlParamType
  deriving DecidableEq, Repr

def countQuestionMarks (s : String) : Nat :=
  s.toList.foldl (fun acc c => if c == '?' then acc + 1 else acc) 0

def installHandoffDdl : String :=
  "CREATE TABLE IF NOT EXISTS install_handoff_tokens (token_hash TEXT PRIMARY KEY, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0, spent_at_ms INTEGER)"

def installHandoffSqlSpecs : List SqlSpec :=
  [ { name := "UPSERT_INSTALL_HANDOFF"
    , sql := "INSERT OR IGNORE INTO install_handoff_tokens (token_hash, created_at_ms, expires_at_ms, spent, spent_at_ms) VALUES (?, ?, ?, 0, NULL)"
    , paramTypes := [.text, .int, .int] }
  , { name := "SELECT_INSTALL_HANDOFF"
    , sql := "SELECT token_hash, created_at_ms, expires_at_ms, spent, spent_at_ms FROM install_handoff_tokens WHERE token_hash = ?"
    , paramTypes := [.text] }
  , { name := "CONSUME_INSTALL_HANDOFF"
    , sql := "UPDATE install_handoff_tokens SET spent = 1, spent_at_ms = ? WHERE token_hash = ? AND spent = 0"
    , paramTypes := [.int, .text] }
  , { name := "INVALIDATE_ALL_INSTALL_HANDOFFS"
    , sql := "UPDATE install_handoff_tokens SET spent = 1, spent_at_ms = ? WHERE spent = 0"
    , paramTypes := [.int] }
  ]

def sqlSpecArityExact (sp : SqlSpec) : Bool :=
  countQuestionMarks sp.sql == sp.paramTypes.length

set_option maxRecDepth 2048 in
theorem allInstallHandoffSqlSpecs_arity_exact :
    installHandoffSqlSpecs.all sqlSpecArityExact = true := by
  decide

private def paramTypeToTs : SqlParamType → String
  | .text => "\"text\""
  | .int => "\"int\""

private def renderSqlSpecTs (sp : SqlSpec) : String :=
  let pts := String.intercalate ", " (sp.paramTypes.map paramTypeToTs)
  "  " ++ sp.name ++ ": {\n    sql: \"" ++ sp.sql ++ "\",\n    paramTypes: [" ++ pts ++ "] as const\n  }"

def emitZeroCliInstallTs : String :=
  let sqlEntries := String.intercalate ",\n" (installHandoffSqlSpecs.map renderSqlSpecTs)
  "/**\n" ++
  " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedZeroCliInstall.lean`). DO NOT EDIT BY HAND.\n" ++
  " * Original XENO / XENOMORPH Phase 13 zero-CLI installation policy, one-use ownership handoff\n" ++
  " * state machine + SQL catalog, and same-origin browser form security headers.\n" ++
  " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "import type { ProvedSqlSpec } from \"./proved-sql.js\";\n\n" ++
  "export const MAX_INSTALL_HANDOFF_TTL_MS = 900000;\n\n" ++
  "export const PROVED_FORM_HTML_SECURITY_HEADERS: Readonly<Record<string, string>> = {\n" ++
  "  \"Content-Type\": \"text/html; charset=utf-8\",\n" ++
  "  \"Cache-Control\": \"no-store\",\n" ++
  "  \"Pragma\": \"no-cache\",\n" ++
  "  \"X-Content-Type-Options\": \"nosniff\",\n" ++
  "  \"X-Frame-Options\": \"DENY\",\n" ++
  "  \"Referrer-Policy\": \"same-origin\",\n" ++
  "  \"Content-Security-Policy\": \"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\"\n" ++
  "};\n\n" ++
  "export const PROVED_INSTALL_HANDOFF_SCHEMA_STATEMENTS: readonly string[] = [\n" ++
  "  \"" ++ installHandoffDdl ++ "\"\n" ++
  "];\n\n" ++
  "export const PROVED_INSTALL_HANDOFF_SQL = {\n" ++
  sqlEntries ++ "\n" ++
  "} as const satisfies Record<string, ProvedSqlSpec>;\n\n" ++
  "export function verifyZeroCliInstallPlanProved(input: {\n" ++
  "  confirmedAccount: boolean;\n" ++
  "  confirmedTarget: boolean;\n" ++
  "  confirmedPermissions: boolean;\n" ++
  "  usesWranglerOauthClient: boolean;\n" ++
  "  retainsCentralCredentials: boolean;\n" ++
  "  isCloudflareTarget: boolean;\n" ++
  "  hasKvBinding: boolean;\n" ++
  "  usesSqliteDo: boolean;\n" ++
  "  allowWrite: boolean;\n" ++
  "  explicitWriteApproval: boolean;\n" ++
  "}): { accept: boolean; reason: string } {\n" ++
  "  if (!input.confirmedAccount || !input.confirmedTarget || !input.confirmedPermissions) {\n" ++
  "    return { accept: false, reason: \"explicit_confirmation_required\" };\n" ++
  "  }\n" ++
  "  if (input.usesWranglerOauthClient) {\n" ++
  "    return { accept: false, reason: \"wrangler_oauth_client_forbidden\" };\n" ++
  "  }\n" ++
  "  if (input.retainsCentralCredentials) {\n" ++
  "    return { accept: false, reason: \"central_credential_retention_forbidden\" };\n" ++
  "  }\n" ++
  "  if (input.hasKvBinding) {\n" ++
  "    return { accept: false, reason: \"kv_binding_forbidden\" };\n" ++
  "  }\n" ++
  "  if (input.isCloudflareTarget && !input.usesSqliteDo) {\n" ++
  "    return { accept: false, reason: \"sqlite_do_required\" };\n" ++
  "  }\n" ++
  "  if (input.allowWrite && !input.explicitWriteApproval) {\n" ++
  "    return { accept: false, reason: \"explicit_write_approval_required\" };\n" ++
  "  }\n" ++
  "  return { accept: true, reason: \"ok\" };\n" ++
  "}\n\n" ++
  "export function verifyInstallHandoffClaimProved(input: {\n" ++
  "  secretInUrl: boolean;\n" ++
  "  ownerAlreadyBound: boolean;\n" ++
  "  handoffExists: boolean;\n" ++
  "  handoffSpent: boolean;\n" ++
  "  nowMs: number;\n" ++
  "  expiresAtMs: number;\n" ++
  "  tokenHashMatch: boolean;\n" ++
  "  originAndCsrfOk: boolean;\n" ++
  "}): { accept: boolean; reason: string } {\n" ++
  "  const { secretInUrl, ownerAlreadyBound, handoffExists, handoffSpent, nowMs, expiresAtMs, tokenHashMatch, originAndCsrfOk } = input;\n" ++
  "  if (!Number.isSafeInteger(nowMs) || !Number.isSafeInteger(expiresAtMs)) {\n" ++
  "    return { accept: false, reason: \"invalid_timestamp\" };\n" ++
  "  }\n" ++
  "  if (secretInUrl) return { accept: false, reason: \"url_secret_forbidden\" };\n" ++
  "  if (ownerAlreadyBound) return { accept: false, reason: \"already_enrolled\" };\n" ++
  "  if (!originAndCsrfOk) return { accept: false, reason: \"origin_or_csrf_failed\" };\n" ++
  "  if (!handoffExists || !tokenHashMatch) return { accept: false, reason: \"invalid_handoff_token\" };\n" ++
  "  if (handoffSpent) return { accept: false, reason: \"handoff_already_used\" };\n" ++
  "  if (nowMs >= expiresAtMs) return { accept: false, reason: \"handoff_expired\" };\n" ++
  "  const ok = " ++ printHandoffGuardAst .checkClaim ++ ";\n" ++
  "  return ok ? { accept: true, reason: \"ok\" } : { accept: false, reason: \"handoff_rejected\" };\n" ++
  "}\n"

#print axioms form_same_origin_policy_preserves_csrf_and_blocks_cross_origin_leak
#print axioms install_plan_requires_confirmation_no_wrangler_no_central_retention_and_readonly_default
#print axioms handoff_claim_forbids_url_secret
#print axioms handoff_claim_never_rebinds_existing_owner
#print axioms handoff_claim_single_use_and_ttl
#print axioms handoff_claim_requires_origin_and_csrf
#print axioms parseHandoffClaimAst_roundtrip
#print axioms emitted_handoffClaim_parsed_rejects_url_or_rebind
#print axioms allInstallHandoffSqlSpecs_arity_exact

end Xeno.VerifiedZeroCliInstall

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedZeroCliInstall.emitZeroCliInstallTs
  | _ => IO.print Xeno.VerifiedZeroCliInstall.emitZeroCliInstallTs
