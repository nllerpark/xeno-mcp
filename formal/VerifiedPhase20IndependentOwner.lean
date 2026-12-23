/-
  XENO / XENOMORPH — Phase 20 Provider-Independent Ownership, Empty Dashboard Non-Amplification,
  Single-Use Offline Recovery Codes, and Portable Cloudflare Account/Subdomain Discovery Pinning.
  Self-contained Lean 4 module (Module 33, Emitter 20) proving:
    1. Provider Independence (`verifyIndependentOwnerEnroll`):
       - Independent owner enrollment succeeds with ZERO Zotero credentials (`hasZoteroSecrets = false`)
         and ZERO Cloudflare Zero Trust / Access (`hasZeroTrustAccess = false`), while requiring an
         unenrolled instance, verified unexpired handoff, same-origin CSRF, `XENO_STORAGE_KEY`,
         generated recovery code hash, and zero secrets in URLs.
    2. Empty-State Validity & Non-Amplification (`verifyIndependentEmptyGrant`):
       - An independent owner (`service = "xeno"`) with zero active service connections MUST expose
         zero MCP tools, grant zero OAuth scopes, and never expose legacy Zotero routes/tools.
    3. Revocation Isolation (`verifyRevocationIsolation`):
       - `revoke-all` strictly advances generation and invalidates prior sessions/tokens while
         preserving owner identity, passkeys/recovery path, and isolating unrelated connections.
    4. Single-Use Offline Recovery Code Login (`verifyRecoveryCodeLogin`):
       - Requires enrolled owner, same-origin CSRF, POST body submission (never URL query),
         matching SHA-256 hash, unspent, and unrevoked state.
    5. Portable Cloudflare Discovery & Per-Instance Pinning (`verifyPortableDiscoveryPinning`):
       - Auto-discovers ONLY authorized accounts & `workers.dev` subdomains from the user's OAuth
         token, seals that allowlist in an `HttpOnly` encrypted cookie (zero DOM token exposure),
         pins the confirmed target strictly to the sealed allowlist + derived `workers.dev` origin,
         verifies bounded script-settings + unenrolled `/health`, preserves existing secrets, forbids
         hardcoded personal domains, and requires no Zero Trust.
    6. Exact SQL Placeholder Arity for 4 Recovery Code SQL Statements (`PROVED_RECOVERY_SQL`)
       and 1 DDL Statement (`PROVED_RECOVERY_SCHEMA_STATEMENTS`).
    7. Universal Proved-Syntax AST Token Printer/Parser Roundtrip for emitted Phase 20 TS guards
       (`src/verified/proved-phase20-independent.ts`).

  Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
-/

namespace Xeno.VerifiedPhase20IndependentOwner

/-- Provider-independent owner enrollment guard input. -/
structure IndependentOwnerEnrollInput where
  ownerNotYetEnrolled : Bool
  handoffVerified : Bool
  handoffNotExpired : Bool
  sameOriginAndCsrfOk : Bool
  storageKeyPresent : Bool
  recoveryCodeGenerated : Bool
  hasZoteroSecrets : Bool
  hasZeroTrustAccess : Bool
  secretInUrl : Bool
  deriving DecidableEq, Repr

def verifyIndependentOwnerEnroll (i : IndependentOwnerEnrollInput) : Bool :=
  i.ownerNotYetEnrolled &&
  i.handoffVerified &&
  i.handoffNotExpired &&
  i.sameOriginAndCsrfOk &&
  i.storageKeyPresent &&
  i.recoveryCodeGenerated &&
  (!i.secretInUrl)

theorem independent_owner_enroll_requires_handoff_storage_and_recovery
    (i : IndependentOwnerEnrollInput)
    (h : verifyIndependentOwnerEnroll i = true) :
    i.ownerNotYetEnrolled = true ∧
    i.handoffVerified = true ∧
    i.handoffNotExpired = true ∧
    i.sameOriginAndCsrfOk = true ∧
    i.storageKeyPresent = true ∧
    i.recoveryCodeGenerated = true ∧
    i.secretInUrl = false := by
  unfold verifyIndependentOwnerEnroll at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

theorem independent_owner_succeeds_without_zotero_or_zero_trust :
    verifyIndependentOwnerEnroll {
      ownerNotYetEnrolled := true
      handoffVerified := true
      handoffNotExpired := true
      sameOriginAndCsrfOk := true
      storageKeyPresent := true
      recoveryCodeGenerated := true
      hasZoteroSecrets := false
      hasZeroTrustAccess := false
      secretInUrl := false
    } = true := by
  rfl

/-- Empty-state validity and non-amplification guard for independent owners. -/
structure IndependentEmptyGrantInput where
  isIndependentOwner : Bool
  hasActiveConnections : Bool
  grantsAnyScope : Bool
  exposesAnyTool : Bool
  exposesLegacyZotero : Bool
  deriving DecidableEq, Repr

def verifyIndependentEmptyGrant (g : IndependentEmptyGrantInput) : Bool :=
  (!g.isIndependentOwner) ||
  g.hasActiveConnections ||
  ((!g.grantsAnyScope) && (!g.exposesAnyTool) && (!g.exposesLegacyZotero))

theorem empty_dashboard_exposes_zero_tools_and_blocks_phantom_grants
    (g : IndependentEmptyGrantInput)
    (hIndep : g.isIndependentOwner = true)
    (hEmpty : g.hasActiveConnections = false)
    (hOk : verifyIndependentEmptyGrant g = true) :
    g.grantsAnyScope = false ∧
    g.exposesAnyTool = false ∧
    g.exposesLegacyZotero = false := by
  unfold verifyIndependentEmptyGrant at hOk
  simp [hIndep, hEmpty] at hOk
  exact ⟨hOk.1.1, hOk.1.2, hOk.2⟩

/-- Revocation isolation guard: revoking tokens/sessions preserves owner & recovery and isolates connections. -/
structure RevocationIsolationInput where
  generationStrictlyAdvanced : Bool
  oldSessionsInvalidated : Bool
  oldAccessTokensInvalidated : Bool
  oldRefreshTokensInvalidated : Bool
  ownerIdentityPreserved : Bool
  recoveryPathPreserved : Bool
  otherConnectionsUntouched : Bool
  deriving DecidableEq, Repr

def verifyRevocationIsolation (r : RevocationIsolationInput) : Bool :=
  r.generationStrictlyAdvanced &&
  r.oldSessionsInvalidated &&
  r.oldAccessTokensInvalidated &&
  r.oldRefreshTokensInvalidated &&
  r.ownerIdentityPreserved &&
  r.recoveryPathPreserved &&
  r.otherConnectionsUntouched

theorem revoke_all_preserves_owner_and_isolates_connections
    (r : RevocationIsolationInput)
    (h : verifyRevocationIsolation r = true) :
    r.generationStrictlyAdvanced = true ∧
    r.oldSessionsInvalidated = true ∧
    r.oldAccessTokensInvalidated = true ∧
    r.oldRefreshTokensInvalidated = true ∧
    r.ownerIdentityPreserved = true ∧
    r.recoveryPathPreserved = true ∧
    r.otherConnectionsUntouched = true := by
  unfold verifyRevocationIsolation at h
  simp only [Bool.and_eq_true] at h
  exact ⟨h.1.1.1.1.1.1, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- Single-use offline recovery code login guard. -/
structure RecoveryCodeLoginInput where
  ownerExists : Bool
  sameOriginAndCsrfOk : Bool
  submittedViaPostBody : Bool
  secretInUrl : Bool
  codeHashMatches : Bool
  codeNotSpent : Bool
  codeNotRevoked : Bool
  deriving DecidableEq, Repr

def verifyRecoveryCodeLogin (c : RecoveryCodeLoginInput) : Bool :=
  c.ownerExists &&
  c.sameOriginAndCsrfOk &&
  c.submittedViaPostBody &&
  (!c.secretInUrl) &&
  c.codeHashMatches &&
  c.codeNotSpent &&
  c.codeNotRevoked

theorem recovery_code_single_use_and_no_url_secret
    (c : RecoveryCodeLoginInput)
    (h : verifyRecoveryCodeLogin c = true) :
    c.ownerExists = true ∧
    c.sameOriginAndCsrfOk = true ∧
    c.submittedViaPostBody = true ∧
    c.secretInUrl = false ∧
    c.codeHashMatches = true ∧
    c.codeNotSpent = true ∧
    c.codeNotRevoked = true := by
  unfold verifyRecoveryCodeLogin at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- Portable Cloudflare account/subdomain discovery & per-instance pinning guard. -/
structure PortableDiscoveryPinningInput where
  oauthVerified : Bool
  discoveredAllowlistSealedInHttpOnlyCookie : Bool
  requestedAccountInSealedAllowlist : Bool
  subdomainVerifiedForAccount : Bool
  targetOriginMatchesScriptAndSubdomain : Bool
  targetWorkerVerifiedInAccount : Bool
  targetNotYetEnrolled : Bool
  hardcodedPersonalDomainUsed : Bool
  tokenExposedInHtmlDom : Bool
  preservesStorageAndProviderSecrets : Bool
  usesZeroTrustAccess : Bool
  deriving DecidableEq, Repr

def verifyPortableDiscoveryPinning (p : PortableDiscoveryPinningInput) : Bool :=
  p.oauthVerified &&
  p.discoveredAllowlistSealedInHttpOnlyCookie &&
  p.requestedAccountInSealedAllowlist &&
  p.subdomainVerifiedForAccount &&
  p.targetOriginMatchesScriptAndSubdomain &&
  p.targetWorkerVerifiedInAccount &&
  p.targetNotYetEnrolled &&
  (!p.hardcodedPersonalDomainUsed) &&
  (!p.tokenExposedInHtmlDom) &&
  p.preservesStorageAndProviderSecrets &&
  (!p.usesZeroTrustAccess)

theorem portable_discovery_blocks_foreign_account_and_spoofed_origin
    (p : PortableDiscoveryPinningInput)
    (h : verifyPortableDiscoveryPinning p = true) :
    p.oauthVerified = true ∧
    p.discoveredAllowlistSealedInHttpOnlyCookie = true ∧
    p.requestedAccountInSealedAllowlist = true ∧
    p.subdomainVerifiedForAccount = true ∧
    p.targetOriginMatchesScriptAndSubdomain = true ∧
    p.targetWorkerVerifiedInAccount = true ∧
    p.targetNotYetEnrolled = true ∧
    p.hardcodedPersonalDomainUsed = false ∧
    p.tokenExposedInHtmlDom = false ∧
    p.preservesStorageAndProviderSecrets = true ∧
    p.usesZeroTrustAccess = false := by
  unfold verifyPortableDiscoveryPinning at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2,
    h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/- ============================================================================
   Proved Owner Recovery Code SQL Catalog & Placeholder Arity Proofs (4 SQL + 1 DDL)
   ============================================================================ -/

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

def recoveryDdlStatements : List String :=
  [ "CREATE TABLE IF NOT EXISTS owner_recovery_codes (code_hash TEXT PRIMARY KEY, owner_principal TEXT NOT NULL, created_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0, spent_at_ms INTEGER, revoked INTEGER NOT NULL DEFAULT 0)"
  ]

def recoverySqlSpecs : List SqlSpec :=
  [ { name := "INSERT_OWNER_RECOVERY_CODE"
    , sql := "INSERT INTO owner_recovery_codes (code_hash, owner_principal, created_at_ms, spent, spent_at_ms, revoked) VALUES (?, ?, ?, 0, NULL, 0)"
    , paramTypes := [.text, .text, .int] }
  , { name := "SELECT_ACTIVE_OWNER_RECOVERY_CODE_COUNT"
    , sql := "SELECT COUNT(*) AS count FROM owner_recovery_codes WHERE owner_principal = ? AND spent = 0 AND revoked = 0"
    , paramTypes := [.text] }
  , { name := "CONSUME_OWNER_RECOVERY_CODE"
    , sql := "UPDATE owner_recovery_codes SET spent = 1, spent_at_ms = ? WHERE code_hash = ? AND owner_principal = ? AND spent = 0 AND revoked = 0"
    , paramTypes := [.int, .text, .text] }
  , { name := "REVOKE_ALL_OWNER_RECOVERY_CODES"
    , sql := "UPDATE owner_recovery_codes SET revoked = 1 WHERE owner_principal = ? AND revoked = 0"
    , paramTypes := [.text] }
  ]

def sqlSpecArityExact (sp : SqlSpec) : Bool :=
  countQuestionMarks sp.sql == sp.paramTypes.length

set_option maxRecDepth 4096 in
theorem allRecoverySqlSpecs_arity_exact :
    recoverySqlSpecs.all sqlSpecArityExact = true := by
  decide

/- ============================================================================
   Proved-Syntax Concrete AST Printer/Parser Roundtrip for Emitted TS Guards
   ============================================================================ -/

inductive P20BoolExpr where
  | var (name : String)
  | not (e : P20BoolExpr)
  | and (a b : P20BoolExpr)
  | or (a b : P20BoolExpr)
  deriving DecidableEq, Repr

inductive P20Tok where
  | lparen | rparen | bang | ampamp | pipepipe | ident (s : String)
  deriving DecidableEq, Repr

def printP20Tokens : P20BoolExpr → List P20Tok
  | .var name => [.ident name]
  | .not e => [.lparen, .bang] ++ printP20Tokens e ++ [.rparen]
  | .and a b => [.lparen] ++ printP20Tokens a ++ [.ampamp] ++ printP20Tokens b ++ [.rparen]
  | .or a b => [.lparen] ++ printP20Tokens a ++ [.pipepipe] ++ printP20Tokens b ++ [.rparen]

def renderP20Tok : P20Tok → String
  | .lparen => "("
  | .rparen => ")"
  | .bang => "!"
  | .ampamp => " && "
  | .pipepipe => " || "
  | .ident s => s

def printP20Bool (e : P20BoolExpr) : String :=
  String.join ((printP20Tokens e).map renderP20Tok)

def astSize20 : P20BoolExpr → Nat
  | .var _ => 1
  | .not e => astSize20 e + 1
  | .and a b => astSize20 a + astSize20 b + 1
  | .or a b => astSize20 a + astSize20 b + 1

def parseP20ExprAux : Nat → List P20Tok → Option (P20BoolExpr × List P20Tok)
  | 0, _ => none
  | _fuel + 1, .ident s :: rest => some (.var s, rest)
  | fuel + 1, .lparen :: .bang :: rest => do
      let (e, rem) ← parseP20ExprAux fuel rest
      match rem with
      | .rparen :: rem2 => some (.not e, rem2)
      | _ => none
  | fuel + 1, .lparen :: rest => do
      let (lhs, rem1) ← parseP20ExprAux fuel rest
      match rem1 with
      | .ampamp :: rem2 => do
          let (rhs, rem3) ← parseP20ExprAux fuel rem2
          match rem3 with
          | .rparen :: rem4 => some (.and lhs rhs, rem4)
          | _ => none
      | .pipepipe :: rem2 => do
          let (rhs, rem3) ← parseP20ExprAux fuel rem2
          match rem3 with
          | .rparen :: rem4 => some (.or lhs rhs, rem4)
          | _ => none
      | _ => none
  | _, _ => none

theorem printP20Tokens_head_ok (e : P20BoolExpr) :
    ∃ h t, printP20Tokens e = h :: t ∧ h ≠ .bang := by
  cases e with
  | var s => exact ⟨.ident s, [], rfl, fun h => by cases h⟩
  | not _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩
  | and _ _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩
  | or _ _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩

theorem parseP20ExprAux_roundtrip :
    ∀ (e : P20BoolExpr) (fuel : Nat) (rest : List P20Tok),
      astSize20 e ≤ fuel →
      parseP20ExprAux fuel (printP20Tokens e ++ rest) = some (e, rest) := by
  intro e
  induction e with
  | var _ =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize20] at hfuel
      | succ _ => rfl
  | not e ih =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize20] at hfuel
      | succ f =>
          have hf : astSize20 e ≤ f := by simp [astSize20] at hfuel; omega
          simp only [printP20Tokens, List.append_assoc, List.cons_append, List.nil_append, parseP20ExprAux]
          rw [ih f (.rparen :: rest) hf]
          rfl
  | and a b iha ihb =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize20] at hfuel
      | succ f =>
          have ha : astSize20 a ≤ f := by simp [astSize20] at hfuel; omega
          have hb : astSize20 b ≤ f := by simp [astSize20] at hfuel; omega
          obtain ⟨hd, _tl, hpa, hne⟩ := printP20Tokens_head_ok a
          simp only [printP20Tokens, List.append_assoc, List.cons_append, List.nil_append]
          have hstep :
              parseP20ExprAux (f + 1) (.lparen :: (printP20Tokens a ++ .ampamp :: (printP20Tokens b ++ .rparen :: rest))) =
              (do
                let (lhs, rem1) ← parseP20ExprAux f (printP20Tokens a ++ .ampamp :: (printP20Tokens b ++ .rparen :: rest))
                match rem1 with
                | .ampamp :: rem2 => do
                    let (rhs, rem3) ← parseP20ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.and lhs rhs, rem4)
                    | _ => none
                | .pipepipe :: rem2 => do
                    let (rhs, rem3) ← parseP20ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.or lhs rhs, rem4)
                    | _ => none
                | _ => none) := by
            rw [hpa]
            cases hd with
            | bang => exact absurd rfl hne
            | lparen | rparen | ampamp | pipepipe | ident _ => rfl
          rw [hstep, iha f (.ampamp :: (printP20Tokens b ++ .rparen :: rest)) ha]
          dsimp only [bind, Option.bind]
          rw [ihb f (.rparen :: rest) hb]
  | or a b iha ihb =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize20] at hfuel
      | succ f =>
          have ha : astSize20 a ≤ f := by simp [astSize20] at hfuel; omega
          have hb : astSize20 b ≤ f := by simp [astSize20] at hfuel; omega
          obtain ⟨hd, _tl, hpa, hne⟩ := printP20Tokens_head_ok a
          simp only [printP20Tokens, List.append_assoc, List.cons_append, List.nil_append]
          have hstep :
              parseP20ExprAux (f + 1) (.lparen :: (printP20Tokens a ++ .pipepipe :: (printP20Tokens b ++ .rparen :: rest))) =
              (do
                let (lhs, rem1) ← parseP20ExprAux f (printP20Tokens a ++ .pipepipe :: (printP20Tokens b ++ .rparen :: rest))
                match rem1 with
                | .ampamp :: rem2 => do
                    let (rhs, rem3) ← parseP20ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.and lhs rhs, rem4)
                    | _ => none
                | .pipepipe :: rem2 => do
                    let (rhs, rem3) ← parseP20ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.or lhs rhs, rem4)
                    | _ => none
                | _ => none) := by
            rw [hpa]
            cases hd with
            | bang => exact absurd rfl hne
            | lparen | rparen | ampamp | pipepipe | ident _ => rfl
          rw [hstep, iha f (.pipepipe :: (printP20Tokens b ++ .rparen :: rest)) ha]
          dsimp only [bind, Option.bind]
          rw [ihb f (.rparen :: rest) hb]

def parseP20Tokens (toks : List P20Tok) : Option P20BoolExpr :=
  match parseP20ExprAux toks.length toks with
  | some (e, []) => some e
  | _ => none

theorem astSize20_le_print_len (e : P20BoolExpr) : astSize20 e ≤ (printP20Tokens e).length := by
  induction e with
  | var _ => simp [astSize20, printP20Tokens]
  | not e ih => simp [astSize20, printP20Tokens]; omega
  | and a b iha ihb => simp [astSize20, printP20Tokens]; omega
  | or a b iha ihb => simp [astSize20, printP20Tokens]; omega

theorem parseP20Tokens_roundtrip_all (e : P20BoolExpr) :
    parseP20Tokens (printP20Tokens e) = some e := by
  unfold parseP20Tokens
  have h := parseP20ExprAux_roundtrip e (printP20Tokens e).length [] (astSize20_le_print_len e)
  simp only [List.append_nil] at h
  rw [h]

private def andAll20 : List P20BoolExpr → P20BoolExpr
  | [] => .var "true"
  | [x] => x
  | x :: xs => .and x (andAll20 xs)

def independentOwnerEnrollAst : P20BoolExpr :=
  andAll20
    [ .var "i.ownerNotYetEnrolled"
    , .var "i.handoffVerified"
    , .var "i.handoffNotExpired"
    , .var "i.sameOriginAndCsrfOk"
    , .var "i.storageKeyPresent"
    , .var "i.recoveryCodeGenerated"
    , .not (.var "i.secretInUrl")
    ]

def independentEmptyGrantAst : P20BoolExpr :=
  .or
    (.or (.not (.var "g.isIndependentOwner")) (.var "g.hasActiveConnections"))
    (andAll20
      [ .not (.var "g.grantsAnyScope")
      , .not (.var "g.exposesAnyTool")
      , .not (.var "g.exposesLegacyZotero")
      ])

def revocationIsolationAst : P20BoolExpr :=
  andAll20
    [ .var "r.generationStrictlyAdvanced"
    , .var "r.oldSessionsInvalidated"
    , .var "r.oldAccessTokensInvalidated"
    , .var "r.oldRefreshTokensInvalidated"
    , .var "r.ownerIdentityPreserved"
    , .var "r.recoveryPathPreserved"
    , .var "r.otherConnectionsUntouched"
    ]

def recoveryCodeLoginAst : P20BoolExpr :=
  andAll20
    [ .var "c.ownerExists"
    , .var "c.sameOriginAndCsrfOk"
    , .var "c.submittedViaPostBody"
    , .not (.var "c.secretInUrl")
    , .var "c.codeHashMatches"
    , .var "c.codeNotSpent"
    , .var "c.codeNotRevoked"
    ]

def portableDiscoveryPinningAst : P20BoolExpr :=
  andAll20
    [ .var "p.oauthVerified"
    , .var "p.discoveredAllowlistSealedInHttpOnlyCookie"
    , .var "p.requestedAccountInSealedAllowlist"
    , .var "p.subdomainVerifiedForAccount"
    , .var "p.targetOriginMatchesScriptAndSubdomain"
    , .var "p.targetWorkerVerifiedInAccount"
    , .var "p.targetNotYetEnrolled"
    , .not (.var "p.hardcodedPersonalDomainUsed")
    , .not (.var "p.tokenExposedInHtmlDom")
    , .var "p.preservesStorageAndProviderSecrets"
    , .not (.var "p.usesZeroTrustAccess")
    ]

theorem parsePhase20Asts_roundtrip :
    parseP20Tokens (printP20Tokens independentOwnerEnrollAst) = some independentOwnerEnrollAst ∧
    parseP20Tokens (printP20Tokens independentEmptyGrantAst) = some independentEmptyGrantAst ∧
    parseP20Tokens (printP20Tokens revocationIsolationAst) = some revocationIsolationAst ∧
    parseP20Tokens (printP20Tokens recoveryCodeLoginAst) = some recoveryCodeLoginAst ∧
    parseP20Tokens (printP20Tokens portableDiscoveryPinningAst) = some portableDiscoveryPinningAst :=
  ⟨parseP20Tokens_roundtrip_all _,
   parseP20Tokens_roundtrip_all _,
   parseP20Tokens_roundtrip_all _,
   parseP20Tokens_roundtrip_all _,
   parseP20Tokens_roundtrip_all _⟩

/- ============================================================================
   TypeScript Emitter (`src/verified/proved-phase20-independent.ts`)
   ============================================================================ -/

private def paramTypeToTs : SqlParamType → String
  | .text => "\"text\""
  | .int => "\"int\""

private def renderSqlSpecTs (sp : SqlSpec) : String :=
  let pts := String.intercalate ", " (sp.paramTypes.map paramTypeToTs)
  "  " ++ sp.name ++ ": {\n    sql: \"" ++ sp.sql ++ "\",\n    paramTypes: [" ++ pts ++ "] as const\n  }"

def emitPhase20Ts : String :=
  let ddlEntries := String.intercalate ",\n" (recoveryDdlStatements.map (fun s => "  \"" ++ s ++ "\""))
  let sqlEntries := String.intercalate ",\n" (recoverySqlSpecs.map renderSqlSpecTs)
  "/**\n" ++
  " * GENERATED FROM LEAN 4 (`formal/VerifiedPhase20IndependentOwner.lean`) — DO NOT EDIT BY HAND.\n" ++
  " * Phase 20: Provider-Independent Ownership, Empty Dashboard Non-Amplification,\n" ++
  " * Single-Use Offline Recovery Codes, Portable Cloudflare Discovery Pinning, and Recovery SQL.\n" ++
  " * Regenerate via: npm run emit:verified\n" ++
  " * Verify zero drift via: npm run check:verified\n" ++
  " * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "import type { ProvedSqlSpec } from \"./proved-sql.js\";\n\n" ++
  "export const INDEPENDENT_OWNER_SERVICE_ID = \"xeno\";\n" ++
  "export const MAX_DISCOVERED_ACCOUNTS = 5;\n\n" ++
  "export const PROVED_RECOVERY_SCHEMA_STATEMENTS: readonly string[] = [\n" ++
  ddlEntries ++ "\n" ++
  "];\n\n" ++
  "export const PROVED_RECOVERY_SQL = {\n" ++
  sqlEntries ++ "\n" ++
  "} as const satisfies Record<string, ProvedSqlSpec>;\n\n" ++
  "export interface IndependentOwnerEnrollInput {\n" ++
  "  readonly ownerNotYetEnrolled: boolean;\n" ++
  "  readonly handoffVerified: boolean;\n" ++
  "  readonly handoffNotExpired: boolean;\n" ++
  "  readonly sameOriginAndCsrfOk: boolean;\n" ++
  "  readonly storageKeyPresent: boolean;\n" ++
  "  readonly recoveryCodeGenerated: boolean;\n" ++
  "  readonly hasZoteroSecrets: boolean;\n" ++
  "  readonly hasZeroTrustAccess: boolean;\n" ++
  "  readonly secretInUrl: boolean;\n" ++
  "}\n\n" ++
  "export function verifyIndependentOwnerEnrollProved(i: IndependentOwnerEnrollInput): boolean {\n" ++
  "  return " ++ printP20Bool independentOwnerEnrollAst ++ ";\n" ++
  "}\n\n" ++
  "export interface IndependentEmptyGrantInput {\n" ++
  "  readonly isIndependentOwner: boolean;\n" ++
  "  readonly hasActiveConnections: boolean;\n" ++
  "  readonly grantsAnyScope: boolean;\n" ++
  "  readonly exposesAnyTool: boolean;\n" ++
  "  readonly exposesLegacyZotero: boolean;\n" ++
  "}\n\n" ++
  "export function verifyIndependentEmptyGrantProved(g: IndependentEmptyGrantInput): boolean {\n" ++
  "  return " ++ printP20Bool independentEmptyGrantAst ++ ";\n" ++
  "}\n\n" ++
  "export interface RevocationIsolationInput {\n" ++
  "  readonly generationStrictlyAdvanced: boolean;\n" ++
  "  readonly oldSessionsInvalidated: boolean;\n" ++
  "  readonly oldAccessTokensInvalidated: boolean;\n" ++
  "  readonly oldRefreshTokensInvalidated: boolean;\n" ++
  "  readonly ownerIdentityPreserved: boolean;\n" ++
  "  readonly recoveryPathPreserved: boolean;\n" ++
  "  readonly otherConnectionsUntouched: boolean;\n" ++
  "}\n\n" ++
  "export function verifyRevocationIsolationProved(r: RevocationIsolationInput): boolean {\n" ++
  "  return " ++ printP20Bool revocationIsolationAst ++ ";\n" ++
  "}\n\n" ++
  "export interface RecoveryCodeLoginInput {\n" ++
  "  readonly ownerExists: boolean;\n" ++
  "  readonly sameOriginAndCsrfOk: boolean;\n" ++
  "  readonly submittedViaPostBody: boolean;\n" ++
  "  readonly secretInUrl: boolean;\n" ++
  "  readonly codeHashMatches: boolean;\n" ++
  "  readonly codeNotSpent: boolean;\n" ++
  "  readonly codeNotRevoked: boolean;\n" ++
  "}\n\n" ++
  "export function verifyRecoveryCodeLoginProved(c: RecoveryCodeLoginInput): boolean {\n" ++
  "  return " ++ printP20Bool recoveryCodeLoginAst ++ ";\n" ++
  "}\n\n" ++
  "export interface PortableDiscoveryPinningInput {\n" ++
  "  readonly oauthVerified: boolean;\n" ++
  "  readonly discoveredAllowlistSealedInHttpOnlyCookie: boolean;\n" ++
  "  readonly requestedAccountInSealedAllowlist: boolean;\n" ++
  "  readonly subdomainVerifiedForAccount: boolean;\n" ++
  "  readonly targetOriginMatchesScriptAndSubdomain: boolean;\n" ++
  "  readonly targetWorkerVerifiedInAccount: boolean;\n" ++
  "  readonly targetNotYetEnrolled: boolean;\n" ++
  "  readonly hardcodedPersonalDomainUsed: boolean;\n" ++
  "  readonly tokenExposedInHtmlDom: boolean;\n" ++
  "  readonly preservesStorageAndProviderSecrets: boolean;\n" ++
  "  readonly usesZeroTrustAccess: boolean;\n" ++
  "}\n\n" ++
  "export function verifyPortableDiscoveryPinningProved(p: PortableDiscoveryPinningInput): boolean {\n" ++
  "  return " ++ printP20Bool portableDiscoveryPinningAst ++ ";\n" ++
  "}\n"

#print axioms independent_owner_enroll_requires_handoff_storage_and_recovery
#print axioms independent_owner_succeeds_without_zotero_or_zero_trust
#print axioms empty_dashboard_exposes_zero_tools_and_blocks_phantom_grants
#print axioms revoke_all_preserves_owner_and_isolates_connections
#print axioms recovery_code_single_use_and_no_url_secret
#print axioms portable_discovery_blocks_foreign_account_and_spoofed_origin
#print axioms allRecoverySqlSpecs_arity_exact
#print axioms parsePhase20Asts_roundtrip

end Xeno.VerifiedPhase20IndependentOwner

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedPhase20IndependentOwner.emitPhase20Ts
  | _ => IO.println Xeno.VerifiedPhase20IndependentOwner.emitPhase20Ts
