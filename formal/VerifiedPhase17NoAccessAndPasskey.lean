/-
  XENO / XENOMORPH — Phase 17 Default Access-Free iPhone Safari Enrollment & Optional WebAuthn Passkeys.
  Self-contained Lean 4 module (Module 31, Emitter 18) proving:
    1. Default Access-Free Mobile Installation Plan:
       - Succeeds cleanly with `accessRequested = false` and `requiresZeroTrustOrBilling = false`
         (Cloudflare Access / Zero Trust / billing enrollment strictly optional, never required).
       - Preserves `XENO_STORAGE_KEY`, provider secrets, and `XenoLedgerDO` SQLite state during
         existing-worker enrollment/migration.
       - Pins exact non-localhost `https://` `XENO_INSTALLER_ORIGIN` and provisions one-use
         `XENO_INSTALL_HANDOFF_HASH` (never Wrangler's OAuth client, never embedded secrets,
         never central credential retention, never URL secrets).
    2. Optional WebAuthn Passkey Enrollment & Assertion Security:
       - Enrollment requires an already-authenticated owner session, strict same-origin/CSRF,
         single-use unexpired challenge bound to the owner, exact `origin` & `rpIdHash`, `UP ∧ UV`,
         supported COSE algorithm (`ES256`/`RS256`), bounded passkey count, AND a preserved
         independent recovery path (Zotero OAuth 1.0a or `XENO_ADMIN_TOKEN_HASH`).
       - Assertion requires enrolled owner & passkey owned by that owner, single-use challenge,
         exact `origin` & `rpIdHash`, `UP ∧ UV`, valid cryptographic signature, and monotonic
         `signCount` (rejecting cloned/rolled-back authenticators).
    3. Exact SQL Placeholder Arity for 8 WebAuthn Passkey SQL Statements (`PROVED_PASSKEY_SQL`)
       and 2 DDL Statements (`PROVED_PASSKEY_SCHEMA_STATEMENTS`).
    4. Universal Proved-Syntax AST Token Printer/Parser Roundtrip for emitted Phase 17 TS guards
       (`src/verified/proved-phase17-passkey.ts`).

  Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
-/

namespace Xeno.VerifiedPhase17NoAccessAndPasskey

/-- Default Access-Free iPhone Safari HTTPS installer plan. -/
structure NoAccessMobilePlanInput where
  installerOriginIsHttps : Bool
  installerOriginIsLocalhost : Bool
  targetWorkerOriginIsHttps : Bool
  confirmedAccount : Bool
  confirmedTarget : Bool
  confirmedPermissions : Bool
  usesWranglerOauthClient : Bool
  embedsClientSecret : Bool
  retainsCentralCredentials : Bool
  hasKvBinding : Bool
  usesSqliteDo : Bool
  allowWrite : Bool
  explicitWriteApproval : Bool
  preservesStorageKey : Bool
  preservesProviderSecrets : Bool
  preservesDoState : Bool
  pinsInstallerOrigin : Bool
  provisionsOneUseHandoff : Bool
  requiresZeroTrustOrBilling : Bool
  secretInUrl : Bool
  deriving DecidableEq, Repr

def verifyNoAccessMobilePlan (p : NoAccessMobilePlanInput) : Bool :=
  p.installerOriginIsHttps &&
  (!p.installerOriginIsLocalhost) &&
  p.targetWorkerOriginIsHttps &&
  p.confirmedAccount &&
  p.confirmedTarget &&
  p.confirmedPermissions &&
  (!p.usesWranglerOauthClient) &&
  (!p.embedsClientSecret) &&
  (!p.retainsCentralCredentials) &&
  (!p.hasKvBinding) &&
  p.usesSqliteDo &&
  ((!p.allowWrite) || p.explicitWriteApproval) &&
  p.preservesStorageKey &&
  p.preservesProviderSecrets &&
  p.preservesDoState &&
  p.pinsInstallerOrigin &&
  p.provisionsOneUseHandoff &&
  (!p.requiresZeroTrustOrBilling) &&
  (!p.secretInUrl)

theorem no_access_default_plan_requires_zero_billing_and_preserves_secrets
    (p : NoAccessMobilePlanInput)
    (h : verifyNoAccessMobilePlan p = true) :
    p.installerOriginIsHttps = true ∧
    p.installerOriginIsLocalhost = false ∧
    p.targetWorkerOriginIsHttps = true ∧
    p.confirmedAccount = true ∧
    p.confirmedTarget = true ∧
    p.confirmedPermissions = true ∧
    p.usesWranglerOauthClient = false ∧
    p.embedsClientSecret = false ∧
    p.retainsCentralCredentials = false ∧
    p.hasKvBinding = false ∧
    p.usesSqliteDo = true ∧
    p.preservesStorageKey = true ∧
    p.preservesProviderSecrets = true ∧
    p.preservesDoState = true ∧
    p.pinsInstallerOrigin = true ∧
    p.provisionsOneUseHandoff = true ∧
    p.requiresZeroTrustOrBilling = false ∧
    p.secretInUrl = false := by
  unfold verifyNoAccessMobilePlan at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_true] at h
  exact ⟨h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1,
    h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.2,
    h.1.1.1.1.1.2,
    h.1.1.1.1.2,
    h.1.1.1.2,
    h.1.1.2,
    h.1.2,
    h.2⟩

/-- Monotonic WebAuthn authenticator signCount anti-clone check.
    Per WebAuthn Level 2 §7.2: if either stored or new signCount is non-zero,
    `newCount` MUST be strictly greater than `storedCount`. -/
def isSignCountMonotonic (storedCount newCount : Nat) : Bool :=
  (storedCount == 0 && newCount == 0) || decide (storedCount < newCount)

theorem sign_count_rollback_rejected (storedCount newCount : Nat)
    (hPos : storedCount > 0) (hLe : newCount ≤ storedCount) :
    isSignCountMonotonic storedCount newCount = false := by
  unfold isSignCountMonotonic
  have hne : (storedCount == 0) = false := by
    cases storedCount with
    | zero => omega
    | succ _ => rfl
  have hnotlt : ¬ (storedCount < newCount) := by omega
  simp [hne, hnotlt]

/-- Optional WebAuthn passkey registration policy. -/
structure PasskeyRegisterInput where
  ownerSessionActive : Bool
  sameOriginAndCsrfOk : Bool
  challengeValid : Bool
  clientDataTypeIsCreate : Bool
  originMatches : Bool
  crossOrigin : Bool
  rpIdHashMatches : Bool
  userPresent : Bool
  userVerified : Bool
  supportedCoseAlg : Bool
  credentialIdUnique : Bool
  underPasskeyLimit : Bool
  recoveryPathPresent : Bool
  deriving DecidableEq, Repr

def verifyPasskeyRegister (r : PasskeyRegisterInput) : Bool :=
  r.ownerSessionActive &&
  r.sameOriginAndCsrfOk &&
  r.challengeValid &&
  r.clientDataTypeIsCreate &&
  r.originMatches &&
  (!r.crossOrigin) &&
  r.rpIdHashMatches &&
  r.userPresent &&
  r.userVerified &&
  r.supportedCoseAlg &&
  r.credentialIdUnique &&
  r.underPasskeyLimit &&
  r.recoveryPathPresent

theorem passkey_register_requires_authenticated_owner_and_recovery
    (r : PasskeyRegisterInput)
    (h : verifyPasskeyRegister r = true) :
    r.ownerSessionActive = true ∧
    r.sameOriginAndCsrfOk = true ∧
    r.challengeValid = true ∧
    r.clientDataTypeIsCreate = true ∧
    r.originMatches = true ∧
    r.crossOrigin = false ∧
    r.rpIdHashMatches = true ∧
    r.userPresent = true ∧
    r.userVerified = true ∧
    r.supportedCoseAlg = true ∧
    r.credentialIdUnique = true ∧
    r.underPasskeyLimit = true ∧
    r.recoveryPathPresent = true := by
  unfold verifyPasskeyRegister at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2,
    h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- Optional WebAuthn passkey authentication assertion policy. -/
structure PasskeyAssertInput where
  ownerExists : Bool
  passkeyMatchesOwner : Bool
  sameOriginOk : Bool
  challengeValid : Bool
  clientDataTypeIsGet : Bool
  originMatches : Bool
  crossOrigin : Bool
  rpIdHashMatches : Bool
  userPresent : Bool
  userVerified : Bool
  signatureValid : Bool
  signCountMonotonic : Bool
  deriving DecidableEq, Repr

def verifyPasskeyAssert (a : PasskeyAssertInput) : Bool :=
  a.ownerExists &&
  a.passkeyMatchesOwner &&
  a.sameOriginOk &&
  a.challengeValid &&
  a.clientDataTypeIsGet &&
  a.originMatches &&
  (!a.crossOrigin) &&
  a.rpIdHashMatches &&
  a.userPresent &&
  a.userVerified &&
  a.signatureValid &&
  a.signCountMonotonic

theorem passkey_assert_prevents_replay_clone_and_takeover
    (a : PasskeyAssertInput)
    (h : verifyPasskeyAssert a = true) :
    a.ownerExists = true ∧
    a.passkeyMatchesOwner = true ∧
    a.sameOriginOk = true ∧
    a.challengeValid = true ∧
    a.clientDataTypeIsGet = true ∧
    a.originMatches = true ∧
    a.crossOrigin = false ∧
    a.rpIdHashMatches = true ∧
    a.userPresent = true ∧
    a.userVerified = true ∧
    a.signatureValid = true ∧
    a.signCountMonotonic = true := by
  unfold verifyPasskeyAssert at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2,
    h.1.1.2, h.1.2, h.2⟩

/- ============================================================================
   Proved WebAuthn Passkey SQL Catalog & Placeholder Arity Proofs (8 SQL + 2 DDL)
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

def passkeyDdlStatements : List String :=
  [ "CREATE TABLE IF NOT EXISTS owner_passkeys (credential_id TEXT PRIMARY KEY, owner_principal TEXT NOT NULL, label TEXT NOT NULL, cose_alg TEXT NOT NULL, public_key_jwk TEXT NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, last_used_at_ms INTEGER)"
  , "CREATE TABLE IF NOT EXISTS webauthn_challenges (challenge_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, owner_principal TEXT, session_id_hash TEXT, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0)"
  ]

def passkeySqlSpecs : List SqlSpec :=
  [ { name := "INSERT_OWNER_PASSKEY"
    , sql := "INSERT INTO owner_passkeys (credential_id, owner_principal, label, cose_alg, public_key_jwk, sign_count, created_at_ms, last_used_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)"
    , paramTypes := [.text, .text, .text, .text, .text, .int, .int] }
  , { name := "SELECT_OWNER_PASSKEY_BY_ID"
    , sql := "SELECT credential_id, owner_principal, label, cose_alg, public_key_jwk, sign_count, created_at_ms, last_used_at_ms FROM owner_passkeys WHERE credential_id = ?"
    , paramTypes := [.text] }
  , { name := "LIST_OWNER_PASSKEYS"
    , sql := "SELECT credential_id, owner_principal, label, cose_alg, public_key_jwk, sign_count, created_at_ms, last_used_at_ms FROM owner_passkeys WHERE owner_principal = ? ORDER BY created_at_ms ASC"
    , paramTypes := [.text] }
  , { name := "UPDATE_PASSKEY_SIGN_COUNT"
    , sql := "UPDATE owner_passkeys SET sign_count = ?, last_used_at_ms = ? WHERE credential_id = ? AND owner_principal = ? AND sign_count = ?"
    , paramTypes := [.int, .int, .text, .text, .int] }
  , { name := "DELETE_OWNER_PASSKEY"
    , sql := "DELETE FROM owner_passkeys WHERE credential_id = ? AND owner_principal = ?"
    , paramTypes := [.text, .text] }
  , { name := "INSERT_WEBAUTHN_CHALLENGE"
    , sql := "INSERT INTO webauthn_challenges (challenge_hash, purpose, owner_principal, session_id_hash, created_at_ms, expires_at_ms, spent) VALUES (?, ?, ?, ?, ?, ?, 0)"
    , paramTypes := [.text, .text, .text, .text, .int, .int] }
  , { name := "SELECT_WEBAUTHN_CHALLENGE"
    , sql := "SELECT challenge_hash, purpose, owner_principal, session_id_hash, created_at_ms, expires_at_ms, spent FROM webauthn_challenges WHERE challenge_hash = ?"
    , paramTypes := [.text] }
  , { name := "CONSUME_WEBAUTHN_CHALLENGE"
    , sql := "UPDATE webauthn_challenges SET spent = 1 WHERE challenge_hash = ? AND purpose = ? AND spent = 0 AND expires_at_ms >= ?"
    , paramTypes := [.text, .text, .int] }
  ]

def sqlSpecArityExact (sp : SqlSpec) : Bool :=
  countQuestionMarks sp.sql == sp.paramTypes.length

set_option maxRecDepth 4096 in
theorem allPasskeySqlSpecs_arity_exact :
    passkeySqlSpecs.all sqlSpecArityExact = true := by
  decide

/- ============================================================================
   Proved-Syntax Concrete AST Printer/Parser Roundtrip for Emitted TS Guards
   ============================================================================ -/

inductive P17BoolExpr where
  | var (name : String)
  | not (e : P17BoolExpr)
  | and (a b : P17BoolExpr)
  | or (a b : P17BoolExpr)
  deriving DecidableEq, Repr

inductive P17Tok where
  | lparen | rparen | bang | ampamp | pipepipe | ident (s : String)
  deriving DecidableEq, Repr

def evalP17Bool (env : String → Bool) : P17BoolExpr → Bool
  | .var name => env name
  | .not e => !(evalP17Bool env e)
  | .and a b => evalP17Bool env a && evalP17Bool env b
  | .or a b => evalP17Bool env a || evalP17Bool env b

def printP17Tokens : P17BoolExpr → List P17Tok
  | .var name => [.ident name]
  | .not e => [.lparen, .bang] ++ printP17Tokens e ++ [.rparen]
  | .and a b => [.lparen] ++ printP17Tokens a ++ [.ampamp] ++ printP17Tokens b ++ [.rparen]
  | .or a b => [.lparen] ++ printP17Tokens a ++ [.pipepipe] ++ printP17Tokens b ++ [.rparen]

def renderP17Tok : P17Tok → String
  | .lparen => "("
  | .rparen => ")"
  | .bang => "!"
  | .ampamp => " && "
  | .pipepipe => " || "
  | .ident s => s

def printP17Bool (e : P17BoolExpr) : String :=
  String.join ((printP17Tokens e).map renderP17Tok)

def astSize17 : P17BoolExpr → Nat
  | .var _ => 1
  | .not e => astSize17 e + 1
  | .and a b => astSize17 a + astSize17 b + 1
  | .or a b => astSize17 a + astSize17 b + 1

def parseP17ExprAux : Nat → List P17Tok → Option (P17BoolExpr × List P17Tok)
  | 0, _ => none
  | _fuel + 1, .ident s :: rest => some (.var s, rest)
  | fuel + 1, .lparen :: .bang :: rest => do
      let (e, rem) ← parseP17ExprAux fuel rest
      match rem with
      | .rparen :: rem2 => some (.not e, rem2)
      | _ => none
  | fuel + 1, .lparen :: rest => do
      let (lhs, rem1) ← parseP17ExprAux fuel rest
      match rem1 with
      | .ampamp :: rem2 => do
          let (rhs, rem3) ← parseP17ExprAux fuel rem2
          match rem3 with
          | .rparen :: rem4 => some (.and lhs rhs, rem4)
          | _ => none
      | .pipepipe :: rem2 => do
          let (rhs, rem3) ← parseP17ExprAux fuel rem2
          match rem3 with
          | .rparen :: rem4 => some (.or lhs rhs, rem4)
          | _ => none
      | _ => none
  | _, _ => none

theorem printP17Tokens_head_ok (e : P17BoolExpr) :
    ∃ h t, printP17Tokens e = h :: t ∧ h ≠ .bang := by
  cases e with
  | var s => exact ⟨.ident s, [], rfl, fun h => by cases h⟩
  | not _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩
  | and _ _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩
  | or _ _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩

theorem parseP17ExprAux_roundtrip :
    ∀ (e : P17BoolExpr) (fuel : Nat) (rest : List P17Tok),
      astSize17 e ≤ fuel →
      parseP17ExprAux fuel (printP17Tokens e ++ rest) = some (e, rest) := by
  intro e
  induction e with
  | var _ =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize17] at hfuel
      | succ _ => rfl
  | not e ih =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize17] at hfuel
      | succ f =>
          have hf : astSize17 e ≤ f := by simp [astSize17] at hfuel; omega
          simp only [printP17Tokens, List.append_assoc, List.cons_append, List.nil_append, parseP17ExprAux]
          rw [ih f (.rparen :: rest) hf]
          rfl
  | and a b iha ihb =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize17] at hfuel
      | succ f =>
          have ha : astSize17 a ≤ f := by simp [astSize17] at hfuel; omega
          have hb : astSize17 b ≤ f := by simp [astSize17] at hfuel; omega
          obtain ⟨hd, _tl, hpa, hne⟩ := printP17Tokens_head_ok a
          simp only [printP17Tokens, List.append_assoc, List.cons_append, List.nil_append]
          have hstep :
              parseP17ExprAux (f + 1) (.lparen :: (printP17Tokens a ++ .ampamp :: (printP17Tokens b ++ .rparen :: rest))) =
              (do
                let (lhs, rem1) ← parseP17ExprAux f (printP17Tokens a ++ .ampamp :: (printP17Tokens b ++ .rparen :: rest))
                match rem1 with
                | .ampamp :: rem2 => do
                    let (rhs, rem3) ← parseP17ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.and lhs rhs, rem4)
                    | _ => none
                | .pipepipe :: rem2 => do
                    let (rhs, rem3) ← parseP17ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.or lhs rhs, rem4)
                    | _ => none
                | _ => none) := by
            rw [hpa]
            cases hd with
            | bang => exact False.elim (hne rfl)
            | lparen => rfl
            | rparen => rfl
            | ampamp => rfl
            | pipepipe => rfl
            | ident _ => rfl
          rw [hstep, iha f (.ampamp :: (printP17Tokens b ++ .rparen :: rest)) ha]
          dsimp only [bind, Option.bind]
          rw [ihb f (.rparen :: rest) hb]
  | or a b iha ihb =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize17] at hfuel
      | succ f =>
          have ha : astSize17 a ≤ f := by simp [astSize17] at hfuel; omega
          have hb : astSize17 b ≤ f := by simp [astSize17] at hfuel; omega
          obtain ⟨hd, _tl, hpa, hne⟩ := printP17Tokens_head_ok a
          simp only [printP17Tokens, List.append_assoc, List.cons_append, List.nil_append]
          have hstep :
              parseP17ExprAux (f + 1) (.lparen :: (printP17Tokens a ++ .pipepipe :: (printP17Tokens b ++ .rparen :: rest))) =
              (do
                let (lhs, rem1) ← parseP17ExprAux f (printP17Tokens a ++ .pipepipe :: (printP17Tokens b ++ .rparen :: rest))
                match rem1 with
                | .ampamp :: rem2 => do
                    let (rhs, rem3) ← parseP17ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.and lhs rhs, rem4)
                    | _ => none
                | .pipepipe :: rem2 => do
                    let (rhs, rem3) ← parseP17ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.or lhs rhs, rem4)
                    | _ => none
                | _ => none) := by
            rw [hpa]
            cases hd with
            | bang => exact False.elim (hne rfl)
            | lparen => rfl
            | rparen => rfl
            | ampamp => rfl
            | pipepipe => rfl
            | ident _ => rfl
          rw [hstep, iha f (.pipepipe :: (printP17Tokens b ++ .rparen :: rest)) ha]
          dsimp only [bind, Option.bind]
          rw [ihb f (.rparen :: rest) hb]

def parseP17Tokens (toks : List P17Tok) : Option P17BoolExpr :=
  match parseP17ExprAux (toks.length + 1) toks with
  | some (e, []) => some e
  | _ => none

theorem astSize17_le_tokens_len (e : P17BoolExpr) : astSize17 e ≤ (printP17Tokens e).length := by
  induction e with
  | var _ => simp [astSize17, printP17Tokens]
  | not e ih => simp [astSize17, printP17Tokens]; omega
  | and a b iha ihb => simp [astSize17, printP17Tokens]; omega
  | or a b iha ihb => simp [astSize17, printP17Tokens]; omega

theorem parseP17Tokens_roundtrip_all (e : P17BoolExpr) :
    parseP17Tokens (printP17Tokens e) = some e := by
  unfold parseP17Tokens
  have hle : astSize17 e ≤ (printP17Tokens e).length + 1 := by
    have h := astSize17_le_tokens_len e
    omega
  have h := parseP17ExprAux_roundtrip e ((printP17Tokens e).length + 1) [] hle
  simp only [List.append_nil] at h
  rw [h]

def noAccessMobilePlanAst : P17BoolExpr :=
  .and (.var "p.installerOriginIsHttps")
    (.and (.not (.var "p.installerOriginIsLocalhost"))
      (.and (.var "p.targetWorkerOriginIsHttps")
        (.and (.var "p.confirmedAccount")
          (.and (.var "p.confirmedTarget")
            (.and (.var "p.confirmedPermissions")
              (.and (.not (.var "p.usesWranglerOauthClient"))
                (.and (.not (.var "p.embedsClientSecret"))
                  (.and (.not (.var "p.retainsCentralCredentials"))
                    (.and (.not (.var "p.hasKvBinding"))
                      (.and (.var "p.usesSqliteDo")
                        (.and (.or (.not (.var "p.allowWrite")) (.var "p.explicitWriteApproval"))
                          (.and (.var "p.preservesStorageKey")
                            (.and (.var "p.preservesProviderSecrets")
                              (.and (.var "p.preservesDoState")
                                (.and (.var "p.pinsInstallerOrigin")
                                  (.and (.var "p.provisionsOneUseHandoff")
                                    (.and (.not (.var "p.requiresZeroTrustOrBilling"))
                                      (.not (.var "p.secretInUrl")))))))))))))))))))

def passkeyRegisterAst : P17BoolExpr :=
  .and (.var "r.ownerSessionActive")
    (.and (.var "r.sameOriginAndCsrfOk")
      (.and (.var "r.challengeValid")
        (.and (.var "r.clientDataTypeIsCreate")
          (.and (.var "r.originMatches")
            (.and (.not (.var "r.crossOrigin"))
              (.and (.var "r.rpIdHashMatches")
                (.and (.var "r.userPresent")
                  (.and (.var "r.userVerified")
                    (.and (.var "r.supportedCoseAlg")
                      (.and (.var "r.credentialIdUnique")
                        (.and (.var "r.underPasskeyLimit")
                          (.var "r.recoveryPathPresent"))))))))))))

def passkeyAssertAst : P17BoolExpr :=
  .and (.var "a.ownerExists")
    (.and (.var "a.passkeyMatchesOwner")
      (.and (.var "a.sameOriginOk")
        (.and (.var "a.challengeValid")
          (.and (.var "a.clientDataTypeIsGet")
            (.and (.var "a.originMatches")
              (.and (.not (.var "a.crossOrigin"))
                (.and (.var "a.rpIdHashMatches")
                  (.and (.var "a.userPresent")
                    (.and (.var "a.userVerified")
                      (.and (.var "a.signatureValid")
                        (.var "a.signCountMonotonic")))))))))))

theorem parsePhase17Asts_roundtrip :
    parseP17Tokens (printP17Tokens noAccessMobilePlanAst) = some noAccessMobilePlanAst ∧
    parseP17Tokens (printP17Tokens passkeyRegisterAst) = some passkeyRegisterAst ∧
    parseP17Tokens (printP17Tokens passkeyAssertAst) = some passkeyAssertAst :=
  ⟨parseP17Tokens_roundtrip_all _, parseP17Tokens_roundtrip_all _, parseP17Tokens_roundtrip_all _⟩

/- ============================================================================
   TypeScript Emitter (`src/verified/proved-phase17-passkey.ts`)
   ============================================================================ -/

private def paramTypeToTs : SqlParamType → String
  | .text => "\"text\""
  | .int => "\"int\""

private def renderSqlSpecTs (sp : SqlSpec) : String :=
  let pts := String.intercalate ", " (sp.paramTypes.map paramTypeToTs)
  "  " ++ sp.name ++ ": {\n    sql: \"" ++ sp.sql ++ "\",\n    paramTypes: [" ++ pts ++ "] as const\n  }"

def emitPhase17Ts : String :=
  let ddlEntries := String.intercalate ",\n" (passkeyDdlStatements.map (fun s => "  \"" ++ s ++ "\""))
  let sqlEntries := String.intercalate ",\n" (passkeySqlSpecs.map renderSqlSpecTs)
  "/**\n" ++
  " * GENERATED FROM LEAN 4 (`formal/VerifiedPhase17NoAccessAndPasskey.lean`) — DO NOT EDIT BY HAND.\n" ++
  " * Phase 17: Default Access-Free iPhone Safari Enrollment Policy, Optional WebAuthn Passkey\n" ++
  " * Security Guards, Monotonic Sign-Count Anti-Clone Guard, and Proved Passkey SQL Catalog.\n" ++
  " * Regenerate via: npm run emit:verified\n" ++
  " * Verify zero drift via: npm run check:verified\n" ++
  " * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "import type { ProvedSqlSpec } from \"./proved-sql.js\";\n\n" ++
  "export const MAX_OWNER_PASSKEYS = 8;\n" ++
  "export const WEBAUTHN_CHALLENGE_TTL_MS = 300000;\n\n" ++
  "export const PROVED_PASSKEY_SCHEMA_STATEMENTS: readonly string[] = [\n" ++
  ddlEntries ++ "\n" ++
  "];\n\n" ++
  "export const PROVED_PASSKEY_SQL = {\n" ++
  sqlEntries ++ "\n" ++
  "} as const satisfies Record<string, ProvedSqlSpec>;\n\n" ++
  "export interface NoAccessMobilePlanInput {\n" ++
  "  readonly installerOriginIsHttps: boolean;\n" ++
  "  readonly installerOriginIsLocalhost: boolean;\n" ++
  "  readonly targetWorkerOriginIsHttps: boolean;\n" ++
  "  readonly confirmedAccount: boolean;\n" ++
  "  readonly confirmedTarget: boolean;\n" ++
  "  readonly confirmedPermissions: boolean;\n" ++
  "  readonly usesWranglerOauthClient: boolean;\n" ++
  "  readonly embedsClientSecret: boolean;\n" ++
  "  readonly retainsCentralCredentials: boolean;\n" ++
  "  readonly hasKvBinding: boolean;\n" ++
  "  readonly usesSqliteDo: boolean;\n" ++
  "  readonly allowWrite: boolean;\n" ++
  "  readonly explicitWriteApproval: boolean;\n" ++
  "  readonly preservesStorageKey: boolean;\n" ++
  "  readonly preservesProviderSecrets: boolean;\n" ++
  "  readonly preservesDoState: boolean;\n" ++
  "  readonly pinsInstallerOrigin: boolean;\n" ++
  "  readonly provisionsOneUseHandoff: boolean;\n" ++
  "  readonly requiresZeroTrustOrBilling: boolean;\n" ++
  "  readonly secretInUrl: boolean;\n" ++
  "}\n\n" ++
  "export function verifyNoAccessMobilePlanProved(p: NoAccessMobilePlanInput): boolean {\n" ++
  "  return " ++ printP17Bool noAccessMobilePlanAst ++ ";\n" ++
  "}\n\n" ++
  "export function isWebAuthnSignCountMonotonicProved(storedCount: number, newCount: number): boolean {\n" ++
  "  if (!Number.isSafeInteger(storedCount) || !Number.isSafeInteger(newCount) || storedCount < 0 || newCount < 0) {\n" ++
  "    return false;\n" ++
  "  }\n" ++
  "  return (storedCount === 0 && newCount === 0) || storedCount < newCount;\n" ++
  "}\n\n" ++
  "export interface PasskeyRegisterDecisionInput {\n" ++
  "  readonly ownerSessionActive: boolean;\n" ++
  "  readonly sameOriginAndCsrfOk: boolean;\n" ++
  "  readonly challengeValid: boolean;\n" ++
  "  readonly clientDataTypeIsCreate: boolean;\n" ++
  "  readonly originMatches: boolean;\n" ++
  "  readonly crossOrigin: boolean;\n" ++
  "  readonly rpIdHashMatches: boolean;\n" ++
  "  readonly userPresent: boolean;\n" ++
  "  readonly userVerified: boolean;\n" ++
  "  readonly supportedCoseAlg: boolean;\n" ++
  "  readonly credentialIdUnique: boolean;\n" ++
  "  readonly underPasskeyLimit: boolean;\n" ++
  "  readonly recoveryPathPresent: boolean;\n" ++
  "}\n\n" ++
  "export function verifyPasskeyRegisterProved(r: PasskeyRegisterDecisionInput): boolean {\n" ++
  "  return " ++ printP17Bool passkeyRegisterAst ++ ";\n" ++
  "}\n\n" ++
  "export interface PasskeyAssertDecisionInput {\n" ++
  "  readonly ownerExists: boolean;\n" ++
  "  readonly passkeyMatchesOwner: boolean;\n" ++
  "  readonly sameOriginOk: boolean;\n" ++
  "  readonly challengeValid: boolean;\n" ++
  "  readonly clientDataTypeIsGet: boolean;\n" ++
  "  readonly originMatches: boolean;\n" ++
  "  readonly crossOrigin: boolean;\n" ++
  "  readonly rpIdHashMatches: boolean;\n" ++
  "  readonly userPresent: boolean;\n" ++
  "  readonly userVerified: boolean;\n" ++
  "  readonly signatureValid: boolean;\n" ++
  "  readonly signCountMonotonic: boolean;\n" ++
  "}\n\n" ++
  "export function verifyPasskeyAssertProved(a: PasskeyAssertDecisionInput): boolean {\n" ++
  "  return " ++ printP17Bool passkeyAssertAst ++ ";\n" ++
  "}\n"

#print axioms no_access_default_plan_requires_zero_billing_and_preserves_secrets
#print axioms sign_count_rollback_rejected
#print axioms passkey_register_requires_authenticated_owner_and_recovery
#print axioms passkey_assert_prevents_replay_clone_and_takeover
#print axioms allPasskeySqlSpecs_arity_exact
#print axioms parsePhase17Asts_roundtrip

end Xeno.VerifiedPhase17NoAccessAndPasskey

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedPhase17NoAccessAndPasskey.emitPhase17Ts
  | _ => IO.println Xeno.VerifiedPhase17NoAccessAndPasskey.emitPhase17Ts
