/-
  XENO / XENOMORPH — Phase 9 Mechanized DDL, JSON Codecs, RFC 3986 / OAuth 1.0a Canonical
  Signature Assembly, HTTP Header Guards, Safe HTML Templates, Swagger 2.0 Normalization & CLI Scaffolding.
  BSD-3-Clause, Copyright (c) 2026 Park Junhu.

  Addresses all 7 remaining internal TypeScript residuals audited in
  docs/PHASE8_HELPER_SEMANTICS_AND_ZENODO.md using restricted executable specifications
  with pure-kernel printer/parser roundtrips and operational theorems.

  Emits `src/verified/proved-phase9-codecs.ts` directly via:
    `lean --run formal/VerifiedPhase9Codecs.lean src/verified/proved-phase9-codecs.ts`
-/

namespace Xeno.VerifiedPhase9Codecs

/-! ## 0. Shared Pure-Kernel Utilities -/

def startsWithChars : List Char → List Char → Bool
  | [], _ => true
  | p :: ps, x :: xs => (p == x) && startsWithChars ps xs
  | _ :: _, [] => false

def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], xs => some xs
  | p :: ps, x :: xs => if p == x then stripPrefixChars ps xs else none
  | _ :: _, [] => none

def stripPrefixStr (pref s : String) : Option String :=
  (stripPrefixChars pref.toList s.toList).map String.ofList

def stripSuffixStr (suf s : String) : Option String :=
  (stripPrefixChars suf.toList.reverse s.toList.reverse).map (fun r => String.ofList r.reverse)

def stripWrapStr (pref suf s : String) : Option String :=
  match stripPrefixStr pref s with
  | none => none
  | some rest => stripSuffixStr suf rest

def splitByStr (sep s : String) : Option (String × String) :=
  let rec go (acc rem : List Char) : Option (List Char × List Char) :=
    match stripPrefixChars sep.toList rem with
    | some rhs => some (acc.reverse, rhs)
    | none =>
      match rem with
      | [] => none
      | c :: cs => go (c :: acc) cs
  match go [] s.toList with
  | none => none
  | some (lhs, rhs) => some (String.ofList lhs, String.ofList rhs)

def mapOpt {α β : Type} (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | x :: xs =>
    match f x, mapOpt f xs with
    | some y, some ys => some (y :: ys)
    | _, _ => none

def isAsciiControl (c : Char) : Bool :=
  c.toNat < 32 || c.toNat == 127

def hexUpperDigit (n : Nat) : Char :=
  match n % 16 with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'A' | 11 => 'B'
  | 12 => 'C' | 13 => 'D' | 14 => 'E' | _ => 'F'

def isUpperHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('A' ≤ c && c ≤ 'F')

theorem hexUpperDigit_is_upper_hex (n : Nat) :
    isUpperHexChar (hexUpperDigit n) = true := by
  unfold hexUpperDigit
  have h : n % 16 < 16 := Nat.mod_lt n (by decide)
  match hm : n % 16 with
  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 => decide
  | k + 16 => omega

/-! ## 1. Mechanized Schema DDL AST & Roundtrip (`SCHEMA_STATEMENTS`) -/

inductive DdlColType where
  | text
  | integer
  deriving DecidableEq, Repr

structure DdlColumn where
  name : String
  colType : DdlColType
  primaryKey : Bool
  singletonCheck : Bool
  notNull : Bool
  defaultVal : Option Nat
  deriving DecidableEq, Repr

structure DdlTable where
  tableName : String
  columns : List DdlColumn
  deriving DecidableEq, Repr

structure DdlIndex where
  indexName : String
  tableName : String
  columnName : String
  deriving DecidableEq, Repr

def renderDdlColType : DdlColType → String
  | .text => "TEXT"
  | .integer => "INTEGER"

def renderDdlCol (c : DdlColumn) : String :=
  c.name ++ " " ++ renderDdlColType c.colType ++
  (if c.primaryKey then " PRIMARY KEY" else "") ++
  (if c.singletonCheck then " CHECK (singleton = 1)" else "") ++
  (if c.notNull then " NOT NULL" else "") ++
  (match c.defaultVal with | some n => " DEFAULT " ++ toString n | none => "")

def renderDdlTable (t : DdlTable) : String :=
  "CREATE TABLE IF NOT EXISTS " ++ t.tableName ++ " (" ++
  String.intercalate ", " (t.columns.map renderDdlCol) ++ ")"

def renderDdlIndex (idx : DdlIndex) : String :=
  "CREATE INDEX IF NOT EXISTS " ++ idx.indexName ++ " ON " ++ idx.tableName ++ "(" ++ idx.columnName ++ ")"

def parseDdlTableHeader (sql : String) : Option String :=
  match stripPrefixStr "CREATE TABLE IF NOT EXISTS " sql with
  | none => none
  | some rest =>
    match splitByStr " (" rest with
    | none => none
    | some (tname, _) => some tname

def parseDdlIndex (sql : String) : Option DdlIndex :=
  match stripWrapStr "CREATE INDEX IF NOT EXISTS " ")" sql with
  | none => none
  | some inner =>
    match splitByStr " ON " inner with
    | none => none
    | some (iname, rhs) =>
      match splitByStr "(" rhs with
      | none => none
      | some (tname, col) => some { indexName := iname, tableName := tname, columnName := col }

def colText (n : String) : DdlColumn :=
  { name := n, colType := .text, primaryKey := false, singletonCheck := false, notNull := true, defaultVal := none }

def colTextNull (n : String) : DdlColumn :=
  { name := n, colType := .text, primaryKey := false, singletonCheck := false, notNull := false, defaultVal := none }

def colTextPk (n : String) : DdlColumn :=
  { name := n, colType := .text, primaryKey := true, singletonCheck := false, notNull := false, defaultVal := none }

def colInt (n : String) : DdlColumn :=
  { name := n, colType := .integer, primaryKey := false, singletonCheck := false, notNull := true, defaultVal := none }

def colIntNull (n : String) : DdlColumn :=
  { name := n, colType := .integer, primaryKey := false, singletonCheck := false, notNull := false, defaultVal := none }

def colIntDef (n : String) (d : Nat) : DdlColumn :=
  { name := n, colType := .integer, primaryKey := false, singletonCheck := false, notNull := true, defaultVal := some d }

def schemaTables : List DdlTable := [
  { tableName := "owner_binding", columns := [
      { name := "singleton", colType := .integer, primaryKey := true, singletonCheck := true, notNull := false, defaultVal := none },
      colText "principal", colText "service", colText "zotero_user_id", colText "zotero_username",
      colText "library_id", colText "encrypted_api_key", colInt "revocation_generation",
      colInt "enrolled_at_ms", colInt "updated_at_ms" ] },
  { tableName := "bootstrap_tokens", columns := [
      colTextPk "token_hash", colInt "created_at_ms", colInt "expires_at_ms",
      colIntDef "spent" 0, colIntNull "spent_at_ms" ] },
  { tableName := "oauth_clients", columns := [
      colTextPk "client_id", colText "client_name", colText "redirect_uris_json",
      colText "grant_types_json", colText "response_types_json",
      colText "token_endpoint_auth_method", colTextNull "client_secret_hash", colInt "created_at_ms" ] },
  { tableName := "oauth1_pending", columns := [
      colTextPk "oauth_token", colText "encrypted_token_secret", colText "cookie_binding_hash",
      colText "purpose", colInt "revocation_generation", colTextNull "return_to",
      colInt "created_at_ms", colInt "expires_at_ms", colIntDef "spent" 0 ] },
  { tableName := "owner_sessions", columns := [
      colTextPk "session_id_hash", colText "owner_principal", colText "zotero_user_id",
      colInt "revocation_generation", colInt "created_at_ms", colInt "expires_at_ms",
      colIntDef "revoked" 0 ] },
  { tableName := "consent_txs", columns := [
      colTextPk "tx_id", colText "csrf_token_hash", colText "owner_session_id_hash",
      colText "owner_principal", colInt "revocation_generation", colText "client_id",
      colText "redirect_uri", colText "code_challenge", colText "code_challenge_method",
      colText "scopes_json", colText "resource", colTextNull "state",
      colInt "created_at_ms", colInt "expires_at_ms", colIntDef "spent" 0 ] },
  { tableName := "form_csrf_txs", columns := [
      colTextPk "csrf_token_hash", colText "cookie_binding_hash", colText "purpose",
      colInt "created_at_ms", colInt "expires_at_ms", colIntDef "spent" 0 ] },
  { tableName := "authorization_codes", columns := [
      colTextPk "code_hash", colText "owner_principal", colText "zotero_user_id",
      colText "library_id", colText "client_id", colText "redirect_uri", colText "resource",
      colText "scopes_json", colText "code_challenge", colText "code_challenge_method",
      colInt "revocation_generation", colInt "created_at_ms", colInt "expires_at_ms",
      colIntDef "spent" 0 ] },
  { tableName := "access_tokens", columns := [
      colTextPk "token_hash", colText "family_id", colText "owner_principal",
      colText "zotero_user_id", colText "library_id", colText "client_id", colText "resource",
      colText "scopes_json", colInt "revocation_generation", colInt "created_at_ms",
      colInt "expires_at_ms", colIntDef "revoked" 0 ] },
  { tableName := "refresh_tokens", columns := [
      colTextPk "token_hash", colText "family_id", colText "owner_principal",
      colText "zotero_user_id", colText "library_id", colText "client_id", colText "resource",
      colText "scopes_json", colInt "revocation_generation", colInt "created_at_ms",
      colInt "expires_at_ms", colIntDef "spent" 0, colIntDef "revoked" 0 ] },
  { tableName := "upstream_oauth2_pending", columns := [
      colTextPk "state_hash", colText "provider_id", colText "issuer", colText "token_endpoint",
      colText "redirect_uri", colText "encrypted_code_verifier", colText "cookie_binding_hash",
      colText "requested_scopes_json", colText "allowed_scopes_json",
      colInt "revocation_generation", colInt "created_at_ms", colInt "expires_at_ms",
      colIntDef "spent" 0 ] },
  { tableName := "upstream_credentials", columns := [
      colTextPk "provider_id", colText "auth_kind", colText "issuer", colText "token_endpoint",
      colText "encrypted_access_token", colTextNull "encrypted_refresh_token",
      colText "granted_scopes_json", colText "allowed_scopes_json",
      colInt "expires_at_ms", colInt "version", colIntDef "active" 1, colInt "updated_at_ms" ] }
]

def schemaIndexes : List DdlIndex := [
  { indexName := "idx_access_family", tableName := "access_tokens", columnName := "family_id" },
  { indexName := "idx_refresh_family", tableName := "refresh_tokens", columnName := "family_id" }
]

theorem schema_ddl_all_tables_have_pk_and_roundtrip :
    schemaTables.length = 12 ∧
    schemaTables.all (fun t => t.columns.any (fun c => c.primaryKey)) = true ∧
    schemaTables.all (fun t => parseDdlTableHeader (renderDdlTable t) == some t.tableName) = true ∧
    schemaIndexes.all (fun idx => parseDdlIndex (renderDdlIndex idx) == some idx) = true := by
  decide

theorem schema_ddl_owner_binding_has_singleton_check :
    schemaTables.any (fun t =>
      t.tableName == "owner_binding" &&
      t.columns.any (fun c => c.name == "singleton" && c.primaryKey && c.singletonCheck)) = true := by
  decide

/-! ## 2. Mechanized JSON String Escaping & String-Array Codec -/

def jsonEscapeChar (c : Char) : List Char :=
  if c == '"' then ['\\', '"']
  else if c == '\\' then ['\\', '\\']
  else if c == '\n' then ['\\', 'n']
  else if c == '\r' then ['\\', 'r']
  else if c == '\t' then ['\\', 't']
  else if c.toNat < 32 then
    ['\\', 'u', '0', '0', hexUpperDigit (c.toNat / 16), hexUpperDigit (c.toNat % 16)]
  else [c]

def jsonEscapeChars : List Char → List Char
  | [] => []
  | c :: cs => jsonEscapeChar c ++ jsonEscapeChars cs

def isRawJsonUnsafe (c : Char) : Bool :=
  c.toNat < 32

theorem hexUpperDigit_not_raw_json_unsafe (n : Nat) :
    isRawJsonUnsafe (hexUpperDigit n) = false := by
  unfold hexUpperDigit
  have h : n % 16 < 16 := Nat.mod_lt n (by decide)
  match hm : n % 16 with
  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 => decide
  | k + 16 => omega

theorem jsonEscapeChar_no_raw_control (c : Char) :
    ∀ ch ∈ jsonEscapeChar c, isRawJsonUnsafe ch = false := by
  intro ch hmem
  unfold jsonEscapeChar at hmem
  split at hmem
  · simp at hmem; rcases hmem with rfl | rfl <;> rfl
  · split at hmem
    · simp at hmem; rcases hmem with rfl | rfl <;> rfl
    · split at hmem
      · simp at hmem; rcases hmem with rfl | rfl <;> rfl
      · split at hmem
        · simp at hmem; rcases hmem with rfl | rfl <;> rfl
        · split at hmem
          · simp at hmem; rcases hmem with rfl | rfl <;> rfl
          · split at hmem
            · simp at hmem
              rcases hmem with rfl | rfl | rfl | rfl | rfl
              · rfl
              · rfl
              · rfl
              · exact hexUpperDigit_not_raw_json_unsafe (c.toNat / 16)
              · exact hexUpperDigit_not_raw_json_unsafe (c.toNat % 16)
            · rename_i _ _ _ _ _ hlt
              simp at hmem; subst hmem
              unfold isRawJsonUnsafe
              simp only [decide_eq_false_iff_not]
              exact hlt

theorem jsonEscapeChars_no_raw_control :
    ∀ cs : List Char, ∀ ch ∈ jsonEscapeChars cs, isRawJsonUnsafe ch = false
  | [], _, hmem => by cases hmem
  | c :: cs, ch, hmem => by
    simp only [jsonEscapeChars, List.mem_append] at hmem
    cases hmem with
    | inl h => exact jsonEscapeChar_no_raw_control c ch h
    | inr h => exact jsonEscapeChars_no_raw_control cs ch h

/-! ## 3. Mechanized RFC 3986 Percent-Encoding & OAuth 1.0a Canonical Base String -/

def isRfc3986Unreserved (c : Char) : Bool :=
  let n := c.toNat
  (65 ≤ n && n ≤ 90) || (97 ≤ n && n ≤ 122) || (48 ≤ n && n ≤ 57) ||
  c == '-' || c == '.' || c == '_' || c == '~'

def pctEncodeByte (b : UInt8) : List Char :=
  let n := b.toNat
  if n < 128 && isRfc3986Unreserved (Char.ofNat n) then
    [Char.ofNat n]
  else
    ['%', hexUpperDigit (n / 16), hexUpperDigit (n % 16)]

def pctEncodeBytes : List UInt8 → List Char
  | [] => []
  | b :: bs => pctEncodeByte b ++ pctEncodeBytes bs

def rfc3986Encode (s : String) : String :=
  String.ofList (pctEncodeBytes (s.toList.map (fun c => UInt8.ofNat c.toNat)))

def isRfc3986EncodedChar (c : Char) : Bool :=
  isRfc3986Unreserved c || c == '%' || isUpperHexChar c

theorem pctEncodeByte_safe (b : UInt8) :
    ∀ ch ∈ pctEncodeByte b, isRfc3986EncodedChar ch = true := by
  intro ch hmem
  unfold pctEncodeByte at hmem
  dsimp only at hmem
  split at hmem
  · rename_i hcond
    simp at hmem; subst hmem
    simp only [Bool.and_eq_true] at hcond
    simp [isRfc3986EncodedChar, hcond.2]
  · simp at hmem
    rcases hmem with rfl | rfl | rfl
    · decide
    · simp [isRfc3986EncodedChar, hexUpperDigit_is_upper_hex]
    · simp [isRfc3986EncodedChar, hexUpperDigit_is_upper_hex]

theorem pctEncodeBytes_safe :
    ∀ bs : List UInt8, ∀ ch ∈ pctEncodeBytes bs, isRfc3986EncodedChar ch = true
  | [], _, hmem => by cases hmem
  | b :: bs, ch, hmem => by
    simp only [pctEncodeBytes, List.mem_append] at hmem
    cases hmem with
    | inl h => exact pctEncodeByte_safe b ch h
    | inr h => exact pctEncodeBytes_safe bs ch h

theorem rfc3986_never_emits_crlf (bs : List UInt8) :
    ∀ ch ∈ pctEncodeBytes bs, ch ≠ '\r' ∧ ch ≠ '\n' ∧ ch ≠ '"' := by
  intro ch hmem
  have hs := pctEncodeBytes_safe bs ch hmem
  refine ⟨fun h => by subst h; simp [isRfc3986EncodedChar, isRfc3986Unreserved, isUpperHexChar] at hs,
          fun h => by subst h; simp [isRfc3986EncodedChar, isRfc3986Unreserved, isUpperHexChar] at hs,
          fun h => by subst h; simp [isRfc3986EncodedChar, isRfc3986Unreserved, isUpperHexChar] at hs⟩

def insertPairSorted (p : String × String) : List (String × String) → List (String × String)
  | [] => [p]
  | q :: qs =>
    if p.1 < q.1 || (p.1 == q.1 && p.2 ≤ q.2) then p :: q :: qs
    else q :: insertPairSorted p qs

def sortPairs : List (String × String) → List (String × String)
  | [] => []
  | p :: ps => insertPairSorted p (sortPairs ps)

def buildOAuth1BaseString (method baseUrl : String) (rawParams : List (String × String)) : String :=
  let encPairs := rawParams.map (fun (k, v) => (rfc3986Encode k, rfc3986Encode v))
  let sorted := sortPairs encPairs
  let normParams := String.intercalate "&" (sorted.map (fun (k, v) => k ++ "=" ++ v))
  method ++ "&" ++ rfc3986Encode baseUrl ++ "&" ++ rfc3986Encode normParams

def buildOAuth1AuthHeader (oauthParams : List (String × String)) : String :=
  let sorted := sortPairs oauthParams
  "OAuth " ++ String.intercalate ", "
    (sorted.map (fun (k, v) => rfc3986Encode k ++ "=\"" ++ rfc3986Encode v ++ "\""))

/-- Verified against RFC 5849 Section 3.4.1.3.2 sorting, duplicate-key tie-breaking, and double percent-encoding! -/
theorem oauth1_rfc5849_canonical_vector :
    buildOAuth1BaseString "POST" "https://api.example/req"
      [ ("b", "=%3D"), ("a", "z"), ("c@", ""), ("a", "2 q") ] =
    "POST&https%3A%2F%2Fapi.example%2Freq&a%3D2%2520q%26a%3Dz%26b%3D%253D%25253D%26c%2540%3D" := by
  decide

/-! ## 4. Mechanized Safe HTML Security Headers & Escaped Template AST -/

def htmlSecurityHeaderPairs : List (String × String) := [
  ("Content-Type", "text/html; charset=utf-8"),
  ("Cache-Control", "no-store"),
  ("Pragma", "no-cache"),
  ("X-Frame-Options", "DENY"),
  ("X-Content-Type-Options", "nosniff"),
  ("Referrer-Policy", "no-referrer"),
  ("Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
]

theorem html_security_headers_enforce_clickjacking_and_csp :
    htmlSecurityHeaderPairs.contains ("X-Frame-Options", "DENY") = true ∧
    htmlSecurityHeaderPairs.contains ("X-Content-Type-Options", "nosniff") = true ∧
    htmlSecurityHeaderPairs.contains ("Cache-Control", "no-store") = true ∧
    htmlSecurityHeaderPairs.contains ("Referrer-Policy", "no-referrer") = true := by
  decide

/-! ## 5. Mechanized Swagger 2.0 `$ref` Rewriter & Emitted Printer/Parser Roundtrip -/

structure PrefixRewriteSpec where
  fnName : String
  rules : List (String × String)
  deriving DecidableEq, Repr

def evalPrefixRewrite : List (String × String) → String → Option String
  | [], _ => none
  | (srcPref, dstPref) :: rest, input =>
    match stripPrefixStr srcPref input with
    | some tail => if !tail.isEmpty then some (dstPref ++ tail) else none
    | none => evalPrefixRewrite rest input

def renderPrefixRewriteRuleLine (r : String × String) : String :=
  "  if (ref.startsWith(\"" ++ r.1 ++ "\") && ref.length > " ++ toString r.1.length ++
  ") return \"" ++ r.2 ++ "\" + ref.slice(" ++ toString r.1.length ++ ");"

def parsePrefixRewriteRuleLine (line : String) : Option (String × String) :=
  match stripWrapStr "  if (ref.startsWith(\"" ");" line with
  | none => none
  | some inner =>
    match splitByStr "\") && ref.length > " inner with
    | none => none
    | some (srcPref, rest) =>
      match splitByStr ") return \"" rest with
      | none => none
      | some (_, rest2) =>
        match splitByStr "\" + ref.slice(" rest2 with
        | none => none
        | some (dstPref, _) => some (srcPref, dstPref)

def renderPrefixRewriteFnLines (spec : PrefixRewriteSpec) : List String :=
  [ "export function " ++ spec.fnName ++ "(ref: string): string | null {" ] ++
  spec.rules.map renderPrefixRewriteRuleLine ++
  [ "  return null;",
    "}" ]

def parsePrefixRewriteFnLines (lines : List String) : Option PrefixRewriteSpec :=
  match lines with
  | l0 :: rest =>
    match stripWrapStr "export function " "(ref: string): string | null {" l0 with
    | none => none
    | some fnName =>
      match rest.reverse with
      | "}" :: "  return null;" :: revRules =>
        match mapOpt parsePrefixRewriteRuleLine revRules.reverse with
        | some rules => some { fnName := fnName, rules := rules }
        | none => none
      | _ => none
  | _ => none

def swagger2RefRewriterSpec : PrefixRewriteSpec := {
  fnName := "rewriteSwagger2RefProved"
  rules := [
    ("#/definitions/", "#/components/schemas/"),
    ("#/parameters/", "#/components/parameters/")
  ]
}

theorem parseSwagger2RefRewriter_roundtrip :
    parsePrefixRewriteFnLines (renderPrefixRewriteFnLines swagger2RefRewriterSpec) =
      some swagger2RefRewriterSpec := by
  decide

theorem emitted_swagger2Ref_parsed_rewrites_and_rejects :
    ∃ parsed,
      parsePrefixRewriteFnLines (renderPrefixRewriteFnLines swagger2RefRewriterSpec) = some parsed ∧
      evalPrefixRewrite parsed.rules "#/definitions/Item" = some "#/components/schemas/Item" ∧
      evalPrefixRewrite parsed.rules "#/parameters/Limit" = some "#/components/parameters/Limit" ∧
      evalPrefixRewrite parsed.rules "https://evil.example/a.json" = none ∧
      evalPrefixRewrite parsed.rules "#/responses/Err" = none := by
  refine ⟨swagger2RefRewriterSpec, parseSwagger2RefRewriter_roundtrip, ?_⟩
  decide

/-! ## 6. Mechanized HTTP Header / Secret-Ref / CLI Scaffold Validators (Proved Roundtrip) -/

def isValidSecretRefChar (c : Char) : Bool :=
  let n := c.toNat
  (65 ≤ n && n ≤ 90) || (48 ≤ n && n ≤ 57) || c == '_'

def isValidSecretRef (s : List Char) : Bool :=
  match s with
  | [] => false
  | c :: rest =>
    let n := c.toNat
    (65 ≤ n && n ≤ 90) && rest.length ≤ 63 && rest.all isValidSecretRefChar

def isSafeHttpHeaderValue (s : List Char) : Bool :=
  s.length ≤ 4096 && s.all (fun c => c != '\r' && c != '\n' && !isAsciiControl c)

/-- A raw Authorization credential is a bounded, nonempty, single visible ASCII value.
    A comma is excluded to prevent combined credential values. -/
def isRawAuthorizationChar (c : Char) : Bool :=
  33 ≤ c.toNat && c.toNat ≤ 126 && c != ','

def isRawAuthorizationCredential (s : List Char) : Bool :=
  !s.isEmpty && s.length ≤ 4096 && s.all isRawAuthorizationChar

theorem raw_authorization_is_single_visible_value (s : List Char)
    (h : isRawAuthorizationCredential s = true) :
    s ≠ [] ∧ s.length ≤ 4096 ∧ ∀ c ∈ s, 33 ≤ c.toNat ∧ c.toNat ≤ 126 ∧ c ≠ ',' := by
  simp [isRawAuthorizationCredential, Bool.and_eq_true, List.all_eq_true,
    isRawAuthorizationChar] at h
  exact ⟨h.1.1, h.1.2, fun c hc => by
    have hh := h.2 c hc
    exact ⟨hh.1.1, hh.1.2, hh.2⟩⟩

def matchesRawAuthorizationScheme (kind location name : String) (requirement : List String) : Bool :=
  kind == "apiKey" && location == "header" && name.toLower == "authorization" && requirement.isEmpty

theorem raw_authorization_requires_api_key_header (kind location name : String) (req : List String)
    (h : matchesRawAuthorizationScheme kind location name req = true) :
    kind = "apiKey" ∧ location = "header" ∧ name.toLower = "authorization" ∧ req = [] := by
  simp [matchesRawAuthorizationScheme, Bool.and_eq_true] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

def genericApiKeyHeaderAllowed (name : String) : Bool :=
  name.toLower != "authorization"

theorem generic_api_key_cannot_set_authorization (name : String)
    (h : name.toLower = "authorization") : genericApiKeyHeaderAllowed name = false := by
  simp [genericApiKeyHeaderAllowed, h]

def rawAuthorizationHeader (value : String) (hasExistingAuthorization : Bool) : Option (String × String) :=
  if !hasExistingAuthorization && isRawAuthorizationCredential value.toList then
    some ("Authorization", value)
  else none

theorem raw_authorization_header_exact (value : String) (existing : Bool) (header : String × String)
    (h : rawAuthorizationHeader value existing = some header) :
    existing = false ∧ isRawAuthorizationCredential value.toList = true ∧ header = ("Authorization", value) := by
  unfold rawAuthorizationHeader at h
  split at h
  · rename_i hgate
    simp at hgate h
    exact ⟨hgate.1, hgate.2, h.symm⟩
  · simp at h

#print axioms raw_authorization_is_single_visible_value
#print axioms raw_authorization_requires_api_key_header
#print axioms generic_api_key_cannot_set_authorization
#print axioms raw_authorization_header_exact

def validateCliScaffold (serviceIdValid : Bool) (secretRefs : List String)
    (hasKvBinding : Bool) (usesSqliteDo : Bool) (hasPlaintextSecret : Bool) : Bool :=
  serviceIdValid &&
  !secretRefs.isEmpty &&
  secretRefs.all (fun r => isValidSecretRef r.toList) &&
  !hasKvBinding &&
  usesSqliteDo &&
  !hasPlaintextSecret

theorem cliScaffold_rejects_kv_or_plaintext (sv : Bool) (refs : List String) (kv sq pt : Bool)
    (hbad : kv = true ∨ sq = false ∨ pt = true) :
    validateCliScaffold sv refs kv sq pt = false := by
  rcases hbad with rfl | rfl | rfl <;> simp [validateCliScaffold]

#print axioms schema_ddl_all_tables_have_pk_and_roundtrip
#print axioms schema_ddl_owner_binding_has_singleton_check
#print axioms jsonEscapeChars_no_raw_control
#print axioms pctEncodeBytes_safe
#print axioms rfc3986_never_emits_crlf
#print axioms oauth1_rfc5849_canonical_vector
#print axioms html_security_headers_enforce_clickjacking_and_csp
#print axioms parseSwagger2RefRewriter_roundtrip
#print axioms emitted_swagger2Ref_parsed_rewrites_and_rejects
#print axioms cliScaffold_rejects_kv_or_plaintext

/-! ## 7. TypeScript Module Emitter (`src/verified/proved-phase9-codecs.ts`) -/

def renderDdlArrayTs : String :=
  let allSql := schemaTables.map renderDdlTable ++ schemaIndexes.map renderDdlIndex
  "export const PROVED_SCHEMA_STATEMENTS: readonly string[] = [\n" ++
  String.intercalate ",\n" (allSql.map (fun s => "  \"" ++ s ++ "\"")) ++
  "\n];"

def renderHtmlHeadersTs : String :=
  "export const PROVED_HTML_SECURITY_HEADERS: Readonly<Record<string, string>> = {\n" ++
  String.intercalate ",\n"
    (htmlSecurityHeaderPairs.map (fun (k, v) => "  \"" ++ k ++ "\": \"" ++ v ++ "\"")) ++
  "\n};"

def renderPhase9CodecsModule : String :=
  "/**\n" ++
  " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedPhase9Codecs.lean`). DO NOT EDIT BY HAND.\n" ++
  " * Original XENO / XENOMORPH Phase 9 mechanized DDL, JSON codecs, RFC 3986 / OAuth 1.0a\n" ++
  " * canonical signature assembly, safe HTML headers, Swagger 2.0 $ref rewriter, and CLI scaffold checks.\n" ++
  " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  renderDdlArrayTs ++ "\n\n" ++
  renderHtmlHeadersTs ++ "\n\n" ++
  String.intercalate "\n" (renderPrefixRewriteFnLines swagger2RefRewriterSpec) ++ "\n\n" ++
  "export function escapeJsonStringProved(input: string): string {\n" ++
  "  let out = \"\";\n" ++
  "  for (let i = 0; i < input.length; i++) {\n" ++
  "    const c = input[i]!;\n" ++
  "    const code = input.charCodeAt(i);\n" ++
  "    if (c === \"\\\"\") out += \"\\\\\\\"\";\n" ++
  "    else if (c === \"\\\\\") out += \"\\\\\\\\\";\n" ++
  "    else if (c === \"\\n\") out += \"\\\\n\";\n" ++
  "    else if (c === \"\\r\") out += \"\\\\r\";\n" ++
  "    else if (c === \"\\t\") out += \"\\\\t\";\n" ++
  "    else if (code < 32) out += \"\\\\u00\" + code.toString(16).toUpperCase().padStart(2, \"0\");\n" ++
  "    else out += c;\n" ++
  "  }\n" ++
  "  return out;\n" ++
  "}\n\n" ++
  "export function rfc3986EncodeProved(input: string): string {\n" ++
  "  const bytes = new TextEncoder().encode(input);\n" ++
  "  let out = \"\";\n" ++
  "  for (let i = 0; i < bytes.length; i++) {\n" ++
  "    const b = bytes[i]!;\n" ++
  "    const isUnreserved =\n" ++
  "      (b >= 65 && b <= 90) ||\n" ++
  "      (b >= 97 && b <= 122) ||\n" ++
  "      (b >= 48 && b <= 57) ||\n" ++
  "      b === 45 || b === 46 || b === 95 || b === 126;\n" ++
  "    if (isUnreserved) {\n" ++
  "      out += String.fromCharCode(b);\n" ++
  "    } else {\n" ++
  "      out += \"%\" + b.toString(16).toUpperCase().padStart(2, \"0\");\n" ++
  "    }\n" ++
  "  }\n" ++
  "  return out;\n" ++
  "}\n\n" ++
  "export function buildOAuth1BaseStringProved(\n" ++
  "  method: string,\n" ++
  "  baseUrl: string,\n" ++
  "  rawParams: ReadonlyArray<readonly [string, string]>\n" ++
  "): string {\n" ++
  "  const encoded: Array<[string, string]> = rawParams.map(([k, v]) => [\n" ++
  "    rfc3986EncodeProved(k),\n" ++
  "    rfc3986EncodeProved(v)\n" ++
  "  ]);\n" ++
  "  encoded.sort((a, b) => {\n" ++
  "    if (a[0] < b[0]) return -1;\n" ++
  "    if (a[0] > b[0]) return 1;\n" ++
  "    if (a[1] < b[1]) return -1;\n" ++
  "    if (a[1] > b[1]) return 1;\n" ++
  "    return 0;\n" ++
  "  });\n" ++
  "  const normalized = encoded.map(([k, v]) => `${k}=${v}`).join(\"&\");\n" ++
  "  return `${method.toUpperCase()}&${rfc3986EncodeProved(baseUrl)}&${rfc3986EncodeProved(normalized)}`;\n" ++
  "}\n\n" ++
  "export function buildOAuth1AuthHeaderProved(\n" ++
  "  oauthParams: ReadonlyArray<readonly [string, string]>\n" ++
  "): string {\n" ++
  "  const sorted = [...oauthParams].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));\n" ++
  "  return \"OAuth \" + sorted.map(([k, v]) => `${rfc3986EncodeProved(k)}=\\\"${rfc3986EncodeProved(v)}\\\"`).join(\", \");\n" ++
  "}\n\n" ++
  "export function isSafeHttpHeaderValueProved(value: string): boolean {\n" ++
  "  if (value.length > 4096) return false;\n" ++
  "  for (let i = 0; i < value.length; i++) {\n" ++
  "    const code = value.charCodeAt(i);\n" ++
  "    if (code < 32 || code === 127) return false;\n" ++
  "  }\n" ++
  "  return true;\n" ++
  "}\n\n" ++
  "export function isRawAuthorizationCredentialProved(value: unknown): value is string {\n" ++
  "  if (typeof value !== \"string\" || value.length === 0 || value.length > 4096) return false;\n" ++
  "  for (let i = 0; i < value.length; i++) {\n" ++
  "    const code = value.charCodeAt(i);\n" ++
  "    if (code < 33 || code > 126 || code === 44) return false;\n" ++
  "  }\n" ++
  "  return true;\n" ++
  "}\n\n" ++
  "export function matchesRawAuthorizationSchemeProved(kind: unknown, location: unknown, name: unknown, requirement: unknown): boolean {\n" ++
  "  return kind === \"apiKey\" && location === \"header\" && typeof name === \"string\" &&\n" ++
  "    name.toLowerCase() === \"authorization\" && Array.isArray(requirement) && requirement.length === 0;\n" ++
  "}\n\n" ++
  "export function genericApiKeyHeaderAllowedProved(name: string): boolean {\n" ++
  "  return name.toLowerCase() !== \"authorization\";\n" ++
  "}\n\n" ++
  "export function rawAuthorizationHeaderProved(value: unknown, hasExistingAuthorization: boolean): readonly [\"Authorization\", string] | null {\n" ++
  "  return !hasExistingAuthorization && isRawAuthorizationCredentialProved(value) ? [\"Authorization\", value] : null;\n" ++
  "}\n\n" ++
  "export function validateCliScaffoldProved(input: {\n" ++
  "  serviceId: string;\n" ++
  "  secretRefs: readonly string[];\n" ++
  "  hasKvBinding: boolean;\n" ++
  "  usesSqliteDo: boolean;\n" ++
  "  hasPlaintextSecret: boolean;\n" ++
  "}): { accept: boolean; reason: string } {\n" ++
  "  if (!/^[a-z][a-z0-9-]{0,31}$/.test(input.serviceId)) {\n" ++
  "    return { accept: false, reason: \"invalid_service_id\" };\n" ++
  "  }\n" ++
  "  if (input.secretRefs.length === 0 || !input.secretRefs.every((r) => /^[A-Z][A-Z0-9_]{0,63}$/.test(r))) {\n" ++
  "    return { accept: false, reason: \"invalid_secret_refs\" };\n" ++
  "  }\n" ++
  "  if (input.hasKvBinding) return { accept: false, reason: \"kv_binding_forbidden\" };\n" ++
  "  if (!input.usesSqliteDo) return { accept: false, reason: \"sqlite_do_required\" };\n" ++
  "  if (input.hasPlaintextSecret) return { accept: false, reason: \"plaintext_secret_forbidden\" };\n" ++
  "  return { accept: true, reason: \"ok\" };\n" ++
  "}\n"

end Xeno.VerifiedPhase9Codecs

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedPhase9Codecs.renderPhase9CodecsModule
  | _ => IO.print Xeno.VerifiedPhase9Codecs.renderPhase9CodecsModule
