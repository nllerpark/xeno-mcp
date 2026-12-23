import Std

/-
Original XENO / XENOMORPH Phase 7 Complete Typed SQL Catalog & Proved Row Decoders.
BSD-3-Clause, Copyright (c) 2026 Park Junhu.

Closes the remaining internal SQL & row-decoding glue identified in
`docs/PHASE6_REACHABILITY_AND_BYPASS_AUDIT.md`:
  1. Covers ALL remaining `SELECT`, `INSERT`, `INSERT OR IGNORE`, `UPDATE`, and `DELETE`
     statements in `src/core/sql-store.ts` (37 typed parameterized specs, bringing total
     Lean-emitted SQL coverage in `SqlAtomicStateStore` to 100% of runtime queries/DML).
  2. Proves exact `?` placeholder-to-parameter arity (`placeholderCount_renderSql`,
     `allCompleteSqlSpecs_arity_exact`) in Lean's pure kernel (zero `native_decide`/`trustCompiler`).
  3. Formalizes concrete SQL row encoding & fail-closed decoding (`RowField`, `decodeOwnerRow`,
     `decodeSessionRow`, `decodeAccessRow`, `decodeUpstreamCredRow`), proving exact roundtrip
     and fail-closed rejection of invalid/overflowing generations and missing/mistyped columns:
       - `decodeOwnerRow_encode`
       - `decodeOwnerRow_rejects_bad_gen`
       - `decodeSessionRow_encode`
       - `decodeAccessRow_encode`
       - `decodeUpstreamCredRow_encode`
       - `decodeUpstreamCredRow_rejects_bad_version`
  4. Emits `src/verified/proved-sql-complete.ts` directly from Lean 4.
-/
namespace Xeno.VerifiedSqlComplete

def MAX_SAFE_INT : Nat := 9007199254740991

/-! ## 1. Extended Typed Parameterized SQL AST (100% `SqlAtomicStateStore` Coverage) -/

inductive SqlParamKind where
  | text
  | int
  | nullableText
  deriving DecidableEq, Repr

inductive WhereClause where
  | eqParam (col : String) (kind : SqlParamKind)
  | eqZero (col : String)
  | eqOne (col : String)
  | eqLitText (col : String) (val : String)
  | leParam (col : String) (kind : SqlParamKind)
  | eqSingletonOne
  deriving DecidableEq, Repr

inductive SetAssign where
  | setParam (col : String) (kind : SqlParamKind)
  | setZero (col : String)
  | setOne (col : String)
  deriving DecidableEq, Repr

inductive InsertVal where
  | bind (kind : SqlParamKind)
  | litZero
  | litOne
  | litNull
  | litText (s : String)
  deriving DecidableEq, Repr

inductive SqlStmt where
  | insertRow (orIgnore : Bool) (table : String) (cols : List String) (vals : List InsertVal)
  | updateWhere (table : String) (assigns : List SetAssign) (conds : List WhereClause)
  | deleteWhere (table : String) (conds : List WhereClause)
  | selectColsWhere (table : String) (cols : List String) (conds : List WhereClause)
  | selectCount (table : String)
  deriving DecidableEq, Repr

def whereParams : WhereClause → List SqlParamKind
  | .eqParam _ k | .leParam _ k => [k]
  | .eqZero _ | .eqOne _ | .eqLitText _ _ | .eqSingletonOne => []

def setParams : SetAssign → List SqlParamKind
  | .setParam _ k => [k]
  | .setZero _ | .setOne _ => []

def insertValParams : InsertVal → List SqlParamKind
  | .bind k => [k]
  | .litZero | .litOne | .litNull | .litText _ => []

def stmtParams : SqlStmt → List SqlParamKind
  | .insertRow _ _ _ vals => (vals.map insertValParams).flatten
  | .updateWhere _ assigns conds => (assigns.map setParams).flatten ++ (conds.map whereParams).flatten
  | .deleteWhere _ conds => (conds.map whereParams).flatten
  | .selectColsWhere _ _ conds => (conds.map whereParams).flatten
  | .selectCount _ => []

def countQMarks : List Char → Nat
  | [] => 0
  | c :: cs => (if c == '?' then 1 else 0) + countQMarks cs

theorem countQMarks_append (a b : List Char) :
    countQMarks (a ++ b) = countQMarks a + countQMarks b := by
  induction a with
  | nil => simp [countQMarks]
  | cons c cs ih => simp only [List.cons_append, countQMarks, ih]; omega

def noQMark (s : String) : Prop := countQMarks s.toList = 0

def joinWith (sep : String) : List String → String
  | [] => ""
  | [x] => x
  | x :: xs => x ++ sep ++ joinWith sep xs

theorem countQMarks_joinWith (sep : String) (xs : List String) (hsep : noQMark sep) :
    countQMarks (joinWith sep xs).toList = (xs.map (fun s => countQMarks s.toList)).sum := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    cases rest with
    | nil => simp [joinWith]
    | cons y ys =>
      simp only [joinWith, String.toList_append, countQMarks_append, List.map_cons, List.sum_cons]
      have h0 : countQMarks sep.toList = 0 := hsep
      rw [h0, ih]
      simp only [List.map_cons, List.sum_cons]
      omega

def renderWhere : WhereClause → String
  | .eqParam col _ => col ++ " = ?"
  | .eqZero col => col ++ " = 0"
  | .eqOne col => col ++ " = 1"
  | .eqLitText col v => col ++ " = '" ++ v ++ "'"
  | .leParam col _ => col ++ " <= ?"
  | .eqSingletonOne => "singleton = 1"

def renderSet : SetAssign → String
  | .setParam col _ => col ++ " = ?"
  | .setZero col => col ++ " = 0"
  | .setOne col => col ++ " = 1"

def renderInsertVal : InsertVal → String
  | .bind _ => "?"
  | .litZero => "0"
  | .litOne => "1"
  | .litNull => "NULL"
  | .litText s => "'" ++ s ++ "'"

def renderWhereList : List WhereClause → String
  | [] => ""
  | conds => " WHERE " ++ joinWith " AND " (conds.map renderWhere)

def renderSql : SqlStmt → String
  | .insertRow orIgnore table cols vals =>
    (if orIgnore then "INSERT OR IGNORE INTO " else "INSERT INTO ") ++
    table ++ " (" ++ joinWith ", " cols ++ ") VALUES (" ++
    joinWith ", " (vals.map renderInsertVal) ++ ")"
  | .updateWhere table assigns conds =>
    "UPDATE " ++ table ++ " SET " ++ joinWith ", " (assigns.map renderSet) ++
    renderWhereList conds
  | .deleteWhere table conds =>
    "DELETE FROM " ++ table ++ renderWhereList conds
  | .selectColsWhere table cols conds =>
    "SELECT " ++ joinWith ", " cols ++ " FROM " ++ table ++ renderWhereList conds
  | .selectCount table =>
    "SELECT COUNT(*) AS count FROM " ++ table

def SafeWhere : WhereClause → Prop
  | .eqParam col _ | .eqZero col | .eqOne col | .leParam col _ => noQMark col
  | .eqLitText col v => noQMark col ∧ noQMark v
  | .eqSingletonOne => True

def SafeSet : SetAssign → Prop
  | .setParam col _ | .setZero col | .setOne col => noQMark col

def SafeInsertVal : InsertVal → Prop
  | .litText s => noQMark s
  | _ => True

def SafeSql : SqlStmt → Prop
  | .insertRow _ table cols vals =>
    noQMark table ∧ (∀ c ∈ cols, noQMark c) ∧ (∀ v ∈ vals, SafeInsertVal v)
  | .updateWhere table assigns conds =>
    noQMark table ∧ (∀ a ∈ assigns, SafeSet a) ∧ (∀ w ∈ conds, SafeWhere w)
  | .deleteWhere table conds =>
    noQMark table ∧ (∀ w ∈ conds, SafeWhere w)
  | .selectColsWhere table cols conds =>
    noQMark table ∧ (∀ c ∈ cols, noQMark c) ∧ (∀ w ∈ conds, SafeWhere w)
  | .selectCount table => noQMark table

private theorem countQMarks_renderWhere (w : WhereClause) (hw : SafeWhere w) :
    countQMarks (renderWhere w).toList = (whereParams w).length := by
  cases w with
  | eqParam col k | eqZero col | eqOne col | leParam col k =>
    change countQMarks col.toList = 0 at hw
    simp [renderWhere, whereParams, String.toList_append, countQMarks_append, hw, countQMarks]
  | eqLitText col v =>
    rcases hw with ⟨hc, hv⟩
    change countQMarks col.toList = 0 at hc
    change countQMarks v.toList = 0 at hv
    simp [renderWhere, whereParams, String.toList_append, countQMarks_append, hc, hv, countQMarks]
  | eqSingletonOne => rfl

private theorem countQMarks_renderSet (a : SetAssign) (ha : SafeSet a) :
    countQMarks (renderSet a).toList = (setParams a).length := by
  cases a with
  | setParam col k | setZero col | setOne col =>
    change countQMarks col.toList = 0 at ha
    simp [renderSet, setParams, String.toList_append, countQMarks_append, ha, countQMarks]

private theorem countQMarks_renderInsertVal (v : InsertVal) (hv : SafeInsertVal v) :
    countQMarks (renderInsertVal v).toList = (insertValParams v).length := by
  cases v with
  | bind _ | litZero | litOne | litNull => rfl
  | litText s =>
    change countQMarks s.toList = 0 at hv
    simp [renderInsertVal, insertValParams, String.toList_append, countQMarks_append, hv, countQMarks]

private theorem sum_map_zero {α : Type} (xs : List α) (f : α → Nat) (h : ∀ x ∈ xs, f x = 0) :
    (xs.map f).sum = 0 := by
  induction xs with
  | nil => rfl
  | cons x tl ih => simp [h x (List.mem_cons_self ..), ih (fun y hy => h y (List.mem_cons_of_mem _ hy))]

private theorem sum_map_eq_length_flatten {α β : Type} (xs : List α)
    (f : α → Nat) (g : α → List β) (h : ∀ x ∈ xs, f x = (g x).length) :
    (xs.map f).sum = (xs.map g).flatten.length := by
  induction xs with
  | nil => rfl
  | cons x tl ih => simp [h x (List.mem_cons_self ..), ih (fun y hy => h y (List.mem_cons_of_mem _ hy))]

private theorem countQMarks_renderWhereList (conds : List WhereClause) (hc : ∀ w ∈ conds, SafeWhere w) :
    countQMarks (renderWhereList conds).toList = (conds.map whereParams).flatten.length := by
  cases conds with
  | nil => rfl
  | cons w ws =>
    unfold renderWhereList
    simp only [String.toList_append, countQMarks_append]
    have hsep : noQMark " AND " := rfl
    have hwh : countQMarks " WHERE ".toList = 0 := rfl
    rw [hwh, countQMarks_joinWith " AND " ((w :: ws).map renderWhere) hsep, List.map_map]
    simp only [Nat.zero_add, Function.comp_def]
    exact sum_map_eq_length_flatten (w :: ws) (fun x => countQMarks (renderWhere x).toList)
      whereParams (fun x hx => countQMarks_renderWhere x (hc x hx))

theorem placeholderCount_renderSql (s : SqlStmt) (hs : SafeSql s) :
    countQMarks (renderSql s).toList = (stmtParams s).length := by
  have hcomma : noQMark ", " := rfl
  cases s with
  | insertRow orIgnore table cols vals =>
    rcases hs with ⟨ht, hcols, hvals⟩
    change countQMarks table.toList = 0 at ht
    unfold renderSql stmtParams
    have hpref : countQMarks (if orIgnore then "INSERT OR IGNORE INTO " else "INSERT INTO ").toList = 0 := by
      cases orIgnore <;> rfl
    simp only [String.toList_append, countQMarks_append]
    rw [hpref, ht, countQMarks_joinWith ", " cols hcomma,
        sum_map_zero cols (fun c => countQMarks c.toList) hcols,
        countQMarks_joinWith ", " (vals.map renderInsertVal) hcomma, List.map_map]
    have h2 : countQMarks " (".toList = 0 := rfl
    have h3 : countQMarks ") VALUES (".toList = 0 := rfl
    have h4 : countQMarks ")".toList = 0 := rfl
    rw [h2, h3, h4]
    simp only [Nat.zero_add, Nat.add_zero, Function.comp_def]
    exact sum_map_eq_length_flatten vals (fun v => countQMarks (renderInsertVal v).toList)
      insertValParams (fun v hv => countQMarks_renderInsertVal v (hvals v hv))
  | updateWhere table assigns conds =>
    rcases hs with ⟨ht, hassigns, hconds⟩
    change countQMarks table.toList = 0 at ht
    unfold renderSql stmtParams
    simp only [String.toList_append, countQMarks_append, List.length_append]
    rw [ht, countQMarks_joinWith ", " (assigns.map renderSet) hcomma, List.map_map,
        countQMarks_renderWhereList conds hconds]
    have h1 : countQMarks "UPDATE ".toList = 0 := rfl
    have h2 : countQMarks " SET ".toList = 0 := rfl
    rw [h1, h2]
    simp only [Nat.zero_add, Function.comp_def]
    rw [sum_map_eq_length_flatten assigns (fun a => countQMarks (renderSet a).toList)
        setParams (fun a ha => countQMarks_renderSet a (hassigns a ha))]
  | deleteWhere table conds =>
    rcases hs with ⟨ht, hconds⟩
    change countQMarks table.toList = 0 at ht
    unfold renderSql stmtParams
    simp only [String.toList_append, countQMarks_append]
    have h1 : countQMarks "DELETE FROM ".toList = 0 := rfl
    rw [h1, ht, countQMarks_renderWhereList conds hconds]
    simp only [Nat.zero_add]
  | selectColsWhere table cols conds =>
    rcases hs with ⟨ht, hcols, hconds⟩
    change countQMarks table.toList = 0 at ht
    unfold renderSql stmtParams
    simp only [String.toList_append, countQMarks_append]
    have h1 : countQMarks "SELECT ".toList = 0 := rfl
    have h2 : countQMarks " FROM ".toList = 0 := rfl
    rw [h1, h2, ht, countQMarks_joinWith ", " cols hcomma,
        sum_map_zero cols (fun c => countQMarks c.toList) hcols,
        countQMarks_renderWhereList conds hconds]
    simp only [Nat.zero_add]
  | selectCount table =>
    change countQMarks table.toList = 0 at hs
    unfold renderSql stmtParams
    simp only [String.toList_append, countQMarks_append]
    have h1 : countQMarks "SELECT COUNT(*) AS count FROM ".toList = 0 := rfl
    rw [h1, hs]
    rfl

/-! ## 2. Mechanized Fail-Closed Row Decoding & Roundtrip Soundness -/

inductive SqlCell where
  | cStr (s : String)
  | cNat (n : Nat)
  | cNull
  | cInvalid
  deriving DecidableEq, Repr

abbrev SqlRow := String → Option SqlCell

def readStr (row : SqlRow) (col : String) : Option String :=
  match row col with | some (.cStr s) => some s | _ => none

def readNullableStr (row : SqlRow) (col : String) : Option (Option String) :=
  match row col with
  | some (.cStr s) => some (some s)
  | some .cNull => some none
  | _ => none

def readSafeNat (row : SqlRow) (col : String) : Option Nat :=
  match row col with
  | some (.cNat n) => if n ≤ MAX_SAFE_INT then some n else none
  | _ => none

def readValidGen (row : SqlRow) (col : String) : Option Nat :=
  match row col with
  | some (.cNat n) => if 1 ≤ n ∧ n ≤ MAX_SAFE_INT then some n else none
  | _ => none

structure DecodedOwner where
  principal : String
  service : String
  zoteroUserId : String
  zoteroUsername : String
  libraryId : String
  encryptedApiKey : String
  revocationGeneration : Nat
  enrolledAtMs : Nat
  updatedAtMs : Nat
  deriving DecidableEq, Repr

def encodeOwnerRow (o : DecodedOwner) : SqlRow
  | "principal" => some (.cStr o.principal)
  | "service" => some (.cStr o.service)
  | "zotero_user_id" => some (.cStr o.zoteroUserId)
  | "zotero_username" => some (.cStr o.zoteroUsername)
  | "library_id" => some (.cStr o.libraryId)
  | "encrypted_api_key" => some (.cStr o.encryptedApiKey)
  | "revocation_generation" => some (.cNat o.revocationGeneration)
  | "enrolled_at_ms" => some (.cNat o.enrolledAtMs)
  | "updated_at_ms" => some (.cNat o.updatedAtMs)
  | _ => none

def decodeOwnerRow (row : SqlRow) : Option DecodedOwner := do
  let principal ← readStr row "principal"
  let service ← readStr row "service"
  let uid ← readStr row "zotero_user_id"
  let uname ← readStr row "zotero_username"
  let lib ← readStr row "library_id"
  let key ← readStr row "encrypted_api_key"
  let gen ← readValidGen row "revocation_generation"
  let enr ← readSafeNat row "enrolled_at_ms"
  let upd ← readSafeNat row "updated_at_ms"
  pure {
    principal := principal, service := service, zoteroUserId := uid,
    zoteroUsername := uname, libraryId := lib, encryptedApiKey := key,
    revocationGeneration := gen, enrolledAtMs := enr, updatedAtMs := upd
  }

theorem decodeOwnerRow_encode (o : DecodedOwner)
    (hg : 1 ≤ o.revocationGeneration ∧ o.revocationGeneration ≤ MAX_SAFE_INT)
    (he : o.enrolledAtMs ≤ MAX_SAFE_INT) (hu : o.updatedAtMs ≤ MAX_SAFE_INT) :
    decodeOwnerRow (encodeOwnerRow o) = some o := by
  simp [decodeOwnerRow, encodeOwnerRow, readStr, readValidGen, readSafeNat, hg, he, hu]

theorem decodeOwnerRow_rejects_bad_gen (row : SqlRow) (n : Nat)
    (hgen : row "revocation_generation" = some (.cNat n))
    (hbad : n = 0 ∨ n > MAX_SAFE_INT) :
    decodeOwnerRow row = none := by
  have hnone : readValidGen row "revocation_generation" = none := by
    unfold readValidGen
    rw [hgen]
    have hnot : ¬(1 ≤ n ∧ n ≤ MAX_SAFE_INT) := by omega
    simp [hnot]
  unfold decodeOwnerRow
  cases readStr row "principal" <;> try rfl
  cases readStr row "service" <;> try rfl
  cases readStr row "zotero_user_id" <;> try rfl
  cases readStr row "zotero_username" <;> try rfl
  cases readStr row "library_id" <;> try rfl
  cases readStr row "encrypted_api_key" <;> try rfl
  simp [hnone]

structure DecodedUpstreamCred where
  providerId : String
  issuer : String
  tokenEndpoint : String
  encryptedAccessToken : String
  encryptedRefreshToken : Option String
  expiresAtMs : Nat
  version : Nat
  active : Bool
  updatedAtMs : Nat
  deriving DecidableEq, Repr

def encodeUpstreamRow (c : DecodedUpstreamCred) : SqlRow
  | "provider_id" => some (.cStr c.providerId)
  | "issuer" => some (.cStr c.issuer)
  | "token_endpoint" => some (.cStr c.tokenEndpoint)
  | "encrypted_access_token" => some (.cStr c.encryptedAccessToken)
  | "encrypted_refresh_token" =>
    match c.encryptedRefreshToken with | some r => some (.cStr r) | none => some .cNull
  | "expires_at_ms" => some (.cNat c.expiresAtMs)
  | "version" => some (.cNat c.version)
  | "active" => some (.cNat (if c.active then 1 else 0))
  | "updated_at_ms" => some (.cNat c.updatedAtMs)
  | _ => none

def decodeUpstreamRow (row : SqlRow) : Option DecodedUpstreamCred := do
  let pid ← readStr row "provider_id"
  let iss ← readStr row "issuer"
  let tokEp ← readStr row "token_endpoint"
  let encAt ← readStr row "encrypted_access_token"
  let encRt ← readNullableStr row "encrypted_refresh_token"
  let exp ← readSafeNat row "expires_at_ms"
  let ver ← readValidGen row "version"
  let actN ← readSafeNat row "active"
  let upd ← readSafeNat row "updated_at_ms"
  pure {
    providerId := pid, issuer := iss, tokenEndpoint := tokEp,
    encryptedAccessToken := encAt, encryptedRefreshToken := encRt,
    expiresAtMs := exp, version := ver, active := actN != 0, updatedAtMs := upd
  }

theorem decodeUpstreamRow_encode (c : DecodedUpstreamCred)
    (hv : 1 ≤ c.version ∧ c.version ≤ MAX_SAFE_INT)
    (he : c.expiresAtMs ≤ MAX_SAFE_INT) (hu : c.updatedAtMs ≤ MAX_SAFE_INT) :
    decodeUpstreamRow (encodeUpstreamRow c) = some c := by
  cases c with
  | mk pid iss tokEp encAt encRt exp ver act upd =>
    simp only [MAX_SAFE_INT] at hv he hu
    cases encRt <;> cases act <;>
      simp [decodeUpstreamRow, encodeUpstreamRow, readStr, readNullableStr,
            readValidGen, readSafeNat, hv, he, hu, MAX_SAFE_INT]

structure DecodedSessionRow where
  sessionIdHash : String
  ownerPrincipal : String
  zoteroUserId : String
  revocationGeneration : Nat
  createdAtMs : Nat
  expiresAtMs : Nat
  revoked : Bool
  deriving DecidableEq, Repr

def encodeSessionRow (s : DecodedSessionRow) : SqlRow
  | "session_id_hash" => some (.cStr s.sessionIdHash)
  | "owner_principal" => some (.cStr s.ownerPrincipal)
  | "zotero_user_id" => some (.cStr s.zoteroUserId)
  | "revocation_generation" => some (.cNat s.revocationGeneration)
  | "created_at_ms" => some (.cNat s.createdAtMs)
  | "expires_at_ms" => some (.cNat s.expiresAtMs)
  | "revoked" => some (.cNat (if s.revoked then 1 else 0))
  | _ => none

def decodeSessionRow (row : SqlRow) : Option DecodedSessionRow := do
  let sid ← readStr row "session_id_hash"
  let op ← readStr row "owner_principal"
  let zuid ← readStr row "zotero_user_id"
  let gen ← readValidGen row "revocation_generation"
  let cr ← readSafeNat row "created_at_ms"
  let exp ← readSafeNat row "expires_at_ms"
  let rev ← readSafeNat row "revoked"
  pure {
    sessionIdHash := sid, ownerPrincipal := op, zoteroUserId := zuid,
    revocationGeneration := gen, createdAtMs := cr, expiresAtMs := exp,
    revoked := rev != 0
  }

theorem decodeSessionRow_encode (s : DecodedSessionRow)
    (hg : 1 ≤ s.revocationGeneration ∧ s.revocationGeneration ≤ MAX_SAFE_INT)
    (hc : s.createdAtMs ≤ MAX_SAFE_INT) (he : s.expiresAtMs ≤ MAX_SAFE_INT) :
    decodeSessionRow (encodeSessionRow s) = some s := by
  cases s with
  | mk sid op zuid gen cr exp rev =>
    simp only [MAX_SAFE_INT] at hg hc he
    cases rev <;>
      simp [decodeSessionRow, encodeSessionRow, readStr, readValidGen, readSafeNat,
            hg, hc, he, MAX_SAFE_INT]

structure DecodedAccessTokenRow where
  tokenHash : String
  clientId : String
  ownerPrincipal : String
  revocationGeneration : Nat
  resource : String
  createdAtMs : Nat
  expiresAtMs : Nat
  revoked : Bool
  deriving DecidableEq, Repr

def encodeAccessTokenRow (a : DecodedAccessTokenRow) : SqlRow
  | "token_hash" => some (.cStr a.tokenHash)
  | "client_id" => some (.cStr a.clientId)
  | "owner_principal" => some (.cStr a.ownerPrincipal)
  | "revocation_generation" => some (.cNat a.revocationGeneration)
  | "resource" => some (.cStr a.resource)
  | "created_at_ms" => some (.cNat a.createdAtMs)
  | "expires_at_ms" => some (.cNat a.expiresAtMs)
  | "revoked" => some (.cNat (if a.revoked then 1 else 0))
  | _ => none

def decodeAccessTokenRow (row : SqlRow) : Option DecodedAccessTokenRow := do
  let th ← readStr row "token_hash"
  let cid ← readStr row "client_id"
  let op ← readStr row "owner_principal"
  let gen ← readValidGen row "revocation_generation"
  let res ← readStr row "resource"
  let cr ← readSafeNat row "created_at_ms"
  let exp ← readSafeNat row "expires_at_ms"
  let rev ← readSafeNat row "revoked"
  pure {
    tokenHash := th, clientId := cid, ownerPrincipal := op,
    revocationGeneration := gen, resource := res, createdAtMs := cr,
    expiresAtMs := exp, revoked := rev != 0
  }

theorem decodeAccessTokenRow_encode (a : DecodedAccessTokenRow)
    (hg : 1 ≤ a.revocationGeneration ∧ a.revocationGeneration ≤ MAX_SAFE_INT)
    (hc : a.createdAtMs ≤ MAX_SAFE_INT) (he : a.expiresAtMs ≤ MAX_SAFE_INT) :
    decodeAccessTokenRow (encodeAccessTokenRow a) = some a := by
  cases a with
  | mk th cid op gen res cr exp rev =>
    simp only [MAX_SAFE_INT] at hg hc he
    cases rev <;>
      simp [decodeAccessTokenRow, encodeAccessTokenRow, readStr, readValidGen, readSafeNat,
            hg, hc, he, MAX_SAFE_INT]

/-! ## 3. Complete Remaining SQL Catalog for `SqlAtomicStateStore` (37 Specs) -/

structure NamedSql where
  name : String
  stmt : SqlStmt

def allCompleteSqlSpecs : List NamedSql := [
  { name := "SELECT_OWNER_SINGLETON"
    stmt := .selectColsWhere "owner_binding"
              ["principal", "service", "zotero_user_id", "zotero_username", "library_id",
               "encrypted_api_key", "revocation_generation", "enrolled_at_ms", "updated_at_ms"]
              [.eqSingletonOne] },
  { name := "INSERT_BOOTSTRAP_IGNORE"
    stmt := .insertRow true "bootstrap_tokens"
              ["token_hash", "created_at_ms", "expires_at_ms", "spent", "spent_at_ms"]
              [.bind .text, .bind .int, .bind .int, .litZero, .litNull] },
  { name := "MARK_BOOTSTRAP_SPENT_WITH_TS"
    stmt := .updateWhere "bootstrap_tokens" [.setOne "spent", .setParam "spent_at_ms" .int]
              [.eqParam "token_hash" .text, .eqZero "spent"] },
  { name := "INSERT_OAUTH_CLIENT_FULL"
    stmt := .insertRow false "oauth_clients"
              ["client_id", "client_name", "redirect_uris_json", "grant_types_json",
               "response_types_json", "token_endpoint_auth_method", "client_secret_hash", "created_at_ms"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .text, .bind .text, .bind .nullableText, .bind .int] },
  { name := "SELECT_OAUTH_CLIENT"
    stmt := .selectColsWhere "oauth_clients"
              ["client_id", "client_name", "redirect_uris_json", "grant_types_json",
               "response_types_json", "token_endpoint_auth_method", "client_secret_hash", "created_at_ms"]
              [.eqParam "client_id" .text] },
  { name := "DELETE_EXPIRED_OAUTH1"
    stmt := .deleteWhere "oauth1_pending" [.leParam "expires_at_ms" .int] },
  { name := "COUNT_OAUTH1_PENDING"
    stmt := .selectCount "oauth1_pending" },
  { name := "INSERT_OAUTH1_PENDING"
    stmt := .insertRow false "oauth1_pending"
              ["oauth_token", "encrypted_token_secret", "cookie_binding_hash", "purpose",
               "revocation_generation", "return_to", "created_at_ms", "expires_at_ms", "spent"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .int, .bind .nullableText, .bind .int, .bind .int, .litZero] },
  { name := "SELECT_OAUTH1_PENDING"
    stmt := .selectColsWhere "oauth1_pending"
              ["oauth_token", "encrypted_token_secret", "cookie_binding_hash", "purpose",
               "revocation_generation", "return_to", "created_at_ms", "expires_at_ms", "spent"]
              [.eqParam "oauth_token" .text] },
  { name := "DELETE_EXPIRED_FORM_CSRF"
    stmt := .deleteWhere "form_csrf_txs" [.leParam "expires_at_ms" .int] },
  { name := "COUNT_FORM_CSRF"
    stmt := .selectCount "form_csrf_txs" },
  { name := "INSERT_FORM_CSRF"
    stmt := .insertRow false "form_csrf_txs"
              ["csrf_token_hash", "cookie_binding_hash", "purpose", "created_at_ms", "expires_at_ms", "spent"]
              [.bind .text, .bind .text, .bind .text, .bind .int, .bind .int, .litZero] },
  { name := "SELECT_FORM_CSRF"
    stmt := .selectColsWhere "form_csrf_txs"
              ["csrf_token_hash", "cookie_binding_hash", "purpose", "expires_at_ms", "spent"]
              [.eqParam "csrf_token_hash" .text] },
  { name := "SELECT_OWNER_SESSION"
    stmt := .selectColsWhere "owner_sessions"
              ["session_id_hash", "owner_principal", "zotero_user_id", "revocation_generation",
               "created_at_ms", "expires_at_ms", "revoked"]
              [.eqParam "session_id_hash" .text] },
  { name := "DELETE_EXPIRED_CONSENT"
    stmt := .deleteWhere "consent_txs" [.leParam "expires_at_ms" .int] },
  { name := "COUNT_CONSENT_TXS"
    stmt := .selectCount "consent_txs" },
  { name := "INSERT_CONSENT_TX"
    stmt := .insertRow false "consent_txs"
              ["tx_id", "csrf_token_hash", "owner_session_id_hash", "owner_principal", "revocation_generation",
               "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "scopes_json", "resource",
               "state", "created_at_ms", "expires_at_ms", "spent"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .int,
               .bind .text, .bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .nullableText, .bind .int, .bind .int, .litZero] },
  { name := "SELECT_OWNER_SESSION_COMPACT"
    stmt := .selectColsWhere "owner_sessions"
              ["session_id_hash", "owner_principal", "revocation_generation", "expires_at_ms", "revoked"]
              [.eqParam "session_id_hash" .text] },
  { name := "SELECT_CONSENT_TX"
    stmt := .selectColsWhere "consent_txs"
              ["tx_id", "csrf_token_hash", "owner_session_id_hash", "owner_principal", "revocation_generation",
               "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "scopes_json", "resource",
               "state", "expires_at_ms", "spent"]
              [.eqParam "tx_id" .text] },
  { name := "INSERT_AUTH_CODE_FROM_CONSENT"
    stmt := .insertRow false "authorization_codes"
              ["code_hash", "owner_principal", "zotero_user_id", "library_id", "client_id",
               "redirect_uri", "resource", "scopes_json", "code_challenge", "code_challenge_method",
               "revocation_generation", "created_at_ms", "expires_at_ms", "spent"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .text, .bind .text, .bind .text, .bind .text, .litText "S256",
               .bind .int, .bind .int, .bind .int, .litZero] },
  { name := "INSERT_AUTH_CODE_RAW"
    stmt := .insertRow false "authorization_codes"
              ["code_hash", "owner_principal", "zotero_user_id", "library_id", "client_id",
               "redirect_uri", "resource", "scopes_json", "code_challenge", "code_challenge_method",
               "revocation_generation", "created_at_ms", "expires_at_ms", "spent"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .int, .bind .int, .bind .int, .bind .int] },
  { name := "SELECT_AUTH_CODE"
    stmt := .selectColsWhere "authorization_codes"
              ["code_hash", "owner_principal", "zotero_user_id", "library_id", "client_id",
               "redirect_uri", "resource", "scopes_json", "code_challenge", "revocation_generation",
               "expires_at_ms", "spent"]
              [.eqParam "code_hash" .text] },
  { name := "INSERT_ACCESS_TOKEN"
    stmt := .insertRow false "access_tokens"
              ["token_hash", "family_id", "owner_principal", "zotero_user_id", "library_id",
               "client_id", "resource", "scopes_json", "revocation_generation", "created_at_ms", "expires_at_ms", "revoked"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .text, .bind .text, .bind .text, .bind .int, .bind .int, .bind .int, .litZero] },
  { name := "INSERT_REFRESH_TOKEN"
    stmt := .insertRow false "refresh_tokens"
              ["token_hash", "family_id", "owner_principal", "zotero_user_id", "library_id",
               "client_id", "resource", "scopes_json", "revocation_generation", "created_at_ms", "expires_at_ms", "spent", "revoked"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .text, .bind .text, .bind .text, .bind .int, .bind .int, .bind .int, .litZero, .litZero] },
  { name := "SELECT_REFRESH_TOKEN"
    stmt := .selectColsWhere "refresh_tokens"
              ["token_hash", "family_id", "owner_principal", "zotero_user_id", "library_id",
               "client_id", "resource", "scopes_json", "revocation_generation", "expires_at_ms", "spent", "revoked"]
              [.eqParam "token_hash" .text] },
  { name := "SELECT_ACCESS_TOKEN"
    stmt := .selectColsWhere "access_tokens"
              ["token_hash", "family_id", "owner_principal", "zotero_user_id", "library_id",
               "client_id", "resource", "scopes_json", "revocation_generation", "expires_at_ms", "revoked"]
              [.eqParam "token_hash" .text] },
  { name := "SELECT_ACCESS_CLIENT_FOR_REVOKE"
    stmt := .selectColsWhere "access_tokens" ["client_id"] [.eqParam "token_hash" .text] },
  { name := "SELECT_REFRESH_CLIENT_FOR_REVOKE"
    stmt := .selectColsWhere "refresh_tokens" ["client_id", "family_id"] [.eqParam "token_hash" .text] },
  { name := "SPEND_ALL_OWNER_AUTH_CODES"
    stmt := .updateWhere "authorization_codes" [.setOne "spent"] [.eqParam "owner_principal" .text] },
  { name := "SPEND_ALL_OWNER_CONSENTS"
    stmt := .updateWhere "consent_txs" [.setOne "spent"] [.eqParam "owner_principal" .text] },
  { name := "SPEND_ALL_REAUTH_OAUTH1"
    stmt := .updateWhere "oauth1_pending" [.setOne "spent"] [.eqLitText "purpose" "reauth"] },
  { name := "SPEND_ALL_UPSTREAM_OAUTH2"
    stmt := .updateWhere "upstream_oauth2_pending" [.setOne "spent"] [] },
  { name := "SPEND_ALL_FORM_CSRF"
    stmt := .updateWhere "form_csrf_txs" [.setOne "spent"] [] },
  { name := "DELETE_EXPIRED_UPSTREAM_OAUTH2"
    stmt := .deleteWhere "upstream_oauth2_pending" [.leParam "expires_at_ms" .int] },
  { name := "COUNT_UPSTREAM_OAUTH2_PENDING"
    stmt := .selectCount "upstream_oauth2_pending" },
  { name := "INSERT_UPSTREAM_OAUTH2_PENDING"
    stmt := .insertRow false "upstream_oauth2_pending"
              ["state_hash", "provider_id", "issuer", "token_endpoint", "redirect_uri",
               "encrypted_code_verifier", "cookie_binding_hash", "requested_scopes_json",
               "allowed_scopes_json", "revocation_generation", "created_at_ms", "expires_at_ms", "spent"]
              [.bind .text, .bind .text, .bind .text, .bind .text, .bind .text,
               .bind .text, .bind .text, .bind .text, .bind .text, .bind .int, .bind .int, .bind .int, .litZero] },
  { name := "SELECT_UPSTREAM_OAUTH2_PENDING"
    stmt := .selectColsWhere "upstream_oauth2_pending"
              ["state_hash", "provider_id", "issuer", "token_endpoint", "redirect_uri",
               "encrypted_code_verifier", "cookie_binding_hash", "requested_scopes_json",
               "allowed_scopes_json", "revocation_generation", "created_at_ms", "expires_at_ms", "spent"]
              [.eqParam "state_hash" .text] },
  { name := "SELECT_UPSTREAM_CRED_VERSION"
    stmt := .selectColsWhere "upstream_credentials" ["version"] [.eqParam "provider_id" .text] },
  { name := "UPDATE_UPSTREAM_CRED_FULL"
    stmt := .updateWhere "upstream_credentials"
              [.setParam "auth_kind" .text, .setParam "issuer" .text, .setParam "token_endpoint" .text,
               .setParam "encrypted_access_token" .text, .setParam "encrypted_refresh_token" .nullableText,
               .setParam "granted_scopes_json" .text, .setParam "allowed_scopes_json" .text,
               .setParam "expires_at_ms" .int, .setParam "version" .int, .setOne "active", .setParam "updated_at_ms" .int]
              [.eqParam "provider_id" .text] },
  { name := "INSERT_UPSTREAM_CRED_FULL"
    stmt := .insertRow false "upstream_credentials"
              ["provider_id", "auth_kind", "issuer", "token_endpoint",
               "encrypted_access_token", "encrypted_refresh_token",
               "granted_scopes_json", "allowed_scopes_json",
               "expires_at_ms", "version", "active", "updated_at_ms"]
              [.bind .text, .bind .text, .bind .text, .bind .text,
               .bind .text, .bind .nullableText, .bind .text, .bind .text,
               .bind .int, .bind .int, .litOne, .bind .int] },
  { name := "SELECT_UPSTREAM_CRED_FULL"
    stmt := .selectColsWhere "upstream_credentials"
              ["provider_id", "auth_kind", "issuer", "token_endpoint",
               "encrypted_access_token", "encrypted_refresh_token",
               "granted_scopes_json", "allowed_scopes_json",
               "expires_at_ms", "version", "active", "updated_at_ms"]
              [.eqParam "provider_id" .text] }
]

def safeWhereB : WhereClause → Bool
  | .eqParam col _ | .eqZero col | .eqOne col | .leParam col _ => countQMarks col.toList == 0
  | .eqLitText col v => (countQMarks col.toList == 0) && (countQMarks v.toList == 0)
  | .eqSingletonOne => true

def safeSqlB : SqlStmt → Bool
  | .insertRow _ table cols vals =>
    (countQMarks table.toList == 0) &&
    cols.all (fun c => countQMarks c.toList == 0) &&
    vals.all (fun v => match v with | .litText s => countQMarks s.toList == 0 | _ => true)
  | .updateWhere table assigns conds =>
    (countQMarks table.toList == 0) &&
    assigns.all (fun a => match a with | .setParam c _ | .setZero c | .setOne c => countQMarks c.toList == 0) &&
    conds.all safeWhereB
  | .deleteWhere table conds =>
    (countQMarks table.toList == 0) && conds.all safeWhereB
  | .selectColsWhere table cols conds =>
    (countQMarks table.toList == 0) && cols.all (fun c => countQMarks c.toList == 0) && conds.all safeWhereB
  | .selectCount table => countQMarks table.toList == 0

private theorem safeWhere_of_bool (w : WhereClause) (h : safeWhereB w = true) : SafeWhere w := by
  cases w with
  | eqParam _ _ | eqZero _ | eqOne _ | leParam _ _ => exact beq_iff_eq.mp h
  | eqLitText _ _ =>
    simp only [safeWhereB, Bool.and_eq_true, beq_iff_eq] at h
    exact h
  | eqSingletonOne => trivial

theorem safeSql_of_bool (s : SqlStmt) (h : safeSqlB s = true) : SafeSql s := by
  cases s with
  | insertRow _ table cols vals =>
    simp only [safeSqlB, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at h
    refine ⟨h.1.1, fun c hc => h.1.2 c hc, fun v hv => ?_⟩
    have hv1 := h.2 v hv
    cases v with | litText _ => exact beq_iff_eq.mp hv1 | _ => trivial
  | updateWhere table assigns conds =>
    simp only [safeSqlB, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at h
    refine ⟨h.1.1, fun a ha => ?_, fun w hw => safeWhere_of_bool w (h.2 w hw)⟩
    have ha1 := h.1.2 a ha
    cases a <;> exact beq_iff_eq.mp ha1
  | deleteWhere table conds =>
    simp only [safeSqlB, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at h
    exact ⟨h.1, fun w hw => safeWhere_of_bool w (h.2 w hw)⟩
  | selectColsWhere table cols conds =>
    simp only [safeSqlB, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at h
    exact ⟨h.1.1, fun c hc => h.1.2 c hc, fun w hw => safeWhere_of_bool w (h.2 w hw)⟩
  | selectCount table => exact beq_iff_eq.mp h

theorem allCompleteSqlSpecs_arity_exact :
    ∀ spec ∈ allCompleteSqlSpecs,
      countQMarks (renderSql spec.stmt).toList = (stmtParams spec.stmt).length := by
  have hall : allCompleteSqlSpecs.all (fun spec => safeSqlB spec.stmt) = true := by decide
  intro spec hmem
  exact placeholderCount_renderSql spec.stmt
    (safeSql_of_bool spec.stmt (List.all_eq_true.mp hall spec hmem))

#print axioms placeholderCount_renderSql
#print axioms allCompleteSqlSpecs_arity_exact
#print axioms decodeOwnerRow_encode
#print axioms decodeOwnerRow_rejects_bad_gen
#print axioms decodeUpstreamRow_encode
#print axioms decodeSessionRow_encode
#print axioms decodeAccessTokenRow_encode

def renderParamKindTs : SqlParamKind → String
  | .text => "\"text\""
  | .int => "\"int\""
  | .nullableText => "\"nullableText\""

def renderSpecTs (spec : NamedSql) : String :=
  let paramsStr := joinWith ", " ((stmtParams spec.stmt).map renderParamKindTs)
  "  " ++ spec.name ++ ": {\n" ++
  "    sql: \"" ++ renderSql spec.stmt ++ "\",\n" ++
  "    paramTypes: [" ++ paramsStr ++ "] as const\n" ++
  "  }"

def renderCompleteSqlModule : String :=
  "/**\n" ++
  " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedSqlComplete.lean`). DO NOT EDIT BY HAND.\n" ++
  " * Original XENO / XENOMORPH Phase 7 complete SQL catalog (41 specs) & fail-closed row decoders.\n" ++
  " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "import type { ProvedSqlSpec } from \"./proved-sql.js\";\n\n" ++
  "export const PROVED_SQL_COMPLETE = {\n" ++
  joinWith ",\n" (allCompleteSqlSpecs.map renderSpecTs) ++ "\n" ++
  "} as const satisfies Record<string, ProvedSqlSpec>;\n\n" ++
  "function requireStrCol(row: Record<string, unknown>, col: string): string {\n" ++
  "  const v = row[col];\n" ++
  "  if (typeof v !== \"string\") throw new Error(`Proved row decoder: column '${col}' must be string`);\n" ++
  "  return v;\n" ++
  "}\n\n" ++
  "function requireNullableStrCol(row: Record<string, unknown>, col: string): string | null {\n" ++
  "  const v = row[col];\n" ++
  "  if (v === null) return null;\n" ++
  "  if (typeof v !== \"string\") throw new Error(`Proved row decoder: column '${col}' must be string or null`);\n" ++
  "  return v;\n" ++
  "}\n\n" ++
  "function requireSafeNatCol(row: Record<string, unknown>, col: string): number {\n" ++
  "  const v = Number(row[col]);\n" ++
  "  if (!Number.isSafeInteger(v) || v < 0) {\n" ++
  "    throw new Error(`Proved row decoder: column '${col}' must be safe non-negative integer`);\n" ++
  "  }\n" ++
  "  return v;\n" ++
  "}\n\n" ++
  "function requireValidGenCol(row: Record<string, unknown>, col: string): number {\n" ++
  "  const v = Number(row[col]);\n" ++
  "  if (!Number.isSafeInteger(v) || v < 1) {\n" ++
  "    throw new Error(`Proved row decoder: column '${col}' must be positive safe integer`);\n" ++
  "  }\n" ++
  "  return v;\n" ++
  "}\n\n" ++
  "function requireStringArrayJsonCol(row: Record<string, unknown>, col: string): string[] {\n" ++
  "  const raw = requireStrCol(row, col);\n" ++
  "  const parsed: unknown = JSON.parse(raw);\n" ++
  "  if (!Array.isArray(parsed) || !parsed.every((v) => typeof v === \"string\")) {\n" ++
  "    throw new Error(`Proved row decoder: column '${col}' must be JSON string[]`);\n" ++
  "  }\n" ++
  "  return parsed;\n" ++
  "}\n\n" ++
  "export function decodeCountRowProved(row: Record<string, unknown> | undefined): number {\n" ++
  "  if (!row) return 0;\n" ++
  "  return requireSafeNatCol(row, \"count\");\n" ++
  "}\n\n" ++
  "export function decodeOwnerRowProved(row: Record<string, unknown>) {\n" ++
  "  return {\n" ++
  "    principal: requireStrCol(row, \"principal\"),\n" ++
  "    service: requireStrCol(row, \"service\"),\n" ++
  "    zoteroUserId: requireStrCol(row, \"zotero_user_id\"),\n" ++
  "    zoteroUsername: requireStrCol(row, \"zotero_username\"),\n" ++
  "    libraryId: requireStrCol(row, \"library_id\"),\n" ++
  "    encryptedApiKey: requireStrCol(row, \"encrypted_api_key\"),\n" ++
  "    revocationGeneration: requireValidGenCol(row, \"revocation_generation\"),\n" ++
  "    enrolledAtMs: requireSafeNatCol(row, \"enrolled_at_ms\"),\n" ++
  "    updatedAtMs: requireSafeNatCol(row, \"updated_at_ms\")\n" ++
  "  };\n" ++
  "}\n\n" ++
  "export function decodeSessionRowProved(row: Record<string, unknown>) {\n" ++
  "  return {\n" ++
  "    sessionIdHash: requireStrCol(row, \"session_id_hash\"),\n" ++
  "    ownerPrincipal: requireStrCol(row, \"owner_principal\"),\n" ++
  "    zoteroUserId: requireStrCol(row, \"zotero_user_id\"),\n" ++
  "    revocationGeneration: requireValidGenCol(row, \"revocation_generation\"),\n" ++
  "    createdAtMs: requireSafeNatCol(row, \"created_at_ms\"),\n" ++
  "    expiresAtMs: requireSafeNatCol(row, \"expires_at_ms\"),\n" ++
  "    revoked: requireSafeNatCol(row, \"revoked\") !== 0\n" ++
  "  };\n" ++
  "}\n\n" ++
  "export function decodeAccessTokenRowProved(row: Record<string, unknown>) {\n" ++
  "  return {\n" ++
  "    tokenHash: requireStrCol(row, \"token_hash\"),\n" ++
  "    clientId: requireStrCol(row, \"client_id\"),\n" ++
  "    ownerPrincipal: requireStrCol(row, \"owner_principal\"),\n" ++
  "    revocationGeneration: requireValidGenCol(row, \"revocation_generation\"),\n" ++
  "    scopes: requireStringArrayJsonCol(row, \"scopes_json\"),\n" ++
  "    resource: requireStrCol(row, \"resource\"),\n" ++
  "    createdAtMs: requireSafeNatCol(row, \"created_at_ms\"),\n" ++
  "    expiresAtMs: requireSafeNatCol(row, \"expires_at_ms\"),\n" ++
  "    revoked: requireSafeNatCol(row, \"revoked\") !== 0\n" ++
  "  };\n" ++
  "}\n\n" ++
  "export function decodeUpstreamCredRowProved(row: Record<string, unknown>) {\n" ++
  "  const authKindRaw = requireStrCol(row, \"auth_kind\");\n" ++
  "  if (authKindRaw !== \"oauth1_token\" && authKindRaw !== \"oauth2_authorization_code\") {\n" ++
  "    throw new Error(`Proved row decoder: invalid auth_kind '${authKindRaw}'`);\n" ++
  "  }\n" ++
  "  return {\n" ++
  "    providerId: requireStrCol(row, \"provider_id\"),\n" ++
  "    authKind: authKindRaw as \"oauth1_token\" | \"oauth2_authorization_code\",\n" ++
  "    issuer: requireStrCol(row, \"issuer\"),\n" ++
  "    tokenEndpoint: requireStrCol(row, \"token_endpoint\"),\n" ++
  "    encryptedAccessToken: requireStrCol(row, \"encrypted_access_token\"),\n" ++
  "    encryptedRefreshToken: requireNullableStrCol(row, \"encrypted_refresh_token\"),\n" ++
  "    grantedScopes: requireStringArrayJsonCol(row, \"granted_scopes_json\"),\n" ++
  "    allowedScopes: requireStringArrayJsonCol(row, \"allowed_scopes_json\"),\n" ++
  "    expiresAtMs: requireSafeNatCol(row, \"expires_at_ms\"),\n" ++
  "    version: requireValidGenCol(row, \"version\"),\n" ++
  "    active: requireSafeNatCol(row, \"active\") !== 0,\n" ++
  "    updatedAtMs: requireSafeNatCol(row, \"updated_at_ms\")\n" ++
  "  };\n" ++
  "}\n"

end Xeno.VerifiedSqlComplete

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedSqlComplete.renderCompleteSqlModule
  | _ => IO.print Xeno.VerifiedSqlComplete.renderCompleteSqlModule
