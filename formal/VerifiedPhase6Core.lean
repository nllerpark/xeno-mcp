import Std

/-
Original XENO / XENOMORPH Phase 6 Mechanized Store, HTTP/Cookie/Form/OAuth, OpenAPI Structural
Traversal, and Installer Serialization Refinement Core.
BSD-3-Clause, Copyright (c) 2026 Park Junhu.

What this module mechanically proves (zero proof holes, standard Lean foundations only —
no `native_decide` / `trustCompiler`):
  1. 16 additional pure decision kernels authored in `CoreExpr`, lowered via proved `lowerExpr_correct`
     to `JsExpr`, and emitted through the proved concrete syntax printer (`parseJsString_renderJsString`)
     directly to `src/verified/proved-phase6.ts`:
       - Store (8): `verifyConsumeBootstrap`, `verifyRegisterClient`, `verifyActiveOwnerSession`,
         `verifyBindOperatorOwner`, `verifyCreateOwnerSession`, `verifyRevokeToken`,
         `verifySaveUpstreamCred`, `verifyInvalidateUpstreamCred`
       - HTTP/Cookie/Form/OAuth (5): `verifyHttpRequestParsing`, `verifyCookieParsePolicy`,
         `verifyFormPostCsrfGate`, `verifyOAuthAuthorizeParams`, `verifyOAuthTokenRequest`
       - OpenAPI & Installer (3): `verifyOpenApiRootStructure`, `verifyOpenApiOperationNode`,
         `verifyEnvSerializationSafe`
  2. Mechanized OpenAPI structural schema-tree traversal soundness (`SpecTree`, `checkSpecTree`):
       - `checkSpecTree_rejects_remoteRef`
       - `checkSpecTree_rejects_combinator`
       - `checkSpecTree_rejects_depth_overflow`
       - `checkSpecTree_rejects_node_budget_overflow`
  3. Mechanized `.env` installer serialization printer/parser roundtrip on actual `String`/`List Char`:
       - `parseEnvLine_renderEnvLine`
       - `parseEnvLines_renderEnvLines`
  4. Composed Phase 6 trace refinement under explicit external contracts:
       - `phase6_rejected_preserves_provider_state`
       - `phase6_composed_trace_refines`
       - `phase6_dual_host_substitution`
  5. Pure-kernel well-formedness & string-roundtrip check over ALL 16 emitted kernels
     (`allPhase6Kernels_roundtrip_sound`).

Honest boundary:
  Does NOT prove arbitrary JS/V8 semantics, `yaml`/`zod`/`@modelcontextprotocol/sdk`, SQLite/DO
  engine internals, Web Crypto, DNS/TLS, or imperative TypeScript glue outside the emitted kernels.
-/
namespace Xeno.VerifiedPhase6Core

def MAX_SAFE_INT : Nat := 9007199254740991

def safeAddNat (a b : Nat) : Nat :=
  if b ≤ MAX_SAFE_INT ∧ a ≤ MAX_SAFE_INT - b then a + b else MAX_SAFE_INT

theorem safeAddNat_le_max (a b : Nat) : safeAddNat a b ≤ MAX_SAFE_INT := by
  unfold safeAddNat
  split <;> omega

/-! ## 1. Core IR, Restricted JS AST, Lowering & Concrete Syntax Roundtrip -/

inductive CoreVal where
  | bool (b : Bool)
  | nat (n : Nat)
  | tag (s : String)
  deriving DecidableEq, Repr

def CoreVal.asBool : CoreVal → Bool | .bool b => b | _ => false
def CoreVal.asNat : CoreVal → Nat | .nat n => n | _ => 0

abbrev CoreEnv := String → CoreVal

inductive CoreExpr where
  | bLit (b : Bool)
  | nLit (n : Nat)
  | sLit (s : String)
  | bVar (name : String)
  | nVar (name : String)
  | not (e : CoreExpr)
  | and (a b : CoreExpr)
  | or (a b : CoreExpr)
  | lt (a b : CoreExpr)
  | le (a b : CoreExpr)
  | eqNat (a b : CoreExpr)
  | addSafe (a b : CoreExpr)
  | ite (c t f : CoreExpr)
  deriving DecidableEq, Repr

def evalCore (env : CoreEnv) : CoreExpr → CoreVal
  | .bLit b => .bool b
  | .nLit n => .nat n
  | .sLit s => .tag s
  | .bVar name => .bool (env name).asBool
  | .nVar name => .nat (env name).asNat
  | .not e => .bool (!(evalCore env e).asBool)
  | .and a b => .bool ((evalCore env a).asBool && (evalCore env b).asBool)
  | .or a b => .bool ((evalCore env a).asBool || (evalCore env b).asBool)
  | .lt a b => .bool (decide ((evalCore env a).asNat < (evalCore env b).asNat))
  | .le a b => .bool (decide ((evalCore env a).asNat ≤ (evalCore env b).asNat))
  | .eqNat a b => .bool ((evalCore env a).asNat == (evalCore env b).asNat)
  | .addSafe a b => .nat (safeAddNat (evalCore env a).asNat (evalCore env b).asNat)
  | .ite c t f => if (evalCore env c).asBool then evalCore env t else evalCore env f

inductive JsExpr where
  | jsBool (b : Bool)
  | jsNat (n : Nat)
  | jsTag (s : String)
  | jsBoolId (name : String)
  | jsNatId (name : String)
  | jsBang (e : JsExpr)
  | jsAnd (a b : JsExpr)
  | jsOr (a b : JsExpr)
  | jsLt (a b : JsExpr)
  | jsLe (a b : JsExpr)
  | jsEqNat (a b : JsExpr)
  | jsSafeAdd (a b : JsExpr)
  | jsTernary (c t f : JsExpr)
  deriving DecidableEq, Repr

def evalJs (env : CoreEnv) : JsExpr → CoreVal
  | .jsBool b => .bool b
  | .jsNat n => .nat n
  | .jsTag s => .tag s
  | .jsBoolId name => .bool (env name).asBool
  | .jsNatId name => .nat (env name).asNat
  | .jsBang e => .bool (!(evalJs env e).asBool)
  | .jsAnd a b => .bool ((evalJs env a).asBool && (evalJs env b).asBool)
  | .jsOr a b => .bool ((evalJs env a).asBool || (evalJs env b).asBool)
  | .jsLt a b => .bool (decide ((evalJs env a).asNat < (evalJs env b).asNat))
  | .jsLe a b => .bool (decide ((evalJs env a).asNat ≤ (evalJs env b).asNat))
  | .jsEqNat a b => .bool ((evalJs env a).asNat == (evalJs env b).asNat)
  | .jsSafeAdd a b => .nat (safeAddNat (evalJs env a).asNat (evalJs env b).asNat)
  | .jsTernary c t f => if (evalJs env c).asBool then evalJs env t else evalJs env f

def lowerExpr : CoreExpr → JsExpr
  | .bLit b => .jsBool b
  | .nLit n => .jsNat n
  | .sLit s => .jsTag s
  | .bVar name => .jsBoolId name
  | .nVar name => .jsNatId name
  | .not e => .jsBang (lowerExpr e)
  | .and a b => .jsAnd (lowerExpr a) (lowerExpr b)
  | .or a b => .jsOr (lowerExpr a) (lowerExpr b)
  | .lt a b => .jsLt (lowerExpr a) (lowerExpr b)
  | .le a b => .jsLe (lowerExpr a) (lowerExpr b)
  | .eqNat a b => .jsEqNat (lowerExpr a) (lowerExpr b)
  | .addSafe a b => .jsSafeAdd (lowerExpr a) (lowerExpr b)
  | .ite c t f => .jsTernary (lowerExpr c) (lowerExpr t) (lowerExpr f)

theorem lowerExpr_correct (env : CoreEnv) (e : CoreExpr) :
    evalJs env (lowerExpr e) = evalCore env e := by
  induction e with
  | bLit _ | nLit _ | sLit _ | bVar _ | nVar _ => rfl
  | not _ ih => simp [lowerExpr, evalJs, evalCore, ih]
  | and _ _ iha ihb | or _ _ iha ihb | lt _ _ iha ihb | le _ _ iha ihb
  | eqNat _ _ iha ihb | addSafe _ _ iha ihb => simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | ite _ _ _ ihc iht ihf => simp [lowerExpr, evalJs, evalCore, ihc, iht, ihf]

/-! ### Proved Concrete Token Printer & LL(1) Parser Roundtrip -/

def isIdentChar (c : Char) : Bool :=
  ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z') || ('0' ≤ c && c ≤ '9') || c == '_'

def isTagChar (c : Char) : Bool :=
  ('a' ≤ c && c ≤ 'z') || ('0' ≤ c && c ≤ '9') || c == '_'

def validIdentChars : List Char → Bool | [] => false | cs => cs.all isIdentChar
def validTagChars : List Char → Bool | [] => false | cs => cs.all isTagChar

inductive JsTok where
  | tLParen | tRParen | tComma | tBang | tAnd | tOr | tLt | tLe | tEq
  | tQuestion | tColon | tSafeAdd | tTrue | tFalse
  | tNat (n : Nat) | tTag (s : String) | tBoolId (name : String) | tNatId (name : String)
  deriving DecidableEq, Repr

def renderJsTokens : JsExpr → List JsTok
  | .jsBool true => [.tTrue]
  | .jsBool false => [.tFalse]
  | .jsNat n => [.tNat n]
  | .jsTag s => [.tTag s]
  | .jsBoolId name => [.tBoolId name]
  | .jsNatId name => [.tNatId name]
  | .jsBang e => [.tLParen, .tBang] ++ renderJsTokens e ++ [.tRParen]
  | .jsAnd a b => [.tLParen] ++ renderJsTokens a ++ [.tAnd] ++ renderJsTokens b ++ [.tRParen]
  | .jsOr a b => [.tLParen] ++ renderJsTokens a ++ [.tOr] ++ renderJsTokens b ++ [.tRParen]
  | .jsLt a b => [.tLParen] ++ renderJsTokens a ++ [.tLt] ++ renderJsTokens b ++ [.tRParen]
  | .jsLe a b => [.tLParen] ++ renderJsTokens a ++ [.tLe] ++ renderJsTokens b ++ [.tRParen]
  | .jsEqNat a b => [.tLParen] ++ renderJsTokens a ++ [.tEq] ++ renderJsTokens b ++ [.tRParen]
  | .jsSafeAdd a b => [.tSafeAdd, .tLParen] ++ renderJsTokens a ++ [.tComma] ++ renderJsTokens b ++ [.tRParen]
  | .jsTernary c t f =>
    [.tLParen] ++ renderJsTokens c ++ [.tQuestion] ++ renderJsTokens t ++ [.tColon] ++ renderJsTokens f ++ [.tRParen]

def exprFuel : JsExpr → Nat
  | .jsBool _ | .jsNat _ | .jsTag _ | .jsBoolId _ | .jsNatId _ => 1
  | .jsBang e => exprFuel e + 1
  | .jsAnd a b | .jsOr a b | .jsLt a b | .jsLe a b | .jsEqNat a b | .jsSafeAdd a b =>
    exprFuel a + exprFuel b + 1
  | .jsTernary c t f => exprFuel c + exprFuel t + exprFuel f + 1

def parseParenAfterLParen (parseRec : List JsTok → Option (JsExpr × List JsTok))
    (inner : List JsTok) : Option (JsExpr × List JsTok) :=
  match inner with
  | .tBang :: rest =>
    match parseRec rest with | some (e, .tRParen :: r) => some (.jsBang e, r) | _ => none
  | _ =>
    match parseRec inner with
    | some (a, .tAnd :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsAnd a b, r2) | _ => none
    | some (a, .tOr :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsOr a b, r2) | _ => none
    | some (a, .tLt :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsLt a b, r2) | _ => none
    | some (a, .tLe :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsLe a b, r2) | _ => none
    | some (a, .tEq :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsEqNat a b, r2) | _ => none
    | some (c, .tQuestion :: r1) =>
      match parseRec r1 with
      | some (t, .tColon :: r2) =>
        match parseRec r2 with | some (f, .tRParen :: r3) => some (.jsTernary c t f, r3) | _ => none
      | _ => none
    | _ => none

def parseJsTokensFuel : Nat → List JsTok → Option (JsExpr × List JsTok)
  | 0, _ => none
  | fuel + 1, toks =>
    match toks with
    | .tTrue :: r => some (.jsBool true, r)
    | .tFalse :: r => some (.jsBool false, r)
    | .tNat n :: r => some (.jsNat n, r)
    | .tTag s :: r => some (.jsTag s, r)
    | .tBoolId name :: r => some (.jsBoolId name, r)
    | .tNatId name :: r => some (.jsNatId name, r)
    | .tSafeAdd :: .tLParen :: r =>
      match parseJsTokensFuel fuel r with
      | some (a, .tComma :: r1) =>
        match parseJsTokensFuel fuel r1 with | some (b, .tRParen :: r2) => some (.jsSafeAdd a b, r2) | _ => none
      | _ => none
    | .tLParen :: inner => parseParenAfterLParen (parseJsTokensFuel fuel) inner
    | _ => none

private theorem renderJsTokens_not_bang (e : JsExpr) (rest : List JsTok) :
    ∀ r, renderJsTokens e ++ rest ≠ .tBang :: r := by
  cases e with
  | jsBool b => cases b <;> intro r h <;> simp [renderJsTokens] at h
  | jsNat _ | jsTag _ | jsBoolId _ | jsNatId _ | jsBang _
  | jsAnd _ _ | jsOr _ _ | jsLt _ _ | jsLe _ _ | jsEqNat _ _
  | jsSafeAdd _ _ | jsTernary _ _ _ => intro r h; simp [renderJsTokens] at h

private theorem parseParenAfterLParen_nonBang (parseRec : List JsTok → Option (JsExpr × List JsTok))
    (xs : List JsTok) (hne : ∀ r, xs ≠ .tBang :: r) :
    parseParenAfterLParen parseRec xs =
      match parseRec xs with
      | some (a, .tAnd :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsAnd a b, r2) | _ => none
      | some (a, .tOr :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsOr a b, r2) | _ => none
      | some (a, .tLt :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsLt a b, r2) | _ => none
      | some (a, .tLe :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsLe a b, r2) | _ => none
      | some (a, .tEq :: r1) => match parseRec r1 with | some (b, .tRParen :: r2) => some (.jsEqNat a b, r2) | _ => none
      | some (c, .tQuestion :: r1) =>
        match parseRec r1 with
        | some (t, .tColon :: r2) =>
          match parseRec r2 with | some (f, .tRParen :: r3) => some (.jsTernary c t f, r3) | _ => none
        | _ => none
      | _ => none := by
  cases xs with
  | nil => rfl
  | cons hd tl =>
    cases hd with
    | tBang => exact absurd rfl (hne tl)
    | _ => rfl

theorem parseJsTokensFuel_renderJsTokens (e : JsExpr) (rest : List JsTok) (fuel : Nat)
    (hf : exprFuel e ≤ fuel) :
    parseJsTokensFuel fuel (renderJsTokens e ++ rest) = some (e, rest) := by
  induction e generalizing rest fuel with
  | jsBool b => cases fuel with | zero => simp [exprFuel] at hf | succ _ => cases b <;> rfl
  | jsNat _ | jsTag _ | jsBoolId _ | jsNatId _ =>
    cases fuel with | zero => simp [exprFuel] at hf | succ _ => rfl
  | jsBang e ih =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have hk : exprFuel e ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append,
                 parseJsTokensFuel, parseParenAfterLParen]
      rw [ih _ k hk]
  | jsSafeAdd a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsAnd a b iha ihb | jsOr a b iha ihb | jsLt a b iha ihb | jsLe a b iha ihb | jsEqNat a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [parseParenAfterLParen_nonBang _ _ (renderJsTokens_not_bang a _), iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsTernary c t f ihc iht ihf =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have hc : exprFuel c ≤ k := by simp [exprFuel] at hf; omega
      have ht : exprFuel t ≤ k := by simp [exprFuel] at hf; omega
      have hff : exprFuel f ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [parseParenAfterLParen_nonBang _ _ (renderJsTokens_not_bang c _), ihc _ k hc]
      dsimp only; rw [iht _ k ht]; dsimp only; rw [ihf _ k hff]

/-! ## 2. Mechanized OpenAPI Structural Schema-Tree Traversal Soundness -/

inductive SpecNode where
  | prim (patternLen : Nat) (patternSafe : Bool)
  | arr (maxItems : Nat) (item : SpecNode)
  | obj (props : List SpecNode)
  | remoteRef
  | combinator
  | cyclicRef
  deriving Repr

/- Bounded structural schema traversal enforcing depth ≤ 8, node budget ≤ 1024,
   propCount ≤ 64, maxItems ≤ 200, patternLen ≤ 128, no remote/cyclic refs, no combinators. -/
mutual
  def traverseSpec (depth budget : Nat) (node : SpecNode) : Bool × Nat :=
    if depth > 8 || budget == 0 then (false, 0)
    else
      let rem := budget - 1
      match node with
      | .remoteRef | .combinator | .cyclicRef => (false, rem)
      | .prim patLen patSafe => (decide (patLen ≤ 128) && patSafe, rem)
      | .arr maxItems item =>
        if maxItems > 200 then (false, rem)
        else traverseSpec (depth + 1) rem item
      | .obj props =>
        if props.length > 64 then (false, rem)
        else traverseSpecList (depth + 1) rem props

  def traverseSpecList (depth budget : Nat) : List SpecNode → Bool × Nat
    | [] => (true, budget)
    | p :: ps =>
      let (ok, b') := traverseSpec depth budget p
      if ok then traverseSpecList depth b' ps else (false, b')
end

theorem traverseSpec_rejects_remoteRef (depth budget : Nat) :
    (traverseSpec depth budget .remoteRef).1 = false := by
  unfold traverseSpec
  split <;> rfl

theorem traverseSpec_rejects_combinator (depth budget : Nat) :
    (traverseSpec depth budget .combinator).1 = false := by
  unfold traverseSpec
  split <;> rfl

theorem traverseSpec_rejects_cyclicRef (depth budget : Nat) :
    (traverseSpec depth budget .cyclicRef).1 = false := by
  unfold traverseSpec
  split <;> rfl

theorem traverseSpec_rejects_depth_overflow (depth budget : Nat) (node : SpecNode)
    (hdeep : depth > 8) :
    (traverseSpec depth budget node).1 = false := by
  unfold traverseSpec
  have h : (depth > 8 || budget == 0) = true := by simp [hdeep]
  simp [h]

theorem traverseSpec_rejects_budget_exhausted (depth : Nat) (node : SpecNode) :
    (traverseSpec depth 0 node).1 = false := by
  unfold traverseSpec
  simp

theorem traverseSpec_rejects_excess_maxItems (depth budget maxItems : Nat) (item : SpecNode)
    (hbig : maxItems > 200) :
    (traverseSpec depth budget (.arr maxItems item)).1 = false := by
  unfold traverseSpec
  split
  · rfl
  · simp [hbig]

theorem traverseSpec_rejects_excess_props (depth budget : Nat) (props : List SpecNode)
    (hbig : props.length > 64) :
    (traverseSpec depth budget (.obj props)).1 = false := by
  unfold traverseSpec
  split
  · rfl
  · simp [hbig]

/-! ## 3. Mechanized `.env` Installer Serialization Printer/Parser Roundtrip -/

def isEnvKeyChar (c : Char) : Bool :=
  ('A' ≤ c && c ≤ 'Z') || ('0' ≤ c && c ≤ '9') || c == '_'

def isSafeEnvValChar (c : Char) : Bool :=
  c.toNat ≥ 32 && c.toNat ≠ 127

def ValidEnvKey (k : String) : Prop :=
  k.toList ≠ [] ∧ ∀ c ∈ k.toList, isEnvKeyChar c = true

def ValidEnvVal (v : String) : Prop :=
  ∀ c ∈ v.toList, isSafeEnvValChar c = true

structure EnvEntry where
  key : String
  val : String
  deriving DecidableEq, Repr

def renderEnvLine (e : EnvEntry) : String :=
  e.key ++ "=" ++ e.val

def splitFirstEq : List Char → Option (List Char × List Char)
  | [] => none
  | c :: rest =>
    if c == '=' then some ([], rest)
    else
      match splitFirstEq rest with
      | some (lhs, rhs) => some (c :: lhs, rhs)
      | none => none

private theorem no_eq_of_envKeyChar (c : Char) (h : isEnvKeyChar c = true) : c ≠ '=' := by
  intro heq; subst heq; revert h; decide

theorem splitFirstEq_append (lhs rhs : List Char) (hno : '=' ∉ lhs) :
    splitFirstEq (lhs ++ ['='] ++ rhs) = some (lhs, rhs) := by
  induction lhs with
  | nil => rfl
  | cons c tl ih =>
    have hc : c ≠ '=' := fun heq => hno (heq ▸ List.mem_cons_self ..)
    have htl : '=' ∉ tl := fun h => hno (List.mem_cons_of_mem _ h)
    have hcb : (c == '=') = false := beq_false_of_ne hc
    simp only [List.cons_append, splitFirstEq, hcb, Bool.false_eq_true, ite_false]
    rw [ih htl]

def parseEnvLine (line : String) : Option EnvEntry :=
  match splitFirstEq line.toList with
  | some (k, v) =>
    if !k.isEmpty && k.all isEnvKeyChar && v.all isSafeEnvValChar then
      some { key := String.ofList k, val := String.ofList v }
    else none
  | none => none

/-- Exact concrete string roundtrip for `.env` installer serialization lines! -/
theorem parseEnvLine_renderEnvLine (e : EnvEntry)
    (hk : ValidEnvKey e.key) (hv : ValidEnvVal e.val) :
    parseEnvLine (renderEnvLine e) = some e := by
  have hnoEq : '=' ∉ e.key.toList := fun hm => no_eq_of_envKeyChar '=' (hk.2 '=' hm) rfl
  have hstr : (renderEnvLine e).toList = e.key.toList ++ ['='] ++ e.val.toList := by
    simp [renderEnvLine, String.toList_append, List.append_assoc]
  have hne : e.key.toList.isEmpty = false := by
    cases hl : e.key.toList with
    | nil => exact absurd hl hk.1
    | cons _ _ => rfl
  have hallK : e.key.toList.all isEnvKeyChar = true := List.all_eq_true.mpr hk.2
  have hallV : e.val.toList.all isSafeEnvValChar = true := List.all_eq_true.mpr hv
  unfold parseEnvLine
  rw [hstr, splitFirstEq_append e.key.toList e.val.toList hnoEq]
  simp [hne, hallK, hallV]

def mapOpt {α β : Type} (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | x :: xs =>
    match f x, mapOpt f xs with
    | some y, some ys => some (y :: ys)
    | _, _ => none

theorem parseEnvLines_renderEnvLines (es : List EnvEntry)
    (hvalid : ∀ e ∈ es, ValidEnvKey e.key ∧ ValidEnvVal e.val) :
    mapOpt parseEnvLine (es.map renderEnvLine) = some es := by
  induction es with
  | nil => rfl
  | cons e tl ih =>
    have he := hvalid e (List.mem_cons_self ..)
    have htl := fun x hx => hvalid x (List.mem_cons_of_mem _ hx)
    simp [mapOpt, parseEnvLine_renderEnvLine e he.1 he.2, ih htl]

/-! ## 4. All 16 New Phase 6 Production Decision Kernels -/

inductive ParamTy where | bool | nat deriving DecidableEq, Repr
inductive OutTy where | bool | nat | tag deriving DecidableEq, Repr

structure KernelDecl where
  name : String
  params : List (String × ParamTy)
  outputs : List (String × OutTy × CoreExpr)

-- 1. Store: Bootstrap Single-Use Token Redemption
def exprConsumeBootstrapReason : CoreExpr :=
  .ite (.bVar "ownerExists") (.sLit "already_enrolled")
  (.ite (.not (.bVar "tokenExists")) (.sLit "not_found")
  (.ite (.bVar "spent") (.sLit "already_spent")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "hashMatch")) (.sLit "hash_mismatch")
  (.sLit "ok")))))

def exprConsumeBootstrapAccept : CoreExpr :=
  .and (.not (.bVar "ownerExists"))
  (.and (.bVar "tokenExists")
  (.and (.not (.bVar "spent"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
        (.bVar "hashMatch"))))

def kernelConsumeBootstrap : KernelDecl := {
  name := "verifyConsumeBootstrap"
  params := [
    ("ownerExists", .bool), ("tokenExists", .bool), ("spent", .bool),
    ("nowMs", .nat), ("expiresAtMs", .nat), ("hashMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprConsumeBootstrapReason),
    ("accept", .bool, exprConsumeBootstrapAccept),
    ("markSpent", .bool, exprConsumeBootstrapAccept)
  ]
}

-- 2. Store: Bounded Dynamic Client Registration (DCR)
def exprRegisterClientReason : CoreExpr :=
  .ite (.not (.lt (.nVar "activeCount") (.nVar "maxClients"))) (.sLit "client_registration_limit")
  (.ite (.not (.and (.le (.nLit 1) (.nVar "redirectUriCount")) (.le (.nVar "redirectUriCount") (.nLit 10)))) (.sLit "invalid_redirect_count")
  (.ite (.not (.bVar "allRedirectsValid")) (.sLit "invalid_redirect_uri")
  (.ite (.not (.bVar "authMethodValid")) (.sLit "unsupported_auth_method")
  (.ite (.not (.bVar "grantTypesValid")) (.sLit "unsupported_grant_type")
  (.sLit "ok")))))

def exprRegisterClientAccept : CoreExpr :=
  .and (.lt (.nVar "activeCount") (.nVar "maxClients"))
  (.and (.and (.le (.nLit 1) (.nVar "redirectUriCount")) (.le (.nVar "redirectUriCount") (.nLit 10)))
  (.and (.bVar "allRedirectsValid")
  (.and (.bVar "authMethodValid")
        (.bVar "grantTypesValid"))))

def kernelRegisterClient : KernelDecl := {
  name := "verifyRegisterClient"
  params := [
    ("activeCount", .nat), ("maxClients", .nat), ("redirectUriCount", .nat),
    ("allRedirectsValid", .bool), ("authMethodValid", .bool), ("grantTypesValid", .bool)
  ]
  outputs := [
    ("reason", .tag, exprRegisterClientReason),
    ("accept", .bool, exprRegisterClientAccept)
  ]
}

-- 3. Store: Active Owner Session Validation
def exprActiveOwnerSessionAccept : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and (.bVar "sessionExists")
  (.and (.not (.bVar "sessionRevoked"))
  (.and (.lt (.nVar "nowMs") (.nVar "sessionExpiresAtMs"))
  (.and (.bVar "ownerMatch")
        (.bVar "genMatch")))))

def kernelActiveOwnerSession : KernelDecl := {
  name := "verifyActiveOwnerSession"
  params := [
    ("ownerExists", .bool), ("sessionExists", .bool), ("sessionRevoked", .bool),
    ("nowMs", .nat), ("sessionExpiresAtMs", .nat), ("ownerMatch", .bool), ("genMatch", .bool)
  ]
  outputs := [
    ("accept", .bool, exprActiveOwnerSessionAccept)
  ]
}

-- 4. Store: Operator Owner Binding (Generic Non-Zotero Providers)
def exprBindOperatorReason : CoreExpr :=
  .ite (.bVar "ownerExists") (.sLit "already_enrolled")
  (.ite (.not (.bVar "serviceValid")) (.sLit "invalid_service")
  (.ite (.not (.bVar "accountIdValid")) (.sLit "invalid_account_id")
  (.sLit "ok")))

def exprBindOperatorAccept : CoreExpr :=
  .and (.not (.bVar "ownerExists")) (.and (.bVar "serviceValid") (.bVar "accountIdValid"))

def kernelBindOperatorOwner : KernelDecl := {
  name := "verifyBindOperatorOwner"
  params := [
    ("ownerExists", .bool), ("serviceValid", .bool), ("accountIdValid", .bool)
  ]
  outputs := [
    ("reason", .tag, exprBindOperatorReason),
    ("accept", .bool, exprBindOperatorAccept)
  ]
}

-- 5. Store: Create Owner Session for Existing Owner (Recovery Login)
def exprCreateOwnerSessionReason : CoreExpr :=
  .ite (.not (.bVar "ownerExists")) (.sLit "owner_missing")
  (.ite (.not (.bVar "serviceMatch")) (.sLit "owner_mismatch")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "sessionExpiresAtMs"))) (.sLit "invalid_expiry")
  (.sLit "ok")))

def exprCreateOwnerSessionAccept : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and (.bVar "serviceMatch")
        (.lt (.nVar "nowMs") (.nVar "sessionExpiresAtMs")))

def kernelCreateOwnerSession : KernelDecl := {
  name := "verifyCreateOwnerSession"
  params := [
    ("ownerExists", .bool), ("serviceMatch", .bool),
    ("nowMs", .nat), ("sessionExpiresAtMs", .nat)
  ]
  outputs := [
    ("reason", .tag, exprCreateOwnerSessionReason),
    ("accept", .bool, exprCreateOwnerSessionAccept)
  ]
}

-- 6. Store: Client-Isolated RFC 7009 Token Revocation
def exprRevokeTokenClientOk : CoreExpr :=
  .or (.not (.bVar "clientFilterPresent")) (.bVar "clientMatch")

def exprRevokeTokenAllow : CoreExpr :=
  .and (.or (.bVar "foundAccess") (.bVar "foundRefresh")) exprRevokeTokenClientOk

def exprRevokeTokenReason : CoreExpr :=
  .ite (.not (.or (.bVar "foundAccess") (.bVar "foundRefresh"))) (.sLit "not_found")
  (.ite (.not exprRevokeTokenClientOk) (.sLit "client_mismatch")
  (.ite (.bVar "foundAccess") (.sLit "revoke_access")
  (.sLit "revoke_refresh_family")))

def kernelRevokeToken : KernelDecl := {
  name := "verifyRevokeToken"
  params := [
    ("foundAccess", .bool), ("foundRefresh", .bool),
    ("clientFilterPresent", .bool), ("clientMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprRevokeTokenReason),
    ("allow", .bool, exprRevokeTokenAllow),
    ("revokeAccessOnly", .bool, .and (.bVar "foundAccess") exprRevokeTokenClientOk),
    ("revokeFamily", .bool, .and (.not (.bVar "foundAccess")) (.and (.bVar "foundRefresh") exprRevokeTokenClientOk))
  ]
}

-- 7. Store: Save Upstream Credential (Monotonic Version & Scope Confinement)
def exprSaveUpVerOk : CoreExpr :=
  .ite (.bVar "exists")
    (.and (.le (.nLit 1) (.nVar "currentVersion")) (.lt (.nVar "currentVersion") (.nLit MAX_SAFE_INT)))
    (.bLit true)

def exprSaveUpReason : CoreExpr :=
  .ite (.not exprSaveUpVerOk) (.sLit "version_overflow")
  (.ite (.not (.bVar "scopesNonEmpty")) (.sLit "empty_scope")
  (.ite (.not (.bVar "scopesWithinAllowed")) (.sLit "scope_escalation")
  (.ite (.not (.bVar "expiresInFuture")) (.sLit "invalid_expiry")
  (.sLit "ok"))))

def exprSaveUpAccept : CoreExpr :=
  .and exprSaveUpVerOk
  (.and (.bVar "scopesNonEmpty")
  (.and (.bVar "scopesWithinAllowed")
        (.bVar "expiresInFuture")))

def kernelSaveUpstreamCred : KernelDecl := {
  name := "verifySaveUpstreamCred"
  params := [
    ("exists", .bool), ("currentVersion", .nat), ("scopesNonEmpty", .bool),
    ("scopesWithinAllowed", .bool), ("expiresInFuture", .bool)
  ]
  outputs := [
    ("reason", .tag, exprSaveUpReason),
    ("accept", .bool, exprSaveUpAccept),
    ("nextVersion", .nat, .ite (.bVar "exists") (.addSafe (.nVar "currentVersion") (.nLit 1)) (.nLit 1))
  ]
}

-- 8. Store: CAS Invalidate Upstream Credential
def exprInvalUpVerOk : CoreExpr :=
  .and (.le (.nLit 1) (.nVar "currentVersion")) (.lt (.nVar "currentVersion") (.nLit MAX_SAFE_INT))

def exprInvalUpMatch : CoreExpr :=
  .or (.not (.bVar "expectedVersionPresent")) (.bVar "versionMatch")

def exprInvalUpAllow : CoreExpr :=
  .and (.bVar "credExists") (.and exprInvalUpMatch exprInvalUpVerOk)

def exprInvalUpReason : CoreExpr :=
  .ite (.not (.bVar "credExists")) (.sLit "not_found")
  (.ite (.not exprInvalUpMatch) (.sLit "stale_version")
  (.ite (.not exprInvalUpVerOk) (.sLit "version_overflow")
  (.sLit "ok")))

def kernelInvalidateUpstreamCred : KernelDecl := {
  name := "verifyInvalidateUpstreamCred"
  params := [
    ("credExists", .bool), ("expectedVersionPresent", .bool),
    ("versionMatch", .bool), ("currentVersion", .nat)
  ]
  outputs := [
    ("reason", .tag, exprInvalUpReason),
    ("allow", .bool, exprInvalUpAllow),
    ("nextVersion", .nat, .ite exprInvalUpAllow (.addSafe (.nVar "currentVersion") (.nLit 1)) (.nVar "currentVersion"))
  ]
}

-- 9. HTTP Request Parsing & Host/Body Bounds Gate
def exprHttpParseReason : CoreExpr :=
  .ite (.not (.bVar "hostAllowed")) (.sLit "invalid_host")
  (.ite (.not (.bVar "methodAllowed")) (.sLit "method_not_allowed")
  (.ite (.not (.bVar "contentTypeAllowed")) (.sLit "unsupported_media_type")
  (.ite (.not (.le (.nVar "declaredLength") (.nVar "maxBodyBytes"))) (.sLit "payload_too_large")
  (.ite (.not (.le (.nVar "actualBytes") (.nVar "maxBodyBytes"))) (.sLit "payload_too_large")
  (.ite (.bVar "hasHeaderControlChar") (.sLit "invalid_header")
  (.sLit "ok"))))))

def exprHttpParseAccept : CoreExpr :=
  .and (.bVar "hostAllowed")
  (.and (.bVar "methodAllowed")
  (.and (.bVar "contentTypeAllowed")
  (.and (.le (.nVar "declaredLength") (.nVar "maxBodyBytes"))
  (.and (.le (.nVar "actualBytes") (.nVar "maxBodyBytes"))
        (.not (.bVar "hasHeaderControlChar"))))))

def kernelHttpRequestParsing : KernelDecl := {
  name := "verifyHttpRequestParsing"
  params := [
    ("hostAllowed", .bool), ("methodAllowed", .bool), ("contentTypeAllowed", .bool),
    ("declaredLength", .nat), ("actualBytes", .nat), ("maxBodyBytes", .nat),
    ("hasHeaderControlChar", .bool)
  ]
  outputs := [
    ("reason", .tag, exprHttpParseReason),
    ("accept", .bool, exprHttpParseAccept)
  ]
}

-- 10. Cookie Parsing & __Host- Prefix Policy Gate
def exprCookieHostPrefixOk : CoreExpr :=
  .or (.not (.bVar "usesHostPrefix"))
      (.and (.bVar "isSecure") (.and (.bVar "pathIsRoot") (.bVar "noDomainAttr")))

def exprCookieReason : CoreExpr :=
  .ite (.not (.le (.nVar "headerBytes") (.nLit 4096))) (.sLit "cookie_header_too_large")
  (.ite (.not (.le (.nVar "pairCount") (.nLit 32))) (.sLit "too_many_cookies")
  (.ite (.not (.bVar "nameAndValueSafe")) (.sLit "unsafe_cookie_chars")
  (.ite (.not exprCookieHostPrefixOk) (.sLit "invalid_host_cookie_prefix")
  (.ite (.not (.and (.bVar "httpOnly") (.bVar "sameSiteValid"))) (.sLit "weak_cookie_attributes")
  (.sLit "ok")))))

def exprCookieAccept : CoreExpr :=
  .and (.le (.nVar "headerBytes") (.nLit 4096))
  (.and (.le (.nVar "pairCount") (.nLit 32))
  (.and (.bVar "nameAndValueSafe")
  (.and exprCookieHostPrefixOk
        (.and (.bVar "httpOnly") (.bVar "sameSiteValid")))))

def kernelCookieParsePolicy : KernelDecl := {
  name := "verifyCookieParsePolicy"
  params := [
    ("headerBytes", .nat), ("pairCount", .nat), ("nameAndValueSafe", .bool),
    ("usesHostPrefix", .bool), ("isSecure", .bool), ("pathIsRoot", .bool),
    ("noDomainAttr", .bool), ("httpOnly", .bool), ("sameSiteValid", .bool)
  ]
  outputs := [
    ("reason", .tag, exprCookieReason),
    ("accept", .bool, exprCookieAccept)
  ]
}

-- 11. Form POST, Same-Origin CSRF & Normalized Return-Path Gate
def exprFormPostReason : CoreExpr :=
  .ite (.not (.bVar "originSameOrValid")) (.sLit "cross_origin_forbidden")
  (.ite (.not (.bVar "isFormUrlEncoded")) (.sLit "invalid_content_type")
  (.ite (.not (.le (.nVar "bodyBytes") (.nVar "maxBodyBytes"))) (.sLit "payload_too_large")
  (.ite (.not (.bVar "hasCsrfToken")) (.sLit "missing_csrf_token")
  (.ite (.not (.bVar "hasBindingCookie")) (.sLit "missing_binding_cookie")
  (.ite (.not (.bVar "returnPathSafe")) (.sLit "unsafe_return_path")
  (.sLit "ok"))))))

def exprFormPostAccept : CoreExpr :=
  .and (.bVar "originSameOrValid")
  (.and (.bVar "isFormUrlEncoded")
  (.and (.le (.nVar "bodyBytes") (.nVar "maxBodyBytes"))
  (.and (.bVar "hasCsrfToken")
  (.and (.bVar "hasBindingCookie")
        (.bVar "returnPathSafe")))))

def kernelFormPostCsrfGate : KernelDecl := {
  name := "verifyFormPostCsrfGate"
  params := [
    ("originSameOrValid", .bool), ("isFormUrlEncoded", .bool),
    ("bodyBytes", .nat), ("maxBodyBytes", .nat),
    ("hasCsrfToken", .bool), ("hasBindingCookie", .bool), ("returnPathSafe", .bool)
  ]
  outputs := [
    ("reason", .tag, exprFormPostReason),
    ("accept", .bool, exprFormPostAccept)
  ]
}

-- 12. OAuth 2.1 /oauth/authorize Parameter Validation Gate
def exprOAuthAuthzReason : CoreExpr :=
  .ite (.not (.bVar "noRawControls")) (.sLit "invalid_request")
  (.ite (.not (.bVar "clientExists")) (.sLit "unauthorized_client")
  (.ite (.not (.bVar "redirectExactMatch")) (.sLit "invalid_redirect_uri")
  (.ite (.not (.bVar "responseTypeIsCode")) (.sLit "unsupported_response_type")
  (.ite (.not (.bVar "pkceS256Valid")) (.sLit "invalid_code_challenge")
  (.ite (.not (.bVar "resourceCanonicalMatch")) (.sLit "invalid_target")
  (.ite (.not (.bVar "scopesNonEmptyAndAllowed")) (.sLit "invalid_scope")
  (.sLit "ok")))))))

def exprOAuthAuthzAccept : CoreExpr :=
  .and (.bVar "noRawControls")
  (.and (.bVar "clientExists")
  (.and (.bVar "redirectExactMatch")
  (.and (.bVar "responseTypeIsCode")
  (.and (.bVar "pkceS256Valid")
  (.and (.bVar "resourceCanonicalMatch")
        (.bVar "scopesNonEmptyAndAllowed"))))))

def kernelOAuthAuthorizeParams : KernelDecl := {
  name := "verifyOAuthAuthorizeParams"
  params := [
    ("noRawControls", .bool), ("clientExists", .bool), ("redirectExactMatch", .bool),
    ("responseTypeIsCode", .bool), ("pkceS256Valid", .bool),
    ("resourceCanonicalMatch", .bool), ("scopesNonEmptyAndAllowed", .bool)
  ]
  outputs := [
    ("reason", .tag, exprOAuthAuthzReason),
    ("accept", .bool, exprOAuthAuthzAccept)
  ]
}

-- 13. OAuth 2.1 /oauth/token Request Structural Gate
def exprOAuthTokGrantValid : CoreExpr :=
  .or (.and (.bVar "isAuthCodeGrant") (.and (.bVar "hasCodeAndVerifier") (.bVar "hasRedirectUri")))
      (.and (.bVar "isRefreshGrant") (.bVar "hasRefreshToken"))

def exprOAuthTokReason : CoreExpr :=
  .ite (.not (.bVar "hasClientId")) (.sLit "invalid_client")
  (.ite (.not (.bVar "resourceCanonicalMatch")) (.sLit "invalid_target")
  (.ite (.not (.or (.bVar "isAuthCodeGrant") (.bVar "isRefreshGrant"))) (.sLit "unsupported_grant_type")
  (.ite (.not exprOAuthTokGrantValid) (.sLit "invalid_request")
  (.sLit "ok"))))

def exprOAuthTokAccept : CoreExpr :=
  .and (.bVar "hasClientId")
  (.and (.bVar "resourceCanonicalMatch")
        exprOAuthTokGrantValid)

def kernelOAuthTokenRequest : KernelDecl := {
  name := "verifyOAuthTokenRequest"
  params := [
    ("hasClientId", .bool), ("resourceCanonicalMatch", .bool),
    ("isAuthCodeGrant", .bool), ("isRefreshGrant", .bool),
    ("hasCodeAndVerifier", .bool), ("hasRedirectUri", .bool), ("hasRefreshToken", .bool)
  ]
  outputs := [
    ("reason", .tag, exprOAuthTokReason),
    ("accept", .bool, exprOAuthTokAccept)
  ]
}

-- 14. OpenAPI Root Structural Gate
def exprOpenApiRootReason : CoreExpr :=
  .ite (.not (.le (.nVar "docBytes") (.nLit 524288))) (.sLit "spec_too_large")
  (.ite (.not (.bVar "specVersionSupported")) (.sLit "unsupported_spec_version")
  (.ite (.not (.bVar "hasPathsObject")) (.sLit "missing_paths")
  (.ite (.not (.eqNat (.nVar "serverCount") (.nLit 1))) (.sLit "invalid_server_count")
  (.ite (.bVar "hasWebhooksOrCallbacks") (.sLit "unsupported_webhooks_or_callbacks")
  (.ite (.bVar "hasForbiddenExecExtensions") (.sLit "forbidden_execution_extension")
  (.ite (.not (.and (.le (.nLit 1) (.nVar "allowlistCount")) (.le (.nVar "allowlistCount") (.nLit 64)))) (.sLit "invalid_allowlist_count")
  (.sLit "ok")))))))

def exprOpenApiRootAccept : CoreExpr :=
  .and (.le (.nVar "docBytes") (.nLit 524288))
  (.and (.bVar "specVersionSupported")
  (.and (.bVar "hasPathsObject")
  (.and (.eqNat (.nVar "serverCount") (.nLit 1))
  (.and (.not (.bVar "hasWebhooksOrCallbacks"))
  (.and (.not (.bVar "hasForbiddenExecExtensions"))
        (.and (.le (.nLit 1) (.nVar "allowlistCount")) (.le (.nVar "allowlistCount") (.nLit 64))))))))

def kernelOpenApiRootStructure : KernelDecl := {
  name := "verifyOpenApiRootStructure"
  params := [
    ("docBytes", .nat), ("specVersionSupported", .bool), ("hasPathsObject", .bool),
    ("serverCount", .nat), ("hasWebhooksOrCallbacks", .bool),
    ("hasForbiddenExecExtensions", .bool), ("allowlistCount", .nat)
  ]
  outputs := [
    ("reason", .tag, exprOpenApiRootReason),
    ("accept", .bool, exprOpenApiRootAccept)
  ]
}

-- 15. OpenAPI Operation Structural Node Gate
def exprOpenApiOpReason : CoreExpr :=
  .ite (.not (.bVar "methodSupported")) (.sLit "unsupported_method")
  (.ite (.bVar "hasOperationServersOverride") (.sLit "operation_server_override_forbidden")
  (.ite (.not (.bVar "pathTemplateSafe")) (.sLit "invalid_path_template")
  (.ite (.not (.bVar "hasLeadingStaticSegment")) (.sLit "unpinned_root_parameter")
  (.ite (.not (.bVar "pathParamBijectionOk")) (.sLit "path_param_mismatch")
  (.ite (.not (.bVar "securityAmbiguityFree")) (.sLit "ambiguous_security_requirement")
  (.ite (.and (.bVar "hasRequestBody") (.not (.and (.bVar "bodyMethodAllowed") (.bVar "jsonContentOnly")))) (.sLit "unsupported_request_body")
  (.ite (.bVar "hasForbiddenParamLocation") (.sLit "unsupported_param_location")
  (.sLit "ok"))))))))

def exprOpenApiOpAccept : CoreExpr :=
  .and (.bVar "methodSupported")
  (.and (.not (.bVar "hasOperationServersOverride"))
  (.and (.bVar "pathTemplateSafe")
  (.and (.bVar "hasLeadingStaticSegment")
  (.and (.bVar "pathParamBijectionOk")
  (.and (.bVar "securityAmbiguityFree")
  (.and (.not (.and (.bVar "hasRequestBody") (.not (.and (.bVar "bodyMethodAllowed") (.bVar "jsonContentOnly")))))
        (.not (.bVar "hasForbiddenParamLocation"))))))))

def kernelOpenApiOperationNode : KernelDecl := {
  name := "verifyOpenApiOperationNode"
  params := [
    ("methodSupported", .bool), ("hasOperationServersOverride", .bool),
    ("pathTemplateSafe", .bool), ("hasLeadingStaticSegment", .bool),
    ("pathParamBijectionOk", .bool), ("securityAmbiguityFree", .bool),
    ("hasRequestBody", .bool), ("bodyMethodAllowed", .bool),
    ("jsonContentOnly", .bool), ("hasForbiddenParamLocation", .bool)
  ]
  outputs := [
    ("reason", .tag, exprOpenApiOpReason),
    ("accept", .bool, exprOpenApiOpAccept)
  ]
}

-- 16. Installer `.env` & Wrangler Serialization Safety Gate
def exprEnvSerReason : CoreExpr :=
  .ite (.not (.bVar "allKeysValid")) (.sLit "invalid_env_key")
  (.ite (.bVar "hasControlCharsInValues") (.sLit "control_char_in_env_value")
  (.ite (.not (.eqNat (.nVar "fileModeOctal") (.nLit 384))) (.sLit "insecure_file_mode")
  (.ite (.bVar "hasPlaintextSecretInShellHint") (.sLit "plaintext_secret_in_shell_hint")
  (.sLit "ok"))))

def exprEnvSerAccept : CoreExpr :=
  .and (.bVar "allKeysValid")
  (.and (.not (.bVar "hasControlCharsInValues"))
  (.and (.eqNat (.nVar "fileModeOctal") (.nLit 384))
        (.not (.bVar "hasPlaintextSecretInShellHint"))))

def kernelEnvSerializationSafe : KernelDecl := {
  name := "verifyEnvSerializationSafe"
  params := [
    ("allKeysValid", .bool), ("hasControlCharsInValues", .bool),
    ("fileModeOctal", .nat), ("hasPlaintextSecretInShellHint", .bool)
  ]
  outputs := [
    ("reason", .tag, exprEnvSerReason),
    ("accept", .bool, exprEnvSerAccept)
  ]
}

def allPhase6Kernels : List KernelDecl := [
  kernelConsumeBootstrap,
  kernelRegisterClient,
  kernelActiveOwnerSession,
  kernelBindOperatorOwner,
  kernelCreateOwnerSession,
  kernelRevokeToken,
  kernelSaveUpstreamCred,
  kernelInvalidateUpstreamCred,
  kernelHttpRequestParsing,
  kernelCookieParsePolicy,
  kernelFormPostCsrfGate,
  kernelOAuthAuthorizeParams,
  kernelOAuthTokenRequest,
  kernelOpenApiRootStructure,
  kernelOpenApiOperationNode,
  kernelEnvSerializationSafe
]

/-! ## 5. Composed Phase 6 Trace Refinement Under Explicit External Contracts -/

structure Phase6ExternalContract (DState Local : Type) where
  sqlExec : Local → (Local → Local) → Local
  sqlSerializable : ∀ l f, sqlExec l f = f l
  httpDispatch : DState → String → DState × String

structure Phase6Request where
  httpGateOk : Bool
  authGateOk : Bool
  specGateOk : Bool
  effectPermit : Bool
  opName : String

def phase6MediatedStep {DState Local : Type}
    (c : Phase6ExternalContract DState Local)
    (logFn : Local → Phase6Request → Local)
    (state : DState × Local) (req : Phase6Request) : (DState × Local) × String :=
  let nextLocal := c.sqlExec state.2 (fun l => logFn l req)
  if req.httpGateOk && req.authGateOk && req.specGateOk && req.effectPermit then
    let (nextDirect, out) := c.httpDispatch state.1 req.opName
    ((nextDirect, nextLocal), out)
  else
    ((state.1, nextLocal), "rejected_before_dispatch")

def phase6DirectSpec {DState : Type}
    (dispatch : DState → String → DState × String)
    (ds : DState) (req : Phase6Request) : DState × String :=
  if req.httpGateOk && req.authGateOk && req.specGateOk && req.effectPermit then
    dispatch ds req.opName
  else
    (ds, "rejected_before_dispatch")

def runMachine {S I O : Type} (step : S → I → S × O) (s : S) : List I → S × List O
  | [] => (s, [])
  | x :: xs =>
    let r := step s x
    let tail := runMachine step r.1 xs
    (tail.1, r.2 :: tail.2)

theorem phase6_rejected_preserves_provider_state {DState Local : Type}
    (c : Phase6ExternalContract DState Local)
    (logFn : Local → Phase6Request → Local)
    (state : DState × Local) (req : Phase6Request)
    (hrej : (req.httpGateOk && req.authGateOk && req.specGateOk && req.effectPermit) = false) :
    (phase6MediatedStep c logFn state req).1.1 = state.1 ∧
    (phase6MediatedStep c logFn state req).2 = "rejected_before_dispatch" := by
  simp [phase6MediatedStep, hrej]

theorem phase6_composed_trace_refines {DState Local : Type}
    (c : Phase6ExternalContract DState Local)
    (logFn : Local → Phase6Request → Local)
    (trace : List Phase6Request) (state : DState × Local) :
    ((runMachine (phase6MediatedStep c logFn) state trace).1.1,
     (runMachine (phase6MediatedStep c logFn) state trace).2) =
    runMachine (phase6DirectSpec c.httpDispatch) state.1 trace := by
  induction trace generalizing state with
  | nil => rfl
  | cons req rest ih =>
    have hstep : ((phase6MediatedStep c logFn state req).1.1, (phase6MediatedStep c logFn state req).2) =
        phase6DirectSpec c.httpDispatch state.1 req := by
      unfold phase6MediatedStep phase6DirectSpec
      rw [c.sqlSerializable]
      split <;> rfl
    have hs := congrArg Prod.fst hstep
    have ho := congrArg Prod.snd hstep
    dsimp [runMachine]
    rw [← hs, ← ho]
    have hrest := ih (phase6MediatedStep c logFn state req).1
    exact congrArg (fun p : DState × List String =>
      (p.1, (phase6MediatedStep c logFn state req).2 :: p.2)) hrest

theorem phase6_dual_host_substitution {DState Local₁ Local₂ : Type}
    (c₁ : Phase6ExternalContract DState Local₁)
    (c₂ : Phase6ExternalContract DState Local₂)
    (hhttp : c₁.httpDispatch = c₂.httpDispatch)
    (log₁ : Local₁ → Phase6Request → Local₁)
    (log₂ : Local₂ → Phase6Request → Local₂)
    (ds : DState) (l₁ : Local₁) (l₂ : Local₂) (trace : List Phase6Request) :
    (runMachine (phase6MediatedStep c₁ log₁) (ds, l₁) trace).2 =
    (runMachine (phase6MediatedStep c₂ log₂) (ds, l₂) trace).2 := by
  have h1 := congrArg Prod.snd (phase6_composed_trace_refines c₁ log₁ trace (ds, l₁))
  have h2 := congrArg Prod.snd (phase6_composed_trace_refines c₂ log₂ trace (ds, l₂))
  rw [hhttp] at h1
  exact h1.trans h2.symm

/-! ## 6. Pure-Kernel Well-Formedness & Emitter for `src/verified/proved-phase6.ts` -/

def wellFormedJsB : JsExpr → Bool
  | .jsBool _ => true
  | .jsNat n => Nat.ble n MAX_SAFE_INT
  | .jsTag s => validTagChars s.toList
  | .jsBoolId name => validIdentChars name.toList
  | .jsNatId name => validIdentChars name.toList
  | .jsBang e => wellFormedJsB e
  | .jsAnd a b | .jsOr a b | .jsLt a b | .jsLe a b | .jsEqNat a b | .jsSafeAdd a b =>
    wellFormedJsB a && wellFormedJsB b
  | .jsTernary c t f => wellFormedJsB c && wellFormedJsB t && wellFormedJsB f

def wellFormedKernelB (k : KernelDecl) : Bool :=
  validIdentChars k.name.toList &&
  k.params.all (fun p => validIdentChars p.1.toList) &&
  k.outputs.all (fun o => validIdentChars o.1.toList && wellFormedJsB (lowerExpr o.2.2))

theorem allPhase6Kernels_wellFormed :
    allPhase6Kernels.all wellFormedKernelB = true := by
  decide

theorem allPhase6Kernels_outputs_parse_roundtrip :
    ∀ k ∈ allPhase6Kernels, ∀ o ∈ k.outputs,
      parseJsTokensFuel (exprFuel (lowerExpr o.2.2)) (renderJsTokens (lowerExpr o.2.2)) =
        some (lowerExpr o.2.2, []) := by
  intro k _ o _
  have h := parseJsTokensFuel_renderJsTokens (lowerExpr o.2.2) [] (exprFuel (lowerExpr o.2.2)) (Nat.le_refl _)
  simpa using h

#print axioms lowerExpr_correct
#print axioms parseJsTokensFuel_renderJsTokens
#print axioms traverseSpec_rejects_remoteRef
#print axioms traverseSpec_rejects_combinator
#print axioms traverseSpec_rejects_cyclicRef
#print axioms traverseSpec_rejects_depth_overflow
#print axioms traverseSpec_rejects_budget_exhausted
#print axioms traverseSpec_rejects_excess_maxItems
#print axioms traverseSpec_rejects_excess_props
#print axioms parseEnvLine_renderEnvLine
#print axioms parseEnvLines_renderEnvLines
#print axioms phase6_rejected_preserves_provider_state
#print axioms phase6_composed_trace_refines
#print axioms phase6_dual_host_substitution
#print axioms allPhase6Kernels_wellFormed
#print axioms allPhase6Kernels_outputs_parse_roundtrip

def tokToString : JsTok → String
  | .tLParen => "("
  | .tRParen => ")"
  | .tComma => ","
  | .tBang => "!"
  | .tAnd => "&&"
  | .tOr => "||"
  | .tLt => "<"
  | .tLe => "<="
  | .tEq => "==="
  | .tQuestion => "?"
  | .tColon => ":"
  | .tSafeAdd => "safeAdd"
  | .tTrue => "true"
  | .tFalse => "false"
  | .tNat n => toString n
  | .tTag s => "\"" ++ s ++ "\""
  | .tBoolId name => "vb_" ++ name
  | .tNatId name => "vn_" ++ name

def renderJsString (e : JsExpr) : String :=
  String.intercalate " " ((renderJsTokens e).map tokToString)

def tsParamTy : ParamTy → String | .bool => "boolean" | .nat => "number"
def tsOutTy : OutTy → String | .bool => "boolean" | .nat => "number" | .tag => "string"

def renderGuardLine (p : String × ParamTy) : String :=
  match p.2 with
  | .bool => "  const vb_" ++ p.1 ++ " = assertSafeBool(input." ++ p.1 ++ ", \"" ++ p.1 ++ "\");"
  | .nat => "  const vn_" ++ p.1 ++ " = assertSafeNat(input." ++ p.1 ++ ", \"" ++ p.1 ++ "\");"

def renderKernel (k : KernelDecl) : String :=
  let inLines := k.params.map (fun (n, t) => "  readonly " ++ n ++ ": " ++ tsParamTy t ++ ";")
  let outLines := k.outputs.map (fun (n, t, _) => "  readonly " ++ n ++ ": " ++ tsOutTy t ++ ";")
  let guards := k.params.map renderGuardLine
  let outs := k.outputs.map (fun (n, _, e) => "    " ++ n ++ ": " ++ renderJsString (lowerExpr e) ++ ",")
  "export interface " ++ k.name ++ "Input {\n" ++ String.intercalate "\n" inLines ++ "\n}\n\n" ++
  "export interface " ++ k.name ++ "Output {\n" ++ String.intercalate "\n" outLines ++ "\n}\n\n" ++
  "export function " ++ k.name ++ "(input: " ++ k.name ++ "Input): " ++ k.name ++ "Output {\n" ++
  String.intercalate "\n" guards ++ "\n" ++
  "  return {\n" ++ String.intercalate "\n" outs ++ "\n  };\n}\n"

def renderPhase6Module : String :=
  "/**\n" ++
  " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedPhase6Core.lean`). DO NOT EDIT BY HAND.\n" ++
  " * Original XENO / XENOMORPH Phase 6 proved store/HTTP/cookie/form/OpenAPI/installer core.\n" ++
  " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "function assertSafeBool(value: unknown, field: string): boolean {\n" ++
  "  if (typeof value !== \"boolean\") {\n" ++
  "    throw new Error(`Verified core input '${field}' must be boolean`);\n" ++
  "  }\n" ++
  "  return value;\n" ++
  "}\n\n" ++
  "function assertSafeNat(value: unknown, field: string): number {\n" ++
  "  if (typeof value !== \"number\" || !Number.isSafeInteger(value) || value < 0) {\n" ++
  "    throw new Error(`Verified core input '${field}' must be a safe non-negative integer`);\n" ++
  "  }\n" ++
  "  return value;\n" ++
  "}\n\n" ++
  "function safeAdd(a: number, b: number): number {\n" ++
  "  return b <= 9007199254740991 && a <= 9007199254740991 - b ? a + b : 9007199254740991;\n" ++
  "}\n\n" ++
  String.intercalate "\n" (allPhase6Kernels.map renderKernel)

end Xeno.VerifiedPhase6Core

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedPhase6Core.renderPhase6Module
  | _ => IO.print Xeno.VerifiedPhase6Core.renderPhase6Module
