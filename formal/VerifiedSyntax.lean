import Std

/-
Original XENO / XENOMORPH Phase 5 Mechanized Syntax, Guarded Safe-Int/Bool Semantics,
Module-Wrapper Roundtrip, and Production Verified Emitter.
BSD-3-Clause, Copyright (c) 2026 Park Junhu.

What this module mechanically proves (zero proof holes, standard Lean kernel foundations only —
no `native_decide` / `trustCompiler`):
  1. Total first-order IR (`CoreExpr`) with closed string-tag literals, booleans, safe naturals,
     and safe saturating addition (`safeAddNat`, bounded to `MAX_SAFE_INT = 2^53 - 1`).
  2. Restricted pure JS AST (`JsExpr`) and lowering `lowerExpr : CoreExpr -> JsExpr` with
     semantic preservation (`lowerExpr_correct`).
  3. Concrete character/string tokenizer (`lexJsString`), unambiguous token printer (`renderJsString`),
     and total LL(1) parser (`parseJsString`) with FULL string-level roundtrip proof:
       `parseJsString_renderJsString : WellFormedJs e -> parseJsString (renderJsString e) = some e`.
  4. Module-wrapper line printer (`renderModuleLines`) and line parser (`parseModuleLines`) with
     mechanized roundtrip recovery of EVERY kernel's name, parameter guards, and lowered output ASTs:
       `parseModuleLines_renderModuleLines` (pure kernel proof for arbitrary well-formed kernel lists).
  5. Guarded ECMAScript runtime value domain (`JsRuntimeVal`, `guardBool`, `guardSafeNat`,
     `MAX_SAFE_INT = 9007199254740991`), proving:
       - Evaluation preservation through the concrete printed-then-parsed syntax (`parsed_expr_eval_preserves_core`)
       - Closure inside the IEEE-754 safe integer / bool / valid-tag domain (`evalJsGuarded_preserves_js`)
       - Fail-closed rejection of EVERY out-of-domain parameter (`guarded_kernel_rejects_bad_param`)
  6. All 18 production XENO kernels emitted directly by
     `lean --run formal/VerifiedSyntax.lean src/verified/proved-core.ts` using ONLY the proved
     `renderModuleLines` syntax constructor.

Honest remaining external TCB boundary (explicitly NOT proved in Lean):
  - Agreement of V8 / Node / workerd ECMAScript execution with `evalJsGuarded` on the emitted subset
  - Lean 4.37.0 kernel and `lean --run` evaluator soundness
  - External SQLite/DO SQLite, Web Crypto, HTTP/TLS/DNS, yaml, zod, MCP SDK, and imperative glue.
-/
namespace Xeno.VerifiedSyntax

/-! ## 1. Safe-Integer Domain, Core IR, and Restricted JS AST -/

def MAX_SAFE_INT : Nat := 9007199254740991

def safeAddNat (a b : Nat) : Nat :=
  if b ≤ MAX_SAFE_INT ∧ a ≤ MAX_SAFE_INT - b then a + b else MAX_SAFE_INT

theorem safeAddNat_le_max (a b : Nat) : safeAddNat a b ≤ MAX_SAFE_INT := by
  unfold safeAddNat
  split <;> omega

theorem safeAddNat_exact (a b : Nat) (h : a + b ≤ MAX_SAFE_INT) :
    safeAddNat a b = a + b := by
  unfold safeAddNat
  have hcond : b ≤ MAX_SAFE_INT ∧ a ≤ MAX_SAFE_INT - b := by omega
  simp [hcond]

inductive CoreVal where
  | bool (b : Bool)
  | nat (n : Nat)
  | tag (s : String)
  deriving DecidableEq, Repr

def CoreVal.asBool : CoreVal → Bool
  | .bool b => b
  | _ => false

def CoreVal.asNat : CoreVal → Nat
  | .nat n => n
  | _ => 0

def CoreVal.asTag : CoreVal → String
  | .tag s => s
  | _ => ""

@[simp] theorem CoreVal.asBool_bool (b : Bool) : (CoreVal.bool b).asBool = b := rfl
@[simp] theorem CoreVal.asNat_nat (n : Nat) : (CoreVal.nat n).asNat = n := rfl
@[simp] theorem CoreVal.asTag_tag (s : String) : (CoreVal.tag s).asTag = s := rfl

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
  | minNat (a b : CoreExpr)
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
  | .minNat a b => .nat (Nat.min (evalCore env a).asNat (evalCore env b).asNat)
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
  | jsMathMin (a b : JsExpr)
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
  | .jsMathMin a b => .nat (Nat.min (evalJs env a).asNat (evalJs env b).asNat)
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
  | .minNat a b => .jsMathMin (lowerExpr a) (lowerExpr b)
  | .addSafe a b => .jsSafeAdd (lowerExpr a) (lowerExpr b)
  | .ite c t f => .jsTernary (lowerExpr c) (lowerExpr t) (lowerExpr f)

theorem lowerExpr_correct (env : CoreEnv) (e : CoreExpr) :
    evalJs env (lowerExpr e) = evalCore env e := by
  induction e with
  | bLit _ | nLit _ | sLit _ | bVar _ | nVar _ => rfl
  | not _ ih => simp [lowerExpr, evalJs, evalCore, ih]
  | and _ _ iha ihb | or _ _ iha ihb | lt _ _ iha ihb | le _ _ iha ihb
  | eqNat _ _ iha ihb | minNat _ _ iha ihb | addSafe _ _ iha ihb =>
    simp [lowerExpr, evalJs, evalCore, iha, ihb]
  | ite _ _ _ ihc iht ihf =>
    simp [lowerExpr, evalJs, evalCore, ihc, iht, ihf]

/-! ## 2. Transparent Option-Map, Character Lexer, Concrete Printer & Roundtrip -/

def mapOpt {α β : Type} (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | x :: xs =>
    match f x, mapOpt f xs with
    | some y, some ys => some (y :: ys)
    | _, _ => none

theorem mapOpt_map {α β γ : Type} (g : α → β) (f : β → Option γ) {hval : α → γ} (xs : List α)
    (h : ∀ x ∈ xs, f (g x) = some (hval x)) :
    mapOpt f (xs.map g) = some (xs.map hval) := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    have hx := h x (List.mem_cons_self ..)
    have htl := fun y hy => h y (List.mem_cons_of_mem _ hy)
    simp [mapOpt, hx, ih htl]

theorem mapOpt_none_of_mem {α β : Type} (f : α → Option β) (xs : List α) (x : α)
    (hmem : x ∈ xs) (hnone : f x = none) :
    mapOpt f xs = none := by
  induction xs with
  | nil => simp at hmem
  | cons y tl ih =>
    simp only [List.mem_cons] at hmem
    rcases hmem with rfl | htl
    · simp [mapOpt, hnone]
    · simp [mapOpt, ih htl]

def isDigitChar (c : Char) : Bool :=
  '0' ≤ c && c ≤ '9'

def isIdentChar (c : Char) : Bool :=
  ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z') || ('0' ≤ c && c ≤ '9') || c == '_'

def isTagChar (c : Char) : Bool :=
  ('a' ≤ c && c ≤ 'z') || ('0' ≤ c && c ≤ '9') || c == '_'

def validIdentChars (cs : List Char) : Bool :=
  match cs with
  | [] => false
  | _ :: _ => cs.all isIdentChar

def validTagChars (cs : List Char) : Bool :=
  match cs with
  | [] => false
  | _ :: _ => cs.all isTagChar

def ValidIdent (s : String) : Prop :=
  validIdentChars s.toList = true

def ValidTag (s : String) : Prop :=
  validTagChars s.toList = true

def digitToChar (d : Nat) : Char :=
  Char.ofNat ('0'.toNat + d)

def charToDigit (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat) else none

theorem charToDigit_digitToChar (d : Nat) (hd : d < 10) :
    charToDigit (digitToChar d) = some d := by
  have : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6 ∨ d = 7 ∨ d = 8 ∨ d = 9 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

theorem digitToChar_isDigit (d : Nat) (hd : d < 10) :
    isDigitChar (digitToChar d) = true := by
  have : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6 ∨ d = 7 ∨ d = 8 ∨ d = 9 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

def natToRevDigits (n : Nat) : List Nat :=
  if _h : n < 10 then [n] else (n % 10) :: natToRevDigits (n / 10)

def revDigitsToNat : List Nat → Nat
  | [] => 0
  | d :: ds => d + 10 * revDigitsToNat ds

theorem natToRevDigits_ne_nil (n : Nat) : natToRevDigits n ≠ [] := by
  unfold natToRevDigits
  split <;> simp

theorem natToRevDigits_lt_ten (n : Nat) : ∀ d ∈ natToRevDigits n, d < 10 := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    unfold natToRevDigits
    split
    next h =>
      intro d hd; simp at hd; omega
    next h =>
      intro d hd; simp at hd
      rcases hd with rfl | hmem
      · omega
      · exact ih (n / 10) (by omega) d hmem

theorem revDigitsToNat_natToRevDigits (n : Nat) :
    revDigitsToNat (natToRevDigits n) = n := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    unfold natToRevDigits
    split
    next h => simp [revDigitsToNat]
    next h =>
      simp only [revDigitsToNat]
      rw [ih (n / 10) (by omega)]
      omega

def natToChars (n : Nat) : List Char :=
  (natToRevDigits n).reverse.map digitToChar

def charsToNat (cs : List Char) : Option Nat :=
  match cs with
  | [] => none
  | _ :: _ =>
    match mapOpt charToDigit cs.reverse with
    | some ds => some (revDigitsToNat ds)
    | none => none

theorem charsToNat_natToChars (n : Nat) : charsToNat (natToChars n) = some n := by
  have hne : natToChars n ≠ [] := by
    intro h
    unfold natToChars at h
    exact natToRevDigits_ne_nil n (List.reverse_eq_nil_iff.mp (List.map_eq_nil_iff.mp h))
  have hrev : (natToChars n).reverse = (natToRevDigits n).map digitToChar := by
    unfold natToChars
    rw [List.map_reverse, List.reverse_reverse]
  have hm : mapOpt charToDigit ((natToRevDigits n).map digitToChar) = some (natToRevDigits n) := by
    have := @mapOpt_map Nat Char Nat digitToChar charToDigit id (natToRevDigits n)
      (fun d hd => charToDigit_digitToChar d (natToRevDigits_lt_ten n d hd))
    simpa using this
  cases hcs : natToChars n with
  | nil => exact absurd hcs hne
  | cons c rest =>
    simp only [charsToNat]
    rw [← hcs, hrev, hm]
    dsimp only
    rw [revDigitsToNat_natToRevDigits]

theorem charsToNat_none_of_mem_nondigit (cs : List Char) (c : Char)
    (hmem : c ∈ cs) (hn : charToDigit c = none) :
    charsToNat cs = none := by
  cases cs with
  | nil => rfl
  | cons hd tl =>
    unfold charsToNat
    have hrevMem : c ∈ (hd :: tl).reverse := List.mem_reverse.mpr hmem
    rw [mapOpt_none_of_mem charToDigit (hd :: tl).reverse c hrevMem hn]

theorem natToChars_all_digits (n : Nat) : ∀ c ∈ natToChars n, isDigitChar c = true := by
  intro c hc
  unfold natToChars at hc
  rcases List.mem_map.mp hc with ⟨d, hd, rfl⟩
  exact digitToChar_isDigit d (natToRevDigits_lt_ten n d (List.mem_reverse.mp hd))

theorem natToChars_ne_nil (n : Nat) : natToChars n ≠ [] := by
  intro h
  unfold natToChars at h
  exact natToRevDigits_ne_nil n (List.reverse_eq_nil_iff.mp (List.map_eq_nil_iff.mp h))

/-! ### Space-delimited token stream with proved character-level lexer/printer inverse -/

inductive JsTok where
  | tLParen | tRParen | tComma | tBang | tAnd | tOr | tLt | tLe | tEq
  | tQuestion | tColon | tMathMin | tSafeAdd | tTrue | tFalse
  | tNat (n : Nat)
  | tTag (s : String)
  | tBoolId (name : String)
  | tNatId (name : String)
  deriving DecidableEq, Repr

def ValidTok : JsTok → Prop
  | .tTag s => ValidTag s
  | .tBoolId name => ValidIdent name
  | .tNatId name => ValidIdent name
  | _ => True

def tokToChars : JsTok → List Char
  | .tLParen => ['(']
  | .tRParen => [')']
  | .tComma => [',']
  | .tBang => ['!']
  | .tAnd => ['&', '&']
  | .tOr => ['|', '|']
  | .tLt => ['<']
  | .tLe => ['<', '=']
  | .tEq => ['=', '=', '=']
  | .tQuestion => ['?']
  | .tColon => [':']
  | .tMathMin => "Math.min".toList
  | .tSafeAdd => "safeAdd".toList
  | .tTrue => "true".toList
  | .tFalse => "false".toList
  | .tNat n => natToChars n
  | .tTag s => ['"'] ++ s.toList ++ ['"']
  | .tBoolId name => ['v', 'b', '_'] ++ name.toList
  | .tNatId name => ['v', 'n', '_'] ++ name.toList

def tokOfChars (cs : List Char) : Option JsTok :=
  match charsToNat cs with
  | some n => some (.tNat n)
  | none =>
    match cs with
    | ['('] => some .tLParen
    | [')'] => some .tRParen
    | [','] => some .tComma
    | ['!'] => some .tBang
    | ['&', '&'] => some .tAnd
    | ['|', '|'] => some .tOr
    | ['<'] => some .tLt
    | ['<', '='] => some .tLe
    | ['=', '=', '='] => some .tEq
    | ['?'] => some .tQuestion
    | [':'] => some .tColon
    | ['M', 'a', 't', 'h', '.', 'm', 'i', 'n'] => some .tMathMin
    | ['s', 'a', 'f', 'e', 'A', 'd', 'd'] => some .tSafeAdd
    | ['t', 'r', 'u', 'e'] => some .tTrue
    | ['f', 'a', 'l', 's', 'e'] => some .tFalse
    | '"' :: rest =>
      match rest.reverse with
      | '"' :: innerRev =>
        let inner := innerRev.reverse
        if validTagChars inner then some (.tTag (String.ofList inner)) else none
      | _ => none
    | 'v' :: 'b' :: '_' :: rest =>
      if validIdentChars rest then some (.tBoolId (String.ofList rest)) else none
    | 'v' :: 'n' :: '_' :: rest =>
      if validIdentChars rest then some (.tNatId (String.ofList rest)) else none
    | _ => none

theorem tokOfChars_tokToChars (t : JsTok) (ht : ValidTok t) :
    tokOfChars (tokToChars t) = some t := by
  cases t with
  | tLParen | tRParen | tComma | tBang | tAnd | tOr | tLt | tLe | tEq
  | tQuestion | tColon | tMathMin | tSafeAdd | tTrue | tFalse => rfl
  | tNat n =>
    simp [tokToChars, tokOfChars, charsToNat_natToChars]
  | tTag s =>
    change validTagChars s.toList = true at ht
    have hnone : charsToNat ('"' :: (s.toList ++ ['"'])) = none :=
      charsToNat_none_of_mem_nondigit _ '"' (by simp) (by decide)
    simp [tokToChars, tokOfChars, hnone, List.reverse_append, ht]
  | tBoolId name =>
    change validIdentChars name.toList = true at ht
    have hnone : charsToNat ('v' :: 'b' :: '_' :: name.toList) = none :=
      charsToNat_none_of_mem_nondigit _ 'v' (by simp) (by decide)
    simp [tokToChars, tokOfChars, hnone, ht]
  | tNatId name =>
    change validIdentChars name.toList = true at ht
    have hnone : charsToNat ('v' :: 'n' :: '_' :: name.toList) = none :=
      charsToNat_none_of_mem_nondigit _ 'v' (by simp) (by decide)
    simp [tokToChars, tokOfChars, hnone, ht]

private theorem no_space_of_digit (c : Char) (h : isDigitChar c = true) : c ≠ ' ' := by
  intro heq; subst heq; revert h; decide

private theorem no_space_of_ident (c : Char) (h : isIdentChar c = true) : c ≠ ' ' := by
  intro heq; subst heq; revert h; decide

private theorem no_space_of_tag (c : Char) (h : isTagChar c = true) : c ≠ ' ' := by
  intro heq; subst heq; revert h; decide

theorem tokToChars_ne_nil (t : JsTok) : tokToChars t ≠ [] := by
  cases t with
  | tNat n => exact natToChars_ne_nil n
  | _ => simp [tokToChars]

theorem tokToChars_no_space (t : JsTok) (ht : ValidTok t) :
    ' ' ∉ tokToChars t := by
  cases t with
  | tLParen | tRParen | tComma | tBang | tAnd | tOr | tLt | tLe | tEq
  | tQuestion | tColon | tMathMin | tSafeAdd | tTrue | tFalse => decide
  | tNat n =>
    intro hmem
    exact no_space_of_digit ' ' (natToChars_all_digits n ' ' hmem) rfl
  | tTag s =>
    change validTagChars s.toList = true at ht
    simp only [tokToChars, List.mem_append, List.mem_singleton]
    intro hmem
    rcases hmem with (h1 | h2) | h3
    · exact absurd h1 (by decide)
    · cases hs : s.toList with
      | nil => rw [hs] at h2; simp at h2
      | cons hd tl =>
        rw [hs] at ht h2
        unfold validTagChars at ht
        exact no_space_of_tag ' ' (List.all_eq_true.mp ht ' ' h2) rfl
    · exact absurd h3 (by decide)
  | tBoolId name =>
    change validIdentChars name.toList = true at ht
    simp only [tokToChars, List.mem_append, List.mem_cons, List.not_mem_nil, or_false]
    intro hmem
    rcases hmem with (h1 | h2 | h3) | h4
    · exact absurd h1 (by decide)
    · exact absurd h2 (by decide)
    · exact absurd h3 (by decide)
    · cases hn : name.toList with
      | nil => rw [hn] at h4; simp at h4
      | cons hd tl =>
        rw [hn] at ht h4
        unfold validIdentChars at ht
        exact no_space_of_ident ' ' (List.all_eq_true.mp ht ' ' h4) rfl
  | tNatId name =>
    change validIdentChars name.toList = true at ht
    simp only [tokToChars, List.mem_append, List.mem_cons, List.not_mem_nil, or_false]
    intro hmem
    rcases hmem with (h1 | h2 | h3) | h4
    · exact absurd h1 (by decide)
    · exact absurd h2 (by decide)
    · exact absurd h3 (by decide)
    · cases hn : name.toList with
      | nil => rw [hn] at h4; simp at h4
      | cons hd tl =>
        rw [hn] at ht h4
        unfold validIdentChars at ht
        exact no_space_of_ident ' ' (List.all_eq_true.mp ht ' ' h4) rfl

/-! ### Transparent space join/split on `List Char` with proved exact roundtrip -/

def joinWithSpace : List (List Char) → List Char
  | [] => []
  | [x] => x
  | x :: xs => x ++ [' '] ++ joinWithSpace xs

def splitWithSpaceAux (acc : List Char) : List Char → List (List Char)
  | [] => if acc.isEmpty then [] else [acc.reverse]
  | c :: rest =>
    if c == ' ' then
      if acc.isEmpty then splitWithSpaceAux [] rest
      else acc.reverse :: splitWithSpaceAux [] rest
    else
      splitWithSpaceAux (c :: acc) rest

def splitWithSpace (cs : List Char) : List (List Char) :=
  splitWithSpaceAux [] cs

private theorem splitWithSpaceAux_append_nospace (acc x rest : List Char)
    (hno : ' ' ∉ x) :
    splitWithSpaceAux acc (x ++ rest) = splitWithSpaceAux (x.reverse ++ acc) rest := by
  induction x generalizing acc with
  | nil => simp
  | cons c tl ih =>
    have hc : c ≠ ' ' := fun heq => hno (heq ▸ List.mem_cons_self ..)
    have htl : ' ' ∉ tl := fun h => hno (List.mem_cons_of_mem _ h)
    have hcb : (c == ' ') = false := beq_false_of_ne hc
    simp only [List.cons_append, splitWithSpaceAux, hcb, Bool.false_eq_true, ite_false]
    rw [ih (c :: acc) htl]
    simp [List.reverse_cons, List.append_assoc]

theorem splitWithSpace_joinWithSpace (xss : List (List Char))
    (hvalid : ∀ x ∈ xss, x ≠ [] ∧ ' ' ∉ x) :
    splitWithSpace (joinWithSpace xss) = xss := by
  induction xss with
  | nil => rfl
  | cons x xs ih =>
    have hx := hvalid x (List.mem_cons_self ..)
    cases xs with
    | nil =>
      unfold splitWithSpace joinWithSpace
      have h1 := splitWithSpaceAux_append_nospace [] x [] hx.2
      simp only [List.append_nil] at h1
      rw [h1]
      unfold splitWithSpaceAux
      have hne : x.reverse.isEmpty = false := by
        cases hrev : x.reverse with
        | nil => exact absurd (List.reverse_eq_nil_iff.mp hrev) hx.1
        | cons _ _ => rfl
      simp [hne]
    | cons y ys =>
      have htail : ∀ z ∈ y :: ys, z ≠ [] ∧ ' ' ∉ z :=
        fun z hz => hvalid z (List.mem_cons_of_mem _ hz)
      unfold splitWithSpace joinWithSpace
      rw [List.append_assoc, splitWithSpaceAux_append_nospace [] x ([' '] ++ joinWithSpace (y :: ys)) hx.2]
      simp only [List.append_nil, List.singleton_append, splitWithSpaceAux, beq_self_eq_true, ite_true]
      have hne : x.reverse.isEmpty = false := by
        cases hrev : x.reverse with
        | nil => exact absurd (List.reverse_eq_nil_iff.mp hrev) hx.1
        | cons _ _ => rfl
      simp only [hne, Bool.false_eq_true, ite_false, List.reverse_reverse]
      exact congrArg (x :: ·) (ih htail)

def printTokens (ts : List JsTok) : String :=
  String.ofList (joinWithSpace (ts.map tokToChars))

def lexJsString (s : String) : Option (List JsTok) :=
  mapOpt tokOfChars (splitWithSpace s.toList)

theorem lexJsString_printTokens (ts : List JsTok) (h : ∀ t ∈ ts, ValidTok t) :
    lexJsString (printTokens ts) = some ts := by
  unfold lexJsString printTokens
  rw [String.toList_ofList]
  have hvalid : ∀ x ∈ ts.map tokToChars, x ≠ [] ∧ ' ' ∉ x := by
    intro x hx
    rcases List.mem_map.mp hx with ⟨t, ht, rfl⟩
    exact ⟨tokToChars_ne_nil t, tokToChars_no_space t (h t ht)⟩
  rw [splitWithSpace_joinWithSpace (ts.map tokToChars) hvalid]
  have := @mapOpt_map JsTok (List Char) JsTok tokToChars tokOfChars id ts
    (fun t ht => tokOfChars_tokToChars t (h t ht))
  simpa using this

/-! ### Unambiguous Expression Token Printer & Total LL(1) Parser with Roundtrip Proof -/

def WellFormedJs : JsExpr → Prop
  | .jsBool _ => True
  | .jsNat n => n ≤ MAX_SAFE_INT
  | .jsTag s => ValidTag s
  | .jsBoolId name => ValidIdent name
  | .jsNatId name => ValidIdent name
  | .jsBang e => WellFormedJs e
  | .jsAnd a b | .jsOr a b | .jsLt a b | .jsLe a b
  | .jsEqNat a b | .jsMathMin a b | .jsSafeAdd a b =>
    WellFormedJs a ∧ WellFormedJs b
  | .jsTernary c t f => WellFormedJs c ∧ WellFormedJs t ∧ WellFormedJs f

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
  | .jsMathMin a b =>
    [.tMathMin, .tLParen] ++ renderJsTokens a ++ [.tComma] ++ renderJsTokens b ++ [.tRParen]
  | .jsSafeAdd a b =>
    [.tSafeAdd, .tLParen] ++ renderJsTokens a ++ [.tComma] ++ renderJsTokens b ++ [.tRParen]
  | .jsTernary c t f =>
    [.tLParen] ++ renderJsTokens c ++ [.tQuestion] ++ renderJsTokens t ++
    [.tColon] ++ renderJsTokens f ++ [.tRParen]

theorem renderJsTokens_valid (e : JsExpr) (hwf : WellFormedJs e) :
    ∀ t ∈ renderJsTokens e, ValidTok t := by
  induction e with
  | jsBool b => cases b <;> simp [renderJsTokens, ValidTok]
  | jsNat n => simp [renderJsTokens, ValidTok]
  | jsTag s => simp [renderJsTokens, ValidTok]; exact hwf
  | jsBoolId name => simp [renderJsTokens, ValidTok]; exact hwf
  | jsNatId name => simp [renderJsTokens, ValidTok]; exact hwf
  | jsBang e ih =>
    intro t ht
    simp only [renderJsTokens, List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with ((rfl | rfl) | he) | rfl
    · trivial
    · trivial
    · exact ih hwf t he
    · trivial
  | jsAnd a b iha ihb | jsOr a b iha ihb | jsLt a b iha ihb | jsLe a b iha ihb
  | jsEqNat a b iha ihb =>
    intro t ht
    simp only [renderJsTokens, List.mem_append, List.mem_singleton] at ht
    rcases ht with ((((rfl | ha) | rfl) | hb) | rfl)
    · trivial
    · exact iha hwf.1 t ha
    · trivial
    · exact ihb hwf.2 t hb
    · trivial
  | jsMathMin a b iha ihb | jsSafeAdd a b iha ihb =>
    intro t ht
    simp only [renderJsTokens, List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with (((((rfl | rfl) | ha) | rfl) | hb) | rfl)
    · trivial
    · trivial
    · exact iha hwf.1 t ha
    · trivial
    · exact ihb hwf.2 t hb
    · trivial
  | jsTernary c t f ihc iht ihf =>
    intro tok htok
    simp only [renderJsTokens, List.mem_append, List.mem_singleton] at htok
    rcases htok with ((((((rfl | hc) | rfl) | ht) | rfl) | hf) | rfl)
    · trivial
    · exact ihc hwf.1 tok hc
    · trivial
    · exact iht hwf.2.1 tok ht
    · trivial
    · exact ihf hwf.2.2 tok hf
    · trivial

def exprFuel : JsExpr → Nat
  | .jsBool _ | .jsNat _ | .jsTag _ | .jsBoolId _ | .jsNatId _ => 1
  | .jsBang e => exprFuel e + 1
  | .jsAnd a b | .jsOr a b | .jsLt a b | .jsLe a b
  | .jsEqNat a b | .jsMathMin a b | .jsSafeAdd a b => exprFuel a + exprFuel b + 1
  | .jsTernary c t f => exprFuel c + exprFuel t + exprFuel f + 1

theorem exprFuel_le_tokens (e : JsExpr) : exprFuel e ≤ (renderJsTokens e).length := by
  induction e with
  | jsBool b => cases b <;> simp [exprFuel, renderJsTokens]
  | jsNat _ | jsTag _ | jsBoolId _ | jsNatId _ => simp [exprFuel, renderJsTokens]
  | jsBang _ ih => simp [exprFuel, renderJsTokens]; omega
  | jsAnd _ _ iha ihb | jsOr _ _ iha ihb | jsLt _ _ iha ihb | jsLe _ _ iha ihb
  | jsEqNat _ _ iha ihb | jsMathMin _ _ iha ihb | jsSafeAdd _ _ iha ihb =>
    simp [exprFuel, renderJsTokens]; omega
  | jsTernary _ _ _ ihc iht ihf =>
    simp [exprFuel, renderJsTokens]; omega

def parseParenAfterLParen (parseRec : List JsTok → Option (JsExpr × List JsTok))
    (inner : List JsTok) : Option (JsExpr × List JsTok) :=
  match inner with
  | .tBang :: rest =>
    match parseRec rest with
    | some (e, .tRParen :: rest1) => some (.jsBang e, rest1)
    | _ => none
  | _ =>
    match parseRec inner with
    | some (a, .tAnd :: rest1) =>
      match parseRec rest1 with
      | some (b, .tRParen :: rest2) => some (.jsAnd a b, rest2)
      | _ => none
    | some (a, .tOr :: rest1) =>
      match parseRec rest1 with
      | some (b, .tRParen :: rest2) => some (.jsOr a b, rest2)
      | _ => none
    | some (a, .tLt :: rest1) =>
      match parseRec rest1 with
      | some (b, .tRParen :: rest2) => some (.jsLt a b, rest2)
      | _ => none
    | some (a, .tLe :: rest1) =>
      match parseRec rest1 with
      | some (b, .tRParen :: rest2) => some (.jsLe a b, rest2)
      | _ => none
    | some (a, .tEq :: rest1) =>
      match parseRec rest1 with
      | some (b, .tRParen :: rest2) => some (.jsEqNat a b, rest2)
      | _ => none
    | some (c, .tQuestion :: rest1) =>
      match parseRec rest1 with
      | some (t, .tColon :: rest2) =>
        match parseRec rest2 with
        | some (f, .tRParen :: rest3) => some (.jsTernary c t f, rest3)
        | _ => none
      | _ => none
    | _ => none

def parseJsTokensFuel : Nat → List JsTok → Option (JsExpr × List JsTok)
  | 0, _ => none
  | fuel + 1, toks =>
    match toks with
    | .tTrue :: rest => some (.jsBool true, rest)
    | .tFalse :: rest => some (.jsBool false, rest)
    | .tNat n :: rest => some (.jsNat n, rest)
    | .tTag s :: rest => some (.jsTag s, rest)
    | .tBoolId name :: rest => some (.jsBoolId name, rest)
    | .tNatId name :: rest => some (.jsNatId name, rest)
    | .tMathMin :: .tLParen :: rest =>
      match parseJsTokensFuel fuel rest with
      | some (a, .tComma :: rest1) =>
        match parseJsTokensFuel fuel rest1 with
        | some (b, .tRParen :: rest2) => some (.jsMathMin a b, rest2)
        | _ => none
      | _ => none
    | .tSafeAdd :: .tLParen :: rest =>
      match parseJsTokensFuel fuel rest with
      | some (a, .tComma :: rest1) =>
        match parseJsTokensFuel fuel rest1 with
        | some (b, .tRParen :: rest2) => some (.jsSafeAdd a b, rest2)
        | _ => none
      | _ => none
    | .tLParen :: inner => parseParenAfterLParen (parseJsTokensFuel fuel) inner
    | _ => none

private theorem renderJsTokens_not_bang (e : JsExpr) (rest : List JsTok) :
    ∀ r, renderJsTokens e ++ rest ≠ .tBang :: r := by
  cases e with
  | jsBool b => cases b <;> intro r h <;> simp [renderJsTokens] at h
  | jsNat _ | jsTag _ | jsBoolId _ | jsNatId _ | jsBang _
  | jsAnd _ _ | jsOr _ _ | jsLt _ _ | jsLe _ _ | jsEqNat _ _
  | jsMathMin _ _ | jsSafeAdd _ _ | jsTernary _ _ _ =>
    intro r h; simp [renderJsTokens] at h

private theorem parseParenAfterLParen_nonBang (parseRec : List JsTok → Option (JsExpr × List JsTok))
    (xs : List JsTok) (hne : ∀ r, xs ≠ .tBang :: r) :
    parseParenAfterLParen parseRec xs =
      match parseRec xs with
      | some (a, .tAnd :: rest1) =>
        match parseRec rest1 with | some (b, .tRParen :: rest2) => some (.jsAnd a b, rest2) | _ => none
      | some (a, .tOr :: rest1) =>
        match parseRec rest1 with | some (b, .tRParen :: rest2) => some (.jsOr a b, rest2) | _ => none
      | some (a, .tLt :: rest1) =>
        match parseRec rest1 with | some (b, .tRParen :: rest2) => some (.jsLt a b, rest2) | _ => none
      | some (a, .tLe :: rest1) =>
        match parseRec rest1 with | some (b, .tRParen :: rest2) => some (.jsLe a b, rest2) | _ => none
      | some (a, .tEq :: rest1) =>
        match parseRec rest1 with | some (b, .tRParen :: rest2) => some (.jsEqNat a b, rest2) | _ => none
      | some (c, .tQuestion :: rest1) =>
        match parseRec rest1 with
        | some (t, .tColon :: rest2) =>
          match parseRec rest2 with | some (f, .tRParen :: rest3) => some (.jsTernary c t f, rest3) | _ => none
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
  | jsBool b =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k => cases b <;> rfl
  | jsNat _ | jsTag _ | jsBoolId _ | jsNatId _ =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k => rfl
  | jsBang e ih =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have hk : exprFuel e ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append,
                 parseJsTokensFuel, parseParenAfterLParen]
      rw [ih (.tRParen :: rest) k hk]
  | jsMathMin a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsSafeAdd a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsAnd a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [parseParenAfterLParen_nonBang _ _ (renderJsTokens_not_bang a _), iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsOr a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [parseParenAfterLParen_nonBang _ _ (renderJsTokens_not_bang a _), iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsLt a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [parseParenAfterLParen_nonBang _ _ (renderJsTokens_not_bang a _), iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsLe a b iha ihb =>
    cases fuel with
    | zero => simp [exprFuel] at hf
    | succ k =>
      have ha : exprFuel a ≤ k := by simp [exprFuel] at hf; omega
      have hb : exprFuel b ≤ k := by simp [exprFuel] at hf; omega
      simp only [renderJsTokens, List.append_assoc, List.cons_append, List.nil_append, parseJsTokensFuel]
      rw [parseParenAfterLParen_nonBang _ _ (renderJsTokens_not_bang a _), iha _ k ha]; dsimp only; rw [ihb _ k hb]
  | jsEqNat a b iha ihb =>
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

def renderJsString (e : JsExpr) : String :=
  printTokens (renderJsTokens e)

def parseJsString (s : String) : Option JsExpr :=
  match lexJsString s with
  | some toks =>
    match parseJsTokensFuel toks.length toks with
    | some (e, []) => some e
    | _ => none
  | none => none

/-- Full concrete string printer/parser roundtrip theorem for restricted JS expressions. -/
theorem parseJsString_renderJsString (e : JsExpr) (hwf : WellFormedJs e) :
    parseJsString (renderJsString e) = some e := by
  unfold parseJsString renderJsString
  rw [lexJsString_printTokens (renderJsTokens e) (renderJsTokens_valid e hwf)]
  dsimp only
  have h1 := parseJsTokensFuel_renderJsTokens e [] (renderJsTokens e).length (exprFuel_le_tokens e)
  simp only [List.append_nil] at h1
  rw [h1]

/-! ## 3. Guarded ECMAScript Value Domain & End-to-End Evaluation Preservation -/

inductive JsRuntimeVal where
  | vBool (b : Bool)
  | vInt (z : Int)
  | vTag (s : String)
  | vNonSafeNumber
  | vOtherStr
  | vNull
  | vUndef
  | vObj
  deriving DecidableEq, Repr

def guardBool : JsRuntimeVal → Option Bool
  | .vBool b => some b
  | _ => none

def guardSafeNat : JsRuntimeVal → Option Nat
  | .vInt (.ofNat n) => if n ≤ MAX_SAFE_INT then some n else none
  | _ => none

def IsSafeRuntimeVal : JsRuntimeVal → Prop
  | .vBool _ => True
  | .vInt (.ofNat n) => n ≤ MAX_SAFE_INT
  | .vTag s => ValidTag s
  | _ => False

def coreValToRuntime : CoreVal → JsRuntimeVal
  | .bool b => .vBool b
  | .nat n => .vInt (Int.ofNat n)
  | .tag s => .vTag s

def rtAsBool : JsRuntimeVal → Bool
  | .vBool b => b
  | _ => false

def rtAsNat : JsRuntimeVal → Nat
  | .vInt (.ofNat n) => n
  | _ => 0

def evalJsGuarded (bEnv : String → Option Bool) (nEnv : String → Option Nat) :
    JsExpr → Option JsRuntimeVal
  | .jsBool b => some (.vBool b)
  | .jsNat n => if n ≤ MAX_SAFE_INT then some (.vInt (Int.ofNat n)) else none
  | .jsTag s => some (.vTag s)
  | .jsBoolId name => (bEnv name).map JsRuntimeVal.vBool
  | .jsNatId name => (nEnv name).map (fun n => .vInt (Int.ofNat n))
  | .jsBang e => do
    let v ← evalJsGuarded bEnv nEnv e
    pure (.vBool (!rtAsBool v))
  | .jsAnd a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vBool (rtAsBool va && rtAsBool vb))
  | .jsOr a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vBool (rtAsBool va || rtAsBool vb))
  | .jsLt a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vBool (decide (rtAsNat va < rtAsNat vb)))
  | .jsLe a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vBool (decide (rtAsNat va ≤ rtAsNat vb)))
  | .jsEqNat a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vBool (rtAsNat va == rtAsNat vb))
  | .jsMathMin a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vInt (Int.ofNat (Nat.min (rtAsNat va) (rtAsNat vb))))
  | .jsSafeAdd a b => do
    let va ← evalJsGuarded bEnv nEnv a
    let vb ← evalJsGuarded bEnv nEnv b
    pure (.vInt (Int.ofNat (safeAddNat (rtAsNat va) (rtAsNat vb))))
  | .jsTernary c t f => do
    let vc ← evalJsGuarded bEnv nEnv c
    if rtAsBool vc then evalJsGuarded bEnv nEnv t else evalJsGuarded bEnv nEnv f

def EnvAgrees (env : CoreEnv) (bEnv : String → Option Bool) (nEnv : String → Option Nat) : Prop :=
  (∀ k, bEnv k = some (env k).asBool) ∧
  (∀ k, nEnv k = some (env k).asNat ∧ (env k).asNat ≤ MAX_SAFE_INT)

private theorem rtAsBool_coreValToRuntime (v : CoreVal) :
    rtAsBool (coreValToRuntime v) = v.asBool := by
  cases v <;> rfl

private theorem rtAsNat_coreValToRuntime (v : CoreVal) :
    rtAsNat (coreValToRuntime v) = v.asNat := by
  cases v <;> rfl

theorem evalJsGuarded_preserves_js (env : CoreEnv)
    (bEnv : String → Option Bool) (nEnv : String → Option Nat)
    (hagree : EnvAgrees env bEnv nEnv)
    (e : JsExpr) (hwf : WellFormedJs e) :
    evalJsGuarded bEnv nEnv e = some (coreValToRuntime (evalJs env e)) ∧
    IsSafeRuntimeVal (coreValToRuntime (evalJs env e)) := by
  induction e with
  | jsBool b => simp [evalJsGuarded, evalJs, coreValToRuntime, IsSafeRuntimeVal]
  | jsNat n =>
    change n ≤ MAX_SAFE_INT at hwf
    simp only [evalJsGuarded, evalJs, coreValToRuntime, IsSafeRuntimeVal, hwf, ite_true]
    exact ⟨trivial, trivial⟩
  | jsTag s =>
    change ValidTag s at hwf
    simp only [evalJsGuarded, evalJs, coreValToRuntime, IsSafeRuntimeVal]
    exact ⟨trivial, hwf⟩
  | jsBoolId name =>
    simp [evalJsGuarded, evalJs, coreValToRuntime, IsSafeRuntimeVal, hagree.1 name]
  | jsNatId name =>
    have h := hagree.2 name
    simp [evalJsGuarded, evalJs, coreValToRuntime, IsSafeRuntimeVal, h.1, h.2]
  | jsBang e ih =>
    rcases ih hwf with ⟨hev, _⟩
    simp only [evalJsGuarded, evalJs, hev, bind, Option.bind, pure, rtAsBool_coreValToRuntime]
    exact ⟨rfl, trivial⟩
  | jsAnd a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, _⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsBool_coreValToRuntime]
    exact ⟨rfl, trivial⟩
  | jsOr a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, _⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsBool_coreValToRuntime]
    exact ⟨rfl, trivial⟩
  | jsLt a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, _⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsNat_coreValToRuntime]
    exact ⟨rfl, trivial⟩
  | jsLe a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, _⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsNat_coreValToRuntime]
    exact ⟨rfl, trivial⟩
  | jsEqNat a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, _⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsNat_coreValToRuntime]
    exact ⟨rfl, trivial⟩
  | jsMathMin a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, hsa⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    have hmin : Nat.min (evalJs env a).asNat (evalJs env b).asNat ≤ MAX_SAFE_INT := by
      cases eva : evalJs env a with
      | nat n =>
        rw [eva] at hsa
        simp only [coreValToRuntime, IsSafeRuntimeVal] at hsa
        exact Nat.le_trans (Nat.min_le_left _ _) hsa
      | bool _ => simp [CoreVal.asNat]
      | tag _ => simp [CoreVal.asNat]
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsNat_coreValToRuntime]
    exact ⟨rfl, hmin⟩
  | jsSafeAdd a b iha ihb =>
    rcases iha hwf.1 with ⟨ha, _⟩; rcases ihb hwf.2 with ⟨hb, _⟩
    simp only [evalJsGuarded, evalJs, ha, hb, bind, Option.bind, pure, rtAsNat_coreValToRuntime]
    exact ⟨rfl, safeAddNat_le_max _ _⟩
  | jsTernary c t f ihc iht ihf =>
    rcases ihc hwf.1 with ⟨hc, _⟩
    rcases iht hwf.2.1 with ⟨ht, hst⟩
    rcases ihf hwf.2.2 with ⟨hf, hsf⟩
    simp only [evalJsGuarded, evalJs, hc, bind, Option.bind, rtAsBool_coreValToRuntime]
    split
    · exact ⟨ht, hst⟩
    · exact ⟨hf, hsf⟩

/--
End-to-end theorem: printing `lowerExpr e` to concrete JS text, lexing + parsing it back,
and evaluating under strict guarded bool/safe-int semantics yields the exact runtime value
of `evalCore env e`, guaranteed within the safe IEEE-754 integer / bool / tag domain.
-/
theorem parsed_expr_eval_preserves_core (env : CoreEnv)
    (bEnv : String → Option Bool) (nEnv : String → Option Nat)
    (hagree : EnvAgrees env bEnv nEnv)
    (e : CoreExpr) (hwf : WellFormedJs (lowerExpr e)) :
    ∃ parsed,
      parseJsString (renderJsString (lowerExpr e)) = some parsed ∧
      evalJsGuarded bEnv nEnv parsed = some (coreValToRuntime (evalCore env e)) ∧
      IsSafeRuntimeVal (coreValToRuntime (evalCore env e)) := by
  refine ⟨lowerExpr e, parseJsString_renderJsString (lowerExpr e) hwf, ?_⟩
  have h := evalJsGuarded_preserves_js env bEnv nEnv hagree (lowerExpr e) hwf
  rw [lowerExpr_correct] at h
  exact h

/-! ## 4. Module-Wrapper Syntax Printer/Parser Roundtrip & Guard Soundness -/

inductive ParamTy where
  | bool
  | nat
  deriving DecidableEq, Repr

inductive OutTy where
  | bool
  | nat
  | tag
  deriving DecidableEq, Repr

structure KernelDecl where
  name : String
  params : List (String × ParamTy)
  outputs : List (String × OutTy × CoreExpr)

structure ParsedKernel where
  name : String
  params : List (String × ParamTy)
  outputs : List (String × JsExpr)
  deriving DecidableEq, Repr

def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], ys => some ys
  | p :: ps, y :: ys => if p == y then stripPrefixChars ps ys else none
  | _ :: _, [] => none

theorem stripPrefixChars_append (p xs : List Char) :
    stripPrefixChars p (p ++ xs) = some xs := by
  induction p with
  | nil => rfl
  | cons c cs ih => simp [stripPrefixChars, ih]

def stripSuffixChars (suf xs : List Char) : Option (List Char) :=
  (stripPrefixChars suf.reverse xs.reverse).map List.reverse

theorem stripSuffixChars_append (xs suf : List Char) :
    stripSuffixChars suf (xs ++ suf) = some xs := by
  unfold stripSuffixChars
  rw [List.reverse_append, stripPrefixChars_append]
  simp

def splitFirstColonSpace : List Char → Option (List Char × List Char)
  | [] => none
  | c :: rest =>
    if c == ':' then
      match rest with
      | ' ' :: after => some ([], after)
      | _ =>
        match splitFirstColonSpace rest with
        | some (lhs, rhs) => some (c :: lhs, rhs)
        | none => none
    else
      match splitFirstColonSpace rest with
      | some (lhs, rhs) => some (c :: lhs, rhs)
      | none => none

theorem splitFirstColonSpace_append (lhs rhs : List Char) (hno : ':' ∉ lhs) :
    splitFirstColonSpace (lhs ++ [':', ' '] ++ rhs) = some (lhs, rhs) := by
  induction lhs with
  | nil => rfl
  | cons c tl ih =>
    have hc : c ≠ ':' := fun heq => hno (heq ▸ List.mem_cons_self ..)
    have htl : ':' ∉ tl := fun h => hno (List.mem_cons_of_mem _ h)
    have hcb : (c == ':') = false := beq_false_of_ne hc
    simp only [List.cons_append, splitFirstColonSpace, hcb, Bool.false_eq_true, ite_false]
    rw [ih htl]

private theorem no_colon_of_ident (c : Char) (h : isIdentChar c = true) : c ≠ ':' := by
  intro heq; subst heq; revert h; decide

private theorem ident_no_colon (s : String) (hs : ValidIdent s) : ':' ∉ s.toList := by
  unfold ValidIdent validIdentChars at hs
  cases hl : s.toList with
  | nil => simp
  | cons hd tl =>
    rw [hl] at hs
    intro hmem
    exact no_colon_of_ident ':' (List.all_eq_true.mp hs ':' hmem) rfl

def renderGuardLine (p : String × ParamTy) : String :=
  match p.2 with
  | .bool => "  const vb_" ++ p.1 ++ " = assertSafeBool(input." ++ p.1 ++ ", \"" ++ p.1 ++ "\");"
  | .nat => "  const vn_" ++ p.1 ++ " = assertSafeNat(input." ++ p.1 ++ ", \"" ++ p.1 ++ "\");"

def parseGuardLine (line : String) : Option (String × ParamTy) :=
  let cs := line.toList
  match stripPrefixChars "  const vb_".toList cs with
  | some rest =>
    let nameChars := rest.takeWhile isIdentChar
    let name := String.ofList nameChars
    if validIdentChars nameChars && renderGuardLine (name, .bool) == line then
      some (name, .bool)
    else none
  | none =>
    match stripPrefixChars "  const vn_".toList cs with
    | some rest =>
      let nameChars := rest.takeWhile isIdentChar
      let name := String.ofList nameChars
      if validIdentChars nameChars && renderGuardLine (name, .nat) == line then
        some (name, .nat)
      else none
    | none => none

private theorem takeWhile_ident_append_nonident (xs ys : List Char)
    (hx : ∀ c ∈ xs, isIdentChar c = true)
    (hy : match ys with | [] => True | c :: _ => isIdentChar c = false) :
    (xs ++ ys).takeWhile isIdentChar = xs := by
  induction xs with
  | nil =>
    cases ys with
    | nil => rfl
    | cons c tl => simp [hy]
  | cons c tl ih =>
    have hc := hx c (List.mem_cons_self ..)
    have htl := fun x h => hx x (List.mem_cons_of_mem _ h)
    simp [hc, ih htl]

private theorem ident_all_true (s : String) (hs : ValidIdent s) :
    ∀ c ∈ s.toList, isIdentChar c = true := by
  unfold ValidIdent validIdentChars at hs
  cases hl : s.toList with
  | nil => intro c hc; simp at hc
  | cons hd tl =>
    rw [hl] at hs
    exact List.all_eq_true.mp hs

theorem parseGuardLine_renderGuardLine (name : String) (ty : ParamTy) (h : ValidIdent name) :
    parseGuardLine (renderGuardLine (name, ty)) = some (name, ty) := by
  have hall := ident_all_true name h
  have hv : validIdentChars name.toList = true := h
  cases ty with
  | bool =>
    have hstr : (renderGuardLine (name, .bool)).toList =
        "  const vb_".toList ++ (name.toList ++ (" = assertSafeBool(input." ++ name ++ ", \"" ++ name ++ "\");").toList) := by
      simp [renderGuardLine, String.toList_append, List.append_assoc]
    dsimp only [parseGuardLine]
    rw [hstr, stripPrefixChars_append]
    dsimp only
    have htw : (name.toList ++ (" = assertSafeBool(input." ++ name ++ ", \"" ++ name ++ "\");").toList).takeWhile isIdentChar = name.toList := by
      apply takeWhile_ident_append_nonident name.toList _ hall
      simp [String.toList_append, isIdentChar]
    rw [htw, String.ofList_toList]
    simp [hv]
  | nat =>
    have hstr : (renderGuardLine (name, .nat)).toList =
        "  const vn_".toList ++ (name.toList ++ (" = assertSafeNat(input." ++ name ++ ", \"" ++ name ++ "\");").toList) := by
      simp [renderGuardLine, String.toList_append, List.append_assoc]
    have hnob : stripPrefixChars "  const vb_".toList (renderGuardLine (name, .nat)).toList = none := by
      rw [hstr]
      simp [stripPrefixChars]
    dsimp only [parseGuardLine]
    rw [hnob]
    dsimp only
    rw [hstr, stripPrefixChars_append]
    dsimp only
    have htw : (name.toList ++ (" = assertSafeNat(input." ++ name ++ ", \"" ++ name ++ "\");").toList).takeWhile isIdentChar = name.toList := by
      apply takeWhile_ident_append_nonident name.toList _ hall
      simp [String.toList_append, isIdentChar]
    rw [htw, String.ofList_toList]
    simp [hv]

def renderOutputLine (o : String × OutTy × CoreExpr) : String :=
  "    " ++ o.1 ++ ": " ++ renderJsString (lowerExpr o.2.2) ++ ","

def parseOutputLine (line : String) : Option (String × JsExpr) :=
  match stripPrefixChars "    ".toList line.toList with
  | some rest =>
    match stripSuffixChars [','] rest with
    | some body =>
      match splitFirstColonSpace body with
      | some (lhs, rhs) =>
        if validIdentChars lhs then
          match parseJsString (String.ofList rhs) with
          | some je => some (String.ofList lhs, je)
          | none => none
        else none
      | none => none
    | none => none
  | none => none

theorem parseOutputLine_renderOutputLine (o : String × OutTy × CoreExpr)
    (hn : ValidIdent o.1) (hwf : WellFormedJs (lowerExpr o.2.2)) :
    parseOutputLine (renderOutputLine o) = some (o.1, lowerExpr o.2.2) := by
  have hstr : (renderOutputLine o).toList =
      "    ".toList ++ ((o.1.toList ++ [':', ' '] ++ (renderJsString (lowerExpr o.2.2)).toList) ++ [',']) := by
    simp [renderOutputLine, String.toList_append, List.append_assoc]
  dsimp only [parseOutputLine]
  rw [hstr, stripPrefixChars_append]; dsimp only
  rw [stripSuffixChars_append]; dsimp only
  rw [splitFirstColonSpace_append o.1.toList _ (ident_no_colon o.1 hn)]; dsimp only
  have hv : validIdentChars o.1.toList = true := hn
  rw [hv]
  simp only [ite_true, String.ofList_toList, parseJsString_renderJsString (lowerExpr o.2.2) hwf]

def tsParamType : ParamTy → String
  | .bool => "boolean"
  | .nat => "number"

def tsOutType : OutTy → String
  | .bool => "boolean"
  | .nat => "number"
  | .tag => "string"

def renderKernelFnHeader (name : String) : String :=
  "export function " ++ name ++ "(input: " ++ name ++ "Input): " ++ name ++ "Output {"

def parseKernelFnHeader (line : String) : Option String :=
  match stripPrefixChars "export function ".toList line.toList with
  | some rest =>
    let nameChars := rest.takeWhile isIdentChar
    let name := String.ofList nameChars
    if validIdentChars nameChars && renderKernelFnHeader name == line then
      some name
    else none
  | none => none

theorem parseKernelFnHeader_renderKernelFnHeader (name : String) (h : ValidIdent name) :
    parseKernelFnHeader (renderKernelFnHeader name) = some name := by
  have hall := ident_all_true name h
  have hv : validIdentChars name.toList = true := h
  have hstr : (renderKernelFnHeader name).toList =
      "export function ".toList ++ (name.toList ++ ("(input: " ++ name ++ "Input): " ++ name ++ "Output {").toList) := by
    simp [renderKernelFnHeader, String.toList_append, List.append_assoc]
  dsimp only [parseKernelFnHeader]
  rw [hstr, stripPrefixChars_append]
  dsimp only
  have htw : (name.toList ++ ("(input: " ++ name ++ "Input): " ++ name ++ "Output {").toList).takeWhile isIdentChar = name.toList := by
    apply takeWhile_ident_append_nonident name.toList _ hall
    simp [String.toList_append, isIdentChar]
  rw [htw, String.ofList_toList]
  simp [hv]

def renderKernelBodyLines (k : KernelDecl) : List String :=
  [renderKernelFnHeader k.name] ++
  k.params.map renderGuardLine ++
  ["  return {"] ++
  k.outputs.map renderOutputLine ++
  ["  };", "}"]

def renderKernelInterfaceLines (k : KernelDecl) : List String :=
  ["export interface " ++ k.name ++ "Input {"] ++
  k.params.map (fun (n, t) => "  readonly " ++ n ++ ": " ++ tsParamType t ++ ";") ++
  ["}", "", "export interface " ++ k.name ++ "Output {"] ++
  k.outputs.map (fun (n, t, _) => "  readonly " ++ n ++ ": " ++ tsOutType t ++ ";") ++
  ["}", ""]

def renderKernelFullLines (k : KernelDecl) : List String :=
  renderKernelInterfaceLines k ++ renderKernelBodyLines k ++ [""]

def modulePreludeLines : List String := [
  "/**",
  " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedSyntax.lean`). DO NOT EDIT BY HAND.",
  " * Original XENO / XENOMORPH Phase 5 proved-syntax pure decision core.",
  " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.",
  " *",
  " * Lowered via mechanized `lowerExpr_correct` and printed via proved `parseJsString_renderJsString`",
  " * + `parseModuleLines_renderModuleLines` syntax roundtrip.",
  " */",
  "",
  "export const VERIFIED_MAX_SAFE_INT = 9007199254740991;",
  "",
  "function assertSafeBool(value: unknown, field: string): boolean {",
  "  if (typeof value !== \"boolean\") {",
  "    throw new Error(`Verified core input '${field}' must be boolean`);",
  "  }",
  "  return value;",
  "}",
  "",
  "function assertSafeNat(value: unknown, field: string): number {",
  "  if (typeof value !== \"number\" || !Number.isSafeInteger(value) || value < 0) {",
  "    throw new Error(`Verified core input '${field}' must be a safe non-negative integer`);",
  "  }",
  "  return value;",
  "}",
  "",
  "function safeAdd(a: number, b: number): number {",
  "  return b <= 9007199254740991 && a <= 9007199254740991 - b ? a + b : 9007199254740991;",
  "}",
  ""
]

def renderModuleLines (ks : List KernelDecl) : List String :=
  modulePreludeLines ++ (ks.map renderKernelFullLines).flatten

def parseGuardBlock : List String → List (String × ParamTy) × List String
  | [] => ([], [])
  | l :: rest =>
    match parseGuardLine l with
    | some p =>
      let (ps, tail) := parseGuardBlock rest
      (p :: ps, tail)
    | none => ([], l :: rest)

def parseOutputBlock : List String → List (String × JsExpr) × List String
  | [] => ([], [])
  | l :: rest =>
    match parseOutputLine l with
    | some o =>
      let (os, tail) := parseOutputBlock rest
      (o :: os, tail)
    | none => ([], l :: rest)

def parseKernelBodyFromLines : List String → Option (ParsedKernel × List String)
  | l :: rest =>
    match parseKernelFnHeader l with
    | some name =>
      let (ps, afterGuards) := parseGuardBlock rest
      match afterGuards with
      | "  return {" :: afterReturn =>
        let (os, afterOuts) := parseOutputBlock afterReturn
        match afterOuts with
        | "  };" :: "}" :: tail => some ({ name := name, params := ps, outputs := os }, tail)
        | _ => none
      | _ => none
    | none => none
  | [] => none

def parseAllKernelsFuel : Nat → List String → List ParsedKernel
  | 0, _ => []
  | _, [] => []
  | fuel + 1, l :: rest =>
    match parseKernelBodyFromLines (l :: rest) with
    | some (k, tail) => k :: parseAllKernelsFuel fuel tail
    | none => parseAllKernelsFuel fuel rest

def parseModuleLines (lines : List String) : List ParsedKernel :=
  parseAllKernelsFuel lines.length lines

def expectedParsedKernel (k : KernelDecl) : ParsedKernel :=
  { name := k.name
    params := k.params
    outputs := k.outputs.map (fun (n, _, e) => (n, lowerExpr e)) }

def WellFormedKernel (k : KernelDecl) : Prop :=
  ValidIdent k.name ∧
  (∀ p ∈ k.params, ValidIdent p.1) ∧
  (∀ o ∈ k.outputs, ValidIdent o.1 ∧ WellFormedJs (lowerExpr o.2.2))

private theorem parseGuardBlock_render (ps : List (String × ParamTy)) (tail : List String)
    (hvalid : ∀ p ∈ ps, ValidIdent p.1)
    (hstop : match tail with | [] => True | l :: _ => parseGuardLine l = none) :
    parseGuardBlock (ps.map renderGuardLine ++ tail) = (ps, tail) := by
  induction ps with
  | nil =>
    cases tail with
    | nil => rfl
    | cons l ls => simp [parseGuardBlock, hstop]
  | cons p rest ih =>
    have hp := hvalid p (List.mem_cons_self ..)
    have hrest := fun x hx => hvalid x (List.mem_cons_of_mem _ hx)
    simp only [List.map_cons, List.cons_append, parseGuardBlock,
               parseGuardLine_renderGuardLine p.1 p.2 hp, ih hrest]

private theorem parseOutputBlock_render (os : List (String × OutTy × CoreExpr)) (tail : List String)
    (hvalid : ∀ o ∈ os, ValidIdent o.1 ∧ WellFormedJs (lowerExpr o.2.2))
    (hstop : match tail with | [] => True | l :: _ => parseOutputLine l = none) :
    parseOutputBlock (os.map renderOutputLine ++ tail) =
      (os.map (fun o => (o.1, lowerExpr o.2.2)), tail) := by
  induction os with
  | nil =>
    cases tail with
    | nil => rfl
    | cons l ls => simp [parseOutputBlock, hstop]
  | cons o rest ih =>
    have ho := hvalid o (List.mem_cons_self ..)
    have hrest := fun x hx => hvalid x (List.mem_cons_of_mem _ hx)
    simp only [List.map_cons, List.cons_append, parseOutputBlock,
               parseOutputLine_renderOutputLine o ho.1 ho.2, ih hrest]

private theorem parseGuardLine_return : parseGuardLine "  return {" = none := by decide
private theorem parseOutputLine_end : parseOutputLine "  };" = none := by decide

/-- Exact module-wrapper function body roundtrip theorem. -/
theorem parseKernelBodyFromLines_render (k : KernelDecl) (tail : List String)
    (hwf : WellFormedKernel k) :
    parseKernelBodyFromLines (renderKernelBodyLines k ++ tail) =
      some (expectedParsedKernel k, tail) := by
  rcases hwf with ⟨hname, hparams, houts⟩
  unfold renderKernelBodyLines expectedParsedKernel
  simp only [List.append_assoc, List.cons_append, List.nil_append, parseKernelBodyFromLines,
             parseKernelFnHeader_renderKernelFnHeader k.name hname]
  rw [parseGuardBlock_render k.params ("  return {" :: (k.outputs.map renderOutputLine ++ "  };" :: "}" :: tail)) hparams parseGuardLine_return]
  simp only [parseOutputBlock_render k.outputs ("  };" :: "}" :: tail) houts parseOutputLine_end]

private theorem parseKernelFnHeader_none_of_not_fn (l : String)
    (h : stripPrefixChars "export function ".toList l.toList = none) :
    parseKernelFnHeader l = none := by
  unfold parseKernelFnHeader
  rw [h]

private theorem parseAllKernelsFuel_skip_nonheaders (prefixLines rest : List String) (fuel : Nat)
    (hskip : ∀ l ∈ prefixLines, parseKernelFnHeader l = none)
    (hf : prefixLines.length ≤ fuel) :
    parseAllKernelsFuel fuel (prefixLines ++ rest) =
      parseAllKernelsFuel (fuel - prefixLines.length) rest := by
  induction prefixLines generalizing fuel with
  | nil => simp
  | cons l ls ih =>
    cases fuel with
    | zero => simp at hf
    | succ k =>
      have hl : parseKernelFnHeader l = none := hskip l (List.mem_cons_self ..)
      have hls : ∀ x ∈ ls, parseKernelFnHeader x = none := fun x hx => hskip x (List.mem_cons_of_mem _ hx)
      have hk : ls.length ≤ k := by simp at hf; omega
      simp only [List.cons_append, parseAllKernelsFuel, parseKernelBodyFromLines, hl]
      rw [ih k hls hk]
      simp [Nat.succ_sub_succ]

private theorem interfaceLines_no_fn_header (k : KernelDecl) :
    ∀ l ∈ renderKernelInterfaceLines k, parseKernelFnHeader l = none := by
  intro l hl
  unfold renderKernelInterfaceLines at hl
  simp only [List.mem_append, List.mem_cons, List.mem_map, List.not_mem_nil, or_false] at hl
  rcases hl with ((((rfl | ⟨p, _, rfl⟩) | (rfl | rfl | rfl)) | ⟨o, _, rfl⟩) | (rfl | rfl))
  · apply parseKernelFnHeader_none_of_not_fn
    simp [String.toList_append, stripPrefixChars]
  · apply parseKernelFnHeader_none_of_not_fn
    simp [String.toList_append, stripPrefixChars]
  · decide
  · decide
  · apply parseKernelFnHeader_none_of_not_fn
    simp [String.toList_append, stripPrefixChars]
  · apply parseKernelFnHeader_none_of_not_fn
    simp [String.toList_append, stripPrefixChars]
  · decide
  · decide

private theorem preludeLines_no_fn_header :
    ∀ l ∈ modulePreludeLines, parseKernelFnHeader l = none := by
  intro l hl
  simp only [modulePreludeLines, List.mem_cons, List.not_mem_nil, or_false] at hl
  rcases hl with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                 rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                 rfl | rfl | rfl | rfl | rfl <;> decide

private theorem parseAllKernelsFuel_kernels (ks : List KernelDecl) (fuel : Nat)
    (hwf : ∀ k ∈ ks, WellFormedKernel k)
    (hf : (ks.map renderKernelFullLines).flatten.length ≤ fuel) :
    parseAllKernelsFuel fuel (ks.map renderKernelFullLines).flatten =
      ks.map expectedParsedKernel := by
  induction ks generalizing fuel with
  | nil => cases fuel <;> rfl
  | cons k rest ih =>
    have hk := hwf k (List.mem_cons_self ..)
    have hrest := fun x hx => hwf x (List.mem_cons_of_mem _ hx)
    simp only [List.map_cons, List.flatten_cons, renderKernelFullLines, List.append_assoc]
    have hplen : (renderKernelInterfaceLines k).length ≤ fuel := by
      simp only [List.map_cons, List.flatten_cons, renderKernelFullLines, List.length_append] at hf
      omega
    rw [parseAllKernelsFuel_skip_nonheaders (renderKernelInterfaceLines k) _ fuel (interfaceLines_no_fn_header k) hplen]
    have hrem : 2 + (rest.map renderKernelFullLines).flatten.length ≤ fuel - (renderKernelInterfaceLines k).length := by
      simp only [List.map_cons, List.flatten_cons, renderKernelFullLines, renderKernelBodyLines,
                 List.length_append, List.length_cons, List.length_nil] at hf
      omega
    cases hfuel1 : fuel - (renderKernelInterfaceLines k).length with
    | zero => omega
    | succ f1 =>
      have hbody := parseKernelBodyFromLines_render k ("" :: (rest.map renderKernelFullLines).flatten) hk
      have hneBody : renderKernelBodyLines k ≠ [] := by simp [renderKernelBodyLines]
      cases hb : renderKernelBodyLines k with
      | nil => exact absurd hb hneBody
      | cons bh bt =>
        rw [hb] at hbody
        simp only [List.cons_append] at hbody
        simp only [List.cons_append, List.nil_append, parseAllKernelsFuel]
        rw [hbody]
        cases f1 with
        | zero => omega
        | succ f2 =>
          have hblank : parseKernelFnHeader "" = none := by decide
          simp only [parseAllKernelsFuel, parseKernelBodyFromLines, hblank]
          have hf2 : (rest.map renderKernelFullLines).flatten.length ≤ f2 := by omega
          exact congrArg (expectedParsedKernel k :: ·) (ih f2 hrest hf2)

/--
Pure kernel module-wrapper syntax roundtrip theorem (NO `native_decide` / `trustCompiler`!):
For ANY list of well-formed `KernelDecl`s, parsing the emitted TypeScript module lines
`renderModuleLines ks` recovers EVERY kernel's exact name, parameter guards, and lowered `JsExpr` ASTs!
-/
theorem parseModuleLines_renderModuleLines (ks : List KernelDecl)
    (hwf : ∀ k ∈ ks, WellFormedKernel k) :
    parseModuleLines (renderModuleLines ks) = ks.map expectedParsedKernel := by
  unfold parseModuleLines renderModuleLines
  have hplen : modulePreludeLines.length ≤ (modulePreludeLines ++ (ks.map renderKernelFullLines).flatten).length := by
    simp
  rw [parseAllKernelsFuel_skip_nonheaders modulePreludeLines _ _ preludeLines_no_fn_header hplen]
  have hsub : (modulePreludeLines ++ (ks.map renderKernelFullLines).flatten).length - modulePreludeLines.length =
      (ks.map renderKernelFullLines).flatten.length := by
    simp
  rw [hsub]
  exact parseAllKernelsFuel_kernels ks _ hwf (Nat.le_refl _)

/-! ### Guarded Kernel Evaluator & Fail-Closed Out-of-Domain Rejection -/

def evalParamGuards (params : List (String × ParamTy)) (rtInput : String → JsRuntimeVal) :
    Option ((String → Option Bool) × (String → Option Nat)) :=
  match params with
  | [] => some (fun _ => none, fun _ => none)
  | (name, .bool) :: rest =>
    match guardBool (rtInput name) with
    | none => none
    | some b =>
      match evalParamGuards rest rtInput with
      | none => none
      | some (bEnv, nEnv) =>
        some (fun k => if k == name then some b else bEnv k, nEnv)
  | (name, .nat) :: rest =>
    match guardSafeNat (rtInput name) with
    | none => none
    | some n =>
      match evalParamGuards rest rtInput with
      | none => none
      | some (bEnv, nEnv) =>
        some (bEnv, fun k => if k == name then some n else nEnv k)

def evalParsedKernel (pk : ParsedKernel) (rtInput : String → JsRuntimeVal) :
    Option (List (String × JsRuntimeVal)) :=
  match evalParamGuards pk.params rtInput with
  | none => none
  | some (bEnv, nEnv) =>
    mapOpt (fun (outName, expr) =>
      match evalJsGuarded bEnv nEnv expr with
      | some v => some (outName, v)
      | none => none) pk.outputs

theorem evalParamGuards_rejects_bad_bool (params : List (String × ParamTy))
    (rtInput : String → JsRuntimeVal) (name : String)
    (hmem : (name, .bool) ∈ params) (hbad : guardBool (rtInput name) = none) :
    evalParamGuards params rtInput = none := by
  induction params with
  | nil => simp at hmem
  | cons p rest ih =>
    rcases p with ⟨pname, pty⟩
    simp only [List.mem_cons] at hmem
    rcases hmem with heq | htail
    · rcases heq with ⟨rfl, rfl⟩
      simp [evalParamGuards, hbad]
    · cases pty with
      | bool =>
        unfold evalParamGuards
        cases guardBool (rtInput pname) with
        | none => rfl
        | some b => simp [ih htail]
      | nat =>
        unfold evalParamGuards
        cases guardSafeNat (rtInput pname) with
        | none => rfl
        | some n => simp [ih htail]

theorem evalParamGuards_rejects_bad_nat (params : List (String × ParamTy))
    (rtInput : String → JsRuntimeVal) (name : String)
    (hmem : (name, .nat) ∈ params) (hbad : guardSafeNat (rtInput name) = none) :
    evalParamGuards params rtInput = none := by
  induction params with
  | nil => simp at hmem
  | cons p rest ih =>
    rcases p with ⟨pname, pty⟩
    simp only [List.mem_cons] at hmem
    rcases hmem with heq | htail
    · rcases heq with ⟨rfl, rfl⟩
      simp [evalParamGuards, hbad]
    · cases pty with
      | bool =>
        unfold evalParamGuards
        cases guardBool (rtInput pname) with
        | none => rfl
        | some b => simp [ih htail]
      | nat =>
        unfold evalParamGuards
        cases guardSafeNat (rtInput pname) with
        | none => rfl
        | some n => simp [ih htail]

/-- Fail-closed runtime guard soundness: ANY bad bool or out-of-range/non-safe nat rejects the kernel. -/
theorem guarded_kernel_rejects_bad_param (pk : ParsedKernel) (rtInput : String → JsRuntimeVal)
    (hbad : (∃ n, (n, .bool) ∈ pk.params ∧ guardBool (rtInput n) = none) ∨
            (∃ n, (n, .nat) ∈ pk.params ∧ guardSafeNat (rtInput n) = none)) :
    evalParsedKernel pk rtInput = none := by
  unfold evalParsedKernel
  rcases hbad with ⟨n, hm, hb⟩ | ⟨n, hm, hn⟩
  · rw [evalParamGuards_rejects_bad_bool pk.params rtInput n hm hb]
  · rw [evalParamGuards_rejects_bad_nat pk.params rtInput n hm hn]

/-! ## 5. All 18 Production Phase 5 Decision Kernels (Direct String-Tag Outputs) -/

-- 1. OAuth 2.1 Authorization Code Redemption
def exprConsumeCodeReason : CoreExpr :=
  .ite (.not (.bVar "ownerExists")) (.sLit "owner_missing")
  (.ite (.not (.bVar "codeExists")) (.sLit "not_found")
  (.ite (.bVar "spent") (.sLit "already_spent")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "ownerMatch")) (.sLit "owner_missing")
  (.ite (.not (.bVar "genMatch")) (.sLit "generation_revoked")
  (.ite (.not (.bVar "clientMatch")) (.sLit "client_mismatch")
  (.ite (.not (.bVar "redirectMatch")) (.sLit "redirect_mismatch")
  (.ite (.not (.bVar "resourceMatch")) (.sLit "resource_mismatch")
  (.ite (.not (.bVar "pkceMatch")) (.sLit "pkce_mismatch")
  (.sLit "ok"))))))))))

def exprConsumeCodeAccept : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and (.bVar "codeExists")
  (.and (.not (.bVar "spent"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
  (.and (.bVar "ownerMatch")
  (.and (.bVar "genMatch")
  (.and (.bVar "clientMatch")
  (.and (.bVar "redirectMatch")
  (.and (.bVar "resourceMatch")
        (.bVar "pkceMatch")))))))))

def kernelConsumeCode : KernelDecl := {
  name := "verifyConsumeCode"
  params := [
    ("ownerExists", .bool), ("codeExists", .bool), ("spent", .bool),
    ("nowMs", .nat), ("expiresAtMs", .nat), ("ownerMatch", .bool),
    ("genMatch", .bool), ("clientMatch", .bool), ("redirectMatch", .bool),
    ("resourceMatch", .bool), ("pkceMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprConsumeCodeReason),
    ("accept", .bool, exprConsumeCodeAccept),
    ("markSpent", .bool, exprConsumeCodeAccept)
  ]
}

-- 2. OAuth 2.1 Refresh Token Rotation
def exprRotateRefreshReason : CoreExpr :=
  .ite (.not (.bVar "ownerExists")) (.sLit "owner_missing")
  (.ite (.not (.bVar "tokenExists")) (.sLit "not_found")
  (.ite (.not (.bVar "ownerMatch")) (.sLit "owner_missing")
  (.ite (.not (.bVar "clientMatch")) (.sLit "client_mismatch")
  (.ite (.not (.bVar "resourceMatch")) (.sLit "resource_mismatch")
  (.ite (.bVar "spent") (.sLit "replayed")
  (.ite (.bVar "revoked") (.sLit "revoked")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "parentExpiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "genMatch")) (.sLit "generation_revoked")
  (.ite (.not (.bVar "scopeSubset")) (.sLit "scope_escalation")
  (.sLit "ok"))))))))))

def exprRotateRefreshOwned : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and (.bVar "tokenExists")
  (.and (.bVar "ownerMatch")
  (.and (.bVar "clientMatch")
        (.bVar "resourceMatch"))))

def exprRotateRefreshRevokeFamily : CoreExpr :=
  .and exprRotateRefreshOwned (.bVar "spent")

def exprRotateRefreshAccept : CoreExpr :=
  .and exprRotateRefreshOwned
  (.and (.not (.bVar "spent"))
  (.and (.not (.bVar "revoked"))
  (.and (.lt (.nVar "nowMs") (.nVar "parentExpiresAtMs"))
  (.and (.bVar "genMatch")
        (.bVar "scopeSubset")))))

def kernelRotateRefresh : KernelDecl := {
  name := "verifyRotateRefresh"
  params := [
    ("ownerExists", .bool), ("tokenExists", .bool), ("ownerMatch", .bool),
    ("clientMatch", .bool), ("resourceMatch", .bool), ("spent", .bool),
    ("revoked", .bool), ("nowMs", .nat), ("parentExpiresAtMs", .nat),
    ("genMatch", .bool), ("scopeSubset", .bool),
    ("reqAccessExpiresAtMs", .nat), ("reqRefreshExpiresAtMs", .nat)
  ]
  outputs := [
    ("reason", .tag, exprRotateRefreshReason),
    ("accept", .bool, exprRotateRefreshAccept),
    ("revokeFamily", .bool, exprRotateRefreshRevokeFamily),
    ("effectiveAccessExpiresAtMs", .nat, .minNat (.nVar "reqAccessExpiresAtMs") (.nVar "parentExpiresAtMs")),
    ("effectiveRefreshExpiresAtMs", .nat, .minNat (.nVar "reqRefreshExpiresAtMs") (.nVar "parentExpiresAtMs"))
  ]
}

-- 3. Live MCP Capability Authorization
def exprAuthorizeAccess : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and (.bVar "tokenExists")
  (.and (.not (.bVar "revoked"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
  (.and (.bVar "resourceMatch")
  (.and (.bVar "ownerMatch")
  (.and (.bVar "accountMatch")
  (.and (.bVar "libraryMatch")
  (.and (.bVar "genMatch")
        (.bVar "scopeAllowed")))))))))

def kernelAuthorizeAccess : KernelDecl := {
  name := "verifyAuthorizeAccess"
  params := [
    ("ownerExists", .bool), ("tokenExists", .bool), ("revoked", .bool),
    ("nowMs", .nat), ("expiresAtMs", .nat), ("resourceMatch", .bool),
    ("ownerMatch", .bool), ("accountMatch", .bool), ("libraryMatch", .bool),
    ("genMatch", .bool), ("scopeAllowed", .bool)
  ]
  outputs := [
    ("accept", .bool, exprAuthorizeAccess)
  ]
}

-- 4. OpenAPI Compiler Admissibility & Closed Trusted Extension Gate
def exprCompileReason : CoreExpr :=
  .ite (.not (.bVar "allowlisted")) (.sLit "unapproved_operation")
  (.ite (.not (.bVar "originPinned")) (.sLit "origin_not_pinned")
  (.ite (.not (.bVar "supportedSchema")) (.sLit "unsupported_schema")
  (.ite (.not (.bVar "localRefsOnly")) (.sLit "remote_ref_rejected")
  (.ite (.not (.and (.bVar "supportedAuth") (.bVar "authMatchesPolicy"))) (.sLit "unsupported_auth")
  (.ite (.and (.bVar "methodMutating") (.not (.bVar "isWrite"))) (.sLit "effect_method_mismatch")
  (.ite (.and (.bVar "isWrite") (.not (.and (.bVar "allowWrite") (.bVar "explicitWriteApproval")))) (.sLit "write_not_approved")
  (.ite (.and (.bVar "hasExtension") (.not (.and (.bVar "isWrite") (.and (.bVar "extensionTrusted") (.bVar "extensionSpecMatches"))))) (.sLit "trusted_extension_rejected")
  (.sLit "ok"))))))))

def exprCompileAdmissible : CoreExpr :=
  .and (.bVar "allowlisted")
  (.and (.bVar "originPinned")
  (.and (.bVar "supportedSchema")
  (.and (.bVar "localRefsOnly")
  (.and (.and (.bVar "supportedAuth") (.bVar "authMatchesPolicy"))
  (.and (.not (.and (.bVar "methodMutating") (.not (.bVar "isWrite"))))
  (.and (.not (.and (.bVar "isWrite") (.not (.and (.bVar "allowWrite") (.bVar "explicitWriteApproval")))))
        (.not (.and (.bVar "hasExtension") (.not (.and (.bVar "isWrite") (.and (.bVar "extensionTrusted") (.bVar "extensionSpecMatches"))))))))))))

def kernelCompileAdmissible : KernelDecl := {
  name := "verifyCompileAdmissible"
  params := [
    ("allowlisted", .bool), ("originPinned", .bool), ("supportedSchema", .bool),
    ("localRefsOnly", .bool), ("supportedAuth", .bool), ("authMatchesPolicy", .bool),
    ("isWrite", .bool), ("methodMutating", .bool), ("allowWrite", .bool),
    ("explicitWriteApproval", .bool), ("hasExtension", .bool),
    ("extensionTrusted", .bool), ("extensionSpecMatches", .bool)
  ]
  outputs := [
    ("reason", .tag, exprCompileReason),
    ("admissible", .bool, exprCompileAdmissible)
  ]
}

-- 5. Upstream OAuth 2.0 PKCE + RFC 9207 Callback Gate
def exprUpstreamCallbackReason : CoreExpr :=
  .ite (.not (.bVar "pendingExists")) (.sLit "not_found")
  (.ite (.bVar "spent") (.sLit "already_spent")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "providerMatch")) (.sLit "provider_mismatch")
  (.ite (.not (.bVar "issuerMatch")) (.sLit "issuer_mismatch")
  (.ite (.not (.bVar "cookieMatch")) (.sLit "cookie_mismatch")
  (.ite (.not (.bVar "genMatch")) (.sLit "generation_revoked")
  (.ite (.not (.bVar "issParamOk")) (.sLit "issuer_param_mismatch")
  (.ite (.not (.bVar "scopeWithinRequested")) (.sLit "scope_escalation")
  (.sLit "ok")))))))))

def exprUpstreamCallbackAccept : CoreExpr :=
  .and (.bVar "pendingExists")
  (.and (.not (.bVar "spent"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
  (.and (.bVar "providerMatch")
  (.and (.bVar "issuerMatch")
  (.and (.bVar "cookieMatch")
  (.and (.bVar "genMatch")
  (.and (.bVar "issParamOk")
        (.bVar "scopeWithinRequested"))))))))

def kernelUpstreamCallback : KernelDecl := {
  name := "verifyUpstreamCallback"
  params := [
    ("pendingExists", .bool), ("spent", .bool), ("nowMs", .nat), ("expiresAtMs", .nat),
    ("providerMatch", .bool), ("issuerMatch", .bool), ("cookieMatch", .bool),
    ("genMatch", .bool), ("issParamOk", .bool), ("scopeWithinRequested", .bool)
  ]
  outputs := [
    ("reason", .tag, exprUpstreamCallbackReason),
    ("accept", .bool, exprUpstreamCallbackAccept),
    ("markSpent", .bool, exprUpstreamCallbackAccept)
  ]
}

-- 6. Upstream Refresh CAS + Cross-Isolate Adoption
def exprUpstreamRefreshActionTag : CoreExpr :=
  .ite (.not (.bVar "credExists")) (.sLit "fail_closed_no_mutation")
  (.ite (.not (.bVar "active")) (.sLit "fail_closed_no_mutation")
  (.ite (.not (.bVar "upstreamOk"))
    (.ite (.and (.bVar "otherIsolateRotated") (.bVar "latestActiveAndFresh"))
      (.sLit "adopt_latest")
      (.sLit "invalidate_and_fail"))
  (.ite (.not (.bVar "scopeWithinGranted")) (.sLit "invalidate_and_fail")
  (.ite (.not (.bVar "versionMatch"))
    (.ite (.bVar "latestActiveAndFresh") (.sLit "adopt_latest") (.sLit "fail_closed_no_mutation"))
  (.sLit "commit_cas")))))

def exprUpstreamRefreshCommit : CoreExpr :=
  .and (.bVar "credExists")
  (.and (.bVar "active")
  (.and (.bVar "upstreamOk")
  (.and (.bVar "scopeWithinGranted")
        (.bVar "versionMatch"))))

def exprUpstreamRefreshAdopt : CoreExpr :=
  .and (.bVar "credExists")
  (.and (.bVar "active")
  (.or (.and (.not (.bVar "upstreamOk")) (.and (.bVar "otherIsolateRotated") (.bVar "latestActiveAndFresh")))
       (.and (.bVar "upstreamOk") (.and (.bVar "scopeWithinGranted") (.and (.not (.bVar "versionMatch")) (.bVar "latestActiveAndFresh"))))))

def exprUpstreamRefreshInvalidate : CoreExpr :=
  .and (.bVar "credExists")
  (.and (.bVar "active")
  (.or (.and (.not (.bVar "upstreamOk")) (.not (.and (.bVar "otherIsolateRotated") (.bVar "latestActiveAndFresh"))))
       (.and (.bVar "upstreamOk") (.not (.bVar "scopeWithinGranted")))))

def kernelUpstreamRefreshCas : KernelDecl := {
  name := "verifyUpstreamRefreshCas"
  params := [
    ("credExists", .bool), ("active", .bool), ("versionMatch", .bool),
    ("scopeWithinGranted", .bool), ("upstreamOk", .bool),
    ("otherIsolateRotated", .bool), ("latestActiveAndFresh", .bool)
  ]
  outputs := [
    ("action", .tag, exprUpstreamRefreshActionTag),
    ("commitCas", .bool, exprUpstreamRefreshCommit),
    ("adoptLatest", .bool, exprUpstreamRefreshAdopt),
    ("shouldInvalidate", .bool, exprUpstreamRefreshInvalidate)
  ]
}

-- 7. Composed Mediated Dispatch & Outcome Kernel
def exprPreDispatchPermit : CoreExpr :=
  .and (.bVar "compiledAdmissible")
  (.and (.bVar "downstreamAuthorized")
  (.and (.bVar "inputSchemaValid")
  (.and (.not (.bVar "backoffActive"))
  (.and (.bVar "upstreamCredActive")
  (.and (.bVar "upstreamIssuerMatch")
  (.and (.lt (.nVar "upstreamNowMs") (.nVar "upstreamExpiresAtMs"))
        (.bVar "upstreamScopeOk")))))))

def exprIsHttp2xx : CoreExpr :=
  .and (.le (.nLit 200) (.nVar "httpStatus")) (.lt (.nVar "httpStatus") (.nLit 300))

def exprDispatchOutcomeTag : CoreExpr :=
  .ite (.not exprPreDispatchPermit) (.sLit "rejected_before_dispatch")
  (.ite (.bVar "transportTimedOut")
    (.ite (.bVar "isWrite") (.sLit "write_outcome_unknown") (.sLit "upstream_error"))
  (.ite (.eqNat (.nVar "httpStatus") (.nLit 412)) (.sLit "upstream_conflict_412")
  (.ite (.eqNat (.nVar "httpStatus") (.nLit 409)) (.sLit "upstream_locked_409")
  (.ite exprIsHttp2xx
    (.ite (.bVar "responseSchemaValid") (.sLit "ok_normalized") (.sLit "response_schema_mismatch"))
  (.sLit "upstream_error")))))

def kernelMediatedDispatch : KernelDecl := {
  name := "verifyMediatedDispatch"
  params := [
    ("compiledAdmissible", .bool), ("downstreamAuthorized", .bool),
    ("inputSchemaValid", .bool), ("backoffActive", .bool),
    ("upstreamCredActive", .bool), ("upstreamIssuerMatch", .bool),
    ("upstreamNowMs", .nat), ("upstreamExpiresAtMs", .nat),
    ("upstreamScopeOk", .bool), ("isWrite", .bool),
    ("transportTimedOut", .bool), ("httpStatus", .nat),
    ("responseSchemaValid", .bool)
  ]
  outputs := [
    ("preDispatchPermit", .bool, exprPreDispatchPermit),
    ("dispatchCount", .nat, .ite exprPreDispatchPermit (.nLit 1) (.nLit 0)),
    ("outcome", .tag, exprDispatchOutcomeTag)
  ]
}

-- 8. Store Transition: Consent Consumption & Code Minting
def exprConsentSessionValid : CoreExpr :=
  .and (.bVar "sessionExists")
  (.and (.not (.bVar "sessionRevoked"))
  (.and (.lt (.nVar "nowMs") (.nVar "sessionExpiresAtMs"))
  (.and (.bVar "sessionOwnerMatch")
        (.bVar "sessionGenMatch"))))

def exprConsumeConsentReason : CoreExpr :=
  .ite (.not (.bVar "ownerExists")) (.sLit "owner_missing")
  (.ite (.not exprConsentSessionValid) (.sLit "session_mismatch")
  (.ite (.not (.bVar "txExists")) (.sLit "not_found")
  (.ite (.bVar "txSpent") (.sLit "already_spent")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "txExpiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "txGenMatch")) (.sLit "generation_revoked")
  (.ite (.not (.bVar "csrfMatch")) (.sLit "csrf_mismatch")
  (.ite (.not (.and (.bVar "txSessionMatch") (.bVar "txOwnerMatch"))) (.sLit "session_mismatch")
  (.sLit "ok"))))))))

def exprConsumeConsentAccept : CoreExpr :=
  .and (.bVar "ownerExists")
  (.and exprConsentSessionValid
  (.and (.bVar "txExists")
  (.and (.not (.bVar "txSpent"))
  (.and (.lt (.nVar "nowMs") (.nVar "txExpiresAtMs"))
  (.and (.bVar "txGenMatch")
  (.and (.bVar "csrfMatch")
  (.and (.bVar "txSessionMatch")
        (.bVar "txOwnerMatch"))))))))

def kernelConsumeConsent : KernelDecl := {
  name := "verifyConsumeConsent"
  params := [
    ("ownerExists", .bool), ("sessionExists", .bool), ("sessionRevoked", .bool),
    ("nowMs", .nat), ("sessionExpiresAtMs", .nat), ("sessionOwnerMatch", .bool),
    ("sessionGenMatch", .bool), ("txExists", .bool), ("txSpent", .bool),
    ("txExpiresAtMs", .nat), ("txGenMatch", .bool), ("csrfMatch", .bool),
    ("txSessionMatch", .bool), ("txOwnerMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprConsumeConsentReason),
    ("accept", .bool, exprConsumeConsentAccept),
    ("markSpent", .bool, exprConsumeConsentAccept)
  ]
}

-- 9. Store Transition: OAuth 1.0a Pending Consumption
def exprConsumeOAuth1Reason : CoreExpr :=
  .ite (.not (.bVar "pendingExists")) (.sLit "not_found")
  (.ite (.bVar "spent") (.sLit "already_spent")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "cookieMatch")) (.sLit "cookie_mismatch")
  (.sLit "ok"))))

def exprConsumeOAuth1Accept : CoreExpr :=
  .and (.bVar "pendingExists")
  (.and (.not (.bVar "spent"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
        (.bVar "cookieMatch")))

def kernelConsumeOAuth1Pending : KernelDecl := {
  name := "verifyConsumeOAuth1Pending"
  params := [
    ("pendingExists", .bool), ("spent", .bool),
    ("nowMs", .nat), ("expiresAtMs", .nat), ("cookieMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprConsumeOAuth1Reason),
    ("accept", .bool, exprConsumeOAuth1Accept),
    ("markSpent", .bool, exprConsumeOAuth1Accept)
  ]
}

-- 10. Store Transition: Form CSRF Consumption
def exprConsumeFormCsrfReason : CoreExpr :=
  .ite (.not (.bVar "csrfExists")) (.sLit "not_found")
  (.ite (.bVar "spent") (.sLit "already_spent")
  (.ite (.not (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))) (.sLit "expired")
  (.ite (.not (.bVar "purposeMatch")) (.sLit "purpose_mismatch")
  (.ite (.not (.bVar "cookieMatch")) (.sLit "cookie_mismatch")
  (.sLit "ok")))))

def exprConsumeFormCsrfAccept : CoreExpr :=
  .and (.bVar "csrfExists")
  (.and (.not (.bVar "spent"))
  (.and (.lt (.nVar "nowMs") (.nVar "expiresAtMs"))
  (.and (.bVar "purposeMatch")
        (.bVar "cookieMatch"))))

def kernelConsumeFormCsrf : KernelDecl := {
  name := "verifyConsumeFormCsrf"
  params := [
    ("csrfExists", .bool), ("spent", .bool), ("nowMs", .nat),
    ("expiresAtMs", .nat), ("purposeMatch", .bool), ("cookieMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprConsumeFormCsrfReason),
    ("accept", .bool, exprConsumeFormCsrfAccept),
    ("markSpent", .bool, exprConsumeFormCsrfAccept)
  ]
}

-- 11. Store Transition: Single-Owner Enroll vs Reauth Binding
def exprBindOwnerReason : CoreExpr :=
  .ite (.bVar "isEnroll")
    (.ite (.bVar "ownerExists") (.sLit "already_enrolled") (.sLit "ok"))
    (.ite (.not (.bVar "ownerExists")) (.sLit "owner_missing")
    (.ite (.not (.bVar "ownerMatch")) (.sLit "owner_mismatch")
    (.ite (.not (.bVar "genMatch")) (.sLit "generation_revoked")
    (.sLit "ok"))))

def exprBindOwnerAccept : CoreExpr :=
  .ite (.bVar "isEnroll")
    (.not (.bVar "ownerExists"))
    (.and (.bVar "ownerExists") (.and (.bVar "ownerMatch") (.bVar "genMatch")))

def kernelBindOwner : KernelDecl := {
  name := "verifyBindOwner"
  params := [
    ("isEnroll", .bool), ("ownerExists", .bool),
    ("ownerMatch", .bool), ("genMatch", .bool)
  ]
  outputs := [
    ("reason", .tag, exprBindOwnerReason),
    ("accept", .bool, exprBindOwnerAccept)
  ]
}

-- 12. Store Transition: Safe Monotonic Revocation Generation / Version Advance
def exprRevocationGenAllow : CoreExpr :=
  .and (.le (.nLit 1) (.nVar "currentGen")) (.lt (.nVar "currentGen") (.nLit MAX_SAFE_INT))

def kernelRevocationGenAdvance : KernelDecl := {
  name := "verifyRevocationGenAdvance"
  params := [
    ("currentGen", .nat)
  ]
  outputs := [
    ("allow", .bool, exprRevocationGenAllow),
    ("nextGen", .nat, .ite exprRevocationGenAllow (.addSafe (.nVar "currentGen") (.nLit 1)) (.nVar "currentGen"))
  ]
}

-- 13. Store Transition: Bounded Anonymous Growth Capacity
def kernelPendingCapacity : KernelDecl := {
  name := "verifyPendingCapacity"
  params := [
    ("activeCount", .nat), ("maxAllowed", .nat)
  ]
  outputs := [
    ("allow", .bool, .lt (.nVar "activeCount") (.nVar "maxAllowed"))
  ]
}

-- 14. Upstream Token Freshness With Safe Skew Addition
def kernelTokenFreshWithSkew : KernelDecl := {
  name := "verifyTokenFreshWithSkew"
  params := [
    ("nowMs", .nat), ("skewMs", .nat), ("expiresAtMs", .nat)
  ]
  outputs := [
    ("fresh", .bool, .lt (.addSafe (.nVar "nowMs") (.nVar "skewMs")) (.nVar "expiresAtMs")),
    ("effectiveCheckMs", .nat, .addSafe (.nVar "nowMs") (.nVar "skewMs"))
  ]
}

-- 15. MCP Streamable HTTP Ingress Gate
def exprMcpIngressReason : CoreExpr :=
  .ite (.bVar "hasForbiddenQuerySecret") (.sLit "query_secret_forbidden")
  (.ite (.and (.bVar "originPresent") (.or (.bVar "originIsNull") (.not (.bVar "originAllowed")))) (.sLit "forbidden_origin")
  (.ite (.not (.bVar "isPostMethod")) (.sLit "method_not_allowed")
  (.ite (.not (.bVar "hasAuthHeader")) (.sLit "unauthorized")
  (.ite (.not (.bVar "bearerFormatValid")) (.sLit "invalid_token")
  (.sLit "ok")))))

def exprMcpIngressAccept : CoreExpr :=
  .and (.not (.bVar "hasForbiddenQuerySecret"))
  (.and (.not (.and (.bVar "originPresent") (.or (.bVar "originIsNull") (.not (.bVar "originAllowed")))))
  (.and (.bVar "isPostMethod")
  (.and (.bVar "hasAuthHeader")
        (.bVar "bearerFormatValid"))))

def kernelMcpRequestGate : KernelDecl := {
  name := "verifyMcpRequestGate"
  params := [
    ("hasForbiddenQuerySecret", .bool), ("originPresent", .bool),
    ("originIsNull", .bool), ("originAllowed", .bool),
    ("isPostMethod", .bool), ("hasAuthHeader", .bool), ("bearerFormatValid", .bool)
  ]
  outputs := [
    ("reason", .tag, exprMcpIngressReason),
    ("accept", .bool, exprMcpIngressAccept)
  ]
}

-- 16. Compiler / Parser Resource-Bound Kernel
def exprSchemaBoundsReason : CoreExpr :=
  .ite (.not (.le (.nVar "depth") (.nLit 8))) (.sLit "schema_depth_exceeded")
  (.ite (.not (.le (.nVar "nodeCount") (.nLit 1024))) (.sLit "schema_node_budget_exceeded")
  (.ite (.bVar "hasUnsupportedCombinator") (.sLit "unsupported_schema_combinator")
  (.ite (.bVar "hasRemoteRef") (.sLit "remote_ref_rejected")
  (.ite (.bVar "hasCycle") (.sLit "cyclic_ref_rejected")
  (.ite (.not (.le (.nVar "propCount") (.nLit 64))) (.sLit "too_many_properties")
  (.ite (.not (.le (.nVar "maxItems") (.nLit 200))) (.sLit "max_items_exceeded")
  (.ite (.not (.le (.nVar "patternLen") (.nLit 128))) (.sLit "pattern_too_long")
  (.ite (.not (.bVar "patternSafe")) (.sLit "unsafe_regex_pattern")
  (.sLit "ok")))))))))

def exprSchemaBoundsAccept : CoreExpr :=
  .and (.le (.nVar "depth") (.nLit 8))
  (.and (.le (.nVar "nodeCount") (.nLit 1024))
  (.and (.not (.bVar "hasUnsupportedCombinator"))
  (.and (.not (.bVar "hasRemoteRef"))
  (.and (.not (.bVar "hasCycle"))
  (.and (.le (.nVar "propCount") (.nLit 64))
  (.and (.le (.nVar "maxItems") (.nLit 200))
  (.and (.le (.nVar "patternLen") (.nLit 128))
        (.bVar "patternSafe"))))))))

def kernelSchemaBounds : KernelDecl := {
  name := "verifySchemaBounds"
  params := [
    ("depth", .nat), ("nodeCount", .nat), ("hasUnsupportedCombinator", .bool),
    ("hasRemoteRef", .bool), ("hasCycle", .bool), ("propCount", .nat),
    ("maxItems", .nat), ("patternLen", .nat), ("patternSafe", .bool)
  ]
  outputs := [
    ("reason", .tag, exprSchemaBoundsReason),
    ("accept", .bool, exprSchemaBoundsAccept)
  ]
}

-- 17. Local Setup Installer Policy Kernel (`scripts/setup-local.mjs`)
def exprSetupPolicyReason : CoreExpr :=
  .ite (.not (.or (.bVar "originIsHttps") (.bVar "originIsLoopbackHttp"))) (.sLit "invalid_origin_scheme")
  (.ite (.not (.bVar "originCanonicalBare")) (.sLit "non_canonical_origin")
  (.ite (.not (.bVar "listenHostLoopback")) (.sLit "non_loopback_bind")
  (.ite (.not (.and (.le (.nLit 1) (.nVar "listenPort")) (.le (.nVar "listenPort") (.nLit 65535)))) (.sLit "invalid_listen_port")
  (.ite (.not (.bVar "dbPathSafe")) (.sLit "unsafe_db_path")
  (.ite (.and (.bVar "rotateBootstrapOnly") (.not (.bVar "envFileExists"))) (.sLit "missing_env_for_rotate")
  (.ite (.and (.not (.bVar "rotateBootstrapOnly")) (.not (.eqNat (.nVar "storageKeyBytes") (.nLit 32)))) (.sLit "invalid_storage_key_length")
  (.sLit "ok")))))))

def exprSetupPolicyAccept : CoreExpr :=
  .and (.or (.bVar "originIsHttps") (.bVar "originIsLoopbackHttp"))
  (.and (.bVar "originCanonicalBare")
  (.and (.bVar "listenHostLoopback")
  (.and (.and (.le (.nLit 1) (.nVar "listenPort")) (.le (.nVar "listenPort") (.nLit 65535)))
  (.and (.bVar "dbPathSafe")
  (.and (.not (.and (.bVar "rotateBootstrapOnly") (.not (.bVar "envFileExists"))))
        (.not (.and (.not (.bVar "rotateBootstrapOnly")) (.not (.eqNat (.nVar "storageKeyBytes") (.nLit 32))))))))))

def kernelSetupPolicy : KernelDecl := {
  name := "verifySetupPolicy"
  params := [
    ("originIsHttps", .bool), ("originIsLoopbackHttp", .bool),
    ("originCanonicalBare", .bool), ("listenHostLoopback", .bool),
    ("listenPort", .nat), ("dbPathSafe", .bool),
    ("rotateBootstrapOnly", .bool), ("envFileExists", .bool),
    ("storageKeyBytes", .nat)
  ]
  outputs := [
    ("reason", .tag, exprSetupPolicyReason),
    ("accept", .bool, exprSetupPolicyAccept),
    ("preserveExistingSecrets", .bool, .bVar "rotateBootstrapOnly")
  ]
}

-- 18. Compiler Wizard Output Bundle Policy Kernel (`scripts/compile-wizard.mjs`)
def exprWizardBundleReason : CoreExpr :=
  .ite (.not (.and (.le (.nLit 1) (.nVar "opCount")) (.le (.nVar "opCount") (.nLit 64)))) (.sLit "invalid_operation_count")
  (.ite (.bVar "hasKvBinding") (.sLit "kv_binding_forbidden")
  (.ite (.not (.bVar "usesSqliteDo")) (.sLit "sqlite_do_required")
  (.ite (.bVar "hasEmbeddedPlaintextSecret") (.sLit "embedded_secret_forbidden")
  (.ite (.and (.bVar "hasWriteOp") (.not (.bVar "allowWritePolicy"))) (.sLit "unapproved_write_in_bundle")
  (.sLit "ok")))))

def exprWizardBundleAccept : CoreExpr :=
  .and (.and (.le (.nLit 1) (.nVar "opCount")) (.le (.nVar "opCount") (.nLit 64)))
  (.and (.not (.bVar "hasKvBinding"))
  (.and (.bVar "usesSqliteDo")
  (.and (.not (.bVar "hasEmbeddedPlaintextSecret"))
        (.not (.and (.bVar "hasWriteOp") (.not (.bVar "allowWritePolicy")))))))

def kernelWizardBundlePolicy : KernelDecl := {
  name := "verifyWizardBundlePolicy"
  params := [
    ("opCount", .nat), ("hasKvBinding", .bool), ("usesSqliteDo", .bool),
    ("hasEmbeddedPlaintextSecret", .bool), ("hasWriteOp", .bool), ("allowWritePolicy", .bool)
  ]
  outputs := [
    ("reason", .tag, exprWizardBundleReason),
    ("accept", .bool, exprWizardBundleAccept)
  ]
}

def allPhase5Kernels : List KernelDecl := [
  kernelConsumeCode,
  kernelRotateRefresh,
  kernelAuthorizeAccess,
  kernelCompileAdmissible,
  kernelUpstreamCallback,
  kernelUpstreamRefreshCas,
  kernelMediatedDispatch,
  kernelConsumeConsent,
  kernelConsumeOAuth1Pending,
  kernelConsumeFormCsrf,
  kernelBindOwner,
  kernelRevocationGenAdvance,
  kernelPendingCapacity,
  kernelTokenFreshWithSkew,
  kernelMcpRequestGate,
  kernelSchemaBounds,
  kernelSetupPolicy,
  kernelWizardBundlePolicy
]

/-! ## 6. Pure-Kernel Decidable Well-Formedness & Actual Emitted Module Roundtrip Proof -/

def wellFormedJsB : JsExpr → Bool
  | .jsBool _ => true
  | .jsNat n => Nat.ble n MAX_SAFE_INT
  | .jsTag s => validTagChars s.toList
  | .jsBoolId name => validIdentChars name.toList
  | .jsNatId name => validIdentChars name.toList
  | .jsBang e => wellFormedJsB e
  | .jsAnd a b | .jsOr a b | .jsLt a b | .jsLe a b
  | .jsEqNat a b | .jsMathMin a b | .jsSafeAdd a b => wellFormedJsB a && wellFormedJsB b
  | .jsTernary c t f => wellFormedJsB c && wellFormedJsB t && wellFormedJsB f

theorem wellFormedJs_of_bool (e : JsExpr) (h : wellFormedJsB e = true) : WellFormedJs e := by
  induction e with
  | jsBool _ => trivial
  | jsNat n => exact Nat.le_of_ble_eq_true h
  | jsTag s => exact h
  | jsBoolId _ => exact h
  | jsNatId _ => exact h
  | jsBang _ ih => exact ih h
  | jsAnd _ _ iha ihb | jsOr _ _ iha ihb | jsLt _ _ iha ihb | jsLe _ _ iha ihb
  | jsEqNat _ _ iha ihb | jsMathMin _ _ iha ihb | jsSafeAdd _ _ iha ihb =>
    simp only [wellFormedJsB, Bool.and_eq_true] at h
    exact ⟨iha h.1, ihb h.2⟩
  | jsTernary _ _ _ ihc iht ihf =>
    simp only [wellFormedJsB, Bool.and_eq_true] at h
    exact ⟨ihc h.1.1, iht h.1.2, ihf h.2⟩

def wellFormedKernelB (k : KernelDecl) : Bool :=
  validIdentChars k.name.toList &&
  k.params.all (fun p => validIdentChars p.1.toList) &&
  k.outputs.all (fun o => validIdentChars o.1.toList && wellFormedJsB (lowerExpr o.2.2))

theorem wellFormedKernel_of_bool (k : KernelDecl) (h : wellFormedKernelB k = true) :
    WellFormedKernel k := by
  unfold wellFormedKernelB at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  refine ⟨h.1.1, fun p hp => h.1.2 p hp, fun o ho => ?_⟩
  have h1 := h.2 o ho
  exact ⟨h1.1, wellFormedJs_of_bool _ h1.2⟩

theorem allPhase5Kernels_wellFormed :
    ∀ k ∈ allPhase5Kernels, WellFormedKernel k := by
  have hall : allPhase5Kernels.all wellFormedKernelB = true := by decide
  intro k hk
  exact wellFormedKernel_of_bool k (List.all_eq_true.mp hall k hk)

/-- Pure kernel proof (standard Lean foundations only!) that the ACTUAL 18-kernel emitted module roundtrips! -/
theorem allPhase5Kernels_module_roundtrip :
    parseModuleLines (renderModuleLines allPhase5Kernels) =
      allPhase5Kernels.map expectedParsedKernel :=
  parseModuleLines_renderModuleLines allPhase5Kernels allPhase5Kernels_wellFormed

#print axioms lowerExpr_correct
#print axioms lexJsString_printTokens
#print axioms parseJsString_renderJsString
#print axioms evalJsGuarded_preserves_js
#print axioms parsed_expr_eval_preserves_core
#print axioms parseGuardLine_renderGuardLine
#print axioms parseOutputLine_renderOutputLine
#print axioms parseKernelFnHeader_renderKernelFnHeader
#print axioms parseKernelBodyFromLines_render
#print axioms parseModuleLines_renderModuleLines
#print axioms allPhase5Kernels_module_roundtrip
#print axioms guarded_kernel_rejects_bad_param
#print axioms safeAddNat_le_max
#print axioms safeAddNat_exact

def renderModuleString (ks : List KernelDecl) : String :=
  String.intercalate "\n" (renderModuleLines ks)

end Xeno.VerifiedSyntax

def main (args : List String) : IO Unit := do
  let content := Xeno.VerifiedSyntax.renderModuleString Xeno.VerifiedSyntax.allPhase5Kernels
  match args with
  | [outPath] => IO.FS.writeFile outPath content
  | _ => IO.print content
