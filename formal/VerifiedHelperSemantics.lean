/-
  XENO / XENOMORPH — Phase 8 Proved Emitted-Helper Operational Semantics & Roundtrip
  BSD-3-Clause, Copyright (c) 2026 Park Junhu.

  Closes the Phase 7 residual where `proved-impl.ts` / `proved-sql-complete.ts` helper
  bodies were emitted without a mechanized syntax roundtrip & emitted-code operational
  semantics proof.

  Formalizes four executable TypeScript helper forms with:
    1. Concrete TypeScript syntax printer (`render*`)
    2. Concrete TypeScript syntax parser (`parse*`)
    3. Pure-kernel printer/parser roundtrip theorem (`parse(render(h)) = some h`)
    4. Operational semantics (`eval*`) proved directly over the PARSED emitted TypeScript:
       - `escapeHtmlProvedHelper` (CharMapFn: emitted `for`-loop HTML escaper)
       - `isSafePathSegmentProvedHelper` (CharPredFn: emitted `for`-loop path guard)
       - `isSafeReturnToProvedHelper` (CharPredFn: emitted `return_to` validator)
       - `classifyZoteroStatusProvedHelper` (StatusTableFn: emitted HTTP status classifier)
       - `verifySwagger2SpecHelper` (DecisionFn: Swagger 2.0 safety gate)
       - `verifyOAuth1CallbackHelper` (DecisionFn: Zotero OAuth 1.0a callback + secret gate)
       - `verifyZenodoPublishHelper` (DecisionFn: Zenodo sandbox-only DOI publish gate)
       - `verifySecondaryRowHelper` (DecisionFn: secondary SQLite row fail-closed gate)

  Emits `src/verified/proved-helpers.ts` directly via:
    `lean --run formal/VerifiedHelperSemantics.lean src/verified/proved-helpers.ts`

  All proofs check in Lean 4's pure kernel using standard foundations only.
-/

namespace Xeno.VerifiedHelperSemantics

def MAX_SAFE_INT : Nat := 9007199254740991

/-! ## 0. Pure-Kernel String / List Utilities -/

def startsWithChars : List Char → List Char → Bool
  | [], _ => true
  | p :: ps, x :: xs => (p == x) && startsWithChars ps xs
  | _ :: _, [] => false

def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], xs => some xs
  | p :: ps, x :: xs => if p == x then stripPrefixChars ps xs else none
  | _ :: _, [] => none

theorem stripPrefixChars_append (p xs : List Char) :
    stripPrefixChars p (p ++ xs) = some xs := by
  induction p with
  | nil => rfl
  | cons c cs ih => simp [stripPrefixChars, ih]

def stripPrefixStr (pref s : String) : Option String :=
  (stripPrefixChars pref.toList s.toList).map String.ofList

def stripSuffixStr (suf s : String) : Option String :=
  (stripPrefixChars suf.toList.reverse s.toList.reverse).map (fun r => String.ofList r.reverse)

theorem stripPrefixStr_append (p s : String) :
    stripPrefixStr p (p ++ s) = some s := by
  unfold stripPrefixStr
  rw [String.toList_append, stripPrefixChars_append]
  simp [String.ofList_toList]

theorem stripSuffixStr_append (s suf : String) :
    stripSuffixStr suf (s ++ suf) = some s := by
  unfold stripSuffixStr
  have h : (s ++ suf).toList.reverse = suf.toList.reverse ++ s.toList.reverse := by
    rw [String.toList_append, List.reverse_append]
  rw [h, stripPrefixChars_append]
  simp [String.ofList_toList]

def stripWrapStr (pref suf s : String) : Option String :=
  match stripPrefixStr pref s with
  | none => none
  | some rest => stripSuffixStr suf rest

theorem stripWrapStr_exact (pref mid suf : String) :
    stripWrapStr pref suf (pref ++ mid ++ suf) = some mid := by
  unfold stripWrapStr
  rw [String.append_assoc, stripPrefixStr_append]
  exact stripSuffixStr_append mid suf

def mapOpt {α β : Type} (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | x :: xs =>
    match f x, mapOpt f xs with
    | some y, some ys => some (y :: ys)
    | _, _ => none

theorem mapOpt_map {α β : Type} (f : α → β) (g : β → Option α)
    (xs : List α) (h : ∀ x ∈ xs, g (f x) = some x) :
    mapOpt g (xs.map f) = some xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    have hx := h x (by simp)
    have hxs : ∀ y ∈ xs, g (f y) = some y := fun y hy => h y (by simp [hy])
    simp [mapOpt, hx, ih hxs]

def splitOnceChars (sep : Char) : List Char → Option (List Char × List Char)
  | [] => none
  | c :: cs =>
    if c == sep then some ([], cs)
    else
      match splitOnceChars sep cs with
      | none => none
      | some (lhs, rhs) => some (c :: lhs, rhs)

theorem splitOnceChars_append (sep : Char) (a b : List Char) (hno : ∀ c ∈ a, c ≠ sep) :
    splitOnceChars sep (a ++ sep :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitOnceChars]
  | cons c cs ih =>
    have hc : c ≠ sep := hno c (by simp)
    have hcs : ∀ x ∈ cs, x ≠ sep := fun x hx => hno x (by simp [hx])
    simp [splitOnceChars, hc, ih hcs]

def splitByStr (sep : String) (s : String) : Option (String × String) :=
  let rec go (acc : List Char) (rem : List Char) : Option (List Char × List Char) :=
    match stripPrefixChars sep.toList rem with
    | some rhs => some (acc.reverse, rhs)
    | none =>
      match rem with
      | [] => none
      | c :: cs => go (c :: acc) cs
  match go [] s.toList with
  | none => none
  | some (lhs, rhs) => some (String.ofList lhs, String.ofList rhs)

def isAsciiWhitespace (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\r' || c == '\n'

def isAsciiControl (c : Char) : Bool :=
  c.toNat < 32 || c.toNat == 127

def hasAdjacentChars (a b : Char) : List Char → Bool
  | x :: y :: rest => (x == a && y == b) || hasAdjacentChars a b (y :: rest)
  | _ => false

def parseNatDigits (cs : List Char) : Option Nat :=
  let rec go (acc : Nat) : List Char → Option Nat
    | [] => some acc
    | c :: rest =>
      if '0' ≤ c && c ≤ '9' then go (acc * 10 + (c.toNat - '0'.toNat)) rest
      else none
  match cs with
  | [] => none
  | _ => go 0 cs

def parseNatStr (s : String) : Option Nat :=
  parseNatDigits s.toList

def parseBoolStr (s : String) : Option Bool :=
  if s == "true" then some true
  else if s == "false" then some false
  else none

def escapeTsCharLit (c : Char) : String :=
  if c == '"' then "\\\""
  else if c == '\\' then "\\\\"
  else String.ofList [c]

def parseTsCharLit (s : String) : Option Char :=
  if s == "\\\"" then some '"'
  else if s == "\\\\" then some '\\'
  else
    match s.toList with
    | [c] => if c != '"' && c != '\\' then some c else none
    | _ => none

theorem parseTsCharLit_escape (c : Char) :
    parseTsCharLit (escapeTsCharLit c) = some c := by
  unfold escapeTsCharLit parseTsCharLit
  split
  · rename_i h; simp [eq_of_beq h]
  · rename_i h1
    split
    · rename_i h2; simp [eq_of_beq h2]
    · rename_i h2
      have hne1 : c ≠ '"' := fun heq => h1 (by simp [heq])
      have hne2 : c ≠ '\\' := fun heq => h2 (by simp [heq])
      have hs1 : String.singleton c ≠ "\\\"" := by
        intro heq; have := congrArg String.toList heq; simp at this
      have hs2 : String.singleton c ≠ "\\\\" := by
        intro heq; have := congrArg String.toList heq; simp at this
      simp [hs1, hs2, hne1, hne2]

/-! ## 1. Form A: Character-by-Character String Transformer (`CharMapFn`) -/

structure CharMapRule where
  src : Char
  dst : String
  deriving DecidableEq, Repr

structure CharMapFn where
  fnName : String
  rules : List CharMapRule
  deriving DecidableEq, Repr

def lookupCharRule : List CharMapRule → Char → List Char
  | [], c => [c]
  | r :: rs, c => if c == r.src then r.dst.toList else lookupCharRule rs c

def evalCharMap (fn : CharMapFn) : List Char → List Char
  | [] => []
  | c :: cs => lookupCharRule fn.rules c ++ evalCharMap fn cs

def renderCharMapRuleLine (r : CharMapRule) : String :=
  "    if (c === \"" ++ escapeTsCharLit r.src ++ "\") { out += \"" ++ r.dst ++ "\"; continue; }"

def parseCharMapRuleLine (line : String) : Option CharMapRule :=
  match stripWrapStr "    if (c === \"" "\"; continue; }" line with
  | none => none
  | some inner =>
    match splitByStr "\") { out += \"" inner with
    | none => none
    | some (charLit, dst) =>
      match parseTsCharLit charLit with
      | none => none
      | some c => some { src := c, dst := dst }

def renderCharMapFnLines (fn : CharMapFn) : List String :=
  [ "export function " ++ fn.fnName ++ "(input: string): string {",
    "  let out = \"\";",
    "  for (let i = 0; i < input.length; i++) {",
    "    const c = input[i]!;" ] ++
  fn.rules.map renderCharMapRuleLine ++
  [ "    out += c;",
    "  }",
    "  return out;",
    "}" ]

def parseCharMapFnLines (lines : List String) : Option CharMapFn :=
  match lines with
  | l0 :: l1 :: l2 :: l3 :: rest =>
    if l1 == "  let out = \"\";" &&
       l2 == "  for (let i = 0; i < input.length; i++) {" &&
       l3 == "    const c = input[i]!;" then
      match stripWrapStr "export function " "(input: string): string {" l0 with
      | none => none
      | some fnName =>
        let rev := rest.reverse
        match rev with
        | "}" :: "  return out;" :: "  }" :: "    out += c;" :: revRules =>
          match mapOpt parseCharMapRuleLine revRules.reverse with
          | some rules => some { fnName := fnName, rules := rules }
          | none => none
        | _ => none
    else
      none
  | _ => none

def escapeHtmlHelperSpec : CharMapFn := {
  fnName := "escapeHtmlProvedHelper"
  rules := [
    { src := '&', dst := "&amp;" },
    { src := '<', dst := "&lt;" },
    { src := '>', dst := "&gt;" },
    { src := '"', dst := "&quot;" },
    { src := '\'', dst := "&#39;" }
  ]
}

theorem parseCharMapFn_escapeHtml_roundtrip :
    parseCharMapFnLines (renderCharMapFnLines escapeHtmlHelperSpec) = some escapeHtmlHelperSpec := by
  decide

def isRawHtmlUnsafeChar (c : Char) : Bool :=
  c == '<' || c == '>' || c == '"' || c == '\''

def isHtmlSpecialChar (c : Char) : Bool :=
  c == '&' || isRawHtmlUnsafeChar c

theorem lookup_escapeHtml_no_raw_unsafe (c : Char) :
    ∀ ch ∈ lookupCharRule escapeHtmlHelperSpec.rules c, isRawHtmlUnsafeChar ch = false := by
  intro ch hmem
  dsimp only [escapeHtmlHelperSpec, lookupCharRule] at hmem
  cases h1 : (c == '&') <;> simp only [h1, ↓reduceIte] at hmem
  · cases h2 : (c == '<') <;> simp only [h2, ↓reduceIte] at hmem
    · cases h3 : (c == '>') <;> simp only [h3, ↓reduceIte] at hmem
      · cases h4 : (c == '"') <;> simp only [h4, ↓reduceIte] at hmem
        · cases h5 : (c == '\'') <;> simp only [h5, ↓reduceIte] at hmem
          · simp at hmem; subst hmem
            simp [isRawHtmlUnsafeChar, h2, h3, h4, h5]
          · simp at hmem; rcases hmem with rfl | rfl | rfl | rfl | rfl <;> rfl
        · simp at hmem; rcases hmem with rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
      · simp at hmem; rcases hmem with rfl | rfl | rfl | rfl <;> rfl
    · simp at hmem; rcases hmem with rfl | rfl | rfl | rfl <;> rfl
  · simp at hmem; rcases hmem with rfl | rfl | rfl | rfl | rfl <;> rfl

theorem evalCharMap_escapeHtml_no_raw_unsafe :
    ∀ cs : List Char, ∀ ch ∈ evalCharMap escapeHtmlHelperSpec cs, isRawHtmlUnsafeChar ch = false
  | [], _, hmem => by cases hmem
  | c :: cs, ch, hmem => by
    simp only [evalCharMap, List.mem_append] at hmem
    cases hmem with
    | inl h => exact lookup_escapeHtml_no_raw_unsafe c ch h
    | inr h => exact evalCharMap_escapeHtml_no_raw_unsafe cs ch h

/-- Proved directly over the PARSED emitted TypeScript code of `escapeHtmlProvedHelper`! -/
theorem emitted_escapeHtml_parsed_eliminates_raw_markup (cs : List Char) :
    ∃ parsedFn,
      parseCharMapFnLines (renderCharMapFnLines escapeHtmlHelperSpec) = some parsedFn ∧
      ∀ ch ∈ evalCharMap parsedFn cs, isRawHtmlUnsafeChar ch = false := by
  exact ⟨escapeHtmlHelperSpec, parseCharMapFn_escapeHtml_roundtrip,
         evalCharMap_escapeHtml_no_raw_unsafe cs⟩

/-! ## 2. Form B: Character-Scan String Validator (`CharPredFn`) -/

structure CharPredFn where
  fnName : String
  minLen : Nat
  maxLen : Nat
  requiredPrefix : String
  requireQueryOrEnd : Bool
  forbidDoubleSlash : Bool
  forbidDoubleDot : Bool
  forbidDotSegments : Bool
  forbiddenChars : List Char
  forbidWhitespace : Bool
  forbidControl : Bool
  deriving DecidableEq, Repr

def evalCharPred (fn : CharPredFn) (cs : List Char) : Bool :=
  (fn.minLen ≤ cs.length) &&
  (cs.length ≤ fn.maxLen) &&
  startsWithChars fn.requiredPrefix.toList cs &&
  (if fn.requireQueryOrEnd then
     match cs.drop fn.requiredPrefix.toList.length with
     | [] => true
     | '?' :: _ => true
     | _ => false
   else true) &&
  (if fn.forbidDoubleSlash then !hasAdjacentChars '/' '/' cs else true) &&
  (if fn.forbidDoubleDot then !hasAdjacentChars '.' '.' cs else true) &&
  (if fn.forbidDotSegments then cs != ['.'] && cs != ['.', '.'] else true) &&
  cs.all (fun c =>
    !(fn.forbiddenChars.contains c) &&
    (if fn.forbidWhitespace then !isAsciiWhitespace c else true) &&
    (if fn.forbidControl then !isAsciiControl c else true))

def renderForbiddenCharLine (c : Char) : String :=
  "    if (c === \"" ++ escapeTsCharLit c ++ "\") return false;"

def parseForbiddenCharLine (line : String) : Option Char :=
  match stripWrapStr "    if (c === \"" "\") return false;" line with
  | none => none
  | some lit => parseTsCharLit lit

def renderCharPredFnLines (fn : CharPredFn) : List String :=
  [ "export function " ++ fn.fnName ++ "(input: string): boolean {",
    "  if (input.length < " ++ toString fn.minLen ++ " || input.length > " ++ toString fn.maxLen ++ ") return false;",
    "  const reqPrefix = \"" ++ fn.requiredPrefix ++ "\";",
    "  if (reqPrefix.length > 0 && !input.startsWith(reqPrefix)) return false;",
    "  if (" ++ (if fn.requireQueryOrEnd then "true" else "false") ++ " && input.length > reqPrefix.length && input[reqPrefix.length] !== \"?\") return false;",
    "  if (" ++ (if fn.forbidDoubleSlash then "true" else "false") ++ " && input.includes(\"//\")) return false;",
    "  if (" ++ (if fn.forbidDoubleDot then "true" else "false") ++ " && input.includes(\"..\")) return false;",
    "  if (" ++ (if fn.forbidDotSegments then "true" else "false") ++ " && (input === \".\" || input === \"..\")) return false;",
    "  for (let i = 0; i < input.length; i++) {",
    "    const c = input[i]!;",
    "    const code = input.charCodeAt(i);" ] ++
  fn.forbiddenChars.map renderForbiddenCharLine ++
  [ "    if (" ++ (if fn.forbidWhitespace then "true" else "false") ++ " && (code === 32 || code === 9 || code === 13 || code === 10)) return false;",
    "    if (" ++ (if fn.forbidControl then "true" else "false") ++ " && (code < 32 || code === 127)) return false;",
    "  }",
    "  return true;",
    "}" ]

def parseCharPredFnLines (lines : List String) : Option CharPredFn :=
  match lines with
  | l0 :: l1 :: l2 :: l3 :: l4 :: l5 :: l6 :: l7 :: l8 :: l9 :: l10 :: rest =>
    if l3 == "  if (reqPrefix.length > 0 && !input.startsWith(reqPrefix)) return false;" &&
       l8 == "  for (let i = 0; i < input.length; i++) {" &&
       l9 == "    const c = input[i]!;" &&
       l10 == "    const code = input.charCodeAt(i);" then
      match stripWrapStr "export function " "(input: string): boolean {" l0,
            stripWrapStr "  if (input.length < " ") return false;" l1,
            stripWrapStr "  const reqPrefix = \"" "\";" l2,
            stripWrapStr "  if (" " && input.length > reqPrefix.length && input[reqPrefix.length] !== \"?\") return false;" l4,
            stripWrapStr "  if (" " && input.includes(\"//\")) return false;" l5,
            stripWrapStr "  if (" " && input.includes(\"..\")) return false;" l6,
            stripWrapStr "  if (" " && (input === \".\" || input === \"..\")) return false;" l7 with
      | some fnName, some lenExpr, some reqPrefix, some rqeS, some fdsS, some fddS, some fdotS =>
        match splitByStr " || input.length > " lenExpr,
              parseBoolStr rqeS, parseBoolStr fdsS, parseBoolStr fddS, parseBoolStr fdotS with
        | some (minS, maxS), some rqe, some fds, some fdd, some fdot =>
          match parseNatStr minS, parseNatStr maxS with
          | some minLen, some maxLen =>
            match rest.reverse with
            | "}" :: "  return true;" :: "  }" :: lCtrl :: lWs :: revForbid =>
              match stripWrapStr "    if (" " && (code === 32 || code === 9 || code === 13 || code === 10)) return false;" lWs,
                    stripWrapStr "    if (" " && (code < 32 || code === 127)) return false;" lCtrl,
                    mapOpt parseForbiddenCharLine revForbid.reverse with
              | some wsS, some ctrlS, some forbidChars =>
                match parseBoolStr wsS, parseBoolStr ctrlS with
                | some fws, some fctrl =>
                  some {
                    fnName := fnName, minLen := minLen, maxLen := maxLen,
                    requiredPrefix := reqPrefix, requireQueryOrEnd := rqe,
                    forbidDoubleSlash := fds, forbidDoubleDot := fdd,
                    forbidDotSegments := fdot, forbiddenChars := forbidChars,
                    forbidWhitespace := fws, forbidControl := fctrl
                  }
                | _, _ => none
              | _, _, _ => none
            | _ => none
          | _, _ => none
        | _, _, _, _, _ => none
      | _, _, _, _, _, _, _ => none
    else
      none
  | _ => none

def pathSegmentHelperSpec : CharPredFn := {
  fnName := "isSafePathSegmentProvedHelper"
  minLen := 1
  maxLen := 256
  requiredPrefix := ""
  requireQueryOrEnd := false
  forbidDoubleSlash := false
  forbidDoubleDot := true
  forbidDotSegments := true
  forbiddenChars := ['/', '\\', '?', '#', '%']
  forbidWhitespace := true
  forbidControl := true
}

def returnToHelperSpec : CharPredFn := {
  fnName := "isSafeReturnToProvedHelper"
  minLen := 1
  maxLen := 2048
  requiredPrefix := "/oauth/authorize"
  requireQueryOrEnd := true
  forbidDoubleSlash := true
  forbidDoubleDot := true
  forbidDotSegments := false
  forbiddenChars := ['\\', '#']
  forbidWhitespace := false
  forbidControl := true
}

theorem parseCharPredFn_pathSegment_roundtrip :
    parseCharPredFnLines (renderCharPredFnLines pathSegmentHelperSpec) = some pathSegmentHelperSpec := by
  decide

theorem parseCharPredFn_returnTo_roundtrip :
    parseCharPredFnLines (renderCharPredFnLines returnToHelperSpec) = some returnToHelperSpec := by
  decide

/-- Proved directly over the PARSED emitted TypeScript code of `isSafePathSegmentProvedHelper`! -/
theorem emitted_pathSegment_parsed_sound (cs : List Char) :
    ∃ parsedFn,
      parseCharPredFnLines (renderCharPredFnLines pathSegmentHelperSpec) = some parsedFn ∧
      (evalCharPred parsedFn cs = true →
        1 ≤ cs.length ∧ cs.length ≤ 256 ∧ cs ≠ ['.'] ∧ cs ≠ ['.', '.'] ∧
        ∀ c ∈ cs, c ≠ '/' ∧ c ≠ '\\' ∧ c ≠ '?' ∧ c ≠ '#' ∧ c ≠ '%' ∧
                  isAsciiWhitespace c = false ∧ isAsciiControl c = false) := by
  refine ⟨pathSegmentHelperSpec, parseCharPredFn_pathSegment_roundtrip, ?_⟩
  intro h
  unfold evalCharPred pathSegmentHelperSpec at h
  simp only [ite_true, Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq, List.all_eq_true,
             List.contains_eq_mem, decide_eq_true_eq, decide_eq_false_iff_not,
             List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with ⟨⟨⟨⟨⟨⟨⟨hmin, hmax⟩, _⟩, _⟩, _⟩, _⟩, ⟨hdot1, hdot2⟩⟩, hall⟩
  refine ⟨hmin, hmax, hdot1, hdot2, ?_⟩
  intro c hc
  have h1 := hall c hc
  rcases h1 with ⟨⟨hforb, hws⟩, hctrl⟩
  refine ⟨fun heq => hforb (Or.inl heq),
          fun heq => hforb (Or.inr (Or.inl heq)),
          fun heq => hforb (Or.inr (Or.inr (Or.inl heq))),
          fun heq => hforb (Or.inr (Or.inr (Or.inr (Or.inl heq)))),
          fun heq => hforb (Or.inr (Or.inr (Or.inr (Or.inr heq)))),
          hws, hctrl⟩

/-- Proved directly over the PARSED emitted TypeScript code of `isSafeReturnToProvedHelper`! -/
theorem emitted_returnTo_parsed_sound (cs : List Char) :
    ∃ parsedFn,
      parseCharPredFnLines (renderCharPredFnLines returnToHelperSpec) = some parsedFn ∧
      (evalCharPred parsedFn cs = true →
        1 ≤ cs.length ∧ cs.length ≤ 2048 ∧
        startsWithChars "/oauth/authorize".toList cs = true ∧
        ∀ c ∈ cs, c ≠ '\\' ∧ c ≠ '#' ∧ isAsciiControl c = false) := by
  refine ⟨returnToHelperSpec, parseCharPredFn_returnTo_roundtrip, ?_⟩
  intro h
  unfold evalCharPred returnToHelperSpec at h
  simp only [ite_true, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true,
             List.contains_eq_mem, decide_eq_true_eq, decide_eq_false_iff_not,
             List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with ⟨⟨⟨⟨⟨⟨⟨hmin, hmax⟩, hpref⟩, _⟩, _⟩, _⟩, _⟩, hall⟩
  refine ⟨hmin, hmax, hpref, ?_⟩
  intro c hc
  have h1 := hall c hc
  rcases h1 with ⟨⟨hforb, _⟩, hctrl⟩
  exact ⟨fun heq => hforb (Or.inl heq), fun heq => hforb (Or.inr heq), hctrl⟩

/-! ## 3. Form C: HTTP Status Classifier (`StatusTableFn`) -/

structure StatusEntry where
  code : Nat
  label : String
  deriving DecidableEq, Repr

structure StatusTableFn where
  fnName : String
  entries : List StatusEntry
  defaultLabel : String
  deriving DecidableEq, Repr

def evalStatusTable : StatusTableFn → Nat → String
  | fn, code =>
    let rec go : List StatusEntry → String
      | [] => fn.defaultLabel
      | e :: es => if code == e.code then e.label else go es
    go fn.entries

def renderStatusEntryLine (e : StatusEntry) : String :=
  "  if (status === " ++ toString e.code ++ ") return \"" ++ e.label ++ "\";"

def parseStatusEntryLine (line : String) : Option StatusEntry :=
  match stripWrapStr "  if (status === " "\";" line with
  | none => none
  | some inner =>
    match splitByStr ") return \"" inner with
    | none => none
    | some (codeS, label) =>
      match parseNatStr codeS with
      | none => none
      | some code => some { code := code, label := label }

def renderStatusTableFnLines (fn : StatusTableFn) : List String :=
  [ "export function " ++ fn.fnName ++ "(status: number): string {" ] ++
  fn.entries.map renderStatusEntryLine ++
  [ "  return \"" ++ fn.defaultLabel ++ "\";",
    "}" ]

def parseStatusTableFnLines (lines : List String) : Option StatusTableFn :=
  match lines with
  | l0 :: rest =>
    match stripWrapStr "export function " "(status: number): string {" l0 with
    | none => none
    | some fnName =>
      match rest.reverse with
      | "}" :: lDef :: revEntries =>
        match stripWrapStr "  return \"" "\";" lDef,
              mapOpt parseStatusEntryLine revEntries.reverse with
        | some defLabel, some entries =>
          some { fnName := fnName, entries := entries, defaultLabel := defLabel }
        | _, _ => none
      | _ => none
  | _ => none

def zoteroStatusHelperSpec : StatusTableFn := {
  fnName := "classifyZoteroStatusProvedHelper"
  entries := [
    { code := 200, label := "ok_create" },
    { code := 201, label := "ok_create" },
    { code := 204, label := "ok_update" },
    { code := 400, label := "bad_request" },
    { code := 401, label := "upstream_unauthorized" },
    { code := 403, label := "upstream_unauthorized" },
    { code := 404, label := "not_found" },
    { code := 409, label := "library_locked" },
    { code := 412, label := "version_conflict" },
    { code := 429, label := "rate_limited" },
    { code := 503, label := "rate_limited" }
  ]
  defaultLabel := "upstream_error"
}

theorem parseStatusTableFn_zotero_roundtrip :
    parseStatusTableFnLines (renderStatusTableFnLines zoteroStatusHelperSpec) = some zoteroStatusHelperSpec := by
  decide

/-- Proved directly over the PARSED emitted TypeScript code of `classifyZoteroStatusProvedHelper`! -/
theorem emitted_zoteroStatus_parsed_409_vs_412 :
    ∃ parsedFn,
      parseStatusTableFnLines (renderStatusTableFnLines zoteroStatusHelperSpec) = some parsedFn ∧
      evalStatusTable parsedFn 409 = "library_locked" ∧
      evalStatusTable parsedFn 412 = "version_conflict" ∧
      evalStatusTable parsedFn 409 ≠ evalStatusTable parsedFn 412 := by
  refine ⟨zoteroStatusHelperSpec, parseStatusTableFn_zotero_roundtrip, ?_⟩
  decide

/-! ## 4. Form D: Guarded Boolean-Conjunction Policy Helpers (`BoolGateFn`) -/

structure GateRule where
  field : String
  expected : Bool
  rejectReason : String
  deriving DecidableEq, Repr

structure BoolGateFn where
  fnName : String
  params : List String
  rules : List GateRule
  deriving DecidableEq, Repr

structure GateOutcome where
  accept : Bool
  reason : String
  deriving DecidableEq, Repr

def evalGateRules (env : String → Bool) : List GateRule → GateOutcome
  | [] => { accept := true, reason := "ok" }
  | r :: rs =>
    if env r.field == r.expected then
      evalGateRules env rs
    else
      { accept := false, reason := r.rejectReason }

def evalBoolGate (fn : BoolGateFn) (env : String → Bool) : GateOutcome :=
  evalGateRules env fn.rules

def renderGateParamGuardLine (p : String) : String :=
  "  if (typeof input." ++ p ++ " !== \"boolean\") throw new TypeError(\"Proved helper: boolean required for " ++ p ++ "\");"

def parseGateParamGuardLine (line : String) : Option String :=
  match stripWrapStr "  if (typeof input." "\");" line with
  | none => none
  | some inner =>
    match splitByStr " !== \"boolean\") throw new TypeError(\"Proved helper: boolean required for " inner with
    | some (p1, p2) => if p1 == p2 then some p1 else none
    | none => none

def renderGateRuleLine (r : GateRule) : String :=
  "  if (input." ++ r.field ++ " !== " ++ (if r.expected then "true" else "false") ++
  ") return { accept: false, reason: \"" ++ r.rejectReason ++ "\" };"

def parseGateRuleLine (line : String) : Option GateRule :=
  match stripWrapStr "  if (input." "\" };" line with
  | none => none
  | some inner =>
    match splitByStr " !== " inner with
    | none => none
    | some (fld, rest) =>
      match splitByStr ") return { accept: false, reason: \"" rest with
      | none => none
      | some (expS, reason) =>
        match parseBoolStr expS with
        | none => none
        | some exp => some { field := fld, expected := exp, rejectReason := reason }

def renderBoolGateFnLines (fn : BoolGateFn) : List String :=
  [ "export function " ++ fn.fnName ++ "(input: { " ++
      String.intercalate "; " (fn.params.map (fun p => p ++ ": boolean")) ++
      " }): { accept: boolean; reason: string } {" ] ++
  fn.params.map renderGateParamGuardLine ++
  fn.rules.map renderGateRuleLine ++
  [ "  return { accept: true, reason: \"ok\" };",
    "}" ]

def parseBoolGateFnLines (paramCount : Nat) (lines : List String) : Option BoolGateFn :=
  match lines with
  | l0 :: rest =>
    match stripWrapStr "export function " "): { accept: boolean; reason: string } {" l0 with
    | none => none
    | some hdr =>
      match splitByStr "(input: { " hdr with
      | none => none
      | some (fnName, _) =>
        match rest.reverse with
        | "}" :: "  return { accept: true, reason: \"ok\" };" :: revBody =>
          let body := revBody.reverse
          let guardLines := body.take paramCount
          let ruleLines := body.drop paramCount
          match mapOpt parseGateParamGuardLine guardLines, mapOpt parseGateRuleLine ruleLines with
          | some params, some rules =>
            if params.length == paramCount then
              some { fnName := fnName, params := params, rules := rules }
            else
              none
          | _, _ => none
        | _ => none
  | _ => none

/-! ### Four Concrete Production Gate Helpers -/

def swagger2GateHelperSpec : BoolGateFn := {
  fnName := "verifySwagger2SpecHelper"
  params := [
    "isSwagger20", "hostValid", "hasHttpsScheme", "allSchemesValid",
    "basePathSafe", "onlyLocalSupportedRefs", "noUnsupportedMediaOrFormData"
  ]
  rules := [
    { field := "isSwagger20", expected := true, rejectReason := "unsupported_spec_version" },
    { field := "hostValid", expected := true, rejectReason := "swagger2_invalid_host" },
    { field := "hasHttpsScheme", expected := true, rejectReason := "swagger2_https_required" },
    { field := "allSchemesValid", expected := true, rejectReason := "swagger2_unsupported_scheme" },
    { field := "basePathSafe", expected := true, rejectReason := "swagger2_invalid_basepath" },
    { field := "onlyLocalSupportedRefs", expected := true, rejectReason := "unsupported_ref" },
    { field := "noUnsupportedMediaOrFormData", expected := true, rejectReason := "unsupported_media_type" }
  ]
}

def oauth1CallbackHelperSpec : BoolGateFn := {
  fnName := "verifyOAuth1CallbackHelper"
  params := [
    "pendingExists", "notSpent", "notExpired", "cookieMatch",
    "verifierPresent", "tokenSecretPresent", "tokenSecretDistinctFromToken", "ownerBindingPermitted"
  ]
  rules := [
    { field := "pendingExists", expected := true, rejectReason := "not_found" },
    { field := "notSpent", expected := true, rejectReason := "already_spent" },
    { field := "notExpired", expected := true, rejectReason := "expired" },
    { field := "cookieMatch", expected := true, rejectReason := "cookie_mismatch" },
    { field := "verifierPresent", expected := true, rejectReason := "missing_oauth_verifier" },
    { field := "tokenSecretPresent", expected := true, rejectReason := "missing_oauth_token_secret" },
    { field := "tokenSecretDistinctFromToken", expected := true, rejectReason := "ambiguous_token_secret" },
    { field := "ownerBindingPermitted", expected := true, rejectReason := "owner_mismatch" }
  ]
}

def zenodoPublishHelperSpec : BoolGateFn := {
  fnName := "verifyZenodoPublishHelper"
  params := [
    "isSandboxOrigin", "sandboxOptIn", "allowPublishDoi", "explicitWriteApproval",
    "noAutoReplay", "hasDepositActionsScope", "downstreamWriteAuthorized"
  ]
  rules := [
    { field := "isSandboxOrigin", expected := true, rejectReason := "production_doi_publish_forbidden" },
    { field := "sandboxOptIn", expected := true, rejectReason := "sandbox_opt_in_required" },
    { field := "allowPublishDoi", expected := true, rejectReason := "publish_doi_approval_required" },
    { field := "explicitWriteApproval", expected := true, rejectReason := "explicit_write_approval_required" },
    { field := "noAutoReplay", expected := true, rejectReason := "auto_replay_forbidden" },
    { field := "hasDepositActionsScope", expected := true, rejectReason := "missing_deposit_actions_scope" },
    { field := "downstreamWriteAuthorized", expected := true, rejectReason := "insufficient_scope" }
  ]
}

def secondaryRowHelperSpec : BoolGateFn := {
  fnName := "verifySecondaryRowHelper"
  params := [
    "idNonEmpty", "jsonArraysValid", "authMethodValid", "timestampsSafe", "genValid"
  ]
  rules := [
    { field := "idNonEmpty", expected := true, rejectReason := "invalid_row_id" },
    { field := "jsonArraysValid", expected := true, rejectReason := "invalid_json_array_col" },
    { field := "authMethodValid", expected := true, rejectReason := "invalid_auth_method_col" },
    { field := "timestampsSafe", expected := true, rejectReason := "unsafe_timestamp_col" },
    { field := "genValid", expected := true, rejectReason := "invalid_generation_col" }
  ]
}

theorem parseBoolGate_all_four_roundtrip :
    parseBoolGateFnLines swagger2GateHelperSpec.params.length (renderBoolGateFnLines swagger2GateHelperSpec) = some swagger2GateHelperSpec ∧
    parseBoolGateFnLines oauth1CallbackHelperSpec.params.length (renderBoolGateFnLines oauth1CallbackHelperSpec) = some oauth1CallbackHelperSpec ∧
    parseBoolGateFnLines zenodoPublishHelperSpec.params.length (renderBoolGateFnLines zenodoPublishHelperSpec) = some zenodoPublishHelperSpec ∧
    parseBoolGateFnLines secondaryRowHelperSpec.params.length (renderBoolGateFnLines secondaryRowHelperSpec) = some secondaryRowHelperSpec := by
  decide

theorem evalGateRules_accept_iff (env : String → Bool) (rules : List GateRule) :
    (evalGateRules env rules).accept = true ↔ ∀ r ∈ rules, env r.field = r.expected := by
  induction rules with
  | nil => simp [evalGateRules]
  | cons r rs ih =>
    unfold evalGateRules
    cases h : (env r.field == r.expected) with
    | false =>
      have hne : env r.field ≠ r.expected := fun heq => by simp [heq] at h
      simp [hne]
    | true =>
      have heq : env r.field = r.expected := eq_of_beq h
      simp [ih, heq]

/-- Proved directly over the PARSED emitted TypeScript of `verifyZenodoPublishHelper`:
    production Zenodo (`isSandboxOrigin = false`) NEVER accepts DOI publication! -/
theorem emitted_zenodoPublish_parsed_forbids_production (env : String → Bool)
    (hprod : env "isSandboxOrigin" = false) :
    ∃ parsedFn,
      parseBoolGateFnLines zenodoPublishHelperSpec.params.length (renderBoolGateFnLines zenodoPublishHelperSpec) = some parsedFn ∧
      (evalBoolGate parsedFn env).accept = false ∧
      (evalBoolGate parsedFn env).reason = "production_doi_publish_forbidden" := by
  refine ⟨zenodoPublishHelperSpec, parseBoolGate_all_four_roundtrip.2.2.1, ?_⟩
  simp [evalBoolGate, evalGateRules, zenodoPublishHelperSpec, hprod]

/-- Proved directly over the PARSED emitted TypeScript of `verifySwagger2SpecHelper`:
    HTTPS-less or unsupported-media Swagger 2.0 specs ALWAYS reject! -/
theorem emitted_swagger2_parsed_rejects_bad_spec (env : String → Bool)
    (hbad : env "hasHttpsScheme" = false ∨ env "onlyLocalSupportedRefs" = false ∨ env "noUnsupportedMediaOrFormData" = false) :
    ∃ parsedFn,
      parseBoolGateFnLines swagger2GateHelperSpec.params.length (renderBoolGateFnLines swagger2GateHelperSpec) = some parsedFn ∧
      (evalBoolGate parsedFn env).accept = false := by
  refine ⟨swagger2GateHelperSpec, parseBoolGate_all_four_roundtrip.1, ?_⟩
  cases hacc : (evalBoolGate swagger2GateHelperSpec env).accept with
  | false => rfl
  | true =>
    have hall := (evalGateRules_accept_iff env swagger2GateHelperSpec.rules).mp hacc
    rcases hbad with h1 | h2 | h3
    · have := hall { field := "hasHttpsScheme", expected := true, rejectReason := "swagger2_https_required" } (by decide)
      simp [h1] at this
    · have := hall { field := "onlyLocalSupportedRefs", expected := true, rejectReason := "unsupported_ref" } (by decide)
      simp [h2] at this
    · have := hall { field := "noUnsupportedMediaOrFormData", expected := true, rejectReason := "unsupported_media_type" } (by decide)
      simp [h3] at this

/-- Proved directly over the PARSED emitted TypeScript of `verifyOAuth1CallbackHelper`:
    replayed or mismatched-cookie or missing-secret Zotero callbacks ALWAYS reject! -/
theorem emitted_oauth1_parsed_rejects_attack (env : String → Bool)
    (hatk : env "notSpent" = false ∨ env "cookieMatch" = false ∨ env "tokenSecretPresent" = false) :
    ∃ parsedFn,
      parseBoolGateFnLines oauth1CallbackHelperSpec.params.length (renderBoolGateFnLines oauth1CallbackHelperSpec) = some parsedFn ∧
      (evalBoolGate parsedFn env).accept = false := by
  refine ⟨oauth1CallbackHelperSpec, parseBoolGate_all_four_roundtrip.2.1, ?_⟩
  cases hacc : (evalBoolGate oauth1CallbackHelperSpec env).accept with
  | false => rfl
  | true =>
    have hall := (evalGateRules_accept_iff env oauth1CallbackHelperSpec.rules).mp hacc
    rcases hatk with h1 | h2 | h3
    · have := hall { field := "notSpent", expected := true, rejectReason := "already_spent" } (by decide)
      simp [h1] at this
    · have := hall { field := "cookieMatch", expected := true, rejectReason := "cookie_mismatch" } (by decide)
      simp [h2] at this
    · have := hall { field := "tokenSecretPresent", expected := true, rejectReason := "missing_oauth_token_secret" } (by decide)
      simp [h3] at this

/-- Proved directly over the PARSED emitted TypeScript of `verifySecondaryRowHelper`! -/
theorem emitted_secondaryRow_parsed_accept_iff (env : String → Bool) :
    ∃ parsedFn,
      parseBoolGateFnLines secondaryRowHelperSpec.params.length (renderBoolGateFnLines secondaryRowHelperSpec) = some parsedFn ∧
      ((evalBoolGate parsedFn env).accept = true ↔
        env "idNonEmpty" = true ∧ env "jsonArraysValid" = true ∧
        env "authMethodValid" = true ∧ env "timestampsSafe" = true ∧ env "genValid" = true) := by
  refine ⟨secondaryRowHelperSpec, parseBoolGate_all_four_roundtrip.2.2.2, ?_⟩
  rw [evalBoolGate, evalGateRules_accept_iff]
  simp [secondaryRowHelperSpec]

#print axioms parseCharMapFn_escapeHtml_roundtrip
#print axioms emitted_escapeHtml_parsed_eliminates_raw_markup
#print axioms parseCharPredFn_pathSegment_roundtrip
#print axioms parseCharPredFn_returnTo_roundtrip
#print axioms emitted_pathSegment_parsed_sound
#print axioms emitted_returnTo_parsed_sound
#print axioms parseStatusTableFn_zotero_roundtrip
#print axioms emitted_zoteroStatus_parsed_409_vs_412
#print axioms parseBoolGate_all_four_roundtrip
#print axioms emitted_zenodoPublish_parsed_forbids_production
#print axioms emitted_swagger2_parsed_rejects_bad_spec
#print axioms emitted_oauth1_parsed_rejects_attack
#print axioms emitted_secondaryRow_parsed_accept_iff

/-! ## 5. Concrete Module Emitter (`src/verified/proved-helpers.ts`) -/

def renderHelperModule : String :=
  let header := [
    "/**",
    " * AUTO-GENERATED BY LEAN 4 (`lean --run formal/VerifiedHelperSemantics.lean`). DO NOT EDIT BY HAND.",
    " * Original XENO / XENOMORPH Phase 8 proved emitted-helper semantics module.",
    " * Every function below is emitted by a mechanized Lean printer with a pure-kernel",
    " * parser roundtrip proof AND operational semantics theorems proved directly over the parsed code.",
    " * BSD-3-Clause, Copyright (c) 2026 Park Junhu.",
    " */",
    ""
  ]
  let blocks : List (List String) := [
    renderCharMapFnLines escapeHtmlHelperSpec,
    renderCharPredFnLines pathSegmentHelperSpec,
    renderCharPredFnLines returnToHelperSpec,
    renderStatusTableFnLines zoteroStatusHelperSpec,
    renderBoolGateFnLines swagger2GateHelperSpec,
    renderBoolGateFnLines oauth1CallbackHelperSpec,
    renderBoolGateFnLines zenodoPublishHelperSpec,
    renderBoolGateFnLines secondaryRowHelperSpec
  ]
  String.intercalate "\n" (header ++ blocks.flatMap (fun b => b ++ [""]))

end Xeno.VerifiedHelperSemantics

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedHelperSemantics.renderHelperModule
  | _ => IO.print Xeno.VerifiedHelperSemantics.renderHelperModule
