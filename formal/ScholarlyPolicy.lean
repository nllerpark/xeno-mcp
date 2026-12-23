import Std

namespace Xeno.Scholarly

inductive Provider where
  | arxiv | crossref | openalex | semantic_scholar | pubmed | zenodo
  deriving DecidableEq, Repr

def origin : Provider → String
  | .arxiv => "https://export.arxiv.org"
  | .crossref => "https://api.crossref.org"
  | .openalex => "https://api.openalex.org"
  | .semantic_scholar => "https://api.semanticscholar.org"
  | .pubmed => "https://eutils.ncbi.nlm.nih.gov"
  | .zenodo => "https://zenodo.org"

def starts (s pre : String) := s.toList.take pre.length == pre.toList

theorem https (p : Provider) : starts (origin p) "https://" = true := by
  cases p <;> decide

def positive (s : List Char) (cap : Nat) : Bool :=
  !s.isEmpty && s.head? != some '0' && s.length ≤ cap && s.all Char.isDigit

def hex40 (s : List Char) : Bool :=
  s.length == 40 && s.all fun c => c.isDigit || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

def allowedPath (p : Provider) (s : String) : Bool :=
  match p with
  | .arxiv => s == "/api/query"
  | .crossref => s == "/works"
  | .openalex => s == "/works" || (starts s "/works/W" && positive (s.toList.drop 8) 19)
  | .semantic_scholar => s == "/graph/v1/paper/search" ||
      (starts s "/graph/v1/paper/" && hex40 (s.toList.drop 16))
  | .pubmed => s == "/entrez/eutils/esearch.fcgi" || s == "/entrez/eutils/efetch.fcgi"
  | .zenodo => s == "/api/records" || (starts s "/api/records/" && positive (s.toList.drop 13) 15)

structure Request where
  provider : Provider
  site : String
  path : String
  method : String
  page : Nat
  limit : Nat
  bytes : Nat
  followsRedirects : Bool

def accepts (r : Request) : Bool :=
  r.site == origin r.provider && allowedPath r.provider r.path && r.method == "GET" &&
  1 ≤ r.page && r.page ≤ 10 && 1 ≤ r.limit && r.limit ≤ 10 &&
  r.bytes ≤ 1048576 && !r.followsRedirects

theorem admitted_invariants (r : Request) (h : accepts r = true) :
    starts r.site "https://" = true ∧ r.site = origin r.provider ∧
    allowedPath r.provider r.path = true ∧ r.method = "GET" ∧
    1 ≤ r.page ∧ r.page ≤ 10 ∧ 1 ≤ r.limit ∧ r.limit ≤ 10 ∧
    r.bytes ≤ 1048576 ∧ r.followsRedirects = false := by
  simp [accepts, and_assoc] at h
  exact ⟨h.1.symm ▸ https r.provider, h⟩

-- Literal vectors are also consumed by the two TypeScript transport tests.
example : accepts ⟨.arxiv, "https://export.arxiv.org", "/api/query", "GET", 1, 1, 0, false⟩ = true := by decide
example : accepts ⟨.crossref, "https://api.crossref.org", "/works", "GET", 10, 10, 1048576, false⟩ = true := by decide
example : accepts ⟨.openalex, "https://api.openalex.org", "/works/W123", "GET", 2, 4, 20, false⟩ = true := by decide
example : accepts ⟨.semantic_scholar, "https://api.semanticscholar.org", "/graph/v1/paper/abcdef0123456789abcdef0123456789abcdef01", "GET", 1, 2, 30, false⟩ = true := by decide
example : accepts ⟨.pubmed, "https://eutils.ncbi.nlm.nih.gov", "/entrez/eutils/efetch.fcgi", "GET", 1, 1, 1, false⟩ = true := by decide
example : accepts ⟨.zenodo, "https://zenodo.org", "/api/records/123", "GET", 3, 1, 1, false⟩ = true := by decide
example : accepts ⟨.openalex, "https://api.openalex.org", "/works/W01", "GET", 1, 1, 1, false⟩ = false := by decide
example : accepts ⟨.zenodo, "https://zenodo.org", "/api/records/12/files", "GET", 1, 1, 1, false⟩ = false := by decide
example : accepts ⟨.crossref, "https://api.crossref.org.evil.test", "/works", "GET", 1, 1, 1, false⟩ = false := by decide
example : accepts ⟨.arxiv, "https://export.arxiv.org", "/api/query", "POST", 1, 1, 1, false⟩ = false := by decide
example : accepts ⟨.pubmed, "https://eutils.ncbi.nlm.nih.gov", "/entrez/eutils/esearch.fcgi", "GET", 0, 1, 1, false⟩ = false := by decide
example : accepts ⟨.crossref, "https://api.crossref.org", "/works", "GET", 1, 11, 1, false⟩ = false := by decide
example : accepts ⟨.openalex, "https://api.openalex.org", "/works", "GET", 1, 1, 1048577, false⟩ = false := by decide
example : accepts ⟨.semantic_scholar, "https://api.semanticscholar.org", "/graph/v1/paper/search", "GET", 1, 1, 1, true⟩ = false := by decide

-- Normalized inputs, with abstract nonnegative rank weights.
structure Hit where
  doi : Option String
  title : String
  year : Option Nat
  source : Provider
  id : String
  weight : Nat

structure Bucket where
  key : Hit
  sources : List Provider
  evidence : List String
  score : Nat

def exactDoi (k h : Hit) := k.doi.isSome && k.doi == h.doi

def fallback (k h : Hit) :=
  (k.doi.isNone || h.doi.isNone) &&
    ((k.source == h.source && k.id == h.id) ||
      (h.year.isSome && h.year == k.year && !h.title.isEmpty && k.title == h.title))

def eligible (exactOnly : Bool) (k h : Hit) :=
  exactDoi k h || (!exactOnly && fallback k h)

def add (b : Bucket) (h : Hit) : Bucket :=
  if b.sources.contains h.source then b else
    { key := { b.key with doi := b.key.doi.or h.doi, year := b.key.year.or h.year }
      sources := h.source :: b.sources
      evidence := h.doi.toList ++ b.evidence
      score := b.score + h.weight }

def place (only : Bool) (h : Hit) : List Bucket → List Bucket
  | [] => [⟨h, [h.source], h.doi.toList, h.weight⟩]
  | b :: bs => if eligible only b.key h then add b h :: bs else b :: place only h bs

def step (bs : List Bucket) (h : Hit) :=
  place (bs.any fun b => exactDoi b.key h) h bs

def Consistent (b : Bucket) : Prop := ∀ d ∈ b.evidence, b.key.doi = some d

theorem add_consistent (b : Bucket) (h : Hit) (ok : Consistent b)
    (matchOk : eligible only b.key h = true) : Consistent (add b h) := by
  unfold add
  split
  · exact ok
  intro d hd
  simp only [List.mem_append] at hd
  rcases hd with hh | hb
  · cases hk : b.key.doi <;> cases hw : h.doi <;>
      simp [hw, hk, eligible, exactDoi, fallback] at hh matchOk ⊢
    all_goals subst_vars; simp_all
  · simp [ok d hb]

theorem place_consistent (only : Bool) (h : Hit) (bs : List Bucket)
    (ok : ∀ b ∈ bs, Consistent b) : ∀ b ∈ place only h bs, Consistent b := by
  induction bs with
  | nil =>
    simp [place, Consistent]
  | cons b bs ih =>
    simp only [List.forall_mem_cons] at ok
    rw [place]
    split
    · exact List.forall_mem_cons.mpr ⟨add_consistent b h ok.1 (by assumption), ok.2⟩
    · exact List.forall_mem_cons.mpr ⟨ok.1, ih ok.2⟩

theorem fold_consistent (hs : List Hit) (bs : List Bucket)
    (ok : ∀ b ∈ bs, Consistent b) : ∀ b ∈ hs.foldl step bs, Consistent b := by
  induction hs generalizing bs with
  | nil => exact ok
  | cons h hs ih => exact ih (step bs h) (place_consistent _ h bs ok)

def higher (a b : Bucket) : Bool := decide (b.score ≤ a.score)
def ranked (bs : List Bucket) := bs.mergeSort higher

theorem transHigher (a b c : Bucket) (ab : higher a b) (bc : higher b c) : higher a c := by
  simp [higher] at *
  omega

theorem totalHigher (a b : Bucket) : higher a b || higher b a := by
  simp [higher]
  omega

theorem descending (bs : List Bucket) : (ranked bs).Pairwise (fun a b => higher a b = true) :=
  List.pairwise_mergeSort transHigher totalHigher bs

theorem stable_ties {bs : List Bucket} {a b : Bucket}
    (tie : a.score = b.score) (before : [a,b].Sublist bs) : [a,b].Sublist (ranked bs) :=
  List.pair_sublist_mergeSort transHigher totalHigher (by simp [higher, tie]) before

def fused (hits : Provider → List Hit) :=
  let order : List Provider := [.arxiv, .crossref, .openalex, .semantic_scholar, .pubmed]
  ranked ((order.flatMap hits).foldl step [])

abbrev Replies := List (Provider × List Hit)

def responses (xs : Replies) (p : Provider) :=
  xs.filterMap fun x => if x.1 = p then some x.2 else none

def normalizeOrder (xs : Replies) := fused (fun p => (responses xs p).flatten)

theorem completion_order_independent {x y : Replies} (perm : x.Perm y)
    (unique : ∀ p, (responses x p).length ≤ 1) :
    normalizeOrder x = normalizeOrder y := by
  have same : responses x = responses y := by
    funext p
    have hp : (responses y p).Perm (responses x p) := perm.symm.filterMap _
    have bound := unique p
    generalize responses x p = rs at *
    cases rs with
    | nil => exact hp.eq_nil.symm
    | cons a as =>
      cases as with
      | nil => exact hp.eq_singleton.symm
      | cons => simp at bound
  unfold normalizeOrder
  rw [same]

theorem no_conflicting_doi (hits : Provider → List Hit) (b : Bucket)
    (mem : b ∈ fused hits) (d e : String) (hd : d ∈ b.evidence) (he : e ∈ b.evidence) : d = e := by
  unfold fused ranked at mem
  have ok := fold_consistent _ [] (by simp) b (List.mem_mergeSort.mp mem)
  exact Option.some.inj ((ok d hd).symm.trans (ok e he))

-- Successful version-conditional updates, assuming atomic comparison upstream.
def update (grants : List String) (expected current : Nat) : Bool :=
  grants.contains "zotero:write" && expected == current

theorem write_iff (g : List String) (e c : Nat) :
    update g e c = true ↔ "zotero:write" ∈ g ∧ e = c := by simp [update]

theorem stale_rejected (g : List String) (h : e ≠ c) : update g e c = false := by
  simp [update, h]

theorem no_implicit_escalation (g : List String) (h : "zotero:write" ∉ g) (e c : Nat) :
    update ("zotero:read" :: g) e c = false := by
  simp [update, h]

end Xeno.Scholarly
