import Std

namespace Xeno.VerifiedDomains

/-- The adapter supplies evidence for this exact review and ledger. A missing
    observation must never be interpreted as approval. -/
inductive Check where
  | supported | quiescent | fresh | confirmed | dns | tls | callbacks
  | recovery | replacementSaved | rollbackReady | canAdvance
  deriving DecidableEq, Repr

def checks := [Check.supported, .quiescent, .fresh, .confirmed, .dns, .tls, .callbacks,
               .recovery, .replacementSaved, .rollbackReady, .canAdvance]

def name : Check → String
  | .supported => "supported"
  | .quiescent => "quiescent"
  | .fresh => "fresh"
  | .confirmed => "confirmed"
  | .dns => "dns"
  | .tls => "tls"
  | .callbacks => "callbacks"
  | .recovery => "recovery"
  | .replacementSaved => "replacementSaved"
  | .rollbackReady => "rollbackReady"
  | .canAdvance => "canAdvance"

def ready (e : Check → Bool) := checks.all e

theorem requires_every_check (e : Check → Bool) :
    ready e = true ↔ ∀ c, e c = true := by
  unfold ready
  rw [List.all_eq_true]
  refine ⟨fun h c => h c ?_, fun h c _ => h c⟩
  cases c <;> decide

def mayPin (alreadyPinned matchesPin populated explicitConfig : Bool) :=
  if alreadyPinned then matchesPin else !(populated && explicitConfig)

theorem pin_cannot_switch : mayPin true false populated explicitConfig = false := rfl
theorem legacy_first : mayPin false matchesPin true true = false := rfl

/-- Origins are already canonical. The trusted host parses the admin hostname
    and supplies it as rp. Hosting and transport addresses confer no authority. -/
structure Domains where
  publicUrl : String
  admin : String
  mcp : String
  rp : String
  deriving DecidableEq

structure State where
  active : Domains
  epoch : Nat
  owner : Nat
  connections : List Nat
  keys : List Nat
  locked : Bool
  sessions : List Nat
  tokens : List Nat
  pending : List Nat
  deriving DecidableEq

structure Preview where
  source : Domains
  epoch : Nat
  target : Domains

def preview (s : State) (d : Domains) : Preview := ⟨s.active, s.epoch, d⟩

def allowed (s : State) (p : Preview) (e : Check → Bool) : Bool :=
  decide (p.source = s.active ∧ p.epoch = s.epoch ∧ p.target ≠ s.active) && ready e

def commit (s : State) (p : Preview) (e : Check → Bool) : State :=
  if allowed s p e then
    { s with active := p.target, epoch := s.epoch + 1,
             keys := if p.target.rp = s.active.rp then s.keys else [],
             locked := s.locked || decide (p.target.rp ≠ s.active.rp),
             sessions := [], tokens := [], pending := [] }
  else s

theorem missing_evidence_unchanged (h : e c = false) : commit s p e = s := by
  have denied : ready e ≠ true := fun ok => by
    have := (requires_every_check e).mp ok c
    simp_all
  simp [commit, allowed, denied]

theorem change_requires_current_review (h : commit s p e ≠ s) :
    p = preview s p.target ∧ p.target ≠ s.active ∧ ∀ c, e c = true := by
  unfold commit at h
  split at h
  · rename_i ok
    simp [allowed, requires_every_check] at ok
    exact ⟨by cases p; simp_all [preview], ok.1.2.2, ok.2⟩
  · contradiction

theorem identity_preserved (s : State) (p : Preview) (e : Check → Bool) :
    (commit s p e).owner = s.owner ∧ (commit s p e).connections = s.connections := by
  unfold commit
  split <;> simp

theorem invalidates_old_authority (h : allowed s p e = true) :
    (commit s p e).active = p.target ∧ (commit s p e).epoch = s.epoch + 1 ∧
    (commit s p e).sessions = [] ∧ (commit s p e).tokens = [] ∧
    (commit s p e).pending = [] := by simp [commit, h]

theorem rp_change_requires_enrollment (h : allowed s p e = true) (diff : p.target.rp ≠ s.active.rp) :
    (commit s p e).locked = true ∧ (commit s p e).keys = [] := by simp [commit, h, diff]

theorem same_rp_preserves_keys (h : p.target.rp = s.active.rp) :
    (commit s p e).keys = s.keys := by
  unfold commit
  split
  · rfl
  · rfl

theorem stale_review_rejected (h : p.epoch ≠ s.epoch) : commit s p e = s := by
  simp [commit, allowed, h]

theorem reverse_never_restores_epoch (forward : allowed s p e = true)
    (reverse : allowed (commit s p e) q f = true) (back : q.target = s.active) :
    (commit (commit s p e) q f).active = s.active ∧
    (commit (commit s p e) q f).epoch = s.epoch + 2 := by
  rw [(invalidates_old_authority reverse).1, (invalidates_old_authority reverse).2.1,
      (invalidates_old_authority forward).2.1, back]
  simp

theorem epoch_monotone (s : State) (p : Preview) (e : Check → Bool) :
    s.epoch ≤ (commit s p e).epoch := by
  unfold commit
  split <;> simp

def run (s : State) (xs : List (Preview × (Check → Bool))) :=
  xs.foldl (fun state action => commit state action.1 action.2) s

theorem trace_preserves_ledger (xs : List (Preview × (Check → Bool))) (s : State) :
    (run s xs).owner = s.owner ∧ (run s xs).connections = s.connections ∧
    s.epoch ≤ (run s xs).epoch := by
  induction xs generalizing s with
  | nil => simp [run]
  | cons a rest ih =>
    have step := identity_preserved s a.1 a.2
    have tail := ih (commit s a.1 a.2)
    exact ⟨tail.1.trans step.1, tail.2.1.trans step.2,
      Nat.le_trans (epoch_monotone s a.1 a.2) tail.2.2⟩

theorem earlier_review_never_replays (h : allowed s p e = true)
    (xs : List (Preview × (Check → Bool))) (f : Check → Bool) :
    commit (run (commit s p e) xs) p f = run (commit s p e) xs := by
  apply stale_review_rejected
  have lower := (trace_preserves_ledger xs (commit s p e)).2.2
  rw [(invalidates_old_authority h).2.1] at lower
  simp [allowed] at h
  omega

def enroll (s : State) (session verified : Bool) (rp : String) (key : Nat) : State :=
  if s.locked && session && verified && rp == s.active.rp then
    { s with locked := false, keys := [key] }
  else s

theorem unlock_requires_verified_enrollment (locked : s.locked = true)
    (opened : (enroll s session verified rp key).locked = false) :
    session = true ∧ verified = true ∧ rp = s.active.rp := by
  simp [enroll, locked] at opened
  split at opened <;> simp_all

def ddl := "CREATE TABLE IF NOT EXISTS domain_pin (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), config TEXT NOT NULL, nonce TEXT NOT NULL)"
def sql := [
  ("read", "SELECT config, nonce FROM domain_pin WHERE singleton = 1", []),
  ("pin", "INSERT INTO domain_pin (singleton, config, nonce) VALUES (1, ?, ?)", ["text", "text"]),
  ("change", "UPDATE domain_pin SET config = ? WHERE singleton = 1 AND config = ? AND nonce = ?", ["text", "text", "text"]),
  ("populated", "SELECT 1 AS present WHERE EXISTS (SELECT 1 FROM owner_binding) OR EXISTS (SELECT 1 FROM oauth_clients) OR EXISTS (SELECT 1 FROM bootstrap_tokens)", [])
]

def invalidate := ["oauth_clients", "oauth1_pending", "upstream_oauth2_pending", "connection_oauth_pending",
  "graph_device_pending", "admin_oauth_pending", "admin_oauth_verified", "webauthn_challenges",
  "batch_approvals", "todo_migration_previews"]

theorem domain_sql_arity : sql.all (fun (_, stmt, params) =>
    decide ((stmt.toList.filter (· == '?')).length = params.length)) = true := by decide

def quote (s : String) := "\"" ++ s ++ "\""

def render : String :=
  "// Generated by formal/VerifiedDomains.lean\n" ++
  "import type { ProvedSqlSpec } from \"./proved-sql.js\";\n" ++
  "export const domainDDL = " ++ quote ddl ++ ";\nexport const domainSQL = {\n" ++
  String.intercalate ",\n" (sql.map fun (id, stmt, ps) =>
    "  " ++ id ++ ": { sql: " ++ quote stmt ++ ", paramTypes: [" ++ String.intercalate ", " (ps.map quote) ++ "] }") ++
  "\n} as const satisfies Record<string, ProvedSqlSpec>;\nexport const domainInvalidation = [\n" ++
  String.intercalate ",\n" (invalidate.map fun table => "  { sql: " ++ quote ("DELETE FROM " ++ table) ++ ", paramTypes: [] }") ++
  "\n] as const satisfies readonly ProvedSqlSpec[];\n" ++
  "export function mayPinDomains(alreadyPinned: boolean, matchesPin: boolean, populated: boolean, explicitConfig: boolean): boolean {\n" ++
  "  return alreadyPinned ? matchesPin : !(populated && explicitConfig);\n}\n\n" ++
  "export const migrationChecks = [" ++ String.intercalate ", " (checks.map (fun c => "\"" ++ name c ++ "\"")) ++ "] as const;\n" ++
  "export function migrationAllowed(source: string, active: string, target: string, epoch: number, current: number,\n" ++
  "  evidence: Record<typeof migrationChecks[number], boolean>): boolean {\n" ++
  "  return source === active && target !== active && Number.isSafeInteger(epoch) && epoch > 0 && epoch === current &&\n" ++
  "    migrationChecks.every(key => Object.hasOwn(evidence, key) && evidence[key] === true);\n}\n"

end Xeno.VerifiedDomains

def main (args : List String) : IO Unit := do
  match args with
  | [file] => IO.FS.writeFile file Xeno.VerifiedDomains.render
  | _ => IO.print Xeno.VerifiedDomains.render
