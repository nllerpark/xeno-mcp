namespace GraphDevice

def maxPolls : Nat := 180
def maxPending : Nat := 32
def reservationMs : Nat := 30000

inductive Phase where
  | starting | waiting | polling | closed
  deriving DecidableEq

structure Binding where
  owner : String
  session : String
  generation : Nat

def authorized (saved current : Binding) (live : Bool) : Bool :=
  live && saved.owner == current.owner && saved.session == current.session &&
    saved.generation == current.generation

theorem authorized_exact (saved current : Binding) (live : Bool)
    (h : authorized saved current live = true) :
    live = true ∧ saved.owner = current.owner ∧ saved.session = current.session ∧
      saved.generation = current.generation := by
  simpa [authorized, Bool.and_eq_true, and_assoc] using h

inductive Audience where
  | common | organizations | exact (tenant : String)

def allowsTenant (audience : Audience) (consumer current : String) : Bool :=
  match audience with
  | .common => true
  | .organizations => current != consumer
  | .exact tenant => current == tenant

theorem organizations_excludes_consumer (consumer : String) :
    allowsTenant .organizations consumer consumer = false := by
  simp [allowsTenant]

theorem exact_audience_matches (configured presented consumer : String)
    (h : allowsTenant (.exact configured) consumer presented = true) : presented = configured := by
  simpa [allowsTenant] using h

structure Poll where
  phase : Phase
  expires : Nat
  due : Nat
  interval : Nat
  attempt : Nat

def mayReserve (live : Bool) (pending : Nat) : Bool :=
  live && decide (pending < maxPending)

def mayActivate (s : Poll) (now expires interval : Nat) (bound : Bool) : Bool :=
  bound && decide (s.phase = .starting) && decide (now < s.expires) &&
    decide (0 < interval) && decide (now + interval < expires)

def mayPoll (s : Poll) (now : Nat) (bound : Bool) : Bool :=
  bound && decide (s.phase = .waiting) && decide (now < s.expires) &&
    decide (s.due ≤ now) && decide (s.attempt < maxPolls)

def maySettle (s : Poll) (now ticket : Nat) (bound : Bool) : Bool :=
  bound && decide (s.phase = .polling) && decide (now < s.expires) &&
    s.attempt == ticket

def mayCommit (s : Poll) (now ticket credentialExpires : Nat) (bound : Bool) : Bool :=
  maySettle s now ticket bound && decide (now < credentialExpires)

theorem reservation_requires_live_capacity (live : Bool) (pending : Nat)
    (h : mayReserve live pending = true) : live = true ∧ pending + 1 ≤ maxPending := by
  simpa [mayReserve, Nat.add_one_le_iff] using h

theorem activation_requires_live_reservation_and_poll_window (s : Poll) (now expires interval : Nat)
    (bound : Bool) (h : mayActivate s now expires interval bound = true) :
    bound = true ∧ s.phase = .starting ∧ now < s.expires ∧ 0 < interval ∧ now + interval < expires := by
  simpa [mayActivate, Bool.and_eq_true, and_assoc] using h

theorem reservation_cannot_poll (s : Poll) (now : Nat) (bound : Bool)
    (h : s.phase = .starting) : mayPoll s now bound = false := by
  simp [mayPoll, h]

def claim (s : Poll) (now : Nat) (bound : Bool) : Poll :=
  if mayPoll s now bound then { s with phase := .polling, attempt := s.attempt + 1 } else s

inductive Retry where
  | pending | slowDown | timeout

def nextInterval (interval : Nat) (retry : Retry) : Nat :=
  match retry with
  | .pending => interval
  | .slowDown => interval + 5000
  | .timeout => interval * 2

def settle (s : Poll) (now ticket : Nat) (bound : Bool) (retry : Option Retry) : Poll :=
  if maySettle s now ticket bound then
    match retry with
    | none => { s with phase := .closed }
    | some reason =>
      let interval := nextInterval s.interval reason
      { s with phase := .waiting, due := now + interval, interval := interval }
  else s

theorem poll_requires_schedule (s : Poll) (now : Nat) (bound : Bool)
    (h : mayPoll s now bound = true) :
    bound = true ∧ s.phase = .waiting ∧ now < s.expires ∧ s.due ≤ now ∧ s.attempt < maxPolls := by
  simpa [mayPoll, Bool.and_eq_true, and_assoc] using h

theorem settle_requires_ticket (s : Poll) (now ticket : Nat) (bound : Bool)
    (h : maySettle s now ticket bound = true) :
    bound = true ∧ s.phase = .polling ∧ now < s.expires ∧ s.attempt = ticket := by
  simpa [maySettle, Bool.and_eq_true, and_assoc] using h

theorem claimed_excludes_concurrent_poll (s : Poll) (now : Nat) (bound : Bool)
    (h : mayPoll s now bound = true) (later : Nat) :
    mayPoll (claim s now bound) later bound = false := by
  simp only [claim, h, ite_true]
  simp [mayPoll]

theorem completion_excludes_replay (s : Poll) (now ticket : Nat) (bound : Bool)
    (h : maySettle s now ticket bound = true) (later nextTicket : Nat) :
    maySettle (settle s now ticket bound none) later nextTicket true = false := by
  simp only [settle, h, ite_true]
  simp [maySettle]

theorem slowDown_delays_next_poll (s : Poll) (now ticket : Nat) (bound : Bool)
    (h : maySettle s now ticket bound = true) :
    (settle s now ticket bound (some .slowDown)).due = now + (s.interval + 5000) := by
  simp [settle, h, nextInterval]

def cancel (s : Poll) (bound : Bool) : Poll :=
  if bound then { s with phase := .closed } else s

theorem cancel_prevents_completion (s : Poll) (now ticket : Nat) :
    maySettle (cancel s true) now ticket true = false := by
  simp [cancel, maySettle]

theorem cancel_fences_egress_and_commit (s : Poll) (now ticket expires : Nat) :
    maySettle (cancel s true) now ticket true = false ∧
    mayCommit (cancel s true) now ticket expires true = false := by
  simp [mayCommit, cancel_prevents_completion]

theorem commit_requires_unexpired_flow_and_credential (s : Poll) (now ticket expires : Nat)
    (bound : Bool) (h : mayCommit s now ticket expires bound = true) :
    now < s.expires ∧ now < expires := by
  have both : maySettle s now ticket bound = true ∧ now < expires := by
    simpa [mayCommit] using h
  exact ⟨(settle_requires_ticket s now ticket bound both.1).2.2.1, both.2⟩

-- Models the transaction result when the connection write (including its CAS) succeeds.
def commit (s : Poll) (version now ticket expires : Nat) (bound written : Bool) : Poll × Nat :=
  if mayCommit s now ticket expires bound && written then
    (settle s now ticket bound none, version + 1)
  else (s, version)

theorem failed_write_keeps_claim_and_version (s : Poll) (version now ticket expires : Nat) (bound : Bool) :
    commit s version now ticket expires bound false = (s, version) := by
  simp [commit]

theorem commit_advances_version_and_consumes_claim (s : Poll) (version now ticket expires : Nat)
    (bound : Bool) (h : mayCommit s now ticket expires bound = true) (later : Nat) :
    (commit s version now ticket expires bound true).2 = version + 1 ∧
    mayCommit (commit s version now ticket expires bound true).1 later ticket expires true = false := by
  have settled : maySettle s now ticket bound = true := by
    simp [mayCommit] at h
    exact h.1
  simp only [commit, h, Bool.true_and, ite_true]
  simp [mayCommit, completion_excludes_replay s now ticket bound settled]

theorem unbound_cannot_cancel (s : Poll) : cancel s false = s := by
  simp [cancel]

/-! ## Pending device SQL catalog -/

inductive SqlParamKind where
  | text | int

structure SqlSpec where
  name : String
  sql : String
  params : List SqlParamKind

def pendingTable : String := "graph_device_pending"

def pendingColumns : List (String × String) := [
  ("flow_hash", "TEXT PRIMARY KEY"),
  ("owner", "TEXT NOT NULL"),
  ("session_hash", "TEXT NOT NULL"),
  ("generation", "INTEGER NOT NULL"),
  ("connection_id", "TEXT NOT NULL"),
  ("encrypted", "TEXT NOT NULL"),
  ("expires", "INTEGER NOT NULL"),
  ("due", "INTEGER NOT NULL"),
  ("interval_ms", "INTEGER NOT NULL"),
  ("attempt", "INTEGER NOT NULL DEFAULT 0"),
  ("polling", "INTEGER NOT NULL DEFAULT 0")
]

def pendingDdl : String :=
  "CREATE TABLE IF NOT EXISTS " ++ pendingTable ++ " (" ++
    String.intercalate ", " (pendingColumns.map fun (name, decl) => name ++ " " ++ decl) ++ ")"

def selectPending : String :=
  "SELECT " ++ String.intercalate ", " (pendingColumns.map Prod.fst) ++ " FROM " ++ pendingTable

def pendingSqlSpecs : List SqlSpec := [
  { name := "SELECT_BY_FLOW"
    sql := selectPending ++ " WHERE flow_hash = ?"
    params := [.text] },
  { name := "LIST_PENDING"
    sql := selectPending
    params := [] },
  { name := "DELETE_STALE"
    sql := "DELETE FROM " ++ pendingTable ++ " WHERE expires <= ? OR owner <> ? OR generation <> ?"
    params := [.int, .text, .int] },
  { name := "COUNT_PENDING"
    sql := "SELECT COUNT(*) AS count FROM " ++ pendingTable
    params := [] },
  { name := "INSERT_RESERVATION"
    sql := "INSERT INTO " ++ pendingTable ++
      " (flow_hash, owner, session_hash, generation, connection_id, encrypted, expires, due, interval_ms, polling)" ++
      " VALUES (?, ?, ?, ?, ?, '', ?, 0, 0, 1)"
    params := [.text, .text, .text, .int, .text, .int] },
  { name := "ACTIVATE"
    sql := "UPDATE " ++ pendingTable ++ " SET encrypted = ?, expires = ?, due = ?, interval_ms = ?, polling = 0 WHERE flow_hash = ?"
    params := [.text, .int, .int, .int, .text] },
  { name := "CLAIM_POLL"
    sql := "UPDATE " ++ pendingTable ++ " SET polling = 1, attempt = attempt + 1 WHERE flow_hash = ?"
    params := [.text] },
  { name := "SCHEDULE_RETRY"
    sql := "UPDATE " ++ pendingTable ++ " SET polling = 0, due = ?, interval_ms = ? WHERE flow_hash = ?"
    params := [.int, .int, .text] },
  { name := "DELETE_BY_FLOW"
    sql := "DELETE FROM " ++ pendingTable ++ " WHERE flow_hash = ?"
    params := [.text] },
  { name := "DELETE_BY_CONNECTION"
    sql := "DELETE FROM " ++ pendingTable ++ " WHERE connection_id = ?"
    params := [.text] }
]

private def placeholderCount (sql : String) : Nat := (sql.toList.filter (· == '?')).length

theorem pending_schema_columns_unique : (pendingColumns.map Prod.fst).Nodup := by decide

theorem pending_schema_has_no_parameters : placeholderCount pendingDdl = 0 := by decide

theorem pending_sql_arity_exact :
    pendingSqlSpecs.all (fun spec => placeholderCount spec.sql == spec.params.length) = true := by
  decide

private def paramKindTs : SqlParamKind → String
  | .text => "\"text\""
  | .int => "\"int\""

private def renderSqlSpecTs (spec : SqlSpec) : String :=
  "  " ++ spec.name ++ ": {\n    sql: " ++ reprStr spec.sql ++ ",\n    paramTypes: [" ++
    String.intercalate ", " (spec.params.map paramKindTs) ++ "]\n  }"

private def emitSql : String :=
  "export const PROVED_GRAPH_DEVICE_SCHEMA_STATEMENTS: readonly string[] = [\n  " ++
    reprStr pendingDdl ++ "\n];\n\n" ++
  "export const PROVED_GRAPH_DEVICE_SQL = {\n" ++
    String.intercalate ",\n" (pendingSqlSpecs.map renderSqlSpecTs) ++
    "\n} as const satisfies Record<string, ProvedSqlSpec>;\n\n"

def emit : String := "// Generated from formal/VerifiedGraphDevice.lean. Do not edit.
import type { ProvedSqlSpec } from \"./proved-sql.js\";

" ++ emitSql ++ "export const GRAPH_DEVICE_MAX_POLLS = " ++ toString maxPolls ++ ";
export const GRAPH_DEVICE_MAX_PENDING = " ++ toString maxPending ++ ";
export const GRAPH_DEVICE_RESERVATION_MS = " ++ toString reservationMs ++ ";
export type DeviceBinding = { owner: string; session: string; generation: number };
export type DevicePoll = {
  phase: 'starting' | 'waiting' | 'polling' | 'closed';
  expires: number;
  due: number;
  interval: number;
  attempt: number;
};
export type DeviceRetry = 'pending' | 'slow_down' | 'timeout';

function requireDeviceText(row: Record<string, unknown>, column: string): string {
  const value = row[column];
  if (typeof value !== \"string\") throw new Error(`Graph device row: '${column}' must be string`);
  return value;
}

function requireDeviceNat(row: Record<string, unknown> | undefined, column: string): number {
  const value = row?.[column];
  if (typeof value !== \"number\" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Graph device row: '${column}' must be a safe non-negative integer`);
  }
  return value;
}

export function decodeGraphDeviceCountProved(row: Record<string, unknown> | undefined): number {
  return requireDeviceNat(row, \"count\");
}

export function decodeGraphDeviceRowProved(row: Record<string, unknown>): {
  binding: DeviceBinding;
  poll: DevicePoll;
  connectionId: string;
  encrypted: string;
} {
  const generation = requireDeviceNat(row, \"generation\");
  if (generation === 0) throw new Error(\"Graph device row: 'generation' must be positive\");
  const polling = requireDeviceNat(row, \"polling\");
  if (polling !== 0 && polling !== 1) throw new Error(\"Graph device row: 'polling' must be 0 or 1\");
  const attempt = requireDeviceNat(row, \"attempt\");
  // Attempt 0 with polling set is a reservation while /devicecode is in flight.
  return {
    binding: { owner: requireDeviceText(row, \"owner\"), session: requireDeviceText(row, \"session_hash\"), generation },
    poll: {
      phase: polling === 0 ? \"waiting\" : attempt === 0 ? \"starting\" : \"polling\",
      expires: requireDeviceNat(row, \"expires\"),
      due: requireDeviceNat(row, \"due\"),
      interval: requireDeviceNat(row, \"interval_ms\"),
      attempt
    },
    connectionId: requireDeviceText(row, \"connection_id\"),
    encrypted: requireDeviceText(row, \"encrypted\")
  };
}

export function graphDeviceBindingProved(saved: DeviceBinding, current: DeviceBinding, live: boolean): boolean {
  return live && saved.owner === current.owner && saved.session === current.session &&
    saved.generation === current.generation;
}

export function graphDeviceMayReserveProved(live: boolean, pending: number): boolean {
  return live && pending < GRAPH_DEVICE_MAX_PENDING;
}

export function graphDeviceMayActivateProved(s: DevicePoll, now: number, expires: number, interval: number, bound: boolean): boolean {
  return bound && s.phase === 'starting' && now < s.expires && interval > 0 && now + interval < expires;
}

export type GraphDeviceAudience = { kind: 'common' | 'organizations' } | { kind: 'exact'; tenant: string };

export function graphDeviceTenantAllowedProved(audience: GraphDeviceAudience, consumer: string, current: string): boolean {
  switch (audience.kind) {
    case 'common': return true;
    case 'organizations': return current !== consumer;
    case 'exact': return current === audience.tenant;
  }
}

export function graphDeviceMayPollProved(s: DevicePoll, now: number, bound: boolean): boolean {
  return bound && s.phase === 'waiting' && now < s.expires && now >= s.due &&
    s.attempt < GRAPH_DEVICE_MAX_POLLS;
}

export function graphDeviceMaySettleProved(s: DevicePoll, now: number, ticket: number, bound: boolean): boolean {
  return bound && s.phase === 'polling' && now < s.expires && s.attempt === ticket;
}

export function graphDeviceMayCommitProved(s: DevicePoll, now: number, ticket: number, credentialExpires: number, bound: boolean): boolean {
  return graphDeviceMaySettleProved(s, now, ticket, bound) && now < credentialExpires;
}

export function graphDeviceIntervalProved(interval: number, retry: DeviceRetry): number {
  switch (retry) {
    case 'pending': return interval;
    case 'slow_down': return interval + " ++ toString (nextInterval 0 .slowDown) ++ ";
    case 'timeout': return interval * " ++ toString (nextInterval 1 .timeout) ++ ";
  }
}
"

end GraphDevice

def main (args : List String) : IO Unit :=
  IO.FS.writeFile (args.headD "src/verified/proved-graph-device.ts") GraphDevice.emit
