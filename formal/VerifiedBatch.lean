import Std

namespace Xeno.VerifiedBatch

/-- Method compatibility is a necessary check on a separately declared kind.
    No row grants permission to repeat the request. -/
def effectMethods : List (String × String) :=
  [("create", "POST"), ("update", "PATCH"), ("update", "PUT"),
   ("update", "POST"), ("delete", "DELETE"), ("custom", "POST")]

theorem only_declared_kinds {k m : String} (h : (k, m) ∈ effectMethods) :
    k = "create" ∨ k = "update" ∨ k = "delete" ∨ k = "custom" := by
  simp [effectMethods] at h
  grind

def maxNodes : Nat := 20
def maxPages : Nat := 4
def maxRequests : Nat := 32
def maxGraphEnvelope : Nat := 20

structure Gate where
  tokenLive : Bool
  ownerMatch : Bool
  connectionMatch : Bool
  contractMatch : Bool
  credentialLive : Bool
  scopeGranted : Bool
  schemaValid : Bool
  active : Bool
  deriving DecidableEq

def permits (g : Gate) : Bool :=
  g.tokenLive && g.ownerMatch && g.connectionMatch && g.contractMatch &&
  g.credentialLive && g.scopeGranted && g.schemaValid && g.active

theorem permits_implies_authority_and_schema (g : Gate) (h : permits g = true) :
    g.tokenLive = true ∧ g.ownerMatch = true ∧ g.connectionMatch = true ∧
    g.contractMatch = true ∧ g.credentialLive = true ∧ g.scopeGranted = true ∧
    g.schemaValid = true ∧ g.active = true := by
  simp only [permits, Bool.and_eq_true] at h
  exact ⟨h.1.1.1.1.1.1.1, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2,
    h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- The observed outcome state is tracked separately from the durable write claim. -/
inductive Outcome where
  | ok | failed | incomplete | uncertain | blocked
  deriving DecidableEq

structure Node where
  id : Nat
  after : List Nat
  pages : Nat
  deriving DecidableEq

def ready (state : Nat → Option Outcome) (node : Node) : Bool :=
  node.after.all fun id => decide (state id = some .ok)

theorem ready_dependencies_succeeded (h : ready state node = true) (dep : Nat)
    (member : dep ∈ Node.after node) : state dep = some .ok := by
  exact of_decide_eq_true (List.all_eq_true.mp h dep member)

def put (s : Nat → Option Outcome) (id : Nat) (value : Outcome) : Nat → Option Outcome :=
  fun key => if key = id then some value else s key

theorem other_node_unchanged (s : Nat → Option Outcome) (a b : Nat) (o : Outcome)
    (h : b ≠ a) : put s a o b = s b := by simp [put, h]

/-- Independent writes to the local result map commute. This assumes results are fixed
    and says nothing about side effects or concurrent provider observations. -/
theorem separate_results_commute (s : Nat → Option Outcome) (a b : Nat) (x y : Outcome)
    (h : a ≠ b) : put (put s a x) b y = put (put s b y) a x := by
  funext k
  by_cases ha : k = a
  · subst k
    simp [put, h]
  · by_cases hb : k = b
    · subst k
      simp [put, ha]
    · simp [put, ha, hb]

theorem candidate_dependency_unchanged (s : Nat → Option Outcome) (a : Nat) (x : Outcome)
    (n : Node) (h : a ∉ n.after) : ready (put s a x) n = ready s n := by
  have eq (deps : List Nat) (absent : a ∉ deps) :
      (deps.all fun id => decide (put s a x id = some .ok)) =
      (deps.all fun id => decide (s id = some .ok)) := by
    induction deps with
    | nil => rfl
    | cons dep rest ih =>
      have hn : dep ≠ a := by
        intro he
        subst dep
        simp at absent
      have tail : a ∉ rest := fun member => absent (List.mem_cons.mpr (Or.inr member))
      rw [List.all_cons, List.all_cons, ih tail]
      simp [put, hn]
  exact eq n.after h

inductive Resource where
  | workspace | space | folder | list | task | todoList | notebook | section
  deriving DecidableEq

def resolve (expected : Resource) (dependency : Option (Outcome × Resource × Nat)) : Option Nat :=
  match dependency with
  | some (.ok, actual, id) => if actual = expected then some id else none
  | _ => none

theorem resolve_typed_success {id : Nat} (h : resolve expected dependency = some id) :
    dependency = some (.ok, expected, id) := by
  cases dependency with
  | none => simp [resolve] at h
  | some d =>
    rcases d with ⟨o, actual, key⟩
    cases o <;> simp [resolve] at h
    rcases h with ⟨rfl, rfl⟩
    rfl

/-- A typed resource is local. A reviewed projection may cross connection boundaries. -/
def referenceAllowed (typed sameConnection explicitTransfer : Bool) : Bool :=
  typed && (sameConnection || explicitTransfer)

theorem different_connection_requires_opt_in
    (h : referenceAllowed typed false explicitTransfer = true) :
    typed = true ∧ explicitTransfer = true := by simpa [referenceAllowed] using h

theorem local_reference_cannot_cross :
    referenceAllowed typed false false = false := by simp [referenceAllowed]

def project (success permitted : Bool) (observed reviewed : String) : Option String :=
  if success && permitted && observed == reviewed then some observed else none

theorem transfer_only_reviewed_value (h : project success permitted observed reviewed = some result) :
    success = true ∧ permitted = true ∧ observed = reviewed ∧ result = reviewed := by
  unfold project at h
  split at h
  · rename_i gate
    simp at gate h
    exact ⟨gate.1.1, gate.1.2, gate.2, h.symm.trans gate.2⟩
  · contradiction

def boundRequest (used cost : Nat) (cancelled : Bool) : Bool :=
  !cancelled && decide (0 < cost ∧ used + cost ≤ maxRequests)

theorem dispatch_bounded (h : boundRequest used cost cancelled = true) :
    cancelled = false ∧ 0 < cost ∧ used + cost ≤ maxRequests := by
  simpa [boundRequest] using h

/-- Claims are inserted before sending and never removed by completion or timeout. -/
inductive Receipt where
  | inflight | acknowledged | uncertain
  deriving DecidableEq

def claim (r : Option Receipt) : Option (Option Receipt) :=
  if r.isNone then some (some .inflight) else none

def settle (r : Option Receipt) (acknowledged : Bool) : Option Receipt :=
  if r = some .inflight then some (if acknowledged then .acknowledged else .uncertain) else r

theorem claim_records_inflight (h : claim current = some next) : next = some .inflight := by
  cases current <;> simp [claim] at h <;> simp [← h]

theorem settled_claim_cannot_replay (receipt : Receipt) (acknowledged : Bool) :
    claim (settle (some receipt) acknowledged) = none := by
  cases receipt <;> cases acknowledged <;> rfl

/-- A read's visible status depends on its authority, predecessors, and
    correlated response. Authorization and response observations are held fixed
    for the scheduler equivalence, so temporal provider effects are outside it. -/
def readOutcome (s : Nat → Option Outcome) (n : Node) (gate : Gate) (response : Outcome) : Outcome :=
  if ready s n then if permits gate then response else .failed else .blocked

def readSequence (gates : Nat → Gate) (responses : Nat → Outcome)
    (s : Nat → Option Outcome) (nodes : List Node) : Nat → Option Outcome :=
  match nodes with
  | [] => s
  | n :: rest =>
    readSequence gates responses (put s n.id (readOutcome s n (gates n.id) (responses n.id))) rest

/-- A wave evaluates dependencies against its entry state. -/
def readWave (gates : Nat → Gate) (responses : Nat → Outcome)
    (entry state : Nat → Option Outcome) (nodes : List Node) : Nat → Option Outcome :=
  match nodes with
  | [] => state
  | n :: rest =>
    readWave gates responses entry (put state n.id (readOutcome entry n (gates n.id) (responses n.id))) rest

def WaveIndependent : List Node → Prop
  | [] => True
  | n :: rest => (∀ other ∈ rest, n.id ∉ other.after) ∧ WaveIndependent rest

theorem read_wave_matches_sequence (gates : Nat → Gate) (responses : Nat → Outcome)
    (entry state : Nat → Option Outcome) (nodes : List Node)
    (independent : WaveIndependent nodes)
    (sameReady : ∀ n ∈ nodes, ready state n = ready entry n) :
    readSequence gates responses state nodes = readWave gates responses entry state nodes := by
  induction nodes generalizing state with
  | nil => rfl
  | cons n rest ih =>
    have before := sameReady n (by simp)
    dsimp [readSequence, readWave, readOutcome]
    rw [before]
    apply ih _ independent.2
    intro other hm
    rw [candidate_dependency_unchanged _ _ _ _ (independent.1 other hm)]
    exact sameReady other (List.mem_cons.mpr (Or.inr hm))

theorem missing_dependency_blocks_read (h : ready s n = false) :
    readOutcome s n gate response = .blocked := by simp [readOutcome, h]

def correlate (id : Nat) : List (Nat × Outcome) → Option Outcome
  | [] => none
  | r :: rest => if r.1 = id then some r.2 else correlate id rest

/-- Correlation depends on the response ID, with a unique validated result for
    each returned ID. The arbitrary report list order is absent from the result. -/
theorem correlate_matching_report (reports : List (Nat × Outcome)) (id : Nat) (expected : Outcome)
    (consistent : ∀ r ∈ reports, r.1 = id → r.2 = expected)
    (present : (id, expected) ∈ reports) :
    correlate id reports = some expected := by
  induction reports with
  | nil => simp at present
  | cons first rest ih =>
    by_cases key : first.1 = id
    · simp [correlate, key, consistent first (by simp) key]
    · simp only [correlate, key, ite_false]
      apply ih
      · intro r member reportKey
        exact consistent r (List.mem_cons.mpr (Or.inr member)) reportKey
      · rcases List.mem_cons.mp present with eq | tail
        · exact False.elim (key (congrArg Prod.fst eq.symm))
        · exact tail

def canStart (gate : Gate) (s : Nat → Option Outcome) (node : Node) (used : Nat)
    (cancelled : Bool) (isWrite : Bool) (receipt : Option Receipt) : Bool :=
  permits gate && ready s node && boundRequest used 1 cancelled && (!isWrite || receipt.isNone)

theorem cancelled_cannot_start : canStart gate s node used true isWrite receipt = false := by
  simp [canStart, boundRequest]

theorem claimed_write_cannot_start : canStart gate s node used cancelled true (some receipt) = false := by
  simp [canStart]

/- The following model uses natural numbers as opaque identities. A contract
   identity denotes the full compiled IR, including schemas and acknowledgement.
   The host must faithfully check these identities and serialize each transition. -/
structure Binding where
  owner : Nat
  ownerEpoch : Nat
  client : Nat
  token : Nat
  audience : Nat
  connection : Nat
  generation : Nat
  credential : Nat
  revision : Nat
  contract : Nat
  operation : Nat
  scope : Nat
  deriving DecidableEq

structure Authority where
  live : Binding → Bool
  consent : Binding → Bool
  policy : Binding → Bool
  lease : Binding → Bool

def authorized (a : Authority) (b : Binding) : Bool :=
  a.live b && a.consent b && a.policy b && a.lease b

/-- Each list includes every transitive dependency of the dispatch. Repeated
    members and batching across connections cannot confer a missing permission. -/
def authorizeWave (a : Authority) (requests : List (List Binding)) : Bool :=
  requests.all fun bs => !bs.isEmpty && bs.all (authorized a)

theorem no_authority_amplification (h : authorizeWave a requests = true)
    (item : bs ∈ requests) (dep : b ∈ bs) :
    a.live b = true ∧ a.consent b = true ∧ a.policy b = true ∧ a.lease b = true := by
  have ok := (Bool.and_eq_true _ _).mp (List.all_eq_true.mp h bs item)
  have auth := List.all_eq_true.mp ok.2 b dep
  simp only [authorized, Bool.and_eq_true] at auth
  exact ⟨auth.1.1.1, auth.1.1.2, auth.1.2, auth.2⟩

theorem dependent_revocation_blocks (item : bs ∈ requests) (dep : b ∈ bs)
    (revoked : a.live b = false) : authorizeWave a requests = false := by
  cases ok : authorizeWave a requests with
  | false => rfl
  | true => have := (no_authority_amplification ok item dep).1; simp_all

/-- The trusted host resolves the authenticated connection's pinned origin and
    lease only. Public input and released output are modeled separately from
    the secret-bearing header. This does not classify arbitrary provider data. -/
structure Wire where
  destination : Nat
  header : Nat
  publicBody : String
  deriving DecidableEq

def attach (pin : Nat → Nat) (vault : Nat → Nat → Nat) (b : Binding) (body : String) : Wire :=
  ⟨pin b.connection, vault b.connection b.credential, body⟩

theorem other_credentials_noninterference (items : List Binding) (pin : Nat → Nat) (v w : Nat → Nat → Nat)
    (same : ∀ b ∈ items, v b.connection b.credential = w b.connection b.credential)
    (body : Binding → String) :
    items.map (fun b => attach pin v b (body b)) =
    items.map (fun b => attach pin w b (body b)) := by
  apply List.map_congr_left
  intro b mem
  simp [attach, same b mem]

theorem credential_isolation (pin : Nat → Nat) (v : Nat → Nat → Nat) (b : Binding) (body : String)
    (separate : ∀ c k, c ≠ b.connection → v c k ≠ v b.connection b.credential)
    (sent : (attach pin v b body).header = v c k) :
    c = b.connection ∧ (attach pin v b body).destination = pin c := by
  have eq : c = b.connection := by
    exact Classical.byContradiction fun ne => separate c k ne sent.symm
  exact ⟨eq, by simp [attach, eq]⟩

/-- A trusted response projection independent of the attached header is necessary.
    An echo provider distinguishing two credentials refutes unconditional secrecy. -/
theorem echo_counterexample : (Wire.header ⟨1, 2, ""⟩) ≠ (Wire.header ⟨1, 3, ""⟩) := by decide

structure Review where
  binding : Binding
  intent : Nat
  input : Nat
  plan : Nat
  kind : String
  method : String
  success : Nat
  deriving DecidableEq

def matchesReview (review candidate : Review) : Bool :=
  decide (review = candidate) && effectMethods.contains (candidate.kind, candidate.method)

theorem exact_effect_binding (h : matchesReview r c = true) :
    r = c ∧ (c.kind, c.method) ∈ effectMethods := by
  simpa [matchesReview] using h

/-- One durable slot per owner/intent. 'pending' is volatile and private to
    the winning dispatcher. A restart destroys this capability. -/
structure Slot where
  receipt : Option Receipt
  pending : Option Review
  sends : Nat
  expected : Nat
  deriving DecidableEq

inductive Event where
  | reserve (review candidate : Review) (authority : Authority) (started : Bool)
  | send (candidate : Review)
  | finish (status : Nat) (validEvidence : Bool)
  | crash

def advance (s : Slot) : Event → Slot
  | .reserve r c a started =>
    if s.receipt.isNone && started && matchesReview r c && authorized a c.binding then
      { s with receipt := some .inflight, pending := some c, expected := r.success }
    else s
  | .send c =>
    if s.receipt = some .inflight ∧ s.pending = some c then
      { s with pending := none, sends := s.sends + 1 }
    else s
  | .finish status valid =>
    if s.sends = 1 then { s with receipt := settle s.receipt (valid && status == s.expected) }
    else s
  | .crash => { s with pending := none }

def initial : Slot := ⟨none, none, 0, 0⟩
def safe (s : Slot) : Prop :=
  (s.receipt = none → s.pending = none ∧ s.sends = 0) ∧
  (s.pending ≠ none → s.receipt = some .inflight ∧ s.sends = 0) ∧ s.sends ≤ 1

theorem pending_binds_receipt_status (s : Slot) (h : advance s (.reserve r c a started) ≠ s) :
    (advance s (.reserve r c a started)).expected = c.success ∧
    (advance s (.reserve r c a started)).pending = some c := by
  simp only [advance] at *
  split <;> simp_all [matchesReview]

theorem reserve_requires_review (s : Slot)
    (h : advance s (.reserve r c a started) ≠ s) :
    s.receipt = none ∧ started = true ∧ r = c ∧ (c.kind,c.method) ∈ effectMethods ∧
    authorized a c.binding = true := by
  simp only [advance] at h
  split at h
  · rename_i ok
    simpa [matchesReview, and_assoc] using ok
  · contradiction

theorem dispatch_requires_receipt (s : Slot)
    (h : (advance s (.send c)).sends ≠ s.sends) :
    s.receipt = some .inflight ∧ s.pending = some c := by
  simp only [advance] at h
  split at h
  · assumption
  · contradiction

theorem no_recovery_send (s : Slot) (c : Review) :
    advance (advance s .crash) (.send c) = advance s .crash := by simp [advance]

theorem safe_step (s : Slot) (e : Event) (h : safe s) : safe (advance s e) := by
  rcases s with ⟨receipt, pending, sends, expected⟩
  simp only [safe] at h
  cases e with
  | reserve =>
    simp only [advance]
    split
    · rename_i hclaim
      simp at hclaim
      simp [safe, (h.1 hclaim.1.1.1).2]
    · exact h
  | send =>
    simp only [advance]
    split
    · rename_i ok
      have zero := (h.2.1 (by simp [ok.2])).2
      simp [safe, ok.1, zero]
    · exact h
  | crash => simp only [advance, safe]; grind
  | finish =>
    simp only [advance]
    split
    · rename_i sent
      have present : receipt ≠ none := fun eq => by have := (h.1 eq).2; omega
      have cleared : pending = none := by
        apply Classical.byContradiction
        intro ne
        have := (h.2.1 ne).2
        omega
      simp [safe, cleared, sent, settle]
      grind
    · exact h

theorem arbitrary_interleavings_at_most_one (events : List Event) (s : Slot) (h : safe s) :
    (events.foldl advance s).sends ≤ 1 := by
  induction events generalizing s with
  | nil => exact h.2.2
  | cons e rest ih => exact ih _ (safe_step s e h)

theorem no_replay (events : List Event) : (events.foldl advance initial).sends ≤ 1 :=
  arbitrary_interleavings_at_most_one events initial (by simp [safe, initial])

theorem acknowledgement_requires_evidence (s : Slot)
    (prior : s.receipt ≠ some .acknowledged)
    (ack : (advance s (.finish status valid)).receipt = some .acknowledged) :
    s.receipt = some .inflight ∧ s.sends = 1 ∧ valid = true ∧ status = s.expected := by
  simp only [advance] at ack
  split at ack <;> simp_all [settle] <;> grind

/-- A second provider attempt is equivalent only under an explicit semantic
    fixed-point law for this exact request/key and the relevant provider state. -/
theorem repeat_under_provider_guarantee (effect : Nat → Nat)
    (guarantee : ∀ s, effect (effect s) = effect s) (s n : Nat) :
    Nat.repeat effect (n + 1) s = effect s := by
  induction n with
  | zero => rfl
  | succ n ih =>
    change effect (Nat.repeat effect (n+1) s) = effect s
    rw [ih, guarantee]

theorem verb_alone_insufficient :
    ∃ apply : String → Nat → Nat, apply "PUT" (apply "PUT" 0) ≠ apply "PUT" 0 :=
  ⟨fun _ n => n + 1, by decide⟩

theorem typed_dependency_preserved (id : Nat) (s : Nat → Option Outcome) (node : Node)
    (readyNow : ready s node = true) (edge : dep ∈ node.after)
    (typed : resolve expected ((s dep).map fun o => (o, actual, key)) = some id) :
    s dep = some .ok ∧ actual = expected ∧ id = key := by
  have ok := ready_dependencies_succeeded readyNow dep edge
  have eq := resolve_typed_success typed
  simp [ok] at eq
  exact ⟨ok, eq.1, eq.2.symm⟩

/-- A non-empty group costs one HTTP exchange and k logical operations.
    Pagination contributes further groups. Positive costs ensure bounded progress. -/
def fits : Nat → List Nat → Bool
  | _, [] => true
  | used, k :: rest => boundRequest used k false && decide (k ≤ maxGraphEnvelope) && fits (used+k) rest

theorem bounded_schedule (groups : List Nat) (h : fits used groups = true) (start : used ≤ maxRequests) :
    groups.length ≤ groups.sum ∧ used + groups.sum ≤ maxRequests := by
  induction groups generalizing used with
  | nil => simpa using start
  | cons k ks ih =>
    simp only [fits, Bool.and_eq_true] at h
    have bound := dispatch_bounded h.1.1
    have tail := ih h.2 bound.2.2
    simp only [List.length_cons, List.sum_cons]
    omega

/-- Model a sequential agent doing the same logical work (+ one round trip
    per node), versus one prepared batch with review, scheduling and receipts.
    Groups are serial on the host. Model span inside a group by the maximum
    cost only under the explicit parallel-service assumption. -/
def waveSpan (waves : List (List Nat)) : Nat :=
  (waves.map (fun costs => costs.foldr max 0)).sum

theorem span_bound (waves : List (List Nat)) : waveSpan waves ≤ waves.flatten.sum := by
  have one (xs : List Nat) : xs.foldr max 0 ≤ xs.sum := by
    induction xs with
    | nil => simp
    | cons x rest ih => simp; omega
  induction waves with
  | nil => simp [waveSpan]
  | cons xs rest ih =>
    simp only [waveSpan, List.map_cons, List.sum_cons, List.flatten_cons, List.sum_append] at *
    exact Nat.add_le_add (one xs) ih

theorem efficiency (waves : List (List Nat)) (nodes calls latency overhead : Nat)
    (breakEven : overhead + calls * latency ≤ nodes * latency) :
    waves.flatten.sum + overhead + calls * latency ≤ waves.flatten.sum + nodes * latency ∧
    waveSpan waves + overhead + calls * latency ≤ waves.flatten.sum + nodes * latency := by
  have := span_bound waves
  omega

def sequentialCalls (nodes : List Node) := (nodes.map fun _ => 1 : List Nat).sum
def batchCalls (write : Bool) (receiptQueries : Nat) := (if write then 2 else 1) + receiptQueries

theorem separate_calls_count (nodes : List Node) : sequentialCalls nodes = nodes.length := by
  induction nodes with
  | nil => rfl
  | cons n ns ih => simp [sequentialCalls] at *; omega

theorem read_round_trips (nodes : List Node) (h : nodes.length ≥ 2) :
    batchCalls false 0 < sequentialCalls nodes := by
  rw [separate_calls_count]
  simp [batchCalls]; omega

theorem write_round_trips (nodes : List Node) (receipts : Nat) :
    batchCalls true receipts < sequentialCalls nodes ↔ receipts + 3 ≤ nodes.length := by
  rw [separate_calls_count]
  simp [batchCalls]; omega

/-- An upper bound for a scanning scheduler: one scan of the remaining
    nodes per progress step. Each node's dependency checks cost at most n.
    This deliberately does not assume a linear-time ready queue. -/
def scans : Nat → Nat
  | 0 => 0
  | n+1 => (n+1) + scans n

theorem scans_bound (n : Nat) : scans n ≤ n*n := by
  induction n with
  | zero => simp [scans]
  | succ n ih =>
    rw [scans, Nat.succ_mul, Nat.mul_succ]
    omega

theorem bounded_dependency_work (n : Nat) (bounded : n ≤ maxNodes) :
    scans n * n ≤ maxNodes * maxNodes * maxNodes :=
  Nat.mul_le_mul (Nat.le_trans (scans_bound n) (Nat.mul_le_mul bounded bounded)) bounded

theorem strict_work_saving (nodes : List Node) (write : Bool) (queries latency overhead work : Nat)
    (savings : overhead < (nodes.length - batchCalls write queries) * latency) :
    work + overhead + batchCalls write queries * latency < work + sequentialCalls nodes * latency := by
  rw [separate_calls_count]
  rw [Nat.sub_mul] at savings
  omega

theorem serial_span_counterexample : waveSpan [[1],[1]] = [1,1].sum := by decide

theorem singleton_write_overhead : 2 + 0 > (1 : Nat) := by decide

inductive Param where
  | text | int | nullableText
  deriving DecidableEq

def Param.render : Param → String
  | .text => "text"
  | .int => "int"
  | .nullableText => "nullableText"

structure Statement where
  name : String
  sql : String
  params : List Param

def catalog : List Statement := [
  ⟨"SELECT_RATE", "SELECT window, used, cooldown FROM batch_rate WHERE bucket = ?", [.text]⟩,
  ⟨"CONSUME_RATE", "INSERT INTO batch_rate (bucket, window, used, cooldown) VALUES (?, ?, ?, 0) ON CONFLICT(bucket) DO UPDATE SET window = excluded.window, used = excluded.used", [.text,.int,.int]⟩,
  ⟨"SET_COOLDOWN", "INSERT INTO batch_rate (bucket, window, used, cooldown) VALUES (?, 0, 0, ?) ON CONFLICT(bucket) DO UPDATE SET cooldown = MAX(cooldown, excluded.cooldown)", [.text,.int]⟩,
  ⟨"DELETE_EXPIRED_APPROVALS", "DELETE FROM batch_approvals WHERE expires <= ?", [.int]⟩,
  ⟨"COUNT_APPROVALS", "SELECT COUNT(*) AS n FROM batch_approvals WHERE owner = ?", [.text]⟩,
  ⟨"INSERT_APPROVAL", "INSERT INTO batch_approvals (owner, id, binding, digest, expires, started) VALUES (?, ?, ?, ?, ?, 0)", [.text,.text,.text,.text,.int]⟩,
  ⟨"START_APPROVAL", "UPDATE batch_approvals SET started = 1 WHERE owner = ? AND id = ? AND binding = ? AND digest = ? AND expires > ? AND started = 0", [.text,.text,.text,.text,.int]⟩,
  ⟨"CHECK_APPROVAL", "SELECT id FROM batch_approvals WHERE owner = ? AND id = ? AND binding = ? AND digest = ? AND expires > ? AND started = 1", [.text,.text,.text,.text,.int]⟩,
  ⟨"COUNT_RECEIPTS", "SELECT COUNT(*) AS n FROM batch_receipts WHERE owner = ?", [.text]⟩,
  ⟨"INSERT_RECEIPT", "INSERT INTO batch_receipts (owner, provider, subject, intent, approval, connection, client, resource, scope, node, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'inflight') ON CONFLICT DO NOTHING", [.text,.text,.text,.text,.text,.text,.text,.text,.text,.text]⟩,
  ⟨"BIND_EFFECT", "INSERT INTO batch_effect_receipts (owner, intent, approval, node, binding, digest) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", [.text,.text,.text,.text,.text,.text]⟩,
  ⟨"SETTLE_RECEIPT", "UPDATE batch_receipts SET state = ?, status = ?, target = ? WHERE owner = ? AND provider = ? AND subject = ? AND intent = ? AND approval = ? AND state = 'inflight'", [.text,.int,.nullableText,.text,.text,.text,.text,.text]⟩,
  ⟨"LIST_RECEIPTS", "SELECT r.node, r.state, r.target, r.status, r.scope, e.binding, e.digest FROM batch_receipts r LEFT JOIN batch_effect_receipts e ON e.owner = r.owner AND e.intent = r.intent AND e.approval = r.approval AND e.node = r.node WHERE r.owner = ? AND r.connection = ? AND r.client = ? AND r.resource = ? AND r.approval = ? ORDER BY r.node LIMIT 20", [.text,.text,.text,.text,.text]⟩
]

theorem batch_sql_parameter_arity :
    catalog.all (fun stmt => decide ((stmt.sql.toList.filter (· == '?')).length = stmt.params.length)) = true := by
  decide

def schema : List String := [
  "CREATE TABLE IF NOT EXISTS batch_rate (bucket TEXT PRIMARY KEY, window INTEGER NOT NULL, used INTEGER NOT NULL, cooldown INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS batch_approvals (owner TEXT NOT NULL, id TEXT NOT NULL, binding TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, started INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (owner, id))",
  "CREATE TABLE IF NOT EXISTS batch_receipts (owner TEXT NOT NULL, provider TEXT NOT NULL, subject TEXT NOT NULL, intent TEXT NOT NULL, approval TEXT NOT NULL, connection TEXT NOT NULL, client TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, node TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('inflight','uncertain','acknowledged')), target TEXT, status INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (owner, provider, subject, intent))",
  "CREATE TABLE IF NOT EXISTS batch_effect_receipts (owner TEXT NOT NULL, intent TEXT NOT NULL, approval TEXT NOT NULL, node TEXT NOT NULL, binding TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY (owner, intent))",
  "CREATE INDEX IF NOT EXISTS batch_receipts_approval ON batch_receipts(owner, connection, client, resource, approval)"
]

def quoted (s : String) : String := "\"" ++ s ++ "\""

def Statement.render (s : Statement) : String :=
  "  " ++ s.name ++ ": { sql: " ++ quoted s.sql ++
  ", paramTypes: [" ++ String.intercalate ", " (s.params.map (quoted ∘ Param.render)) ++ "] }"

def render : String :=
  "// AUTO-GENERATED BY LEAN 4. DO NOT EDIT.\n" ++
  "import type { ProvedSqlSpec } from \"./proved-sql.js\";\n\n" ++
  s!"export const MAX_BATCH_NODES = {maxNodes};\n" ++
  s!"export const MAX_BATCH_PAGES = {maxPages};\n" ++
  s!"export const MAX_BATCH_REQUESTS = {maxRequests};\n" ++
  s!"export const MAX_GRAPH_BATCH_ENVELOPE = {maxGraphEnvelope};\n\n" ++
  "export function batchMethodAllowedProved(kind: string, method: string): boolean {\n  return " ++
  String.intercalate " ||\n    " (effectMethods.map fun (k, m) =>
    "(kind === " ++ quoted k ++ " && method === " ++ quoted m ++ ")") ++ ";\n}\n\n" ++
  "export const PROVED_BATCH_SCHEMA_STATEMENTS = [\n  " ++
  String.intercalate ",\n  " (schema.map quoted) ++ "\n] as const;\n\n" ++
  "export const PROVED_BATCH_SQL = {\n" ++ String.intercalate ",\n" (catalog.map Statement.render) ++
  "\n} as const satisfies Record<string, ProvedSqlSpec>;\n\n" ++
  "export function batchReferenceAllowedProved(typed: boolean, sameConnection: boolean, explicitTransfer: boolean): boolean {\n" ++
  "  return typed && (sameConnection || explicitTransfer);\n}\n\n" ++
  "export function batchProjectProved(success: boolean, permitted: boolean, observed: unknown, reviewed: string): string | undefined {\n" ++
  "  return success && permitted && observed === reviewed ? reviewed : undefined;\n}\n\n" ++
  "export function batchRequestBoundProved(used: number, cost: number, cancelled: boolean): boolean {\n" ++
  "  return !cancelled && Number.isSafeInteger(used) && used >= 0 && Number.isSafeInteger(cost) &&\n" ++
  "    cost > 0 && used + cost <= MAX_BATCH_REQUESTS;\n}\n\n" ++
  "export function batchAuthorityProved(g: { tokenLive: boolean; ownerMatch: boolean; connectionMatch: boolean;\n" ++
  "  contractMatch: boolean; credentialLive: boolean; scopeGranted: boolean; schemaValid: boolean; active: boolean }): boolean {\n" ++
  "  return g.tokenLive && g.ownerMatch && g.connectionMatch && g.contractMatch &&\n" ++
  "    g.credentialLive && g.scopeGranted && g.schemaValid && g.active;\n}\n"

end Xeno.VerifiedBatch

def main (args : List String) : IO Unit := do
  match args with
  | [file] => IO.FS.writeFile file Xeno.VerifiedBatch.render
  | _ => IO.print Xeno.VerifiedBatch.render
