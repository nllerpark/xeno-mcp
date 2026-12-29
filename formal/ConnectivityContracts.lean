import Std

/-!
Executable models for the December connectivity repair. These models do not
execute TypeScript or Zod. Library parsing, JSON/UTF-8 byte measurement, canonical
schema serialization, HTTP effects, and the adapter call sites remain separate
refinement obligations documented in CONNECTIVITY_FORMAL_VERIFICATION.md.
-/
namespace Xeno.ConnectivityContracts

/-! ## Bounded, identity-preserving citation projection -/

structure CitationRow where
  envelopeKey : String
  dataKey : String
  envelopeVersion : Nat
  dataVersion : Nat
  sourceLibrary : Option String
  creators : List String
  fields : List (String × String)
  deriving DecidableEq, Repr

structure CitationItem where
  key : String
  version : Nat
  creators : List String
  fields : List (String × String)
  deriving DecidableEq, Repr

structure CitationMetadata where
  library : String
  items : List CitationItem
  deriving DecidableEq, Repr

def citationFields : List String :=
  ["DOI", "publicationTitle", "bookTitle", "proceedingsTitle", "journalAbbreviation",
   "publisher", "place", "volume", "issue", "pages", "edition", "series", "seriesTitle",
   "seriesNumber", "ISBN", "ISSN", "language"]

def rowAccepted (library : String) (requestedKey : Option String) (row : CitationRow) : Bool :=
  decide (row.envelopeKey = row.dataKey ∧ row.envelopeVersion = row.dataVersion ∧
    (row.sourceLibrary = none ∨ row.sourceLibrary = some library) ∧
    (requestedKey = none ∨ requestedKey = some row.envelopeKey) ∧ row.creators.length ≤ 50)

def projectRow (row : CitationRow) : CitationItem :=
  ⟨row.envelopeKey, row.envelopeVersion, row.creators,
   row.fields.filter (fun field => citationFields.contains field.1)⟩

/-- encodedBytes is the host's measurement of the candidate payload, not a
    theorem about JavaScript's JSON encoder. The model does not truncate rows. -/
def projectCitation (library : String) (requestedKey : Option String)
    (rows : List CitationRow) (encodedBytes : Nat) : Option CitationMetadata :=
  if rows.length ≤ 100 ∧ encodedBytes ≤ 262144 ∧ rows.all (rowAccepted library requestedKey) = true
  then some ⟨library, rows.map projectRow⟩ else none

private theorem projectionConditions {library requestedKey rows encodedBytes output}
    (accepted : projectCitation library requestedKey rows encodedBytes = some output) :
    rows.length ≤ 100 ∧ encodedBytes ≤ 262144 ∧ rows.all (rowAccepted library requestedKey) = true ∧
      output = ⟨library, rows.map projectRow⟩ := by
  unfold projectCitation at accepted
  split at accepted
  · rename_i gate
    exact ⟨gate.1, gate.2.1, gate.2.2, (Option.some.inj accepted).symm⟩
  · contradiction

theorem citation_projection_bounded {library requestedKey rows encodedBytes output}
    (accepted : projectCitation library requestedKey rows encodedBytes = some output) :
    output.items.length ≤ 100 ∧ encodedBytes ≤ 262144 := by
  obtain ⟨count, bytes, _, shape⟩ := projectionConditions accepted
  rw [shape]
  simpa using And.intro count bytes

theorem citation_projection_bound_library {library requestedKey rows encodedBytes output}
    (accepted : projectCitation library requestedKey rows encodedBytes = some output) :
    output.library = library := by
  rw [(projectionConditions accepted).2.2.2]

theorem citation_projection_no_row_truncation {library requestedKey rows encodedBytes output}
    (accepted : projectCitation library requestedKey rows encodedBytes = some output) :
    output.items = rows.map projectRow := by
  rw [(projectionConditions accepted).2.2.2]

theorem citation_projection_preserves_identity {library requestedKey rows encodedBytes output row}
    (accepted : projectCitation library requestedKey rows encodedBytes = some output)
    (listed : row ∈ rows) :
    (projectRow row).key = row.dataKey ∧ (projectRow row).version = row.dataVersion ∧
      (projectRow row).creators.length ≤ 50 ∧
      (row.sourceLibrary = none ∨ row.sourceLibrary = some library) := by
  have valid := List.all_eq_true.mp (projectionConditions accepted).2.2.1 row listed
  have facts : row.envelopeKey = row.dataKey ∧ row.envelopeVersion = row.dataVersion ∧
      (row.sourceLibrary = none ∨ row.sourceLibrary = some library) ∧
      (requestedKey = none ∨ requestedKey = some row.envelopeKey) ∧ row.creators.length ≤ 50 :=
    of_decide_eq_true valid
  exact ⟨facts.1, facts.2.1, facts.2.2.2.2, facts.2.2.1⟩

theorem citation_projection_uses_requested_key {library key rows encodedBytes output row}
    (accepted : projectCitation library (some key) rows encodedBytes = some output)
    (listed : row ∈ rows) : (projectRow row).key = key := by
  have valid := List.all_eq_true.mp (projectionConditions accepted).2.2.1 row listed
  simp [rowAccepted] at valid
  exact valid.2.2.2.1.symm

theorem citation_projection_removes_unlisted_fields (row : CitationRow) (field : String × String)
    (listed : field ∈ (projectRow row).fields) : field.1 ∈ citationFields := by
  simpa using (List.mem_filter.mp listed).2

theorem citation_projection_rejects_oversize (library requestedKey rows encodedBytes)
    (oversize : 100 < rows.length ∨ 262144 < encodedBytes) :
    projectCitation library requestedKey rows encodedBytes = none := by
  rcases oversize with tooMany | tooLarge
  · simp [projectCitation, Nat.not_le.mpr tooMany]
  · simp [projectCitation, Nat.not_le.mpr tooLarge]

private def exampleRow : CitationRow :=
  ⟨"ITEM0001", "ITEM0001", 7, 7, some "users/1", ["Example Creator"],
   [("DOI", "10.1234/example"), ("unexpected", "omitted")]⟩

-- Nonempty acceptance witnesses keep the rejection properties nonvacuous.
example : projectCitation "users/1" (some "ITEM0001") [exampleRow] 512 =
    some ⟨"users/1", [⟨"ITEM0001", 7, ["Example Creator"], [("DOI", "10.1234/example")]⟩]⟩ := by decide

example : projectCitation "users/2" none [exampleRow] 512 = none := by decide

structure ConnectionAuthority where
  scopes : List String
  grants : List String
  generation : Nat
  credentialVersion : Nat
  contractRevision : Nat
  deriving DecidableEq

structure ReadResult (Data : Type) where
  authority : ConnectionAuthority
  data : Data
  citationMetadata : Option CitationMetadata

/-- The sidecar is separate from the already validated data contract. -/
def attachCitation (result : ReadResult Data) (metadata : Option CitationMetadata) : ReadResult Data :=
  { result with citationMetadata := metadata }

theorem citation_sidecar_preserves_authority_and_data (result : ReadResult Data)
    (metadata : Option CitationMetadata) :
    (attachCitation result metadata).authority = result.authority ∧
      (attachCitation result metadata).data = result.data := ⟨rfl, rfl⟩

/-! ## A response observation is not a verified item precondition -/

def safeObservedVersion (header : Option Nat) : Option Nat :=
  header.bind fun value => if value ≤ 9007199254740991 then some value else none

structure UpdateReceipt where
  library : String
  itemKey : String
  newVersion : Option Nat
  responseVersion : Option Nat
  deriving DecidableEq, Repr

def updateReceipt (library itemKey : String) (header : Option Nat) : UpdateReceipt :=
  ⟨library, itemKey, none, safeObservedVersion header⟩

theorem bodyless_receipt_does_not_claim_item_version (library itemKey header) :
    (updateReceipt library itemKey header).newVersion = none := rfl

theorem bodyless_receipt_preserves_observation (library itemKey header) :
    (updateReceipt library itemKey header).responseVersion = safeObservedVersion header := rfl

theorem accepted_header_is_safe {header value}
    (accepted : safeObservedVersion header = some value) : value ≤ 9007199254740991 := by
  cases header with
  | none => simp [safeObservedVersion] at accepted
  | some observed =>
    simp [safeObservedVersion] at accepted
    exact accepted.2 ▸ accepted.1

theorem invalid_header_is_absent (library itemKey value)
    (tooLarge : 9007199254740991 < value) :
    (updateReceipt library itemKey (some value)).responseVersion = none := by
  simp [updateReceipt, safeObservedVersion, Nat.not_le.mpr tooLarge]

/-- The same observed header is compatible with distinct item versions. This
    counterexample prevents promoting that observation into a read receipt. -/
example : (updateReceipt "users/1" "ITEM0001" (some 3083)).responseVersion = some 3083 ∧
    (updateReceipt "users/1" "ITEM0001" (some 3083)).newVersion = none ∧
    (3082 : Nat) ≠ 3083 := by decide

/-! ## Generic authentication classification before operation dispatch -/

inductive AuthHandler where
  | anonymous | bearer | namedHeader | rawAuthorization | oauth2
  deriving DecidableEq, Repr

def registeredAuthTypes : List String :=
  ["none", "bearer", "apiKeyHeader", "apiKeyAuthorization", "oauth2AuthorizationCode"]

def classifyAuth (kind : String) : Option AuthHandler :=
  if kind = "none" then some .anonymous
  else if kind = "bearer" then some .bearer
  else if kind = "apiKeyHeader" then some .namedHeader
  else if kind = "apiKeyAuthorization" then some .rawAuthorization
  else if kind = "oauth2AuthorizationCode" then some .oauth2
  else none

structure AuthContext where
  tokenLive : Bool
  connectionLive : Bool
  scopeGranted : Bool

structure RegisteredOperation where
  authType : String
  approved : Bool

/-- These authority observations come from the existing dispatch gates. This
    model chooses a handler; it neither retrieves a credential nor sends HTTP. -/
def planAuthentication (context : AuthContext) (operation : RegisteredOperation) : Option AuthHandler :=
  if context.tokenLive && context.connectionLive && context.scopeGranted && operation.approved
  then classifyAuth operation.authType else none

theorem unregistered_auth_rejected (kind : String) (unregistered : kind ∉ registeredAuthTypes) :
    classifyAuth kind = none := by
  simp [registeredAuthTypes] at unregistered
  simp [classifyAuth, unregistered.1, unregistered.2.1, unregistered.2.2.1,
    unregistered.2.2.2.1, unregistered.2.2.2.2]

theorem anonymous_handler_requires_explicit_none {kind}
    (selected : classifyAuth kind = some .anonymous) : kind = "none" := by
  by_cases anonymous : kind = "none"
  · exact anonymous
  · by_cases bearer : kind = "bearer"
    · simp [classifyAuth, bearer] at selected
    · by_cases header : kind = "apiKeyHeader"
      · simp [classifyAuth, header] at selected
      · by_cases raw : kind = "apiKeyAuthorization"
        · simp [classifyAuth, raw] at selected
        · by_cases oauth : kind = "oauth2AuthorizationCode"
          · simp [classifyAuth, oauth] at selected
          · simp [classifyAuth, anonymous, bearer, header, raw, oauth] at selected

theorem unknown_auth_never_produces_dispatch_plan (context operation)
    (unregistered : operation.authType ∉ registeredAuthTypes) :
    planAuthentication context operation = none := by
  simp [planAuthentication, unregistered_auth_rejected operation.authType unregistered]

theorem anonymous_plan_requires_explicit_none {context operation}
    (selected : planAuthentication context operation = some .anonymous) : operation.authType = "none" := by
  unfold planAuthentication at selected
  split at selected
  · exact anonymous_handler_requires_explicit_none selected
  · contradiction

theorem unapproved_operation_has_no_auth_plan (context operation)
    (unapproved : operation.approved = false) : planAuthentication context operation = none := by
  simp [planAuthentication, unapproved]

example : registeredAuthTypes.all (fun kind => (classifyAuth kind).isSome) = true := by decide
example : planAuthentication ⟨true, true, true⟩ ⟨"bearer", true⟩ = some .bearer := by decide
example : planAuthentication ⟨true, true, true⟩ ⟨"unregistered-auth", true⟩ = none := by decide

/-! ## Exact stock ClickUp contract selection -/

structure ClickUpContext where
  specVersion : String
  origin : String
  basePath : String
  authType : String
  schemeName : String
  secretRef : String
  method : String
  effect : String
  extension : Option String
  pathParameters : Nat
  queryParameters : Nat
  hasBody : Bool
  path : String
  operation : String
  deriving DecidableEq

structure KnownClickUpSchemas where
  legacyUser : String
  currentUser : String
  legacyTeams : String
  currentTeams : String

def clickUpContextAllowed (context : ClickUpContext) : Bool :=
  decide (context.specVersion = "openapi-3.1" ∧ context.origin = "https://api.clickup.com" ∧
    context.basePath = "/api" ∧ context.authType = "apiKeyAuthorization" ∧
    context.schemeName = "Authorization_Token" ∧ context.secretRef = "XENO_CONNECTION_VAULT_ONLY" ∧
    context.method = "GET" ∧ context.effect = "read" ∧ context.extension = none ∧
    context.pathParameters = 0 ∧ context.queryParameters = 0 ∧ context.hasBody = false)

def schemaPair (context : ClickUpContext) (known : KnownClickUpSchemas) : Option (String × String) :=
  if context.path = "/api/v2/user" ∧ context.operation = "GetAuthorizedUser"
  then some (known.legacyUser, known.currentUser)
  else if context.path = "/api/v2/team" ∧ context.operation = "GetAuthorizedTeams"
  then some (known.legacyTeams, known.currentTeams) else none

/-- Return the original schema signature unless the exact legacy contract
    matches. Current and custom schemas use the original response validator. -/
def selectClickUpSchema (context : ClickUpContext) (known : KnownClickUpSchemas)
    (signature : String) : String :=
  if clickUpContextAllowed context then
    match schemaPair context known with
    | some (legacy, current) => if signature = legacy then current else signature
    | none => signature
  else signature

theorem changed_clickup_schema_requires_context {context known signature}
    (changed : selectClickUpSchema context known signature ≠ signature) :
    clickUpContextAllowed context = true := by
  by_cases allowed : clickUpContextAllowed context = true
  · exact allowed
  · simp [selectClickUpSchema, allowed] at changed

theorem unknown_auth_keeps_original_clickup_schema (context known signature)
    (unsupported : context.authType ≠ "apiKeyAuthorization") :
    selectClickUpSchema context known signature = signature := by
  simp [selectClickUpSchema, clickUpContextAllowed, unsupported]

theorem nonread_keeps_original_clickup_schema (context known signature)
    (nonread : context.method ≠ "GET" ∨ context.effect ≠ "read") :
    selectClickUpSchema context known signature = signature := by
  rcases nonread with method | effect
  · simp [selectClickUpSchema, clickUpContextAllowed, method]
  · simp [selectClickUpSchema, clickUpContextAllowed, effect]

theorem foreign_origin_keeps_original_clickup_schema (context known signature)
    (foreign : context.origin ≠ "https://api.clickup.com") :
    selectClickUpSchema context known signature = signature := by
  simp [selectClickUpSchema, clickUpContextAllowed, foreign]

theorem unregistered_clickup_schema_unchanged (context known signature)
    (unknown : signature ≠ known.legacyUser ∧ signature ≠ known.legacyTeams) :
    selectClickUpSchema context known signature = signature := by
  by_cases allowed : clickUpContextAllowed context = true
  · by_cases user : context.path = "/api/v2/user" ∧ context.operation = "GetAuthorizedUser"
    · simp [selectClickUpSchema, allowed, schemaPair, user, unknown.1]
    · by_cases teams : context.path = "/api/v2/team" ∧ context.operation = "GetAuthorizedTeams"
      · simp [selectClickUpSchema, allowed, schemaPair, teams, unknown.2]
      · simp [selectClickUpSchema, allowed, schemaPair, user, teams]
  · simp [selectClickUpSchema, allowed]

theorem changed_clickup_schema_was_exact_legacy (context known signature)
    (changed : selectClickUpSchema context known signature ≠ signature) :
    signature = known.legacyUser ∨ signature = known.legacyTeams := by
  by_cases user : signature = known.legacyUser
  · exact Or.inl user
  · by_cases teams : signature = known.legacyTeams
    · exact Or.inr teams
    · exact False.elim (changed (unregistered_clickup_schema_unchanged context known signature ⟨user, teams⟩))

private def exampleUserContext : ClickUpContext :=
  ⟨"openapi-3.1", "https://api.clickup.com", "/api", "apiKeyAuthorization",
   "Authorization_Token", "XENO_CONNECTION_VAULT_ONLY", "GET", "read", none,
   0, 0, false, "/api/v2/user", "GetAuthorizedUser"⟩

private def exampleSchemas : KnownClickUpSchemas :=
  ⟨"legacy-user", "current-user", "legacy-teams", "current-teams"⟩

example : selectClickUpSchema exampleUserContext exampleSchemas "legacy-user" = "current-user" := by decide
example : selectClickUpSchema exampleUserContext exampleSchemas "current-user" = "current-user" := by decide
example : selectClickUpSchema exampleUserContext exampleSchemas "custom-user" = "custom-user" := by decide

#print axioms citation_projection_bounded
#print axioms citation_projection_preserves_identity
#print axioms citation_projection_removes_unlisted_fields
#print axioms citation_sidecar_preserves_authority_and_data
#print axioms bodyless_receipt_does_not_claim_item_version
#print axioms accepted_header_is_safe
#print axioms unknown_auth_never_produces_dispatch_plan
#print axioms anonymous_plan_requires_explicit_none
#print axioms changed_clickup_schema_was_exact_legacy
#print axioms unregistered_clickup_schema_unchanged

end Xeno.ConnectivityContracts
