/-! Connection appearance is a separate, bounded projection. The model describes the
successful presentation write and lifecycle cleanup, independently of PNG encoding,
SQL execution, and the runtime checks that establish the authorization premises. -/

structure IconAuthority where
  credential : String
  scopes : List String
  grants : List String
  connectionGeneration : Nat
  credentialVersion : Nat
  contractRevision : Nat
  deriving DecidableEq

structure IconPresentation where
  revision : Nat
  png : Option String
  deriving DecidableEq

structure ConnectionAppearance where
  authority : IconAuthority
  presentation : IconPresentation

structure IconWriteGate where
  ownerSessionLive : Bool
  resetUnlocked : Bool
  connectionLive : Bool
  expectedRevision : Nat

def writeIcon (state : ConnectionAppearance) (gate : IconWriteGate) (png : Option String) : ConnectionAppearance :=
  if gate.ownerSessionLive && gate.resetUnlocked && gate.connectionLive &&
      gate.expectedRevision == state.presentation.revision then
    { state with presentation := ⟨state.presentation.revision + 1, png⟩ }
  else state

theorem icon_write_preserves_authority (state : ConnectionAppearance) (gate : IconWriteGate) (png : Option String) :
    (writeIcon state gate png).authority = state.authority := by
  unfold writeIcon
  split <;> rfl

theorem stale_icon_revision_preserves_presentation (state : ConnectionAppearance) (gate : IconWriteGate)
    (png : Option String) (stale : gate.expectedRevision ≠ state.presentation.revision) :
    (writeIcon state gate png).presentation = state.presentation := by
  simp [writeIcon, stale]

theorem locked_icon_write_preserves_presentation (state : ConnectionAppearance) (gate : IconWriteGate)
    (png : Option String) (locked : gate.resetUnlocked = false) : writeIcon state gate png = state := by
  simp [writeIcon, locked]

theorem remove_icon_advances_revision_and_restores_default (state : ConnectionAppearance) :
    (writeIcon state ⟨true, true, true, state.presentation.revision⟩ none).presentation =
      ⟨state.presentation.revision + 1, none⟩ := by simp [writeIcon]

structure AppearanceAdminState where
  sessionEpoch : Nat
  enrollmentRequired : Bool
  connection : ConnectionAppearance

def resetAppearanceAdmin (state : AppearanceAdminState) : AppearanceAdminState :=
  { state with sessionEpoch := state.sessionEpoch + 1, enrollmentRequired := true }

theorem admin_reset_preserves_connection_and_icon (state : AppearanceAdminState) :
    (resetAppearanceAdmin state).connection = state.connection := rfl

theorem admin_reset_requires_enrollment (state : AppearanceAdminState) :
    (resetAppearanceAdmin state).enrollmentRequired = true := rfl

abbrev IconRows := List (String × String × IconPresentation)
def removeOwnerIcons (owner : String) (rows : IconRows) : IconRows :=
  rows.filter (fun row => row.1 != owner)

theorem removed_owner_has_no_icons (owner : String) (rows : IconRows) :
    ∀ row ∈ removeOwnerIcons owner rows, row.1 ≠ owner := by
  intro row h
  simpa [removeOwnerIcons] using (List.mem_filter.mp h).2

structure IconSql where
  name : String
  sql : String
  params : List String

def catalog : List IconSql := [
  ⟨"READ", "SELECT revision, png FROM connection_icons WHERE connection_id = ?", ["text"]⟩,
  ⟨"LIST", "SELECT i.connection_id, i.revision, i.png IS NOT NULL AS has_icon FROM connection_icons i JOIN service_connections c ON c.connection_id = i.connection_id WHERE c.owner_principal = ? AND c.status != 'deleted'", ["text"]⟩,
  ⟨"INSERT", "INSERT INTO connection_icons (connection_id, revision, png) VALUES (?, 1, ?) ON CONFLICT(connection_id) DO NOTHING", ["text", "nullableText"]⟩,
  ⟨"UPDATE", "UPDATE connection_icons SET png = ?, revision = revision + 1 WHERE connection_id = ? AND revision = ?", ["nullableText", "text", "int"]⟩,
  ⟨"DELETE", "DELETE FROM connection_icons WHERE connection_id = ?", ["text"]⟩
]

theorem icon_catalog_parameter_arity : catalog.all (fun spec =>
    (spec.sql.toList.filter (· == '?')).length == spec.params.length) = true := by decide

def renderSql (spec : IconSql) : String :=
  "  " ++ spec.name ++ ": { sql: " ++ reprStr spec.sql ++ ", paramTypes: [" ++
  String.intercalate ", " (spec.params.map reprStr) ++ "] as const },\n"

def iconSize : Nat := 96
def scanlineBytes : Nat := iconSize * (1 + iconSize * 4)
-- Signature, IHDR, one IDAT with zlib framing, and IEND contribute 68 bytes.
def iconPngBase64Length : Nat := 4 * ((scanlineBytes + 68 + 2) / 3)

theorem icon_scanlines_fit_one_deflate_block : scanlineBytes ≤ 65535 := by decide

def ddl : String := "CREATE TABLE IF NOT EXISTS connection_icons (connection_id TEXT NOT NULL PRIMARY KEY REFERENCES service_connections(connection_id) ON DELETE CASCADE, owner_singleton INTEGER NOT NULL DEFAULT 1 CHECK (owner_singleton = 1) REFERENCES owner_binding(singleton) ON DELETE CASCADE, revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991), png TEXT CHECK (png IS NULL OR length(png) = " ++ toString iconPngBase64Length ++ "))"

def output : String := "// Generated by formal/VerifiedConnectionIcons.lean. Do not edit.\n" ++
  "export const CONNECTION_ICON_SIZE = " ++ toString iconSize ++ ";\n" ++
  "export const CONNECTION_ICON_DDL = " ++ reprStr ddl ++ ";\n" ++
  "export const CONNECTION_ICON_SQL = {\n" ++ String.join (catalog.map renderSql) ++ "};\n\n" ++
  "export function decodeIconRevisionProved(value: unknown): number {\n" ++
  "  if (typeof value !== \"number\" || !Number.isSafeInteger(value) || value < 1) throw new Error(\"Invalid icon revision\");\n" ++
  "  return value;\n}\n\n" ++
  "export function decodeIconPngProved(value: unknown): string | null {\n" ++
  "  if (value === null) return null;\n" ++
  "  if (typeof value !== \"string\" || value.length !== " ++ toString iconPngBase64Length ++
  " || !/^iVBORw0KGgo[A-Za-z0-9+/]*=$/.test(value)) throw new Error(\"Invalid stored icon\");\n" ++
  "  return value;\n}\n\n" ++
  "export function decodeIconListRowProved(row: Record<string, unknown>) {\n" ++
  "  if (typeof row.connection_id !== \"string\" || !/^conn_[a-f0-9]{16}$/.test(row.connection_id) || (row.has_icon !== 0 && row.has_icon !== 1)) throw new Error(\"Invalid icon metadata\");\n" ++
  "  return { connectionId: row.connection_id, revision: decodeIconRevisionProved(row.revision), hasIcon: row.has_icon === 1 };\n}\n"

def main (args : List String) : IO Unit :=
  match args with
  | [path] => IO.FS.writeFile path output
  | _ => throw (IO.userError "Specify the generated TypeScript path")
