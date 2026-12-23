namespace GraphAccessToken

inductive Profile where
  | todo | oneNote
  deriving DecidableEq

def maxAgeMs : Nat := 60 * 60 * 1000

def paths : Profile → List String
  | .todo => ["/me/todo/lists", "/me/todo/lists/{todoTaskListId}/tasks",
      "/me/todo/lists/{todoTaskListId}/tasks/{taskId}"]
  | .oneNote => ["/me/onenote/notebooks", "/me/onenote/notebooks/{notebookId}/sections",
      "/me/onenote/sections/{sectionId}/pages"]

-- The caller supplies evidence from authenticated, pinned Graph HTTPS responses.
-- Neither a client-supplied subject nor decoded access-token claims produce evidence.
def verified (accountProbe capabilityProbe : Bool) : Bool :=
  accountProbe && capabilityProbe

def mayRead (profile : Profile) (origin basePath method path effect : String) : Bool :=
  origin == "https://graph.microsoft.com" && basePath == "/v1.0" &&
  method == "GET" && effect == "read" && (paths profile).contains path

def leaseLive (now expires : Nat) : Bool := decide (now < expires)

structure Binding where
  subject : String
  generation : Nat
  version : Nat

def mayReplace (current expected : Binding) (presented : String) (ownerLive eligible : Bool)
    (now expires : Nat) : Bool :=
  ownerLive && eligible && current.subject == presented &&
  current.generation == expected.generation && current.version == expected.version && leaseLive now expires

def replace (current : Binding) : Binding :=
  { current with generation := current.generation + 1, version := current.version + 1 }

theorem verified_requires_both (account capability : Bool) (h : verified account capability = true) :
    account = true ∧ capability = true := by
  simpa [verified, Bool.and_eq_true] using h

theorem reads_are_pinned (profile : Profile) (origin basePath method path effect : String)
    (h : mayRead profile origin basePath method path effect = true) :
    origin = "https://graph.microsoft.com" ∧ basePath = "/v1.0" ∧ method = "GET" ∧
    effect = "read" ∧ (paths profile).contains path = true := by
  simpa [mayRead, Bool.and_eq_true, and_assoc] using h

theorem expired_is_unusable (now expires : Nat) (h : expires ≤ now) : leaseLive now expires = false := by
  simp [leaseLive, Nat.not_lt.mpr h]

theorem replacement_requires_live_same_account_cas (current expected : Binding) (presented : String)
    (live eligible : Bool) (now expires : Nat)
    (h : mayReplace current expected presented live eligible now expires = true) :
    live = true ∧ eligible = true ∧ current.subject = presented ∧
    current.generation = expected.generation ∧ current.version = expected.version ∧ now < expires := by
  simpa [mayReplace, leaseLive, Bool.and_eq_true, and_assoc] using h

theorem replacement_invalidates_previous_grant (current : Binding) :
    (replace current).generation ≠ current.generation := by
  simp [replace]

theorem replacement_rejects_previous_cas (current : Binding) (presented : String)
    (live eligible : Bool) (now expires : Nat) :
    mayReplace (replace current) current presented live eligible now expires = false := by
  simp [mayReplace, replace]

def emitPaths (profile : Profile) : String :=
  "[" ++ String.intercalate ", " ((paths profile).map fun path => "'" ++ path ++ "'") ++ "]"

def emit : String := "// Generated from formal/VerifiedGraphAccessToken.lean. Do not edit.
export const GRAPH_ACCESS_MAX_AGE_MS = " ++ toString maxAgeMs ++ ";
const paths = {
  'ms-todo': " ++ emitPaths .todo ++ ",
  'ms-onenote': " ++ emitPaths .oneNote ++ "
};

export function graphAccessVerifiedProved(accountProbe: boolean, capabilityProbe: boolean): boolean {
  return accountProbe && capabilityProbe;
}

export function graphAccessMayReadProved(profile: keyof typeof paths, origin: string, basePath: string,
  method: string, path: string, effect: string): boolean {
  return origin === 'https://graph.microsoft.com' && basePath === '/v1.0' && method === 'GET' &&
    effect === 'read' && paths[profile].includes(path);
}

export function graphAccessLeaseLiveProved(now: number, expires: number | null): boolean {
  return expires !== null && now < expires;
}

export type GraphAccessBinding = { subject: string; generation: number; version: number };

export function graphAccessMayReplaceProved(current: GraphAccessBinding, expected: Omit<GraphAccessBinding, 'subject'>,
  presented: string, ownerLive: boolean, eligible: boolean, now: number, expires: number | null): boolean {
  return ownerLive && eligible && current.subject === presented && current.generation === expected.generation &&
    current.version === expected.version && graphAccessLeaseLiveProved(now, expires);
}
"

end GraphAccessToken

def main (args : List String) : IO Unit :=
  IO.FS.writeFile (args.headD "src/verified/proved-graph-access-token.ts") GraphAccessToken.emit
