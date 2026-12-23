/-
  XENO / XENOMORPH — Phase 16 iPhone Safari HTTPS Installer & Cloudflare Access Owner Protection.
  Self-contained Lean 4 module (Module 30, Emitter 17) proving:
    1. Auth Domain Disjointness (Cloudflare Management OAuth vs Cloudflare Access Identity vs
       Downstream MCP OAuth):
       - Management OAuth tokens CANNOT satisfy Access owner authentication on `/admin`.
       - Cloudflare Access JWTs CANNOT authorize Cloudflare Management API mutations.
       - Neither domain can be conflated with downstream MCP OAuth bearer tokens.
    2. Cloudflare Management OAuth 2.0 PKCE (`S256`) Prerequisite & Fail-Closed Guard:
       - Requires operator-registered client ID (fails closed when unconfigured).
       - Unconditionally rejects Wrangler's first-party OAuth client ID.
       - Unconditionally rejects embedded client secrets (public client requires `token_endpoint_auth_method: none` + PKCE `S256`).
       - Requires HTTPS non-localhost redirect URI for iPhone Safari HTTPS mode and pinned `https://dash.cloudflare.com`.
    3. Cloudflare Access Cryptographic JWT Verification Policy (`Cf-Access-Jwt-Assertion`):
       - Rejects missing JWT, non-RS256 algorithm (`none`/`HS256`/etc.), invalid RSA signature,
         wrong `iss` (`https://<team>.cloudflareaccess.com`), wrong `aud`, expired/not-before JWT,
         or email outside the explicit owner allowlist.
    4. Cloudflare Access Admin-Only Path Scoping & MCP / Callback Compatibility:
       - Protects `/admin` and `/admin/*` (including `/admin/zotero/callback` and
         `/admin/connections/.../callback` so iPhone Safari preserves `CF_Authorization` across OAuth redirects).
       - Strictly rejects any Access policy that blocks `/mcp`, `/mcp/c/*`, `/oauth/token`,
         `/oauth/register`, `/oauth/revoke`, `/.well-known/*`, or `/health`.
    5. User-Owned HTTPS iPhone Installer & Safe Existing-Worker Migration Policy:
       - Requires HTTPS non-localhost installer & target origins, explicit account/target/permissions
         confirmation, zero central credential retention, zero KV, SQLite DO, read-only default,
         and strict preservation of `XENO_STORAGE_KEY`, provider secrets, and DO state during migration.
    6. Proved-Syntax Concrete AST Printer/Parser Roundtrip for emitted Phase 16 TypeScript guards
       (`src/verified/proved-phase16-access.ts`).

  Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
-/

namespace Xeno.VerifiedPhase16AccessAndMobile

/-- Three strictly disjoint authorization domains in XENO. -/
inductive AuthDomain where
  | cfManagementOAuth
  | cfAccessIdentity
  | downstreamMcpOAuth
  deriving DecidableEq, Repr

/-- Whether a credential issued in `issuerDomain` may be accepted at `targetDomain`. -/
def domainAuthorized (issuerDomain targetDomain : AuthDomain) : Bool :=
  issuerDomain == targetDomain

theorem management_and_access_domains_disjoint :
    domainAuthorized .cfManagementOAuth .cfAccessIdentity = false ∧
    domainAuthorized .cfAccessIdentity .cfManagementOAuth = false ∧
    domainAuthorized .cfManagementOAuth .downstreamMcpOAuth = false ∧
    domainAuthorized .cfAccessIdentity .downstreamMcpOAuth = false ∧
    domainAuthorized .downstreamMcpOAuth .cfAccessIdentity = false ∧
    domainAuthorized .downstreamMcpOAuth .cfManagementOAuth = false := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Cloudflare Management OAuth 2.0 PKCE client configuration policy. -/
structure CfManagementOAuthConfig where
  hasRegisteredClientId : Bool
  isWranglerClientId : Bool
  embedsClientSecret : Bool
  usesPkceS256 : Bool
  redirectUriIsHttps : Bool
  redirectUriIsLocalhost : Bool
  authOriginIsDashCloudflare : Bool
  deriving DecidableEq, Repr

def verifyCfManagementOAuthConfig (c : CfManagementOAuthConfig) : Bool :=
  c.hasRegisteredClientId &&
  (!c.isWranglerClientId) &&
  (!c.embedsClientSecret) &&
  c.usesPkceS256 &&
  c.redirectUriIsHttps &&
  (!c.redirectUriIsLocalhost) &&
  c.authOriginIsDashCloudflare

theorem management_oauth_config_forbids_wrangler_secrets_and_localhost
    (c : CfManagementOAuthConfig)
    (h : verifyCfManagementOAuthConfig c = true) :
    c.hasRegisteredClientId = true ∧
    c.isWranglerClientId = false ∧
    c.embedsClientSecret = false ∧
    c.usesPkceS256 = true ∧
    c.redirectUriIsHttps = true ∧
    c.redirectUriIsLocalhost = false ∧
    c.authOriginIsDashCloudflare = true := by
  unfold verifyCfManagementOAuthConfig at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- Cloudflare Access JWT verification decision input. -/
structure CfAccessJwtInput where
  accessEnabled : Bool
  hasJwtAssertion : Bool
  algIsRs256 : Bool
  signatureValid : Bool
  issMatchesTeamDomain : Bool
  audMatchesApp : Bool
  notExpired : Bool
  notBeforeValid : Bool
  emailPresent : Bool
  emailInAllowlist : Bool
  deriving DecidableEq, Repr

inductive CfAccessJwtVerdict where
  | bypassDisabled
  | acceptOwner
  | rejectMissingJwt
  | rejectInvalidAlg
  | rejectInvalidSignature
  | rejectInvalidIssuer
  | rejectInvalidAudience
  | rejectTimeWindow
  | rejectUnauthorizedEmail
  deriving DecidableEq, Repr

def verifyCfAccessJwt (x : CfAccessJwtInput) : CfAccessJwtVerdict :=
  if !x.accessEnabled then .bypassDisabled
  else if !x.hasJwtAssertion then .rejectMissingJwt
  else if !x.algIsRs256 then .rejectInvalidAlg
  else if !x.signatureValid then .rejectInvalidSignature
  else if !x.issMatchesTeamDomain then .rejectInvalidIssuer
  else if !x.audMatchesApp then .rejectInvalidAudience
  else if !(x.notExpired && x.notBeforeValid) then .rejectTimeWindow
  else if !(x.emailPresent && x.emailInAllowlist) then .rejectUnauthorizedEmail
  else .acceptOwner

theorem access_jwt_fails_closed_on_any_violation
    (x : CfAccessJwtInput)
    (h : verifyCfAccessJwt x = .acceptOwner) :
    x.accessEnabled = true ∧
    x.hasJwtAssertion = true ∧
    x.algIsRs256 = true ∧
    x.signatureValid = true ∧
    x.issMatchesTeamDomain = true ∧
    x.audMatchesApp = true ∧
    x.notExpired = true ∧
    x.notBeforeValid = true ∧
    x.emailPresent = true ∧
    x.emailInAllowlist = true := by
  unfold verifyCfAccessJwt at h
  cases hEn : x.accessEnabled <;> simp [hEn] at h
  cases hJwt : x.hasJwtAssertion <;> simp [hJwt] at h
  cases hAlg : x.algIsRs256 <;> simp [hAlg] at h
  cases hSig : x.signatureValid <;> simp [hSig] at h
  cases hIss : x.issMatchesTeamDomain <;> simp [hIss] at h
  cases hAud : x.audMatchesApp <;> simp [hAud] at h
  cases hExp : x.notExpired <;> cases hNbf : x.notBeforeValid <;> simp [hExp, hNbf] at h
  cases hEm : x.emailPresent <;> cases hAllow : x.emailInAllowlist <;> simp [hEm, hAllow] at h
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Route classes on a XENO Worker deployment. -/
inductive WorkerRouteClass where
  | adminRoot
  | adminSubpath
  | adminZoteroCallback
  | adminConnectionCallback
  | mcpEndpoint
  | mcpConnectionEndpoint
  | oauthToken
  | oauthRegister
  | oauthRevoke
  | wellKnown
  | health
  deriving DecidableEq, Repr

/-- Whether a route MUST be protected by Cloudflare Access when Access is enabled. -/
def routeRequiresAccess (r : WorkerRouteClass) : Bool :=
  match r with
  | .adminRoot => true
  | .adminSubpath => true
  | .adminZoteroCallback => true
  | .adminConnectionCallback => true
  | .mcpEndpoint => false
  | .mcpConnectionEndpoint => false
  | .oauthToken => false
  | .oauthRegister => false
  | .oauthRevoke => false
  | .wellKnown => false
  | .health => false

/-- Access Self-Hosted App path-scoping policy check. -/
structure CfAccessPathPolicyInput where
  protectsAdminRoot : Bool
  protectsAdminSubpaths : Bool
  hasOwnerEmailAllowRule : Bool
  blocksMcpEndpoint : Bool
  blocksMcpConnectionEndpoint : Bool
  blocksOAuthToken : Bool
  blocksOAuthRegister : Bool
  blocksOAuthRevoke : Bool
  blocksWellKnown : Bool
  blocksHealth : Bool
  deriving DecidableEq, Repr

def verifyCfAccessPathPolicy (p : CfAccessPathPolicyInput) : Bool :=
  p.protectsAdminRoot &&
  p.protectsAdminSubpaths &&
  p.hasOwnerEmailAllowRule &&
  (!p.blocksMcpEndpoint) &&
  (!p.blocksMcpConnectionEndpoint) &&
  (!p.blocksOAuthToken) &&
  (!p.blocksOAuthRegister) &&
  (!p.blocksOAuthRevoke) &&
  (!p.blocksWellKnown) &&
  (!p.blocksHealth)

theorem access_policy_protects_admin_and_preserves_mcp_oauth
    (p : CfAccessPathPolicyInput)
    (h : verifyCfAccessPathPolicy p = true) :
    p.protectsAdminRoot = true ∧
    p.protectsAdminSubpaths = true ∧
    p.hasOwnerEmailAllowRule = true ∧
    p.blocksMcpEndpoint = false ∧
    p.blocksMcpConnectionEndpoint = false ∧
    p.blocksOAuthToken = false ∧
    p.blocksOAuthRegister = false ∧
    p.blocksOAuthRevoke = false ∧
    p.blocksWellKnown = false ∧
    p.blocksHealth = false ∧
    routeRequiresAccess .adminZoteroCallback = true ∧
    routeRequiresAccess .mcpEndpoint = false ∧
    routeRequiresAccess .oauthToken = false := by
  unfold verifyCfAccessPathPolicy at h
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2,
    rfl, rfl, rfl⟩

/-- User-owned HTTPS iPhone installer & safe existing-worker migration plan. -/
structure HttpsMobileInstallerPlanInput where
  installerOriginIsHttps : Bool
  installerOriginIsLocalhost : Bool
  targetWorkerOriginIsHttps : Bool
  confirmedAccount : Bool
  confirmedTarget : Bool
  confirmedPermissions : Bool
  usesWranglerOauthClient : Bool
  embedsClientSecret : Bool
  retainsCentralCredentials : Bool
  hasKvBinding : Bool
  usesSqliteDo : Bool
  allowWrite : Bool
  explicitWriteApproval : Bool
  isExistingWorkerMigration : Bool
  preservesStorageKey : Bool
  preservesProviderSecrets : Bool
  preservesDoState : Bool
  secretInUrl : Bool
  accessRequested : Bool
  accessConfigValid : Bool
  deriving DecidableEq, Repr

def verifyHttpsMobileInstallerPlan (p : HttpsMobileInstallerPlanInput) : Bool :=
  p.installerOriginIsHttps &&
  (!p.installerOriginIsLocalhost) &&
  p.targetWorkerOriginIsHttps &&
  p.confirmedAccount &&
  p.confirmedTarget &&
  p.confirmedPermissions &&
  (!p.usesWranglerOauthClient) &&
  (!p.embedsClientSecret) &&
  (!p.retainsCentralCredentials) &&
  (!p.hasKvBinding) &&
  p.usesSqliteDo &&
  ((!p.allowWrite) || p.explicitWriteApproval) &&
  ((!p.isExistingWorkerMigration) || (p.preservesStorageKey && p.preservesProviderSecrets && p.preservesDoState)) &&
  (!p.secretInUrl) &&
  ((!p.accessRequested) || p.accessConfigValid)

theorem https_mobile_installer_plan_sound
    (p : HttpsMobileInstallerPlanInput)
    (h : verifyHttpsMobileInstallerPlan p = true) :
    p.installerOriginIsHttps = true ∧
    p.installerOriginIsLocalhost = false ∧
    p.targetWorkerOriginIsHttps = true ∧
    p.confirmedAccount = true ∧
    p.confirmedTarget = true ∧
    p.confirmedPermissions = true ∧
    p.usesWranglerOauthClient = false ∧
    p.embedsClientSecret = false ∧
    p.retainsCentralCredentials = false ∧
    p.hasKvBinding = false ∧
    p.usesSqliteDo = true ∧
    (p.allowWrite = true → p.explicitWriteApproval = true) ∧
    (p.isExistingWorkerMigration = true →
      p.preservesStorageKey = true ∧ p.preservesProviderSecrets = true ∧ p.preservesDoState = true) ∧
    p.secretInUrl = false ∧
    (p.accessRequested = true → p.accessConfigValid = true) := by
  unfold verifyHttpsMobileInstallerPlan at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_true] at h
  refine ⟨h.1.1.1.1.1.1.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.1.2,
    h.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.2,
    h.1.1.1.1.1.2, h.1.1.1.1.2, ?_, ?_, h.1.2, ?_⟩
  · intro hw
    cases h.1.1.1.2 with
    | inl hf => rw [hw] at hf; contradiction
    | inr ha => exact ha
  · intro hm
    cases h.1.1.2 with
    | inl hf => rw [hm] at hf; contradiction
    | inr hp => exact ⟨hp.1.1, hp.1.2, hp.2⟩
  · intro hacc
    cases h.2 with
    | inl hf => rw [hacc] at hf; contradiction
    | inr hv => exact hv

/- ============================================================================
   Proved-Syntax Concrete AST Printer/Parser Roundtrip for Emitted TS Guards
   ============================================================================ -/

inductive P16BoolExpr where
  | var (name : String)
  | not (e : P16BoolExpr)
  | and (a b : P16BoolExpr)
  | or (a b : P16BoolExpr)
  deriving DecidableEq, Repr

def evalP16Bool (env : String → Bool) : P16BoolExpr → Bool
  | .var name => env name
  | .not e => !(evalP16Bool env e)
  | .and a b => evalP16Bool env a && evalP16Bool env b
  | .or a b => evalP16Bool env a || evalP16Bool env b

inductive P16Tok where
  | lparen | rparen | bang | ampamp | pipepipe | ident (s : String)
  deriving DecidableEq, Repr

def printP16Tokens : P16BoolExpr → List P16Tok
  | .var name => [.ident name]
  | .not e => [.lparen, .bang] ++ printP16Tokens e ++ [.rparen]
  | .and a b => [.lparen] ++ printP16Tokens a ++ [.ampamp] ++ printP16Tokens b ++ [.rparen]
  | .or a b => [.lparen] ++ printP16Tokens a ++ [.pipepipe] ++ printP16Tokens b ++ [.rparen]

def renderP16Tok : P16Tok → String
  | .lparen => "("
  | .rparen => ")"
  | .bang => "!"
  | .ampamp => " && "
  | .pipepipe => " || "
  | .ident s => s

def printP16Bool (e : P16BoolExpr) : String :=
  String.join ((printP16Tokens e).map renderP16Tok)

def astSize : P16BoolExpr → Nat
  | .var _ => 1
  | .not e => astSize e + 1
  | .and a b => astSize a + astSize b + 1
  | .or a b => astSize a + astSize b + 1

def parseP16ExprAux : Nat → List P16Tok → Option (P16BoolExpr × List P16Tok)
  | 0, _ => none
  | _fuel + 1, .ident s :: rest => some (.var s, rest)
  | fuel + 1, .lparen :: .bang :: rest => do
      let (e, rem) ← parseP16ExprAux fuel rest
      match rem with
      | .rparen :: rem2 => some (.not e, rem2)
      | _ => none
  | fuel + 1, .lparen :: rest => do
      let (lhs, rem1) ← parseP16ExprAux fuel rest
      match rem1 with
      | .ampamp :: rem2 => do
          let (rhs, rem3) ← parseP16ExprAux fuel rem2
          match rem3 with
          | .rparen :: rem4 => some (.and lhs rhs, rem4)
          | _ => none
      | .pipepipe :: rem2 => do
          let (rhs, rem3) ← parseP16ExprAux fuel rem2
          match rem3 with
          | .rparen :: rem4 => some (.or lhs rhs, rem4)
          | _ => none
      | _ => none
  | _, _ => none

theorem printP16Tokens_head_ok (e : P16BoolExpr) :
    ∃ h t, printP16Tokens e = h :: t ∧ h ≠ .bang := by
  cases e with
  | var s => exact ⟨.ident s, [], rfl, fun h => by cases h⟩
  | not _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩
  | and _ _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩
  | or _ _ => exact ⟨.lparen, _, rfl, fun h => by cases h⟩

theorem parseP16ExprAux_roundtrip :
    ∀ (e : P16BoolExpr) (fuel : Nat) (rest : List P16Tok),
      astSize e ≤ fuel →
      parseP16ExprAux fuel (printP16Tokens e ++ rest) = some (e, rest) := by
  intro e
  induction e with
  | var name =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize] at hfuel
      | succ f => rfl
  | not e ih =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize] at hfuel
      | succ f =>
          have hf : astSize e ≤ f := by simp [astSize] at hfuel; omega
          simp only [printP16Tokens, List.append_assoc, List.cons_append, List.nil_append,
            parseP16ExprAux]
          rw [ih f (.rparen :: rest) hf]
          rfl
  | and a b iha ihb =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize] at hfuel
      | succ f =>
          have ha : astSize a ≤ f := by simp [astSize] at hfuel; omega
          have hb : astSize b ≤ f := by simp [astSize] at hfuel; omega
          obtain ⟨hd, tl, hpa, hne⟩ := printP16Tokens_head_ok a
          simp only [printP16Tokens, List.append_assoc, List.cons_append, List.nil_append]
          have hstep :
              parseP16ExprAux (f + 1) (.lparen :: (printP16Tokens a ++ .ampamp :: (printP16Tokens b ++ .rparen :: rest))) =
              (do
                let (lhs, rem1) ← parseP16ExprAux f (printP16Tokens a ++ .ampamp :: (printP16Tokens b ++ .rparen :: rest))
                match rem1 with
                | .ampamp :: rem2 => do
                    let (rhs, rem3) ← parseP16ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.and lhs rhs, rem4)
                    | _ => none
                | .pipepipe :: rem2 => do
                    let (rhs, rem3) ← parseP16ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.or lhs rhs, rem4)
                    | _ => none
                | _ => none) := by
            rw [hpa]
            cases hd with
            | bang => exact False.elim (hne rfl)
            | lparen => rfl
            | rparen => rfl
            | ampamp => rfl
            | pipepipe => rfl
            | ident _ => rfl
          rw [hstep, iha f (.ampamp :: (printP16Tokens b ++ .rparen :: rest)) ha]
          dsimp only [bind, Option.bind]
          rw [ihb f (.rparen :: rest) hb]
  | or a b iha ihb =>
      intro fuel rest hfuel
      cases fuel with
      | zero => simp [astSize] at hfuel
      | succ f =>
          have ha : astSize a ≤ f := by simp [astSize] at hfuel; omega
          have hb : astSize b ≤ f := by simp [astSize] at hfuel; omega
          obtain ⟨hd, tl, hpa, hne⟩ := printP16Tokens_head_ok a
          simp only [printP16Tokens, List.append_assoc, List.cons_append, List.nil_append]
          have hstep :
              parseP16ExprAux (f + 1) (.lparen :: (printP16Tokens a ++ .pipepipe :: (printP16Tokens b ++ .rparen :: rest))) =
              (do
                let (lhs, rem1) ← parseP16ExprAux f (printP16Tokens a ++ .pipepipe :: (printP16Tokens b ++ .rparen :: rest))
                match rem1 with
                | .ampamp :: rem2 => do
                    let (rhs, rem3) ← parseP16ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.and lhs rhs, rem4)
                    | _ => none
                | .pipepipe :: rem2 => do
                    let (rhs, rem3) ← parseP16ExprAux f rem2
                    match rem3 with
                    | .rparen :: rem4 => some (.or lhs rhs, rem4)
                    | _ => none
                | _ => none) := by
            rw [hpa]
            cases hd with
            | bang => exact False.elim (hne rfl)
            | lparen => rfl
            | rparen => rfl
            | ampamp => rfl
            | pipepipe => rfl
            | ident _ => rfl
          rw [hstep, iha f (.pipepipe :: (printP16Tokens b ++ .rparen :: rest)) ha]
          dsimp only [bind, Option.bind]
          rw [ihb f (.rparen :: rest) hb]

def parseP16Tokens (toks : List P16Tok) : Option P16BoolExpr :=
  match parseP16ExprAux (toks.length + 1) toks with
  | some (e, []) => some e
  | _ => none

theorem astSize_le_tokens_len (e : P16BoolExpr) : astSize e ≤ (printP16Tokens e).length := by
  induction e with
  | var _ => simp [astSize, printP16Tokens]
  | not e ih => simp [astSize, printP16Tokens]; omega
  | and a b iha ihb => simp [astSize, printP16Tokens]; omega
  | or a b iha ihb => simp [astSize, printP16Tokens]; omega

theorem parseP16Tokens_roundtrip_all (e : P16BoolExpr) :
    parseP16Tokens (printP16Tokens e) = some e := by
  unfold parseP16Tokens
  have hle : astSize e ≤ (printP16Tokens e).length + 1 := by
    have h := astSize_le_tokens_len e
    omega
  have h := parseP16ExprAux_roundtrip e ((printP16Tokens e).length + 1) [] hle
  simp only [List.append_nil] at h
  rw [h]

def cfManagementOAuthAst : P16BoolExpr :=
  .and (.var "c.hasRegisteredClientId")
    (.and (.not (.var "c.isWranglerClientId"))
      (.and (.not (.var "c.embedsClientSecret"))
        (.and (.var "c.usesPkceS256")
          (.and (.var "c.redirectUriIsHttps")
            (.and (.not (.var "c.redirectUriIsLocalhost"))
              (.var "c.authOriginIsDashCloudflare"))))))

def cfAccessPathPolicyAst : P16BoolExpr :=
  .and (.var "p.protectsAdminRoot")
    (.and (.var "p.protectsAdminSubpaths")
      (.and (.var "p.hasOwnerEmailAllowRule")
        (.and (.not (.var "p.blocksMcpEndpoint"))
          (.and (.not (.var "p.blocksMcpConnectionEndpoint"))
            (.and (.not (.var "p.blocksOAuthToken"))
              (.and (.not (.var "p.blocksOAuthRegister"))
                (.and (.not (.var "p.blocksOAuthRevoke"))
                  (.and (.not (.var "p.blocksWellKnown"))
                    (.not (.var "p.blocksHealth"))))))))))

def httpsMobilePlanAst : P16BoolExpr :=
  .and (.var "p.installerOriginIsHttps")
    (.and (.not (.var "p.installerOriginIsLocalhost"))
      (.and (.var "p.targetWorkerOriginIsHttps")
        (.and (.var "p.confirmedAccount")
          (.and (.var "p.confirmedTarget")
            (.and (.var "p.confirmedPermissions")
              (.and (.not (.var "p.usesWranglerOauthClient"))
                (.and (.not (.var "p.embedsClientSecret"))
                  (.and (.not (.var "p.retainsCentralCredentials"))
                    (.and (.not (.var "p.hasKvBinding"))
                      (.and (.var "p.usesSqliteDo")
                        (.and (.or (.not (.var "p.allowWrite")) (.var "p.explicitWriteApproval"))
                          (.and (.or (.not (.var "p.isExistingWorkerMigration"))
                                  (.and (.var "p.preservesStorageKey")
                                    (.and (.var "p.preservesProviderSecrets")
                                      (.var "p.preservesDoState"))))
                            (.and (.not (.var "p.secretInUrl"))
                              (.or (.not (.var "p.accessRequested")) (.var "p.accessConfigValid")))))))))))))))

theorem parsePhase16Asts_roundtrip :
    parseP16Tokens (printP16Tokens cfManagementOAuthAst) = some cfManagementOAuthAst ∧
    parseP16Tokens (printP16Tokens cfAccessPathPolicyAst) = some cfAccessPathPolicyAst ∧
    parseP16Tokens (printP16Tokens httpsMobilePlanAst) = some httpsMobilePlanAst :=
  ⟨parseP16Tokens_roundtrip_all _, parseP16Tokens_roundtrip_all _, parseP16Tokens_roundtrip_all _⟩

def envOfManagementConfig (c : CfManagementOAuthConfig) : String → Bool
  | "c.hasRegisteredClientId" => c.hasRegisteredClientId
  | "c.isWranglerClientId" => c.isWranglerClientId
  | "c.embedsClientSecret" => c.embedsClientSecret
  | "c.usesPkceS256" => c.usesPkceS256
  | "c.redirectUriIsHttps" => c.redirectUriIsHttps
  | "c.redirectUriIsLocalhost" => c.redirectUriIsLocalhost
  | "c.authOriginIsDashCloudflare" => c.authOriginIsDashCloudflare
  | _ => false

theorem emitted_managementOAuthAst_exact (c : CfManagementOAuthConfig) :
    evalP16Bool (envOfManagementConfig c) cfManagementOAuthAst = verifyCfManagementOAuthConfig c := by
  cases c; simp [evalP16Bool, envOfManagementConfig, cfManagementOAuthAst, verifyCfManagementOAuthConfig, Bool.and_assoc]

def envOfAccessPathPolicy (p : CfAccessPathPolicyInput) : String → Bool
  | "p.protectsAdminRoot" => p.protectsAdminRoot
  | "p.protectsAdminSubpaths" => p.protectsAdminSubpaths
  | "p.hasOwnerEmailAllowRule" => p.hasOwnerEmailAllowRule
  | "p.blocksMcpEndpoint" => p.blocksMcpEndpoint
  | "p.blocksMcpConnectionEndpoint" => p.blocksMcpConnectionEndpoint
  | "p.blocksOAuthToken" => p.blocksOAuthToken
  | "p.blocksOAuthRegister" => p.blocksOAuthRegister
  | "p.blocksOAuthRevoke" => p.blocksOAuthRevoke
  | "p.blocksWellKnown" => p.blocksWellKnown
  | "p.blocksHealth" => p.blocksHealth
  | _ => false

theorem emitted_accessPathPolicyAst_exact (p : CfAccessPathPolicyInput) :
    evalP16Bool (envOfAccessPathPolicy p) cfAccessPathPolicyAst = verifyCfAccessPathPolicy p := by
  cases p; simp [evalP16Bool, envOfAccessPathPolicy, cfAccessPathPolicyAst, verifyCfAccessPathPolicy, Bool.and_assoc]

def envOfHttpsMobilePlan (p : HttpsMobileInstallerPlanInput) : String → Bool
  | "p.installerOriginIsHttps" => p.installerOriginIsHttps
  | "p.installerOriginIsLocalhost" => p.installerOriginIsLocalhost
  | "p.targetWorkerOriginIsHttps" => p.targetWorkerOriginIsHttps
  | "p.confirmedAccount" => p.confirmedAccount
  | "p.confirmedTarget" => p.confirmedTarget
  | "p.confirmedPermissions" => p.confirmedPermissions
  | "p.usesWranglerOauthClient" => p.usesWranglerOauthClient
  | "p.embedsClientSecret" => p.embedsClientSecret
  | "p.retainsCentralCredentials" => p.retainsCentralCredentials
  | "p.hasKvBinding" => p.hasKvBinding
  | "p.usesSqliteDo" => p.usesSqliteDo
  | "p.allowWrite" => p.allowWrite
  | "p.explicitWriteApproval" => p.explicitWriteApproval
  | "p.isExistingWorkerMigration" => p.isExistingWorkerMigration
  | "p.preservesStorageKey" => p.preservesStorageKey
  | "p.preservesProviderSecrets" => p.preservesProviderSecrets
  | "p.preservesDoState" => p.preservesDoState
  | "p.secretInUrl" => p.secretInUrl
  | "p.accessRequested" => p.accessRequested
  | "p.accessConfigValid" => p.accessConfigValid
  | _ => false

theorem emitted_httpsMobilePlanAst_exact (p : HttpsMobileInstallerPlanInput) :
    evalP16Bool (envOfHttpsMobilePlan p) httpsMobilePlanAst = verifyHttpsMobileInstallerPlan p := by
  cases p; simp [evalP16Bool, envOfHttpsMobilePlan, httpsMobilePlanAst, verifyHttpsMobileInstallerPlan, Bool.and_assoc]

/- ============================================================================
   TypeScript Emitter (`src/verified/proved-phase16-access.ts`)
   ============================================================================ -/

def emitPhase16Ts : String :=
  "/**\n" ++
  " * GENERATED FROM LEAN 4 (`formal/VerifiedPhase16AccessAndMobile.lean`) — DO NOT EDIT BY HAND.\n" ++
  " * Phase 16: iPhone Safari HTTPS Installer, Cloudflare Management OAuth PKCE vs Access Identity\n" ++
  " * Separation, Access JWT Verification Policy, and Admin-Only Path Compatibility Guards.\n" ++
  " * Regenerate via: npm run emit:verified\n" ++
  " * Verify zero drift via: npm run check:verified\n" ++
  " * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.\n" ++
  " */\n\n" ++
  "export type XenoAuthDomain =\n" ++
  "  | \"cf_management_oauth\"\n" ++
  "  | \"cf_access_identity\"\n" ++
  "  | \"downstream_mcp_oauth\";\n\n" ++
  "export function verifyAuthDomainDisjointProved(\n" ++
  "  issuerDomain: XenoAuthDomain,\n" ++
  "  targetDomain: XenoAuthDomain\n" ++
  "): boolean {\n" ++
  "  return issuerDomain === targetDomain;\n" ++
  "}\n\n" ++
  "export interface CfManagementOAuthConfigInput {\n" ++
  "  readonly hasRegisteredClientId: boolean;\n" ++
  "  readonly isWranglerClientId: boolean;\n" ++
  "  readonly embedsClientSecret: boolean;\n" ++
  "  readonly usesPkceS256: boolean;\n" ++
  "  readonly redirectUriIsHttps: boolean;\n" ++
  "  readonly redirectUriIsLocalhost: boolean;\n" ++
  "  readonly authOriginIsDashCloudflare: boolean;\n" ++
  "}\n\n" ++
  "export function verifyCfManagementOAuthConfigProved(c: CfManagementOAuthConfigInput): boolean {\n" ++
  "  return " ++ printP16Bool cfManagementOAuthAst ++ ";\n" ++
  "}\n\n" ++
  "export interface CfAccessJwtDecisionInput {\n" ++
  "  readonly accessEnabled: boolean;\n" ++
  "  readonly hasJwtAssertion: boolean;\n" ++
  "  readonly algIsRs256: boolean;\n" ++
  "  readonly signatureValid: boolean;\n" ++
  "  readonly issMatchesTeamDomain: boolean;\n" ++
  "  readonly audMatchesApp: boolean;\n" ++
  "  readonly notExpired: boolean;\n" ++
  "  readonly notBeforeValid: boolean;\n" ++
  "  readonly emailPresent: boolean;\n" ++
  "  readonly emailInAllowlist: boolean;\n" ++
  "}\n\n" ++
  "export type CfAccessJwtVerdict =\n" ++
  "  | \"bypass_disabled\"\n" ++
  "  | \"accept_owner\"\n" ++
  "  | \"reject_missing_jwt\"\n" ++
  "  | \"reject_invalid_alg\"\n" ++
  "  | \"reject_invalid_signature\"\n" ++
  "  | \"reject_invalid_issuer\"\n" ++
  "  | \"reject_invalid_audience\"\n" ++
  "  | \"reject_time_window\"\n" ++
  "  | \"reject_unauthorized_email\";\n\n" ++
  "export function verifyCfAccessJwtDecisionProved(x: CfAccessJwtDecisionInput): CfAccessJwtVerdict {\n" ++
  "  if (!x.accessEnabled) return \"bypass_disabled\";\n" ++
  "  if (!x.hasJwtAssertion) return \"reject_missing_jwt\";\n" ++
  "  if (!x.algIsRs256) return \"reject_invalid_alg\";\n" ++
  "  if (!x.signatureValid) return \"reject_invalid_signature\";\n" ++
  "  if (!x.issMatchesTeamDomain) return \"reject_invalid_issuer\";\n" ++
  "  if (!x.audMatchesApp) return \"reject_invalid_audience\";\n" ++
  "  if (!(x.notExpired && x.notBeforeValid)) return \"reject_time_window\";\n" ++
  "  if (!(x.emailPresent && x.emailInAllowlist)) return \"reject_unauthorized_email\";\n" ++
  "  return \"accept_owner\";\n" ++
  "}\n\n" ++
  "export interface CfAccessPathPolicyInput {\n" ++
  "  readonly protectsAdminRoot: boolean;\n" ++
  "  readonly protectsAdminSubpaths: boolean;\n" ++
  "  readonly hasOwnerEmailAllowRule: boolean;\n" ++
  "  readonly blocksMcpEndpoint: boolean;\n" ++
  "  readonly blocksMcpConnectionEndpoint: boolean;\n" ++
  "  readonly blocksOAuthToken: boolean;\n" ++
  "  readonly blocksOAuthRegister: boolean;\n" ++
  "  readonly blocksOAuthRevoke: boolean;\n" ++
  "  readonly blocksWellKnown: boolean;\n" ++
  "  readonly blocksHealth: boolean;\n" ++
  "}\n\n" ++
  "export function verifyCfAccessPathPolicyProved(p: CfAccessPathPolicyInput): boolean {\n" ++
  "  return " ++ printP16Bool cfAccessPathPolicyAst ++ ";\n" ++
  "}\n\n" ++
  "export interface HttpsMobileInstallerPlanInput {\n" ++
  "  readonly installerOriginIsHttps: boolean;\n" ++
  "  readonly installerOriginIsLocalhost: boolean;\n" ++
  "  readonly targetWorkerOriginIsHttps: boolean;\n" ++
  "  readonly confirmedAccount: boolean;\n" ++
  "  readonly confirmedTarget: boolean;\n" ++
  "  readonly confirmedPermissions: boolean;\n" ++
  "  readonly usesWranglerOauthClient: boolean;\n" ++
  "  readonly embedsClientSecret: boolean;\n" ++
  "  readonly retainsCentralCredentials: boolean;\n" ++
  "  readonly hasKvBinding: boolean;\n" ++
  "  readonly usesSqliteDo: boolean;\n" ++
  "  readonly allowWrite: boolean;\n" ++
  "  readonly explicitWriteApproval: boolean;\n" ++
  "  readonly isExistingWorkerMigration: boolean;\n" ++
  "  readonly preservesStorageKey: boolean;\n" ++
  "  readonly preservesProviderSecrets: boolean;\n" ++
  "  readonly preservesDoState: boolean;\n" ++
  "  readonly secretInUrl: boolean;\n" ++
  "  readonly accessRequested: boolean;\n" ++
  "  readonly accessConfigValid: boolean;\n" ++
  "}\n\n" ++
  "export function verifyHttpsMobileInstallerPlanProved(p: HttpsMobileInstallerPlanInput): boolean {\n" ++
  "  return " ++ printP16Bool httpsMobilePlanAst ++ ";\n" ++
  "}\n"

#print axioms management_and_access_domains_disjoint
#print axioms management_oauth_config_forbids_wrangler_secrets_and_localhost
#print axioms access_jwt_fails_closed_on_any_violation
#print axioms access_policy_protects_admin_and_preserves_mcp_oauth
#print axioms https_mobile_installer_plan_sound
#print axioms parsePhase16Asts_roundtrip
#print axioms emitted_managementOAuthAst_exact
#print axioms emitted_accessPathPolicyAst_exact
#print axioms emitted_httpsMobilePlanAst_exact

end Xeno.VerifiedPhase16AccessAndMobile

def main (args : List String) : IO Unit := do
  match args with
  | [outPath] => IO.FS.writeFile outPath Xeno.VerifiedPhase16AccessAndMobile.emitPhase16Ts
  | _ => IO.println Xeno.VerifiedPhase16AccessAndMobile.emitPhase16Ts
