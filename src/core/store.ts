/**
 * XENO — Portable serializable atomic state store contract.
 * TypeScript storage contract corresponding to the abstract ledger obligations
 * in formal/AtomicLedger.lean and docs/SECURITY.md (not a mechanized code-to-Lean proof).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type {
  AccessTokenRecord,
  AuthenticatedTokenContext,
  AuthorizationCodeRecord,
  BootstrapTokenRecord,
  ConsentTxRecord,
  FormCsrfPurpose,
  FormCsrfRecord,
  OAuth1PendingTx,
  OAuth1Purpose,
  OAuthClientRecord,
  OwnerBinding,
  OwnerSessionRecord,
  RefreshTokenRecord,
  UpstreamCredentialRecord,
  UpstreamOAuth2PendingTx,
  XenoScope
} from "./types.js";

/**
 * Optional independent monotonic rollback witness contract.
 * Persists the observed revocation_generation floor independently of the SQLite/DO database
 * so cold-restart DB snapshot rollbacks are detected fail-closed.
 */
export interface MonotonicRollbackWitness {
  readFloor(): number;
  advanceFloor(nextGen: number): void;
}

export interface ConsumeCodeInput {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  resource: string;
  /** S256(presented_code_verifier), precomputed after RFC 7636 syntax validation */
  presentedChallenge: string;
  nowMs: number;
  /** Single authoritative family identifier shared by minted access and refresh tokens */
  familyId: string;
  newAccessToken: Omit<
    AccessTokenRecord,
    "familyId" | "ownerPrincipal" | "zoteroUserId" | "libraryId" | "clientId" | "resource" | "scopes" | "revocationGeneration" | "revoked"
  >;
  newRefreshToken: Omit<
    RefreshTokenRecord,
    "familyId" | "ownerPrincipal" | "zoteroUserId" | "libraryId" | "clientId" | "resource" | "scopes" | "revocationGeneration" | "spent" | "revoked"
  >;
}

export type ConsumeCodeResult =
  | {
      ok: true;
      scopes: XenoScope[];
      expiresAtMs: number;
      ownerPrincipal: string;
    }
  | {
      ok: false;
      reason:
        | "not_found"
        | "already_spent"
        | "expired"
        | "client_mismatch"
        | "redirect_mismatch"
        | "resource_mismatch"
        | "pkce_mismatch"
        | "owner_missing"
        | "generation_revoked";
    };

export interface RotateRefreshInput {
  refreshTokenHash: string;
  clientId: string;
  resource: string;
  requestedScopes: XenoScope[] | null;
  nowMs: number;
  newAccessToken: Omit<
    AccessTokenRecord,
    "familyId" | "ownerPrincipal" | "zoteroUserId" | "libraryId" | "clientId" | "resource" | "scopes" | "revocationGeneration" | "revoked"
  >;
  newRefreshToken: Omit<
    RefreshTokenRecord,
    "familyId" | "ownerPrincipal" | "zoteroUserId" | "libraryId" | "clientId" | "resource" | "scopes" | "revocationGeneration" | "spent" | "revoked"
  >;
}

export type RotateRefreshResult =
  | {
      ok: true;
      scopes: XenoScope[];
      expiresAtMs: number;
      ownerPrincipal: string;
    }
  | {
      ok: false;
      reason:
        | "not_found"
        | "replayed"
        | "revoked"
        | "expired"
        | "client_mismatch"
        | "resource_mismatch"
        | "scope_escalation"
        | "owner_missing"
        | "generation_revoked";
    };

export interface ConsumeBootstrapResult {
  ok: boolean;
  reason?: "already_enrolled" | "invalid_bootstrap_token" | "already_spent" | "expired";
}

export interface ConsumeOAuth1Result {
  ok: boolean;
  record?: OAuth1PendingTx;
  reason?: "not_found" | "already_spent" | "expired" | "cookie_mismatch";
}

export interface BindOwnerFromOAuth1Input {
  purpose: OAuth1Purpose;
  expectedRevocationGeneration: number;
  zoteroUserId: string;
  zoteroUsername: string;
  encryptedApiKey: string;
  nowMs: number;
  sessionIdHash: string;
  sessionExpiresAtMs: number;
}

export interface BindOperatorOwnerInput {
  bootstrapTokenHash?: string;
  service: string;
  accountId: string;
  displayName: string;
  resourceScopeId: string;
  nowMs: number;
  sessionIdHash: string;
  sessionExpiresAtMs: number;
}

export type BindOwnerFromOAuth1Result =
  | { ok: true; owner: OwnerBinding }
  | { ok: false; reason: "already_enrolled" | "owner_missing" | "owner_mismatch" | "generation_revoked" };

export type AuthorizationContext = Pick<ConsentTxRecord,
  "clientId" | "redirectUri" | "codeChallenge" | "codeChallengeMethod" | "scopes" | "resource" | "state">;

export interface ConsumeConsentInput {
  offerRestartOnExpiry?: boolean;
  txId: string;
  csrfTokenHash: string;
  ownerSessionIdHash: string;
  decision: "approve" | "deny";
  nowMs: number;
  codeHash?: string;
  codeExpiresAtMs?: number;
}

export type ConsumeConsentResult =
  | {
      ok: true;
      decision: "approve" | "deny";
      redirectUri: string;
      state: string | null;
    }
  | {
      ok: false;
      restart?: AuthorizationContext;
      reason:
        | "not_found"
        | "already_spent"
        | "expired"
        | "csrf_mismatch"
        | "session_mismatch"
        | "generation_revoked"
        | "owner_missing";
    };

export interface ConsumeFormCsrfResult {
  ok: boolean;
  reason?: "not_found" | "already_spent" | "expired" | "cookie_mismatch" | "purpose_mismatch";
}

export interface ConsumeUpstreamOAuth2Result {
  ok: boolean;
  record?: UpstreamOAuth2PendingTx;
  reason?:
    | "not_found"
    | "already_spent"
    | "expired"
    | "provider_mismatch"
    | "issuer_mismatch"
    | "cookie_mismatch"
    | "generation_revoked";
}

export interface CommitUpstreamRefreshInput {
  providerId: string;
  expectedVersion: number;
  encryptedAccessToken: string;
  encryptedRefreshToken: string | null;
  grantedScopes: string[];
  expiresAtMs: number;
  nowMs: number;
}

export type CommitUpstreamRefreshResult =
  | { ok: true; record: UpstreamCredentialRecord }
  | { ok: false; reason: "not_found" | "inactive" | "stale_version" | "scope_escalation" };

export interface AtomicStateStore {
  pinDomains?(config: string, explicit: boolean, nonce: string, staged?: string): { config: string; nonce: string };
  commitDomains?(approval: import("./domain-migration.js").VerifiedMigration, nowMs: number, quiescent: boolean): number;
  /** Human-readable backend identifier (e.g., "node-sqlite", "cloudflare-do-sqlite", "memory-test-only") */
  readonly backendName: string;

  /** Owner binding */
  getOwner(): Promise<OwnerBinding | null>;

  /** Seed a one-time bootstrap token hash (idempotent for the same hash; never overwrites spent state) */
  ensureBootstrapToken(record: Omit<BootstrapTokenRecord, "spent" | "spentAtMs">): Promise<void>;

  /** Atomically verify owner not yet enrolled and consume the one-time bootstrap token */
  consumeBootstrapToken(tokenHash: string, nowMs: number): Promise<ConsumeBootstrapResult>;

  /** OAuth 2.1 Dynamic Client Registration */
  createClient(client: OAuthClientRecord): Promise<void>;
  getClient(clientId: string): Promise<OAuthClientRecord | null>;

  /** OAuth 1.0a pending request-token transaction */
  saveOAuth1PendingTx(tx: OAuth1PendingTx, bootstrapTokenHash?: string): Promise<void>;
  consumeOAuth1PendingTx(
    oauthToken: string,
    cookieBindingHash: string,
    nowMs: number
  ): Promise<ConsumeOAuth1Result>;

  /** Atomically bind owner (enroll) or verify same owner (reauth) and create owner session */
  bindOwnerFromOAuth1(input: BindOwnerFromOAuth1Input): Promise<BindOwnerFromOAuth1Result>;

  /** Atomically bind a single operator owner for provider-neutral host-secret-ref adapters */
  bindOperatorOwner(input: BindOperatorOwnerInput): Promise<BindOwnerFromOAuth1Result>;

  /**
   * Atomically create a fresh owner session for the ALREADY-enrolled owner at the current
   * revocationGeneration (used for host_secret_ref operator session recovery; never rebinds owner).
   */
  createOwnerSessionForExistingOwner(input: {
    expectedService: string;
    sessionIdHash: string;
    nowMs: number;
    sessionExpiresAtMs: number;
  }): Promise<BindOwnerFromOAuth1Result>;

  /** Single-use cookie-bound CSRF tokens for owner browser forms */
  saveFormCsrf(record: FormCsrfRecord): Promise<void>;
  consumeFormCsrf(
    csrfTokenHash: string,
    cookieBindingHash: string,
    purpose: FormCsrfPurpose,
    nowMs: number
  ): Promise<ConsumeFormCsrfResult>;

  /** Owner browser session lookup */
  getActiveOwnerSession(sessionIdHash: string, nowMs: number): Promise<OwnerSessionRecord | null>;

  /** Browser consent transaction */
  saveConsentTx(tx: ConsentTxRecord): Promise<void>;
  consumeConsentAndMintCode(input: ConsumeConsentInput): Promise<ConsumeConsentResult>;

  /** Direct authorization code insertion (used by tests or internal helpers) */
  saveAuthorizationCode(record: AuthorizationCodeRecord): Promise<void>;

  /**
   * Atomically validate and spend an authorization code AND persist minted access/refresh tokens.
   * Failed validation MUST NOT mark a valid code as spent.
   */
  consumeCodeAndMintTokens(input: ConsumeCodeInput): Promise<ConsumeCodeResult>;

  /**
   * Atomically validate and rotate a refresh token AND persist new access/refresh tokens.
   * Replaying an already-spent refresh token revokes the entire token family.
   */
  rotateRefreshToken(input: RotateRefreshInput): Promise<RotateRefreshResult>;

  /**
   * Validate an opaque bearer token against expiry, revocation, owner binding,
   * revocation generation, and exact canonical MCP resource.
   */
  authenticateAccessToken(
    tokenHash: string,
    expectedResource: string,
    nowMs: number
  ): Promise<AuthenticatedTokenContext | null>;

  /**
   * Atomically revoke an access token or refresh token (+ its family).
   * If clientId is provided, only revokes tokens belonging to that client.
   */
  revokeToken(tokenHash: string, clientId: string | null): Promise<boolean>;

  /**
   * Atomically increment owner's revocationGeneration, invalidating all prior codes/tokens.
   */
  revokeAllForOwner(nowMs: number): Promise<number | null>;

  /** Durable upstream OAuth 2.0 PKCE state transactions (single-use, cookie + issuer bound) */
  saveUpstreamOAuth2Pending(tx: UpstreamOAuth2PendingTx): Promise<void>;
  consumeUpstreamOAuth2Pending(input: {
    stateHash: string;
    providerId: string;
    issuer: string;
    cookieBindingHash: string;
    nowMs: number;
  }): Promise<ConsumeUpstreamOAuth2Result>;

  /** Durable encrypted upstream credential vault with CAS refresh rotation & fail-closed invalidation */
  saveUpstreamCredential(
    record: Omit<UpstreamCredentialRecord, "version" | "active">
  ): Promise<UpstreamCredentialRecord>;
  getUpstreamCredential(providerId: string): Promise<UpstreamCredentialRecord | null>;
  commitUpstreamRefreshCas(input: CommitUpstreamRefreshInput): Promise<CommitUpstreamRefreshResult>;
  invalidateUpstreamCredential(
    providerId: string,
    expectedVersion: number | null,
    nowMs: number
  ): Promise<boolean>;

  /** Phase 13 zero-CLI one-use ownership handoff token storage (short TTL, invalidated on owner bind) */
  ensureInstallHandoffToken?(record: {
    tokenHash: string;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void>;
  consumeInstallHandoffToken?(
    tokenHash: string,
    nowMs: number
  ): Promise<{ ok: boolean; reason?: string }>;

  /** Phase 17 optional WebAuthn passkey storage (strictly additive to Zotero/admin recovery) */
  saveWebAuthnChallenge?(record: {
    challengeHash: string;
    purpose: "register" | "login";
    ownerPrincipal: string | null;
    sessionIdHash: string | null;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void>;
  consumeWebAuthnChallenge?(input: {
    challengeHash: string;
    purpose: "register" | "login";
    expectedOwnerPrincipal?: string | null;
    expectedSessionIdHash?: string | null;
    nowMs: number;
  }): Promise<{ ok: boolean; reason?: string }>;
  saveOwnerPasskey?(record: OwnerPasskeyRecord): Promise<{ ok: boolean; reason?: string }>;
  getOwnerPasskey?(credentialId: string): Promise<OwnerPasskeyRecord | null>;
  listOwnerPasskeys?(ownerPrincipal: string): Promise<OwnerPasskeyRecord[]>;
  commitPasskeyLoginAndSession?(input: {
    credentialId: string;
    ownerPrincipal: string;
    expectedSignCount: number;
    newSignCount: number;
    nowMs: number;
    sessionIdHash: string;
    sessionExpiresAtMs: number;
  }): Promise<{ ok: boolean; reason?: string }>;
  deleteOwnerPasskey?(credentialId: string, ownerPrincipal: string): Promise<boolean>;

  /** Phase 20 provider-independent owner binding + single-use offline recovery codes */
  bindIndependentOwnerWithRecoveryCode?(input: {
    accountId: string;
    displayName: string;
    recoveryCodeHash: string;
    bootstrapTokenHash?: string;
    nowMs: number;
    sessionIdHash: string;
    sessionExpiresAtMs: number;
  }): Promise<BindOwnerFromOAuth1Result>;
  hasActiveOwnerRecoveryCode?(ownerPrincipal: string): Promise<boolean>;
  consumeOwnerRecoveryCodeAndCreateSession?(input: {
    recoveryCodeHash: string;
    nowMs: number;
    sessionIdHash: string;
    sessionExpiresAtMs: number;
  }): Promise<{ ok: true; owner: OwnerBinding } | { ok: false; reason: string }>;
  rotateOwnerRecoveryCode?(input: {
    ownerPrincipal: string;
    newRecoveryCodeHash: string;
    nowMs: number;
  }): Promise<boolean>;

  /** Phase 21 two-factor Cloudflare OAuth + passkey admin auth, multi-passkey management & infra reset */
  getOwnerAuthState?(ownerPrincipal: string): Promise<OwnerAuthStateRecord | null>;
  upsertOwnerAuthState?(record: OwnerAuthStateRecord): Promise<void>;
  renameOwnerPasskey?(credentialId: string, ownerPrincipal: string, newLabel: string): Promise<boolean>;
  deleteOwnerPasskeyWithLastKeyGuard?(input: {
    credentialId: string;
    ownerPrincipal: string;
    protectLastKey: boolean;
  }): Promise<{ ok: true } | { ok: false; reason: "not_found" | "last_passkey_protected" }>;
  saveOwnerPasskeyAndUnlockReset?(input: {
    record: OwnerPasskeyRecord;
    nowMs: number;
  }): Promise<{ ok: boolean; reason?: string }>;
  recordAdminStepUp?(ownerPrincipal: string, nowMs: number): Promise<void>;
  saveAdminOAuthPending?(record: {
    stateHash: string;
    purpose: "login" | "reset";
    cookieBindingHash: string;
    encryptedCodeVerifier: string;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void>;
  consumeAdminOAuthPending?(input: {
    stateHash: string;
    purpose: "login" | "reset";
    cookieBindingHash: string;
    nowMs: number;
  }): Promise<{ ok: true; encryptedCodeVerifier: string } | { ok: false; reason: string }>;
  saveAdminOAuthVerifiedGrant?(record: {
    grantHash: string;
    purpose: "login" | "reset";
    ownerPrincipal: string;
    cfAccountId: string;
    cfSubjectId: string | null;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void>;
  consumeAdminOAuthVerifiedGrant?(input: {
    grantHash: string;
    purpose: "login" | "reset";
    ownerPrincipal: string;
    expectedAccountId: string;
    expectedSubjectId: string | null;
    nowMs: number;
  }): Promise<{ ok: true; cfAccountId: string; cfSubjectId: string | null } | { ok: false; reason: string }>;
  ensureAdminResetToken?(record: {
    tokenHash: string;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void>;
  resetAdminAuthCredentialsAtomic?(input: {
    ownerPrincipal: string;
    resetTokenHash: string;
    nowMs: number;
    newSessionIdHash: string;
    newSessionExpiresAtMs: number;
  }): Promise<{ ok: true; resetCount: number } | { ok: false; reason: string }>;
}

export interface OwnerAuthStateRecord {
  readonly ownerPrincipal: string;
  readonly cfAccountId: string | null;
  readonly cfSubjectId: string | null;
  readonly requirePasskeyEnrollment: boolean;
  readonly lastStepUpAtMs: number;
  readonly resetCount: number;
  readonly updatedAtMs: number;
}

export interface OwnerPasskeyRecord {
  credentialId: string;
  ownerPrincipal: string;
  label: string;
  coseAlg: number;
  publicKeyJwkJson: string;
  signCount: number;
  createdAtMs: number;
  lastUsedAtMs: number | null;
}
