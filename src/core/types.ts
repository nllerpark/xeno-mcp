/**
 * XENO — Core domain types.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

export const SUPPORTED_SCOPES = ["zotero:read", "zotero:write"] as const;
export type ZoteroScope = (typeof SUPPORTED_SCOPES)[number];
/**
 * Validated scope string in `<service>:<action>` format (e.g. `zotero:read`, `catalog:read`).
 * Wildcards and arbitrary unregistered scopes are always rejected by `parseStrictScopes`.
 */
export type XenoScope = string;

export interface ProviderOwnerIdentity {
  /** Provider-neutral single-owner principal identifier */
  principal: string;
  /** Bound external service identifier (e.g. "zotero" or compiled serviceId) */
  service: string;
  /** Provider-specific account identifier (Zotero userID or operator account ID) */
  accountId: string;
  /** Informational display name */
  displayName: string;
  /** Canonical server-bound resource/library scope identifier */
  resourceScopeId: string;
  /** Monotonically increasing revocation generation */
  revocationGeneration: number;
}

export interface OwnerBinding {
  /** Single-owner principal identifier, e.g. "zotero:user:<userId>" or "operator:<serviceId>" */
  principal: string;
  /** External service identifier, e.g. "zotero" or compiled serviceId */
  service: string;
  /** Authenticated Zotero numeric userID (or provider account ID for generic providers) */
  zoteroUserId: string;
  /** Authenticated username / operator label (informational only) */
  zoteroUsername: string;
  /** Canonical library/service scope identifier, e.g. "users/<zoteroUserId>" or "service/<serviceId>" */
  libraryId: string;
  /** AES-256-GCM encrypted provider secret (or empty string when provider uses host secret refs only) */
  encryptedApiKey: string;
  /** Monotonically increasing revocation generation; invalidates older tokens/codes */
  revocationGeneration: number;
  enrolledAtMs: number;
  updatedAtMs: number;
}

export function toProviderOwnerIdentity(owner: OwnerBinding): ProviderOwnerIdentity {
  return {
    principal: owner.principal,
    service: owner.service,
    accountId: owner.zoteroUserId,
    displayName: owner.zoteroUsername,
    resourceScopeId: owner.libraryId,
    revocationGeneration: owner.revocationGeneration
  };
}

export interface BootstrapTokenRecord {
  tokenHash: string;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
  spentAtMs: number | null;
}

export interface OAuthClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: "none" | "client_secret_post";
  /** SHA-256 hex hash of client secret when tokenEndpointAuthMethod === "client_secret_post" */
  clientSecretHash: string | null;
  createdAtMs: number;
}

export type OAuth1Purpose = "enroll" | "reauth";

export interface OAuth1PendingTx {
  /** Exact Zotero request token (oauth_token) */
  oauthToken: string;
  /** AES-256-GCM encrypted oauth_token_secret */
  encryptedTokenSecret: string;
  /** Hash of HttpOnly browser cookie binding this callback transaction */
  cookieBindingHash: string;
  purpose: OAuth1Purpose;
  /** Owner revocation generation when created (0 for initial enroll) */
  revocationGeneration: number;
  /** Optional safe relative return path after owner authentication (e.g. /oauth/authorize?...) */
  returnTo: string | null;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
}

export interface OwnerSessionRecord {
  sessionIdHash: string;
  ownerPrincipal: string;
  zoteroUserId: string;
  revocationGeneration: number;
  createdAtMs: number;
  expiresAtMs: number;
  revoked: boolean;
}

export interface ConsentTxRecord {
  txId: string;
  csrfTokenHash: string;
  ownerSessionIdHash: string;
  ownerPrincipal: string;
  revocationGeneration: number;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scopes: XenoScope[];
  resource: string;
  state: string | null;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
}

export type FormCsrfPurpose =
  | "enroll"
  | "login"
  | "revoke_all"
  | "control_plane"
  | "install_handoff_confirm"
  | "install_handoff_independent"
  | "access_enroll"
  | "recovery_login"
  | "admin_oauth_start"
  | "provider_settings"
  | "provider_step_up"
  | "admin_reset";

export interface FormCsrfRecord {
  csrfTokenHash: string;
  cookieBindingHash: string;
  purpose: FormCsrfPurpose;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
}

export interface AuthorizationCodeRecord {
  codeHash: string;
  ownerPrincipal: string;
  zoteroUserId: string;
  libraryId: string;
  clientId: string;
  redirectUri: string;
  resource: string;
  scopes: XenoScope[];
  codeChallenge: string;
  codeChallengeMethod: "S256";
  revocationGeneration: number;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
}

export interface AccessTokenRecord {
  tokenHash: string;
  familyId: string;
  ownerPrincipal: string;
  zoteroUserId: string;
  libraryId: string;
  clientId: string;
  resource: string;
  scopes: XenoScope[];
  revocationGeneration: number;
  createdAtMs: number;
  expiresAtMs: number;
  revoked: boolean;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  familyId: string;
  ownerPrincipal: string;
  zoteroUserId: string;
  libraryId: string;
  clientId: string;
  resource: string;
  scopes: XenoScope[];
  revocationGeneration: number;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
  revoked: boolean;
}

export interface AuthenticatedTokenContext {
  tokenHash: string;
  familyId: string;
  ownerPrincipal: string;
  zoteroUserId: string;
  libraryId: string;
  clientId: string;
  resource: string;
  scopes: readonly XenoScope[];
  revocationGeneration: number;
  expiresAtMs: number;
}

export interface UpstreamOAuth2PendingTx {
  stateHash: string;
  providerId: string;
  issuer: string;
  tokenEndpoint: string;
  redirectUri: string;
  /** AES-256-GCM encrypted PKCE code_verifier */
  encryptedCodeVerifier: string;
  cookieBindingHash: string;
  requestedScopes: string[];
  allowedScopes: string[];
  revocationGeneration: number;
  createdAtMs: number;
  expiresAtMs: number;
  spent: boolean;
}

export interface UpstreamCredentialRecord {
  providerId: string;
  authKind: "oauth2_authorization_code" | "oauth1_token";
  issuer: string;
  tokenEndpoint: string;
  /** AES-256-GCM encrypted upstream access token */
  encryptedAccessToken: string;
  /** AES-256-GCM encrypted upstream refresh token (or null if none issued) */
  encryptedRefreshToken: string | null;
  grantedScopes: string[];
  allowedScopes: string[];
  expiresAtMs: number;
  /** Monotonic CAS version incremented on every write, refresh rotation, or invalidation */
  version: number;
  active: boolean;
  updatedAtMs: number;
}

export class XenoError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  readonly oauthError?: string;
  readonly stage?: string;

  constructor(code: string, message: string, httpStatus = 400, oauthError?: string, stage?: string) {
    super(message);
    this.name = "XenoError";
    this.code = code;
    this.httpStatus = httpStatus;
    this.oauthError = oauthError;
    this.stage = stage;
  }
}
