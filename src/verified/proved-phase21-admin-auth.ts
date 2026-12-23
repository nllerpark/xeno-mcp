/**
 * GENERATED FROM LEAN 4 (`formal/VerifiedPhase21AdminAuthAndReset.lean`) — DO NOT EDIT BY HAND.
 * Phase 21: Two-Factor Cloudflare OAuth + WebAuthn Admin Login, Multi-Passkey Step-Up &
 * Last-Key Protection, Infrastructure-Authorized Reset Isolation, and Proved Admin Auth SQL.
 * Regenerate via: npm run emit:verified
 * Verify zero drift via: npm run check:verified
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { ProvedSqlSpec } from "./proved-sql.js";

export const ADMIN_STEP_UP_TTL_MS = 300000;
export const ADMIN_OAUTH_GRANT_TTL_MS = 300000;
export const ADMIN_RESET_TOKEN_TTL_MS = 900000;

export const PROVED_PHASE21_SCHEMA_STATEMENTS: readonly string[] = [
  "CREATE TABLE IF NOT EXISTS owner_auth_state (owner_principal TEXT PRIMARY KEY, cf_account_id TEXT, cf_subject_id TEXT, require_passkey_enrollment INTEGER NOT NULL DEFAULT 0, last_step_up_at_ms INTEGER NOT NULL DEFAULT 0, reset_count INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS admin_oauth_pending (state_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, cookie_binding_hash TEXT NOT NULL, encrypted_code_verifier TEXT NOT NULL, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS admin_oauth_verified (grant_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, owner_principal TEXT NOT NULL, cf_account_id TEXT NOT NULL, cf_subject_id TEXT, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS admin_reset_tokens (token_hash TEXT PRIMARY KEY, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0, spent_at_ms INTEGER)"
];

export const PROVED_PHASE21_SQL = {
  SELECT_OWNER_AUTH_STATE: {
    sql: "SELECT owner_principal, cf_account_id, cf_subject_id, require_passkey_enrollment, last_step_up_at_ms, reset_count, updated_at_ms FROM owner_auth_state WHERE owner_principal = ?",
    paramTypes: ["text"] as const
  },
  UPSERT_OWNER_AUTH_STATE: {
    sql: "INSERT INTO owner_auth_state (owner_principal, cf_account_id, cf_subject_id, require_passkey_enrollment, last_step_up_at_ms, reset_count, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(owner_principal) DO UPDATE SET cf_account_id = excluded.cf_account_id, cf_subject_id = excluded.cf_subject_id, require_passkey_enrollment = excluded.require_passkey_enrollment, last_step_up_at_ms = excluded.last_step_up_at_ms, reset_count = excluded.reset_count, updated_at_ms = excluded.updated_at_ms",
    paramTypes: ["text", "nullableText", "nullableText", "int", "int", "int", "int"] as const
  },
  RENAME_OWNER_PASSKEY: {
    sql: "UPDATE owner_passkeys SET label = ? WHERE credential_id = ? AND owner_principal = ?",
    paramTypes: ["text", "text", "text"] as const
  },
  DELETE_ALL_OWNER_PASSKEYS: {
    sql: "DELETE FROM owner_passkeys WHERE owner_principal = ?",
    paramTypes: ["text"] as const
  },
  INVALIDATE_OWNER_WEBAUTHN_CHALLENGES: {
    sql: "UPDATE webauthn_challenges SET spent = 1 WHERE owner_principal = ? AND spent = 0",
    paramTypes: ["text"] as const
  },
  REVOKE_ALL_OWNER_SESSIONS_ONLY: {
    sql: "UPDATE owner_sessions SET revoked = 1 WHERE owner_principal = ? AND revoked = 0",
    paramTypes: ["text"] as const
  },
  INSERT_ADMIN_OAUTH_PENDING: {
    sql: "INSERT INTO admin_oauth_pending (state_hash, purpose, cookie_binding_hash, encrypted_code_verifier, created_at_ms, expires_at_ms, spent) VALUES (?, ?, ?, ?, ?, ?, 0)",
    paramTypes: ["text", "text", "text", "text", "int", "int"] as const
  },
  CONSUME_ADMIN_OAUTH_PENDING: {
    sql: "UPDATE admin_oauth_pending SET spent = 1 WHERE state_hash = ? AND purpose = ? AND cookie_binding_hash = ? AND spent = 0 AND expires_at_ms >= ?",
    paramTypes: ["text", "text", "text", "int"] as const
  },
  INSERT_ADMIN_OAUTH_VERIFIED: {
    sql: "INSERT INTO admin_oauth_verified (grant_hash, purpose, owner_principal, cf_account_id, cf_subject_id, created_at_ms, expires_at_ms, spent) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
    paramTypes: ["text", "text", "text", "text", "nullableText", "int", "int"] as const
  },
  CONSUME_ADMIN_OAUTH_VERIFIED: {
    sql: "UPDATE admin_oauth_verified SET spent = 1 WHERE grant_hash = ? AND purpose = ? AND owner_principal = ? AND cf_account_id = ? AND spent = 0 AND expires_at_ms >= ?",
    paramTypes: ["text", "text", "text", "text", "int"] as const
  },
  INSERT_OR_IGNORE_ADMIN_RESET_TOKEN: {
    sql: "INSERT OR IGNORE INTO admin_reset_tokens (token_hash, created_at_ms, expires_at_ms, spent, spent_at_ms) VALUES (?, ?, ?, 0, NULL)",
    paramTypes: ["text", "int", "int"] as const
  },
  CONSUME_ADMIN_RESET_TOKEN: {
    sql: "UPDATE admin_reset_tokens SET spent = 1, spent_at_ms = ? WHERE token_hash = ? AND spent = 0 AND expires_at_ms >= ?",
    paramTypes: ["int", "text", "int"] as const
  },
  SELECT_ADMIN_OAUTH_PENDING: {
    sql: "SELECT state_hash, purpose, cookie_binding_hash, encrypted_code_verifier, created_at_ms, expires_at_ms, spent FROM admin_oauth_pending WHERE state_hash = ?",
    paramTypes: ["text"] as const
  },
  SELECT_ADMIN_OAUTH_VERIFIED: {
    sql: "SELECT grant_hash, purpose, owner_principal, cf_account_id, cf_subject_id, created_at_ms, expires_at_ms, spent FROM admin_oauth_verified WHERE grant_hash = ?",
    paramTypes: ["text"] as const
  }
} as const satisfies Record<string, ProvedSqlSpec>;

export interface AdminTwoFactorLoginInput {
  readonly ownerExists: boolean;
  readonly cfOAuthRequired: boolean;
  readonly cfOAuthFreshVerified: boolean;
  readonly cfPinnedAccountMatches: boolean;
  readonly cfSubjectBound: boolean;
  readonly cfSubjectMatches: boolean;
  readonly cfOAuthScopesMinimalReadOnly: boolean;
  readonly cfAccessTokenRetained: boolean;
  readonly passkeyAssertionValid: boolean;
  readonly signCountMonotonic: boolean;
  readonly resetLockActive: boolean;
}

export function verifyAdminTwoFactorLoginProved(i: AdminTwoFactorLoginInput): boolean {
  return (i.ownerExists && ((!i.resetLockActive) && (i.passkeyAssertionValid && (i.signCountMonotonic && ((!i.cfOAuthRequired) || (i.cfOAuthFreshVerified && (i.cfPinnedAccountMatches && (((!i.cfSubjectBound) || i.cfSubjectMatches) && (i.cfOAuthScopesMinimalReadOnly && (!i.cfAccessTokenRetained))))))))));
}

export interface PasskeyManagementInput {
  readonly adminSessionActive: boolean;
  readonly sameOriginAndCsrfOk: boolean;
  readonly resetLockActive: boolean;
  readonly isRegisterAction: boolean;
  readonly isDeleteAction: boolean;
  readonly stepUpFresh: boolean;
  readonly hasMultiplePasskeys: boolean;
}

export function verifyPasskeyManagementProved(m: PasskeyManagementInput): boolean {
  return (m.adminSessionActive && (m.sameOriginAndCsrfOk && (((!m.resetLockActive) || m.isRegisterAction) && ((m.resetLockActive || m.stepUpFresh) && ((!m.isDeleteAction) || m.hasMultiplePasskeys)))));
}

export interface AdminAuthResetInput {
  readonly ownerExists: boolean;
  readonly sameOriginAndCsrfOk: boolean;
  readonly explicitConfirmationChecked: boolean;
  readonly secretInUrl: boolean;
  readonly infraResetTokenVerified: boolean;
  readonly infraResetTokenSingleUse: boolean;
  readonly cfOAuthRequired: boolean;
  readonly cfOAuthFreshVerified: boolean;
  readonly cfPinnedAccountMatches: boolean;
  readonly cfSubjectBound: boolean;
  readonly cfSubjectMatches: boolean;
  readonly clearsOnlyAdminAuthState: boolean;
  readonly preservesServiceConnections: boolean;
  readonly preservesUpstreamCredentials: boolean;
  readonly preservesMcpConfigAndTokens: boolean;
  readonly preservesDoData: boolean;
  readonly requiresNewPasskeyBeforeAdminAccess: boolean;
}

export function verifyAdminAuthResetProved(r: AdminAuthResetInput): boolean {
  return (r.ownerExists && (r.sameOriginAndCsrfOk && (r.explicitConfirmationChecked && ((!r.secretInUrl) && (r.infraResetTokenVerified && (r.infraResetTokenSingleUse && (((!r.cfOAuthRequired) || (r.cfOAuthFreshVerified && (r.cfPinnedAccountMatches && ((!r.cfSubjectBound) || r.cfSubjectMatches)))) && (r.clearsOnlyAdminAuthState && (r.preservesServiceConnections && (r.preservesUpstreamCredentials && (r.preservesMcpConfigAndTokens && (r.preservesDoData && r.requiresNewPasskeyBeforeAdminAccess))))))))))));
}
