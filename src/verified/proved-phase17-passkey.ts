/**
 * GENERATED FROM LEAN 4 (`formal/VerifiedPhase17NoAccessAndPasskey.lean`) — DO NOT EDIT BY HAND.
 * Phase 17: Default Access-Free iPhone Safari Enrollment Policy, Optional WebAuthn Passkey
 * Security Guards, Monotonic Sign-Count Anti-Clone Guard, and Proved Passkey SQL Catalog.
 * Regenerate via: npm run emit:verified
 * Verify zero drift via: npm run check:verified
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { ProvedSqlSpec } from "./proved-sql.js";

export const MAX_OWNER_PASSKEYS = 8;
export const WEBAUTHN_CHALLENGE_TTL_MS = 300000;

export const PROVED_PASSKEY_SCHEMA_STATEMENTS: readonly string[] = [
  "CREATE TABLE IF NOT EXISTS owner_passkeys (credential_id TEXT PRIMARY KEY, owner_principal TEXT NOT NULL, label TEXT NOT NULL, cose_alg TEXT NOT NULL, public_key_jwk TEXT NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, last_used_at_ms INTEGER)",
  "CREATE TABLE IF NOT EXISTS webauthn_challenges (challenge_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, owner_principal TEXT, session_id_hash TEXT, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0)"
];

export const PROVED_PASSKEY_SQL = {
  INSERT_OWNER_PASSKEY: {
    sql: "INSERT INTO owner_passkeys (credential_id, owner_principal, label, cose_alg, public_key_jwk, sign_count, created_at_ms, last_used_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
    paramTypes: ["text", "text", "text", "text", "text", "int", "int"] as const
  },
  SELECT_OWNER_PASSKEY_BY_ID: {
    sql: "SELECT credential_id, owner_principal, label, cose_alg, public_key_jwk, sign_count, created_at_ms, last_used_at_ms FROM owner_passkeys WHERE credential_id = ?",
    paramTypes: ["text"] as const
  },
  LIST_OWNER_PASSKEYS: {
    sql: "SELECT credential_id, owner_principal, label, cose_alg, public_key_jwk, sign_count, created_at_ms, last_used_at_ms FROM owner_passkeys WHERE owner_principal = ? ORDER BY created_at_ms ASC",
    paramTypes: ["text"] as const
  },
  UPDATE_PASSKEY_SIGN_COUNT: {
    sql: "UPDATE owner_passkeys SET sign_count = ?, last_used_at_ms = ? WHERE credential_id = ? AND owner_principal = ? AND sign_count = ?",
    paramTypes: ["int", "int", "text", "text", "int"] as const
  },
  DELETE_OWNER_PASSKEY: {
    sql: "DELETE FROM owner_passkeys WHERE credential_id = ? AND owner_principal = ?",
    paramTypes: ["text", "text"] as const
  },
  INSERT_WEBAUTHN_CHALLENGE: {
    sql: "INSERT INTO webauthn_challenges (challenge_hash, purpose, owner_principal, session_id_hash, created_at_ms, expires_at_ms, spent) VALUES (?, ?, ?, ?, ?, ?, 0)",
    paramTypes: ["text", "text", "text", "text", "int", "int"] as const
  },
  SELECT_WEBAUTHN_CHALLENGE: {
    sql: "SELECT challenge_hash, purpose, owner_principal, session_id_hash, created_at_ms, expires_at_ms, spent FROM webauthn_challenges WHERE challenge_hash = ?",
    paramTypes: ["text"] as const
  },
  CONSUME_WEBAUTHN_CHALLENGE: {
    sql: "UPDATE webauthn_challenges SET spent = 1 WHERE challenge_hash = ? AND purpose = ? AND spent = 0 AND expires_at_ms >= ?",
    paramTypes: ["text", "text", "int"] as const
  }
} as const satisfies Record<string, ProvedSqlSpec>;

export interface NoAccessMobilePlanInput {
  readonly installerOriginIsHttps: boolean;
  readonly installerOriginIsLocalhost: boolean;
  readonly targetWorkerOriginIsHttps: boolean;
  readonly confirmedAccount: boolean;
  readonly confirmedTarget: boolean;
  readonly confirmedPermissions: boolean;
  readonly usesWranglerOauthClient: boolean;
  readonly embedsClientSecret: boolean;
  readonly retainsCentralCredentials: boolean;
  readonly hasKvBinding: boolean;
  readonly usesSqliteDo: boolean;
  readonly allowWrite: boolean;
  readonly explicitWriteApproval: boolean;
  readonly preservesStorageKey: boolean;
  readonly preservesProviderSecrets: boolean;
  readonly preservesDoState: boolean;
  readonly pinsInstallerOrigin: boolean;
  readonly provisionsOneUseHandoff: boolean;
  readonly requiresZeroTrustOrBilling: boolean;
  readonly secretInUrl: boolean;
}

export function verifyNoAccessMobilePlanProved(p: NoAccessMobilePlanInput): boolean {
  return (p.installerOriginIsHttps && ((!p.installerOriginIsLocalhost) && (p.targetWorkerOriginIsHttps && (p.confirmedAccount && (p.confirmedTarget && (p.confirmedPermissions && ((!p.usesWranglerOauthClient) && ((!p.embedsClientSecret) && ((!p.retainsCentralCredentials) && ((!p.hasKvBinding) && (p.usesSqliteDo && (((!p.allowWrite) || p.explicitWriteApproval) && (p.preservesStorageKey && (p.preservesProviderSecrets && (p.preservesDoState && (p.pinsInstallerOrigin && (p.provisionsOneUseHandoff && ((!p.requiresZeroTrustOrBilling) && (!p.secretInUrl)))))))))))))))))));
}

export function isWebAuthnSignCountMonotonicProved(storedCount: number, newCount: number): boolean {
  if (!Number.isSafeInteger(storedCount) || !Number.isSafeInteger(newCount) || storedCount < 0 || newCount < 0) {
    return false;
  }
  return (storedCount === 0 && newCount === 0) || storedCount < newCount;
}

export interface PasskeyRegisterDecisionInput {
  readonly ownerSessionActive: boolean;
  readonly sameOriginAndCsrfOk: boolean;
  readonly challengeValid: boolean;
  readonly clientDataTypeIsCreate: boolean;
  readonly originMatches: boolean;
  readonly crossOrigin: boolean;
  readonly rpIdHashMatches: boolean;
  readonly userPresent: boolean;
  readonly userVerified: boolean;
  readonly supportedCoseAlg: boolean;
  readonly credentialIdUnique: boolean;
  readonly underPasskeyLimit: boolean;
  readonly recoveryPathPresent: boolean;
}

export function verifyPasskeyRegisterProved(r: PasskeyRegisterDecisionInput): boolean {
  return (r.ownerSessionActive && (r.sameOriginAndCsrfOk && (r.challengeValid && (r.clientDataTypeIsCreate && (r.originMatches && ((!r.crossOrigin) && (r.rpIdHashMatches && (r.userPresent && (r.userVerified && (r.supportedCoseAlg && (r.credentialIdUnique && (r.underPasskeyLimit && r.recoveryPathPresent))))))))))));
}

export interface PasskeyAssertDecisionInput {
  readonly ownerExists: boolean;
  readonly passkeyMatchesOwner: boolean;
  readonly sameOriginOk: boolean;
  readonly challengeValid: boolean;
  readonly clientDataTypeIsGet: boolean;
  readonly originMatches: boolean;
  readonly crossOrigin: boolean;
  readonly rpIdHashMatches: boolean;
  readonly userPresent: boolean;
  readonly userVerified: boolean;
  readonly signatureValid: boolean;
  readonly signCountMonotonic: boolean;
}

export function verifyPasskeyAssertProved(a: PasskeyAssertDecisionInput): boolean {
  return (a.ownerExists && (a.passkeyMatchesOwner && (a.sameOriginOk && (a.challengeValid && (a.clientDataTypeIsGet && (a.originMatches && ((!a.crossOrigin) && (a.rpIdHashMatches && (a.userPresent && (a.userVerified && (a.signatureValid && a.signCountMonotonic)))))))))));
}
