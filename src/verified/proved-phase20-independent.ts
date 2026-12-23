/**
 * GENERATED FROM LEAN 4 (`formal/VerifiedPhase20IndependentOwner.lean`) — DO NOT EDIT BY HAND.
 * Phase 20: Provider-Independent Ownership, Empty Dashboard Non-Amplification,
 * Single-Use Offline Recovery Codes, Portable Cloudflare Discovery Pinning, and Recovery SQL.
 * Regenerate via: npm run emit:verified
 * Verify zero drift via: npm run check:verified
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { ProvedSqlSpec } from "./proved-sql.js";

export const INDEPENDENT_OWNER_SERVICE_ID = "xeno";
export const MAX_DISCOVERED_ACCOUNTS = 5;

export const PROVED_RECOVERY_SCHEMA_STATEMENTS: readonly string[] = [
  "CREATE TABLE IF NOT EXISTS owner_recovery_codes (code_hash TEXT PRIMARY KEY, owner_principal TEXT NOT NULL, created_at_ms INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0, spent_at_ms INTEGER, revoked INTEGER NOT NULL DEFAULT 0)"
];

export const PROVED_RECOVERY_SQL = {
  INSERT_OWNER_RECOVERY_CODE: {
    sql: "INSERT INTO owner_recovery_codes (code_hash, owner_principal, created_at_ms, spent, spent_at_ms, revoked) VALUES (?, ?, ?, 0, NULL, 0)",
    paramTypes: ["text", "text", "int"] as const
  },
  SELECT_ACTIVE_OWNER_RECOVERY_CODE_COUNT: {
    sql: "SELECT COUNT(*) AS count FROM owner_recovery_codes WHERE owner_principal = ? AND spent = 0 AND revoked = 0",
    paramTypes: ["text"] as const
  },
  CONSUME_OWNER_RECOVERY_CODE: {
    sql: "UPDATE owner_recovery_codes SET spent = 1, spent_at_ms = ? WHERE code_hash = ? AND owner_principal = ? AND spent = 0 AND revoked = 0",
    paramTypes: ["int", "text", "text"] as const
  },
  REVOKE_ALL_OWNER_RECOVERY_CODES: {
    sql: "UPDATE owner_recovery_codes SET revoked = 1 WHERE owner_principal = ? AND revoked = 0",
    paramTypes: ["text"] as const
  }
} as const satisfies Record<string, ProvedSqlSpec>;

export interface IndependentOwnerEnrollInput {
  readonly ownerNotYetEnrolled: boolean;
  readonly handoffVerified: boolean;
  readonly handoffNotExpired: boolean;
  readonly sameOriginAndCsrfOk: boolean;
  readonly storageKeyPresent: boolean;
  readonly recoveryCodeGenerated: boolean;
  readonly hasZoteroSecrets: boolean;
  readonly hasZeroTrustAccess: boolean;
  readonly secretInUrl: boolean;
}

export function verifyIndependentOwnerEnrollProved(i: IndependentOwnerEnrollInput): boolean {
  return (i.ownerNotYetEnrolled && (i.handoffVerified && (i.handoffNotExpired && (i.sameOriginAndCsrfOk && (i.storageKeyPresent && (i.recoveryCodeGenerated && (!i.secretInUrl)))))));
}

export interface IndependentEmptyGrantInput {
  readonly isIndependentOwner: boolean;
  readonly hasActiveConnections: boolean;
  readonly grantsAnyScope: boolean;
  readonly exposesAnyTool: boolean;
  readonly exposesLegacyZotero: boolean;
}

export function verifyIndependentEmptyGrantProved(g: IndependentEmptyGrantInput): boolean {
  return (((!g.isIndependentOwner) || g.hasActiveConnections) || ((!g.grantsAnyScope) && ((!g.exposesAnyTool) && (!g.exposesLegacyZotero))));
}

export interface RevocationIsolationInput {
  readonly generationStrictlyAdvanced: boolean;
  readonly oldSessionsInvalidated: boolean;
  readonly oldAccessTokensInvalidated: boolean;
  readonly oldRefreshTokensInvalidated: boolean;
  readonly ownerIdentityPreserved: boolean;
  readonly recoveryPathPreserved: boolean;
  readonly otherConnectionsUntouched: boolean;
}

export function verifyRevocationIsolationProved(r: RevocationIsolationInput): boolean {
  return (r.generationStrictlyAdvanced && (r.oldSessionsInvalidated && (r.oldAccessTokensInvalidated && (r.oldRefreshTokensInvalidated && (r.ownerIdentityPreserved && (r.recoveryPathPreserved && r.otherConnectionsUntouched))))));
}

export interface RecoveryCodeLoginInput {
  readonly ownerExists: boolean;
  readonly sameOriginAndCsrfOk: boolean;
  readonly submittedViaPostBody: boolean;
  readonly secretInUrl: boolean;
  readonly codeHashMatches: boolean;
  readonly codeNotSpent: boolean;
  readonly codeNotRevoked: boolean;
}

export function verifyRecoveryCodeLoginProved(c: RecoveryCodeLoginInput): boolean {
  return (c.ownerExists && (c.sameOriginAndCsrfOk && (c.submittedViaPostBody && ((!c.secretInUrl) && (c.codeHashMatches && (c.codeNotSpent && c.codeNotRevoked))))));
}

export interface PortableDiscoveryPinningInput {
  readonly oauthVerified: boolean;
  readonly discoveredAllowlistSealedInHttpOnlyCookie: boolean;
  readonly requestedAccountInSealedAllowlist: boolean;
  readonly subdomainVerifiedForAccount: boolean;
  readonly targetOriginMatchesScriptAndSubdomain: boolean;
  readonly targetWorkerVerifiedInAccount: boolean;
  readonly targetNotYetEnrolled: boolean;
  readonly hardcodedPersonalDomainUsed: boolean;
  readonly tokenExposedInHtmlDom: boolean;
  readonly preservesStorageAndProviderSecrets: boolean;
  readonly usesZeroTrustAccess: boolean;
}

export function verifyPortableDiscoveryPinningProved(p: PortableDiscoveryPinningInput): boolean {
  return (p.oauthVerified && (p.discoveredAllowlistSealedInHttpOnlyCookie && (p.requestedAccountInSealedAllowlist && (p.subdomainVerifiedForAccount && (p.targetOriginMatchesScriptAndSubdomain && (p.targetWorkerVerifiedInAccount && (p.targetNotYetEnrolled && ((!p.hardcodedPersonalDomainUsed) && ((!p.tokenExposedInHtmlDom) && (p.preservesStorageAndProviderSecrets && (!p.usesZeroTrustAccess)))))))))));
}
