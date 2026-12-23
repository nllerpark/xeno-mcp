/**
 * XENO — Shared synchronous SQLite implementation of AtomicStateStore.
 * Used identically by NodeSqliteDriver (node:sqlite) and Cloudflare DurableObjectSqlDriver (ctx.storage.sql).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { domainDDL, domainInvalidation, domainSQL, mayPinDomains, migrationAllowed } from "../verified/proved-domains.js";
import { DOMAIN_WINDOW, takeMigrationEvidence, type VerifiedMigration } from "./domain-migration.js";
import { ADMIN_RESET_TOKEN_TTL_MS } from "../verified/proved-phase21-admin-auth.js";
import {
  SqlTodoMigrationStore, TODO_MIGRATION_SCHEMA, type MigrationAuthority, type MigrationCredentialVersions, type MigrationSession
} from "./todo-migration-store.js";
import { ACADEMIC_RATE_SCHEMA, SqlAcademicRateStore } from "./academic-rate-store.js";
import { batchScopesCover, SqlBatchStore } from "./batch-store.js";
import { encodeConnectionIcon, type IconAuthority } from "./connection-icons.js";
import { CONNECTION_ICON_DDL, CONNECTION_ICON_SQL, decodeIconListRowProved, decodeIconPngProved,
  decodeIconRevisionProved } from "../verified/proved-connection-icons.js";
import { ZOTERO_SETTINGS_DDL, ZOTERO_SETTINGS_SQL, providerWriteAllowedProved, providerOAuthMatchesProved,
  providerActionAllowedProved, validProviderRevisionProved } from "../verified/proved-provider-settings.js";
import { PROVED_BATCH_SCHEMA_STATEMENTS, batchAuthorityProved } from "../verified/proved-batch.js";
import type {
  AtomicStateStore,
  BindOperatorOwnerInput,
  BindOwnerFromOAuth1Input,
  BindOwnerFromOAuth1Result,
  CommitUpstreamRefreshInput,
  CommitUpstreamRefreshResult,
  ConsumeBootstrapResult,
  ConsumeCodeInput,
  ConsumeCodeResult,
  ConsumeConsentInput,
  ConsumeConsentResult,
  ConsumeFormCsrfResult,
  ConsumeOAuth1Result,
  ConsumeUpstreamOAuth2Result,
  MonotonicRollbackWitness,
  OwnerAuthStateRecord,
  OwnerPasskeyRecord,
  RotateRefreshInput,
  RotateRefreshResult
} from "./store.js";
import {
  queryProvedRows,
  type StagedUploadChunkRecord,
  type StagedUploadSessionRecord,
  type StagedUploadStore
} from "./upload-sessions.js";
import {
  PROVED_PHASE12_SQL,
  verifyStagedFinalizeIntegrityProved
} from "../verified/proved-phase12-audit.js";
import {
  PROVED_INSTALL_HANDOFF_SCHEMA_STATEMENTS,
  PROVED_INSTALL_HANDOFF_SQL,
  verifyInstallHandoffClaimProved
} from "../verified/proved-zero-cli-install.js";
import {
  CONNECTION_CONTRACT_REVISION_COLUMN_DDL,
  MAX_CONNECTION_CONTRACT_REVISIONS,
  MAX_CONTROL_PLANE_CONNECTIONS,
  PROVED_CONTROL_PLANE_ALIAS_MIGRATION_STATEMENTS,
  PROVED_CONTROL_PLANE_SCHEMA_STATEMENTS,
  PROVED_CONTROL_PLANE_SQL,
  isValidConnectionAliasProved,
  verifyConnectionReconnectProved,
  verifyConnectionRefreshCasProved,
  type ConnectionStatus
} from "../verified/proved-control-plane.js";
import {
  MAX_OWNER_PASSKEYS,
  PROVED_PASSKEY_SCHEMA_STATEMENTS,
  PROVED_PASSKEY_SQL
} from "../verified/proved-phase17-passkey.js";
import {
  INDEPENDENT_OWNER_SERVICE_ID,
  PROVED_RECOVERY_SCHEMA_STATEMENTS,
  PROVED_RECOVERY_SQL
} from "../verified/proved-phase20-independent.js";
import {
  PROVED_PHASE21_SCHEMA_STATEMENTS,
  PROVED_PHASE21_SQL
} from "../verified/proved-phase21-admin-auth.js";
import {
  GRAPH_DEVICE_MAX_POLLS, GRAPH_DEVICE_RESERVATION_MS, PROVED_GRAPH_DEVICE_SCHEMA_STATEMENTS, PROVED_GRAPH_DEVICE_SQL,
  decodeGraphDeviceCountProved, decodeGraphDeviceRowProved, graphDeviceBindingProved, graphDeviceIntervalProved,
  graphDeviceMayActivateProved, graphDeviceMayCommitProved, graphDeviceMayPollProved, graphDeviceMayReserveProved,
  graphDeviceMaySettleProved, type DeviceRetry
} from "../verified/proved-graph-device.js";
import { graphAccessLeaseLiveProved, graphAccessMayReplaceProved } from "../verified/proved-graph-access-token.js";
import {
  assertValidConnectionId,
  formatConnectionScopeGrant,
  type ConnectionAuthMode,
  type ConnectionContractAuthority,
  type ConnectionContractRevision,
  type ConnectionContractSnapshot,
  type ConnectionOAuthPendingRecord,
  type ControlPlaneStore,
  type GraphDeviceClaim, type GraphDeviceKey, type GraphDeviceReconnect, type GraphDeviceTarget, type GraphDeviceTicket,
  type ServiceConnectionRecord, type ZoteroProviderSettingsRecord, type ZoteroProviderSettingsWrite
} from "./control-plane-store.js";
import type { CompiledServiceIR } from "../compiler/ir.js";
import {
  type AuthenticatedTokenContext,
  type AuthorizationCodeRecord,
  type BootstrapTokenRecord,
  type ConsentTxRecord,
  type FormCsrfPurpose,
  type FormCsrfRecord,
  type OAuth1PendingTx,
  type OAuthClientRecord,
  type OwnerBinding,
  type OwnerSessionRecord,
  type UpstreamCredentialRecord,
  type UpstreamOAuth2PendingTx,
  type XenoScope,
  XenoError
} from "./types.js";
import { isScopeSubset } from "./validation.js";
import {
  decideAuthorizeAccess,
  decideBindOwner,
  decideConsumeCode,
  decideConsumeConsent,
  decideConsumeFormCsrf,
  decideConsumeOAuth1Pending,
  decidePendingCapacity,
  decideRevocationGenAdvance,
  decideRotateRefresh,
  decideUpstreamCallback,
  decideUpstreamRefreshCas
} from "../verified/bridge.js";
import {
  verifyActiveOwnerSession,
  verifyBindOperatorOwner,
  verifyConsumeBootstrap,
  verifyCreateOwnerSession,
  verifyInvalidateUpstreamCred,
  verifyRegisterClient,
  verifyRevokeToken,
  verifySaveUpstreamCred
} from "../verified/proved-phase6.js";
import {
  bindProvedSql,
  PROVED_SQL,
  type ProvedSqlParamValue,
  type ProvedSqlSpec
} from "../verified/proved-sql.js";
import {
  decodeCountRowProved,
  decodeOwnerRowProved,
  decodeSessionRowProved,
  decodeUpstreamCredRowProved,
  PROVED_SQL_COMPLETE
} from "../verified/proved-sql-complete.js";
import { verifySecondaryRowHelper } from "../verified/proved-helpers.js";
import { PROVED_SCHEMA_STATEMENTS } from "../verified/proved-phase9-codecs.js";
import { checkMonotonicRevocationGenProved } from "../verified/proved-phase10-runtime.js";
import {
  PROVED_UPLOAD_SCHEMA_STATEMENTS,
  PROVED_UPLOAD_SQL,
  verifyStagedChunkAppendProved,
  verifyStagedFinalizeProved,
  verifyStagedSessionStartProved,
  type StagedSessionState,
  type StagedTargetKind
} from "../verified/proved-staged-streaming.js";
import { verifyWitnessedGenProvedHelper } from "../verified/proved-phase11-host.js";

export type SqlParam = string | number | null;

export interface SyncSqlDriver {
  readonly backendName: string;
  exec(sql: string): void;
  run(sql: string, params?: readonly SqlParam[]): { changes: number };
  get<T extends Record<string, unknown>>(sql: string, params?: readonly SqlParam[]): T | undefined;
  all<T extends Record<string, unknown>>(sql: string, params?: readonly SqlParam[]): T[];
  transaction<T>(fn: () => T): T;
}

const SCHEMA_STATEMENTS: readonly string[] = [
  domainDDL,
  ...PROVED_SCHEMA_STATEMENTS,
  ...PROVED_UPLOAD_SCHEMA_STATEMENTS,
  ...PROVED_INSTALL_HANDOFF_SCHEMA_STATEMENTS,
  ...PROVED_CONTROL_PLANE_SCHEMA_STATEMENTS,
  CONNECTION_ICON_DDL,
  ZOTERO_SETTINGS_DDL,
  ...PROVED_GRAPH_DEVICE_SCHEMA_STATEMENTS,
  ...PROVED_PASSKEY_SCHEMA_STATEMENTS,
  ...PROVED_RECOVERY_SCHEMA_STATEMENTS,
  ...TODO_MIGRATION_SCHEMA,
  ...PROVED_BATCH_SCHEMA_STATEMENTS,
  ACADEMIC_RATE_SCHEMA,
  ...PROVED_PHASE21_SCHEMA_STATEMENTS
];

/**
 * Non-short-circuiting comparison for fixed-length SHA-256 digests / S256 challenges.
 * Uses runtime `crypto.subtle.timingSafeEqual` when available (Cloudflare Workers).
 * Note: JavaScript fallback does NOT prove constant-time execution under JIT.
 */
function compareFixedDigestStrings(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  const subtleAny = crypto?.subtle as
    | (SubtleCrypto & { timingSafeEqual?: (x: ArrayBufferView, y: ArrayBufferView) => boolean })
    | undefined;
  if (
    subtleAny &&
    typeof subtleAny.timingSafeEqual === "function" &&
    aBytes.byteLength === bBytes.byteLength
  ) {
    return subtleAny.timingSafeEqual(aBytes, bBytes);
  }
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function parseValidGeneration(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw new Error("Corrupted or invalid owner revocation_generation in ledger");
  }
  return n;
}

function mapOwnerRow(row: Record<string, unknown>): OwnerBinding {
  return decodeOwnerRowProved(row);
}

const MAX_OAUTH_CLIENTS = 256;
const MAX_ACTIVE_FORM_CSRF = 512;
const MAX_ACTIVE_PENDING_TXS = 256;

export interface SqlAtomicStateStoreOptions {
  /** Optional independent monotonic rollback witness persisted outside the SQLite/DO database. */
  readonly rollbackWitness?: MonotonicRollbackWitness;
}

export class SqlAtomicStateStore implements AtomicStateStore, StagedUploadStore, ControlPlaneStore {
  readonly backendName: string;
  readonly todoMigrations: SqlTodoMigrationStore;
  readonly batches: SqlBatchStore;
  readonly academicRate: SqlAcademicRateStore;
  private readonly driver: SyncSqlDriver;
  private readonly rollbackWitness?: MonotonicRollbackWitness;
  /** In-isolate high-water revocation generation guard to detect live storage rollback regressions. */
  private highWaterRevocationGen = 0;

  constructor(driver: SyncSqlDriver, options?: SqlAtomicStateStoreOptions) {
    this.driver = driver;
    this.backendName = driver.backendName;
    this.rollbackWitness = options?.rollbackWitness;
    this.initSchema();
    this.academicRate = new SqlAcademicRateStore(driver);
    this.todoMigrations = new SqlTodoMigrationStore(driver, (authority, session, versions) =>
      this.checkMigrationAuthority(authority, session, versions));
    this.batches = new SqlBatchStore(driver, (authority, grants, nowMs) => {
      const token = this.authenticateAccessTokenSync(authority.tokenHash, authority.resource, nowMs);
      const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID, [authority.connectionId]);
      const expiry = Number(row?.credential_expires_at_ms);
      const conn = row?.compiled_ir_json === authority.contractJson ? this.mapConnectionRow(row) : null;
      const allowed = batchAuthorityProved({
        tokenLive: token !== null && token.clientId === authority.clientId,
        ownerMatch: token?.ownerPrincipal === authority.ownerPrincipal &&
          token?.revocationGeneration === authority.ownerGeneration && row?.owner_principal === authority.ownerPrincipal &&
          !this.getOwnerAuthStateSync(authority.ownerPrincipal)?.requirePasskeyEnrollment,
        connectionMatch: row?.alias === authority.alias && row.auth_mode === authority.authMode &&
          row.provider_id === authority.providerId && row.provider_subject === authority.providerSubject &&
          Number(row.connection_generation) === authority.connectionGeneration,
        contractMatch: conn !== null && conn.contractRevision === authority.contractRevision,
        credentialLive: Number(row?.credential_version) === authority.credentialVersion &&
          Boolean(row?.encrypted_credential_json) &&
          (expiry === 0 ? row?.auth_mode !== "oauth2_graph_managed" : Number.isSafeInteger(expiry) && expiry > nowMs),
        scopeGranted: conn !== null && grants.length > 0 && Array.isArray(conn.approvedScopes) &&
          grants.every(({ base, toolName, effect }) => {
            const op = conn.compiledIr.operations.find((candidate) => candidate.toolName === toolName);
            return op?.requiredScope === base && op.batchEffect?.kind === effect && batchScopesCover(conn, op, conn.approvedScopes) &&
              token?.scopes.includes(formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, base));
          }),
        // Input validation precedes this transaction. Pin the entire validated
        // operation/schema representation, including the effect and success rule.
        schemaValid: row?.compiled_ir_json === authority.contractJson,
        active: row?.status === "active"
      });
      if (!allowed) throw new XenoError("batch_authority_changed", "Token or connection authority changed", 409);
    });
  }

  private initSchema(): void {
    this.driver.transaction(() => {
      if (this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_CONTRACT_MIGRATION_NEEDED, [])) {
        this.driver.exec(CONNECTION_CONTRACT_REVISION_COLUMN_DDL);
      }
      if (this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_SERVICE_CONNECTION_ALIAS_MIGRATION_NEEDED, [])) {
        // SQLite's inline UNIQUE constraint requires a table rebuild. Preserve tombstones and
        // install the replacement unique index in the same transaction as the copy.
        for (const stmt of PROVED_CONTROL_PLANE_ALIAS_MIGRATION_STATEMENTS) {
          this.driver.exec(stmt);
        }
      }
      for (const stmt of SCHEMA_STATEMENTS) {
        this.driver.exec(stmt);
      }
    });
  }

  private runProved(spec: ProvedSqlSpec, params: readonly ProvedSqlParamValue[]): { changes: number } {
    const bound = bindProvedSql(spec, params);
    return this.driver.run(bound.sql, bound.params);
  }

  private getProved<T extends Record<string, unknown>>(
    spec: ProvedSqlSpec,
    params: readonly ProvedSqlParamValue[]
  ): T | undefined {
    const bound = bindProvedSql(spec, params);
    return this.driver.get<T>(bound.sql, bound.params);
  }

  private getOwnerSync(): OwnerBinding | null {
    const witnessFloor = this.rollbackWitness ? this.rollbackWitness.readFloor() : 0;
    const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_OWNER_SINGLETON, []);
    if (!row) {
      if (this.highWaterRevocationGen > 0 || witnessFloor > 0) {
        throw new XenoError(
          "ledger_rollback_detected",
          "Owner binding vanished after prior generation was observed or witnessed",
          500
        );
      }
      return null;
    }
    const decoded = mapOwnerRow(row);
    const witnessedOk = verifyWitnessedGenProvedHelper(
      this.highWaterRevocationGen,
      witnessFloor,
      decoded.revocationGeneration
    );
    if (
      !witnessedOk ||
      !checkMonotonicRevocationGenProved(this.highWaterRevocationGen, decoded.revocationGeneration)
    ) {
      throw new XenoError(
        "ledger_rollback_detected",
        `Detected revocation_generation rollback (${decoded.revocationGeneration} < max(${this.highWaterRevocationGen}, ${witnessFloor}))`,
        500
      );
    }
    if (decoded.revocationGeneration > this.highWaterRevocationGen) {
      this.highWaterRevocationGen = decoded.revocationGeneration;
    }
    if (this.rollbackWitness && decoded.revocationGeneration > witnessFloor) {
      this.rollbackWitness.advanceFloor(decoded.revocationGeneration);
    }
    return decoded;
  }

  async getOwner(): Promise<OwnerBinding | null> {
    return this.getOwnerSync();
  }

  async ensureBootstrapToken(record: Omit<BootstrapTokenRecord, "spent" | "spentAtMs">): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_SQL_COMPLETE.INSERT_BOOTSTRAP_IGNORE, [
        record.tokenHash,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeBootstrapToken(tokenHash: string, nowMs: number): Promise<ConsumeBootstrapResult> {
    return this.driver.transaction(() => this.consumeBootstrapTokenSync(tokenHash, nowMs));
  }

  private consumeBootstrapTokenSync(tokenHash: string, nowMs: number): ConsumeBootstrapResult {
    const existingOwner = this.getOwnerSync();
    const row = this.getProved<Record<string, unknown>>(PROVED_SQL.SELECT_BOOTSTRAP_BY_HASH, [
      tokenHash
    ]);
    // Authoritative Lean-proved bootstrap single-use gate (`verifyConsumeBootstrap`)
    const decision = verifyConsumeBootstrap({
      ownerExists: existingOwner !== null,
      tokenExists: row !== undefined,
      spent: row !== undefined && Number(row.spent) !== 0,
      nowMs,
      expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
      hashMatch: row !== undefined && compareFixedDigestStrings(String(row.token_hash), tokenHash)
    });
    if (!decision.accept || !row) {
      if (decision.reason === "already_enrolled") return { ok: false, reason: "already_enrolled" };
      if (decision.reason === "already_spent") return { ok: false, reason: "already_spent" };
      if (decision.reason === "expired") return { ok: false, reason: "expired" };
      return { ok: false, reason: "invalid_bootstrap_token" };
    }
    const updated = this.runProved(PROVED_SQL_COMPLETE.MARK_BOOTSTRAP_SPENT_WITH_TS, [
      nowMs,
      tokenHash
    ]);
    if (updated.changes !== 1) {
      return { ok: false, reason: "already_spent" };
    }
    return { ok: true };
  }

  private requireBootstrapConsumption(tokenHash: string | undefined, nowMs: number): void {
    if (tokenHash === undefined) return;
    const consumed = this.consumeBootstrapTokenSync(tokenHash, nowMs);
    if (!consumed.ok) {
      throw new XenoError(consumed.reason ?? "enrollment_rejected", "Owner enrollment was rejected", consumed.reason === "already_enrolled" ? 409 : 403);
    }
  }

  async createClient(client: OAuthClientRecord): Promise<void> {
    this.driver.transaction(() => {
      const countRow = this.getProved<Record<string, unknown>>(PROVED_SQL.COUNT_CLIENTS, []);
      // Authoritative Lean-proved DCR gate (`verifyRegisterClient`)
      const dcrDecision = verifyRegisterClient({
        activeCount: decodeCountRowProved(countRow),
        maxClients: MAX_OAUTH_CLIENTS,
        redirectUriCount: client.redirectUris.length,
        allRedirectsValid: client.redirectUris.every((u) => typeof u === "string" && u.length > 0),
        authMethodValid:
          client.tokenEndpointAuthMethod === "none" ||
          client.tokenEndpointAuthMethod === "client_secret_post",
        grantTypesValid: client.grantTypes.includes("authorization_code")
      });
      if (!dcrDecision.accept) {
        if (dcrDecision.reason === "client_registration_limit") {
          throw new XenoError(
            "client_registration_limit",
            "Maximum registered OAuth client capacity reached",
            429
          );
        }
        throw new XenoError(dcrDecision.reason, `Client registration rejected (${dcrDecision.reason})`, 400);
      }
      this.runProved(PROVED_SQL_COMPLETE.INSERT_OAUTH_CLIENT_FULL, [
        client.clientId,
        client.clientName,
        JSON.stringify(client.redirectUris),
        JSON.stringify(client.grantTypes),
        JSON.stringify(client.responseTypes),
        client.tokenEndpointAuthMethod,
        client.clientSecretHash,
        client.createdAtMs
      ]);
    });
  }

  async getClient(clientId: string): Promise<OAuthClientRecord | null> {
    const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_OAUTH_CLIENT, [
      clientId
    ]);
    if (!row) return null;
    const redirectUris: unknown = JSON.parse(String(row.redirect_uris_json));
    const grantTypes: unknown = JSON.parse(String(row.grant_types_json));
    const responseTypes: unknown = JSON.parse(String(row.response_types_json));
    const authMethodRaw = String(row.token_endpoint_auth_method);
    const createdAtMs = Number(row.created_at_ms);
    const rowGate = verifySecondaryRowHelper({
      idNonEmpty: typeof row.client_id === "string" && row.client_id.length > 0,
      jsonArraysValid:
        Array.isArray(redirectUris) &&
        redirectUris.every((u) => typeof u === "string") &&
        Array.isArray(grantTypes) &&
        grantTypes.every((g) => typeof g === "string") &&
        Array.isArray(responseTypes) &&
        responseTypes.every((r) => typeof r === "string"),
      authMethodValid: authMethodRaw === "none" || authMethodRaw === "client_secret_post",
      timestampsSafe: Number.isSafeInteger(createdAtMs) && createdAtMs >= 0,
      genValid: true
    });
    if (!rowGate.accept) {
      throw new Error(`Corrupted oauth_clients row rejected by proved helper (${rowGate.reason})`);
    }
    return {
      clientId: String(row.client_id),
      clientName: String(row.client_name),
      redirectUris: redirectUris as string[],
      grantTypes: grantTypes as string[],
      responseTypes: responseTypes as string[],
      tokenEndpointAuthMethod:
        authMethodRaw === "client_secret_post" ? "client_secret_post" : "none",
      clientSecretHash: row.client_secret_hash === null ? null : String(row.client_secret_hash),
      createdAtMs
    };
  }

  async saveOAuth1PendingTx(tx: OAuth1PendingTx, bootstrapTokenHash?: string): Promise<void> {
    this.driver.transaction(() => {
      this.requireBootstrapConsumption(bootstrapTokenHash, tx.createdAtMs);
      // Prune expired pending transactions only (never delete unexpired refresh replay tombstones)
      this.runProved(PROVED_SQL_COMPLETE.DELETE_EXPIRED_OAUTH1, [tx.createdAtMs]);
      const countRow = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.COUNT_OAUTH1_PENDING,
        []
      );
      if (
        !decidePendingCapacity({
          activeCount: decodeCountRowProved(countRow),
          maxAllowed: MAX_ACTIVE_PENDING_TXS
        })
      ) {
        throw new XenoError(
          "pending_tx_limit",
          "Too many active OAuth 1.0a transactions",
          429
        );
      }
      this.runProved(PROVED_SQL_COMPLETE.INSERT_OAUTH1_PENDING, [
        tx.oauthToken,
        tx.encryptedTokenSecret,
        tx.cookieBindingHash,
        tx.purpose,
        tx.revocationGeneration,
        tx.returnTo,
        tx.createdAtMs,
        tx.expiresAtMs
      ]);
    });
  }

  async consumeOAuth1PendingTx(
    oauthToken: string,
    cookieBindingHash: string,
    nowMs: number
  ): Promise<ConsumeOAuth1Result> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_OAUTH1_PENDING,
        [oauthToken]
      );
      const decision = decideConsumeOAuth1Pending({
        pendingExists: row !== undefined,
        spent: row !== undefined && Number(row.spent) !== 0,
        nowMs,
        expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
        cookieMatch:
          row !== undefined &&
          compareFixedDigestStrings(String(row.cookie_binding_hash), cookieBindingHash)
      });
      if (!decision.accept || !row) {
        return { ok: false, reason: decision.accept ? "not_found" : decision.reason };
      }
      const updated = this.runProved(PROVED_SQL.MARK_OAUTH1_SPENT, [oauthToken]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "already_spent" };
      }
      return {
        ok: true,
        record: {
          oauthToken: String(row.oauth_token),
          encryptedTokenSecret: String(row.encrypted_token_secret),
          cookieBindingHash: String(row.cookie_binding_hash),
          purpose: String(row.purpose) === "reauth" ? "reauth" : "enroll",
          revocationGeneration: Number(row.revocation_generation),
          returnTo: row.return_to === null ? null : String(row.return_to),
          createdAtMs: Number(row.created_at_ms),
          expiresAtMs: Number(row.expires_at_ms),
          spent: true
        }
      };
    });
  }

  async bindOwnerFromOAuth1(input: BindOwnerFromOAuth1Input): Promise<BindOwnerFromOAuth1Result> {
    return this.driver.transaction(() => {
      const existing = this.getOwnerSync();
      const principal = `zotero:user:${input.zoteroUserId}`;
      const libraryId = `users/${input.zoteroUserId}`;

      const bindDecision = decideBindOwner({
        isEnroll: input.purpose === "enroll",
        ownerExists: existing !== null,
        ownerMatch: existing !== null && existing.zoteroUserId === input.zoteroUserId,
        genMatch:
          existing !== null && existing.revocationGeneration === input.expectedRevocationGeneration
      });
      if (!bindDecision.accept) {
        return { ok: false, reason: bindDecision.reason };
      }

      if (input.purpose === "enroll") {
        this.runProved(PROVED_SQL.INSERT_ZOTERO_OWNER, [
          principal,
          input.zoteroUserId,
          input.zoteroUsername,
          libraryId,
          input.encryptedApiKey,
          input.nowMs,
          input.nowMs
        ]);
        this.runProved(PROVED_INSTALL_HANDOFF_SQL.INVALIDATE_ALL_INSTALL_HANDOFFS, [input.nowMs]);
      } else {
        this.runProved(PROVED_SQL.UPDATE_ZOTERO_OWNER_REAUTH, [
          input.zoteroUsername,
          input.encryptedApiKey,
          input.nowMs
        ]);
      }

      const owner = this.getOwnerSync()!;
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.sessionIdHash,
        principal,
        input.zoteroUserId,
        owner.revocationGeneration,
        input.nowMs,
        input.sessionExpiresAtMs
      ]);

      return { ok: true, owner };
    });
  }

  async bindOperatorOwner(input: BindOperatorOwnerInput): Promise<BindOwnerFromOAuth1Result> {
    return this.driver.transaction(() => {
      this.requireBootstrapConsumption(input.bootstrapTokenHash, input.nowMs);
      const existing = this.getOwnerSync();
      // Authoritative Lean-proved operator owner binding gate (`verifyBindOperatorOwner`)
      const bindOp = verifyBindOperatorOwner({
        ownerExists: existing !== null,
        serviceValid: input.service.length > 0,
        accountIdValid: input.accountId.length > 0
      });
      if (!bindOp.accept) {
        return { ok: false, reason: "already_enrolled" };
      }
      const principal = `operator:${input.service}:${input.accountId}`;
      this.runProved(PROVED_SQL.INSERT_OPERATOR_OWNER, [
        principal,
        input.service,
        input.accountId,
        input.displayName,
        input.resourceScopeId,
        input.nowMs,
        input.nowMs
      ]);
      this.runProved(PROVED_INSTALL_HANDOFF_SQL.INVALIDATE_ALL_INSTALL_HANDOFFS, [input.nowMs]);
      const owner = this.getOwnerSync()!;
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.sessionIdHash,
        principal,
        input.accountId,
        owner.revocationGeneration,
        input.nowMs,
        input.sessionExpiresAtMs
      ]);
      return { ok: true, owner };
    });
  }

  async createOwnerSessionForExistingOwner(input: {
    expectedService: string;
    sessionIdHash: string;
    nowMs: number;
    sessionExpiresAtMs: number;
  }): Promise<BindOwnerFromOAuth1Result> {
    return this.driver.transaction(() => {
      const existing = this.getOwnerSync();
      // Authoritative Lean-proved recovery session creation gate (`verifyCreateOwnerSession`)
      const sessDecision = verifyCreateOwnerSession({
        ownerExists: existing !== null,
        serviceMatch: existing !== null && existing.service === input.expectedService,
        nowMs: input.nowMs,
        sessionExpiresAtMs: input.sessionExpiresAtMs
      });
      if (!sessDecision.accept || !existing) {
        return {
          ok: false,
          reason: sessDecision.reason === "owner_mismatch" ? "owner_mismatch" : "owner_missing"
        };
      }
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.sessionIdHash,
        existing.principal,
        existing.zoteroUserId,
        existing.revocationGeneration,
        input.nowMs,
        input.sessionExpiresAtMs
      ]);
      return { ok: true, owner: existing };
    });
  }

  async saveFormCsrf(record: FormCsrfRecord): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_SQL_COMPLETE.DELETE_EXPIRED_FORM_CSRF, [record.createdAtMs]);
      const countRow = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.COUNT_FORM_CSRF,
        []
      );
      if (
        !decidePendingCapacity({
          activeCount: decodeCountRowProved(countRow),
          maxAllowed: MAX_ACTIVE_FORM_CSRF
        })
      ) {
        throw new XenoError(
          "pending_csrf_limit",
          "Too many pending CSRF form transactions",
          429
        );
      }
      this.runProved(PROVED_SQL_COMPLETE.INSERT_FORM_CSRF, [
        record.csrfTokenHash,
        record.cookieBindingHash,
        record.purpose,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeFormCsrf(
    csrfTokenHash: string,
    cookieBindingHash: string,
    purpose: FormCsrfPurpose,
    nowMs: number
  ): Promise<ConsumeFormCsrfResult> {
    return this.driver.transaction(() => this.consumeFormCsrfSync(csrfTokenHash, cookieBindingHash, purpose, nowMs));
  }

  private consumeFormCsrfSync(csrfTokenHash: string, cookieBindingHash: string, purpose: FormCsrfPurpose,
    nowMs: number): ConsumeFormCsrfResult {
    const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_FORM_CSRF, [csrfTokenHash]);
    const decision = decideConsumeFormCsrf({
      csrfExists: row !== undefined,
      spent: row !== undefined && Number(row.spent) !== 0,
      nowMs,
      expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
      purposeMatch: row !== undefined && String(row.purpose) === purpose,
      cookieMatch: row !== undefined && compareFixedDigestStrings(String(row.cookie_binding_hash), cookieBindingHash)
    });
    if (!decision.accept || !row) {
      return { ok: false, reason: decision.accept ? "not_found" : decision.reason };
    }
    const updated = this.runProved(PROVED_SQL.MARK_FORM_CSRF_SPENT, [csrfTokenHash]);
    if (updated.changes !== 1) return { ok: false, reason: "already_spent" };
    return { ok: true };
  }

  async getActiveOwnerSession(sessionIdHash: string, nowMs: number): Promise<OwnerSessionRecord | null> {
    return this.driver.transaction(() => this.getActiveOwnerSessionSync(sessionIdHash, nowMs, this.getOwnerSync()));
  }

  private getActiveOwnerSessionSync(sessionIdHash: string, nowMs: number, owner: OwnerBinding | null): OwnerSessionRecord | null {
    const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_OWNER_SESSION, [sessionIdHash]);
    const decoded = row ? decodeSessionRowProved(row) : undefined;
    const active = verifyActiveOwnerSession({
      ownerExists: owner !== null,
      sessionExists: decoded !== undefined,
      sessionRevoked: decoded !== undefined && decoded.revoked,
      nowMs,
      sessionExpiresAtMs: decoded?.expiresAtMs ?? 0,
      ownerMatch: owner !== null && decoded !== undefined && owner.principal === decoded.ownerPrincipal,
      genMatch: owner !== null && decoded !== undefined && owner.revocationGeneration === decoded.revocationGeneration
    }).accept;
    return active && decoded ? { ...decoded, revoked: false } : null;
  }

  async saveConsentTx(tx: ConsentTxRecord): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_SQL_COMPLETE.DELETE_EXPIRED_CONSENT, [tx.createdAtMs]);
      const countRow = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.COUNT_CONSENT_TXS,
        []
      );
      if (
        !decidePendingCapacity({
          activeCount: decodeCountRowProved(countRow),
          maxAllowed: MAX_ACTIVE_PENDING_TXS
        })
      ) {
        throw new XenoError("pending_consent_limit", "Too many pending consent transactions", 429);
      }
      this.runProved(PROVED_SQL_COMPLETE.INSERT_CONSENT_TX, [
        tx.txId,
        tx.csrfTokenHash,
        tx.ownerSessionIdHash,
        tx.ownerPrincipal,
        tx.revocationGeneration,
        tx.clientId,
        tx.redirectUri,
        tx.codeChallenge,
        tx.codeChallengeMethod,
        JSON.stringify(tx.scopes),
        tx.resource,
        tx.state,
        tx.createdAtMs,
        tx.expiresAtMs
      ]);
    });
  }

  async consumeConsentAndMintCode(input: ConsumeConsentInput): Promise<ConsumeConsentResult> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      const session = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_OWNER_SESSION_COMPACT,
        [input.ownerSessionIdHash]
      );
      const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_CONSENT_TX, [
        input.txId
      ]);

      // Authoritative Lean-proved consent redemption kernel (`verifyConsumeConsent`)
      const checks = {
        ownerExists: owner !== null,
        sessionExists: session !== undefined,
        sessionRevoked: session !== undefined && Number(session.revoked) !== 0,
        nowMs: input.nowMs,
        sessionExpiresAtMs: session !== undefined ? Number(session.expires_at_ms) : 0,
        sessionOwnerMatch:
          owner !== null && session !== undefined && String(session.owner_principal) === owner.principal,
        sessionGenMatch:
          owner !== null &&
          session !== undefined &&
          Number(session.revocation_generation) === owner.revocationGeneration,
        txExists: row !== undefined,
        txSpent: row !== undefined && Number(row.spent) !== 0,
        txExpiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
        txGenMatch:
          owner !== null &&
          row !== undefined &&
          Number(row.revocation_generation) === owner.revocationGeneration,
        csrfMatch:
          row !== undefined &&
          compareFixedDigestStrings(String(row.csrf_token_hash), input.csrfTokenHash),
        txSessionMatch:
          row !== undefined &&
          compareFixedDigestStrings(String(row.owner_session_id_hash), input.ownerSessionIdHash),
        txOwnerMatch:
          owner !== null && row !== undefined && String(row.owner_principal) === owner.principal
      };
      const consentDecision = decideConsumeConsent(checks);
      if (!consentDecision.accept || !owner || !row) {
        const reason = consentDecision.accept ? "not_found" : consentDecision.reason;
        // A failed redemption never grants access. For a recent timeout only,
        // retire the original form once and offer a new authorization request.
        // Check every binding even when the kernel stopped at session expiry.
        const firstExpiry = Math.min(checks.sessionExpiresAtMs, checks.txExpiresAtMs);
        if (input.offerRestartOnExpiry && input.decision === "approve" && owner && row &&
            checks.sessionExists && !checks.sessionRevoked && checks.sessionOwnerMatch &&
            checks.sessionGenMatch && !checks.txSpent && checks.txOwnerMatch && checks.txGenMatch &&
            checks.csrfMatch && checks.txSessionMatch && row.code_challenge_method === "S256" &&
            input.nowMs >= firstExpiry && input.nowMs - firstExpiry < 600_000) {
          const scopes: unknown = JSON.parse(String(row.scopes_json));
          if (Array.isArray(scopes) && scopes.length > 0 &&
              scopes.every(s => typeof s === "string" && /^[^\s]+$/.test(s)) &&
              this.runProved(PROVED_SQL.MARK_CONSENT_SPENT, [input.txId]).changes === 1) {
            return { ok: false, reason, restart: {
              clientId: String(row.client_id), redirectUri: String(row.redirect_uri),
              codeChallenge: String(row.code_challenge), codeChallengeMethod: "S256",
              scopes, resource: String(row.resource), state: row.state === null ? null : String(row.state)
            } };
          }
        }
        return { ok: false, reason };
      }

      const updated = this.runProved(PROVED_SQL.MARK_CONSENT_SPENT, [input.txId]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "already_spent" };
      }

      if (input.decision === "approve") {
        if (!input.codeHash || !input.codeExpiresAtMs) {
          throw new Error("codeHash and codeExpiresAtMs are required for approve decision");
        }
        this.runProved(PROVED_SQL_COMPLETE.INSERT_AUTH_CODE_FROM_CONSENT, [
          input.codeHash,
          owner.principal,
          owner.zoteroUserId,
          owner.libraryId,
          String(row.client_id),
          String(row.redirect_uri),
          String(row.resource),
          String(row.scopes_json),
          String(row.code_challenge),
          owner.revocationGeneration,
          input.nowMs,
          input.codeExpiresAtMs
        ]);
      }

      return {
        ok: true,
        decision: input.decision,
        redirectUri: String(row.redirect_uri),
        state: row.state === null ? null : String(row.state)
      };
    });
  }

  async saveAuthorizationCode(record: AuthorizationCodeRecord): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_SQL_COMPLETE.INSERT_AUTH_CODE_RAW, [
        record.codeHash,
        record.ownerPrincipal,
        record.zoteroUserId,
        record.libraryId,
        record.clientId,
        record.redirectUri,
        record.resource,
        JSON.stringify(record.scopes),
        record.codeChallenge,
        record.codeChallengeMethod,
        record.revocationGeneration,
        record.createdAtMs,
        record.expiresAtMs,
        record.spent ? 1 : 0
      ]);
    });
  }

  async consumeCodeAndMintTokens(input: ConsumeCodeInput): Promise<ConsumeCodeResult> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_AUTH_CODE, [
        input.codeHash
      ]);

      // Authoritative Lean-lowered decision kernel (`verifyConsumeCode`)
      const decision = decideConsumeCode({
        ownerExists: owner !== null,
        codeExists: row !== undefined,
        spent: row !== undefined && Number(row.spent) !== 0,
        nowMs: input.nowMs,
        expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
        ownerMatch:
          owner !== null && row !== undefined && String(row.owner_principal) === owner.principal,
        genMatch:
          owner !== null &&
          row !== undefined &&
          Number(row.revocation_generation) === owner.revocationGeneration,
        clientMatch: row !== undefined && String(row.client_id) === input.clientId,
        redirectMatch: row !== undefined && String(row.redirect_uri) === input.redirectUri,
        resourceMatch: row !== undefined && String(row.resource) === input.resource,
        pkceMatch:
          row !== undefined &&
          compareFixedDigestStrings(String(row.code_challenge), input.presentedChallenge)
      });
      if (!decision.accept || !row) {
        return { ok: false, reason: decision.accept ? "not_found" : decision.reason };
      }

      const updated = this.runProved(PROVED_SQL.MARK_AUTH_CODE_SPENT, [input.codeHash]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "already_spent" };
      }

      const scopes = JSON.parse(String(row.scopes_json)) as XenoScope[];
      this.runProved(PROVED_SQL_COMPLETE.INSERT_ACCESS_TOKEN, [
        input.newAccessToken.tokenHash,
        input.familyId,
        String(row.owner_principal),
        String(row.zotero_user_id),
        String(row.library_id),
        String(row.client_id),
        String(row.resource),
        String(row.scopes_json),
        Number(row.revocation_generation),
        input.newAccessToken.createdAtMs,
        input.newAccessToken.expiresAtMs
      ]);
      this.runProved(PROVED_SQL_COMPLETE.INSERT_REFRESH_TOKEN, [
        input.newRefreshToken.tokenHash,
        input.familyId,
        String(row.owner_principal),
        String(row.zotero_user_id),
        String(row.library_id),
        String(row.client_id),
        String(row.resource),
        String(row.scopes_json),
        Number(row.revocation_generation),
        input.newRefreshToken.createdAtMs,
        input.newRefreshToken.expiresAtMs
      ]);

      return {
        ok: true,
        scopes,
        expiresAtMs: input.newAccessToken.expiresAtMs,
        ownerPrincipal: String(row.owner_principal)
      };
    });
  }

  async rotateRefreshToken(input: RotateRefreshInput): Promise<RotateRefreshResult> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      const row = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_REFRESH_TOKEN,
        [input.refreshTokenHash]
      );

      const grantedScopes = row ? (JSON.parse(String(row.scopes_json)) as XenoScope[]) : [];
      const effectiveScopes = input.requestedScopes ?? grantedScopes;

      // Authoritative Lean-lowered decision kernel (`verifyRotateRefresh`):
      // enforces owner/client/resource check BEFORE replay family revocation and caps deadlines at parent.
      const decision = decideRotateRefresh({
        ownerExists: owner !== null,
        tokenExists: row !== undefined,
        ownerMatch:
          owner !== null && row !== undefined && String(row.owner_principal) === owner.principal,
        clientMatch: row !== undefined && String(row.client_id) === input.clientId,
        resourceMatch: row !== undefined && String(row.resource) === input.resource,
        spent: row !== undefined && Number(row.spent) !== 0,
        revoked: row !== undefined && Number(row.revoked) !== 0,
        nowMs: input.nowMs,
        parentExpiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
        genMatch:
          owner !== null &&
          row !== undefined &&
          Number(row.revocation_generation) === owner.revocationGeneration,
        scopeSubset: row !== undefined && isScopeSubset(effectiveScopes, grantedScopes),
        reqAccessExpiresAtMs: input.newAccessToken.expiresAtMs,
        reqRefreshExpiresAtMs: input.newRefreshToken.expiresAtMs
      });

      if (!decision.accept || !row) {
        if (!decision.accept && decision.revokeFamily && row) {
          const familyId = String(row.family_id);
          this.runProved(PROVED_SQL.REVOKE_REFRESH_FAMILY, [familyId]);
          this.runProved(PROVED_SQL.REVOKE_ACCESS_FAMILY, [familyId]);
        }
        return { ok: false, reason: decision.accept ? "not_found" : decision.reason };
      }

      const familyId = String(row.family_id);
      const updated = this.runProved(PROVED_SQL.MARK_REFRESH_TOKEN_SPENT, [input.refreshTokenHash]);
      if (updated.changes !== 1) {
        this.runProved(PROVED_SQL.REVOKE_REFRESH_FAMILY, [familyId]);
        this.runProved(PROVED_SQL.REVOKE_ACCESS_FAMILY, [familyId]);
        return { ok: false, reason: "replayed" };
      }

      const effectiveAccessExpiresAtMs = decision.effectiveAccessExpiresAtMs;
      const effectiveRefreshExpiresAtMs = decision.effectiveRefreshExpiresAtMs;

      const effectiveScopesJson = JSON.stringify(effectiveScopes);
      this.runProved(PROVED_SQL_COMPLETE.INSERT_ACCESS_TOKEN, [
        input.newAccessToken.tokenHash,
        familyId,
        String(row.owner_principal),
        String(row.zotero_user_id),
        String(row.library_id),
        String(row.client_id),
        String(row.resource),
        effectiveScopesJson,
        Number(row.revocation_generation),
        input.newAccessToken.createdAtMs,
        effectiveAccessExpiresAtMs
      ]);
      this.runProved(PROVED_SQL_COMPLETE.INSERT_REFRESH_TOKEN, [
        input.newRefreshToken.tokenHash,
        familyId,
        String(row.owner_principal),
        String(row.zotero_user_id),
        String(row.library_id),
        String(row.client_id),
        String(row.resource),
        effectiveScopesJson,
        Number(row.revocation_generation),
        input.newRefreshToken.createdAtMs,
        effectiveRefreshExpiresAtMs
      ]);

      return {
        ok: true,
        scopes: effectiveScopes,
        expiresAtMs: effectiveAccessExpiresAtMs,
        ownerPrincipal: String(row.owner_principal)
      };
    });
  }

  async authenticateAccessToken(
    tokenHash: string,
    expectedResource: string,
    nowMs: number
  ): Promise<AuthenticatedTokenContext | null> {
    return this.driver.transaction(() => this.authenticateAccessTokenSync(tokenHash, expectedResource, nowMs));
  }

  private authenticateAccessTokenSync(
    tokenHash: string,
    expectedResource: string,
    nowMs: number
  ): AuthenticatedTokenContext | null {
    const owner = this.getOwnerSync();
    const row = this.getProved<Record<string, unknown>>(PROVED_SQL_COMPLETE.SELECT_ACCESS_TOKEN, [
      tokenHash
    ]);

    // Authoritative Lean-lowered live capability decision (`verifyAuthorizeAccess`)
    const accepted = decideAuthorizeAccess({
      ownerExists: owner !== null,
      tokenExists: row !== undefined,
      revoked: row !== undefined && Number(row.revoked) !== 0,
      nowMs,
      expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
      resourceMatch: row !== undefined && String(row.resource) === expectedResource,
      ownerMatch:
        owner !== null && row !== undefined && String(row.owner_principal) === owner.principal,
      accountMatch:
        owner !== null && row !== undefined && String(row.zotero_user_id) === owner.zoteroUserId,
      libraryMatch:
        owner !== null && row !== undefined && String(row.library_id) === owner.libraryId,
      genMatch:
        owner !== null &&
        row !== undefined &&
        Number(row.revocation_generation) === owner.revocationGeneration,
      scopeAllowed: true
    });
    if (!accepted || !row) return null;

    return {
      tokenHash: String(row.token_hash),
      familyId: String(row.family_id),
      ownerPrincipal: String(row.owner_principal),
      zoteroUserId: String(row.zotero_user_id),
      libraryId: String(row.library_id),
      clientId: String(row.client_id),
      resource: String(row.resource),
      scopes: JSON.parse(String(row.scopes_json)) as XenoScope[],
      revocationGeneration: Number(row.revocation_generation),
      expiresAtMs: Number(row.expires_at_ms)
    };
  }

  async revokeToken(tokenHash: string, clientId: string | null): Promise<boolean> {
    return this.driver.transaction(() => {
      const at = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_ACCESS_CLIENT_FOR_REVOKE,
        [tokenHash]
      );
      const rt = at
        ? undefined
        : this.getProved<Record<string, unknown>>(
            PROVED_SQL_COMPLETE.SELECT_REFRESH_CLIENT_FOR_REVOKE,
            [tokenHash]
          );

      // Authoritative Lean-proved client-isolated token revocation gate (`verifyRevokeToken`)
      const targetClientId = at ? String(at.client_id) : rt ? String(rt.client_id) : "";
      const revDecision = verifyRevokeToken({
        foundAccess: at !== undefined,
        foundRefresh: rt !== undefined,
        clientFilterPresent: clientId !== null,
        clientMatch: clientId !== null && targetClientId === clientId
      });
      if (!revDecision.allow) return false;
      if (revDecision.revokeAccessOnly) {
        const res = this.runProved(PROVED_SQL.REVOKE_SINGLE_ACCESS_TOKEN, [tokenHash]);
        return res.changes > 0;
      }
      if (revDecision.revokeFamily && rt) {
        const familyId = String(rt.family_id);
        this.runProved(PROVED_SQL.REVOKE_REFRESH_FAMILY, [familyId]);
        this.runProved(PROVED_SQL.REVOKE_ACCESS_FAMILY, [familyId]);
        return true;
      }
      return false;
    });
  }

  /** First legacy boot trusts the operator's unchanged bindings. No request
   * Host or forwarded header participates in adoption. */
  pinDomains(config: string, explicit: boolean, nonce: string, staged?: string) {
    return this.driver.transaction(() => {
      const row = this.getProved(domainSQL.read, []);
      const populated = !row && !!this.getProved(domainSQL.populated, []);
      if ((staged && !row) || !mayPinDomains(!!row, row?.config === config || (!!staged && row?.config === staged),
          populated, explicit)) throw new Error("Domain migration required. Start with the existing origin settings first.");
      if (!row) this.runProved(domainSQL.pin, [config, nonce]);
      const secret = row ? row.nonce : nonce;
      if (typeof secret !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(secret)) throw new Error("Invalid domain pin");
      return { config: row ? String(row.config) : config, nonce: secret };
    });
  }

  commitDomains(approval: VerifiedMigration, nowMs: number, quiescent: boolean) {
    const attested = takeMigrationEvidence(approval);
    if (!attested || this.rollbackWitness) throw new Error("Unsupported domain migration");
    const { review, issued, resetHash, recoveryHash } = approval;
    const next = this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      const pin = this.getProved(domainSQL.read, []);
      if (!owner || !pin || pin.nonce !== review.nonce) throw new Error("Stale migration");
      const prev = this.getOwnerAuthStateSync(owner.principal);
      const resetCount = (prev?.resetCount ?? 0) + 1;
      const active = String(pin.config);
      const target = JSON.stringify(review.target);
      const allowed = migrationAllowed(JSON.stringify(review.source), active, target, review.epoch, owner.revocationGeneration, {
        supported: owner.service === INDEPENDENT_OWNER_SERVICE_ID && !prev?.cfAccountId && !prev?.cfSubjectId,
        quiescent, fresh: Number.isSafeInteger(nowMs) && nowMs >= issued && nowMs - issued <= DOMAIN_WINDOW,
        confirmed: attested, dns: attested, tls: attested, callbacks: attested, rollbackReady: attested,
        recovery: attested, replacementSaved: attested,
        canAdvance: Number.isSafeInteger(resetCount) && decideRevocationGenAdvance({ currentGen: owner.revocationGeneration }).allow
      });
      if (!allowed) throw new Error("Migration guard rejected");
      this.runProved(PROVED_PHASE21_SQL.INSERT_OR_IGNORE_ADMIN_RESET_TOKEN,
        [resetHash, nowMs, nowMs + ADMIN_RESET_TOKEN_TTL_MS]);
      if (this.runProved(PROVED_PHASE21_SQL.CONSUME_ADMIN_RESET_TOKEN, [nowMs, resetHash, nowMs]).changes !== 1) {
        throw new Error("Reset authority expired or spent");
      }
      const epoch = this.revokeOwnerAuthority(owner, nowMs);
      for (const stmt of domainInvalidation) this.runProved(stmt, []);
      this.runProved(PROVED_RECOVERY_SQL.REVOKE_ALL_OWNER_RECOVERY_CODES, [owner.principal]);
      this.runProved(PROVED_RECOVERY_SQL.INSERT_OWNER_RECOVERY_CODE, [recoveryHash, owner.principal, nowMs]);
      const rpChanged = review.source.webAuthnRpId !== review.target.webAuthnRpId;
      if (rpChanged) this.runProved(PROVED_PHASE21_SQL.DELETE_ALL_OWNER_PASSKEYS, [owner.principal]);
      this.runProved(PROVED_PHASE21_SQL.UPSERT_OWNER_AUTH_STATE, [
        owner.principal, null, null, rpChanged || prev?.requirePasskeyEnrollment ? 1 : 0,
        0, resetCount, nowMs
      ]);
      if (this.runProved(domainSQL.change, [target, active, review.nonce]).changes !== 1) throw new Error("Pin changed");
      return epoch;
    });
    // A failed transaction must leave both the durable and in-memory generation unchanged.
    this.highWaterRevocationGen = next;
    return next;
  }

  async revokeAllForOwner(nowMs: number): Promise<number | null> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      if (!owner) return null;
      const nextGen = this.revokeOwnerAuthority(owner, nowMs);
      this.highWaterRevocationGen = Math.max(this.highWaterRevocationGen, nextGen);
      this.rollbackWitness?.advanceFloor(nextGen);
      return nextGen;
    });
  }

  private revokeOwnerAuthority(owner: OwnerBinding, nowMs: number): number {
    const genDecision = decideRevocationGenAdvance({
      currentGen: owner.revocationGeneration
    });
    if (!genDecision.allow) {
      throw new Error(
        "Owner revocation_generation reached MAX_SAFE_INTEGER; refusing unsafe epoch reuse"
      );
    }
    const nextGen = genDecision.nextGen;
    this.runProved(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, [nextGen, nowMs]);
    this.runProved(PROVED_SQL.REVOKE_ALL_OWNER_ACCESS, [owner.principal]);
    this.runProved(PROVED_SQL.REVOKE_ALL_OWNER_REFRESH, [owner.principal]);
    this.runProved(PROVED_SQL.REVOKE_ALL_OWNER_SESSIONS, [owner.principal]);
    this.runProved(PROVED_SQL_COMPLETE.SPEND_ALL_OWNER_AUTH_CODES, [owner.principal]);
    this.runProved(PROVED_SQL_COMPLETE.SPEND_ALL_OWNER_CONSENTS, [owner.principal]);
    this.runProved(PROVED_SQL_COMPLETE.SPEND_ALL_REAUTH_OAUTH1, []);
    this.runProved(PROVED_SQL_COMPLETE.SPEND_ALL_UPSTREAM_OAUTH2, []);
    this.runProved(PROVED_SQL_COMPLETE.SPEND_ALL_FORM_CSRF, []);
    this.runProved(PROVED_PHASE12_SQL.DELETE_OWNER_OPEN_STAGED_CHUNKS, [owner.principal]);
    this.runProved(PROVED_UPLOAD_SQL.ABORT_ALL_OWNER_STAGED_SESSIONS, [nowMs, owner.principal]);
    return nextGen;
  }

  async saveUpstreamOAuth2Pending(tx: UpstreamOAuth2PendingTx): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_SQL_COMPLETE.DELETE_EXPIRED_UPSTREAM_OAUTH2, [tx.createdAtMs]);
      const countRow = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.COUNT_UPSTREAM_OAUTH2_PENDING,
        []
      );
      if (
        !decidePendingCapacity({
          activeCount: decodeCountRowProved(countRow),
          maxAllowed: MAX_ACTIVE_PENDING_TXS
        })
      ) {
        throw new XenoError(
          "pending_upstream_oauth2_limit",
          "Too many active upstream OAuth 2.0 state transactions",
          429
        );
      }
      this.runProved(PROVED_SQL_COMPLETE.INSERT_UPSTREAM_OAUTH2_PENDING, [
        tx.stateHash,
        tx.providerId,
        tx.issuer,
        tx.tokenEndpoint,
        tx.redirectUri,
        tx.encryptedCodeVerifier,
        tx.cookieBindingHash,
        JSON.stringify(tx.requestedScopes),
        JSON.stringify(tx.allowedScopes),
        tx.revocationGeneration,
        tx.createdAtMs,
        tx.expiresAtMs
      ]);
    });
  }

  async consumeUpstreamOAuth2Pending(input: {
    stateHash: string;
    providerId: string;
    issuer: string;
    cookieBindingHash: string;
    nowMs: number;
  }): Promise<ConsumeUpstreamOAuth2Result> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_UPSTREAM_OAUTH2_PENDING,
        [input.stateHash]
      );
      const owner = this.getOwnerSync();
      const rowGen = row !== undefined ? Number(row.revocation_generation) : 0;
      const genMatch = !(owner && rowGen > 0 && owner.revocationGeneration !== rowGen);

      // Authoritative Lean-lowered upstream callback gate (`verifyUpstreamCallback`)
      const decision = decideUpstreamCallback({
        pendingExists: row !== undefined,
        spent: row !== undefined && Number(row.spent) !== 0,
        nowMs: input.nowMs,
        expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
        providerMatch: row !== undefined && String(row.provider_id) === input.providerId,
        issuerMatch: row !== undefined && String(row.issuer) === input.issuer,
        cookieMatch:
          row !== undefined &&
          compareFixedDigestStrings(String(row.cookie_binding_hash), input.cookieBindingHash),
        genMatch,
        issParamOk: true,
        scopeWithinRequested: true
      });
      if (!decision.accept || !row) {
        const reason = decision.accept
          ? "not_found"
          : decision.reason === "issuer_param_mismatch" || decision.reason === "scope_escalation"
            ? "issuer_mismatch"
            : decision.reason;
        return { ok: false, reason };
      }

      const updated = this.runProved(PROVED_SQL.MARK_UPSTREAM_OAUTH2_SPENT, [input.stateHash]);
      if (updated.changes !== 1) return { ok: false, reason: "already_spent" };

      return {
        ok: true,
        record: {
          stateHash: String(row.state_hash),
          providerId: String(row.provider_id),
          issuer: String(row.issuer),
          tokenEndpoint: String(row.token_endpoint),
          redirectUri: String(row.redirect_uri),
          encryptedCodeVerifier: String(row.encrypted_code_verifier),
          cookieBindingHash: String(row.cookie_binding_hash),
          requestedScopes: JSON.parse(String(row.requested_scopes_json)) as string[],
          allowedScopes: JSON.parse(String(row.allowed_scopes_json)) as string[],
          revocationGeneration: rowGen,
          createdAtMs: Number(row.created_at_ms),
          expiresAtMs: Number(row.expires_at_ms),
          spent: true
        }
      };
    });
  }

  private mapUpstreamCredentialRow(row: Record<string, unknown>): UpstreamCredentialRecord {
    return decodeUpstreamCredRowProved(row);
  }

  async saveUpstreamCredential(
    record: Omit<UpstreamCredentialRecord, "version" | "active">
  ): Promise<UpstreamCredentialRecord> {
    return this.driver.transaction(() => {
      const existing = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_UPSTREAM_CRED_VERSION,
        [record.providerId]
      );
      const currentVersion = existing ? parseValidGeneration(existing.version) : 0;
      // Authoritative Lean-proved upstream credential save gate (`verifySaveUpstreamCred`)
      const saveDecision = verifySaveUpstreamCred({
        exists: existing !== undefined,
        currentVersion,
        scopesNonEmpty: record.grantedScopes.length > 0,
        scopesWithinAllowed: isScopeSubset(record.grantedScopes, record.allowedScopes),
        expiresInFuture: record.expiresAtMs > record.updatedAtMs
      });
      if (!saveDecision.accept) {
        throw new Error(`Upstream credential save rejected (${saveDecision.reason})`);
      }
      const nextVersion = saveDecision.nextVersion;
      if (existing) {
        this.runProved(PROVED_SQL_COMPLETE.UPDATE_UPSTREAM_CRED_FULL, [
          record.authKind,
          record.issuer,
          record.tokenEndpoint,
          record.encryptedAccessToken,
          record.encryptedRefreshToken,
          JSON.stringify(record.grantedScopes),
          JSON.stringify(record.allowedScopes),
          record.expiresAtMs,
          nextVersion,
          record.updatedAtMs,
          record.providerId
        ]);
      } else {
        this.runProved(PROVED_SQL_COMPLETE.INSERT_UPSTREAM_CRED_FULL, [
          record.providerId,
          record.authKind,
          record.issuer,
          record.tokenEndpoint,
          record.encryptedAccessToken,
          record.encryptedRefreshToken,
          JSON.stringify(record.grantedScopes),
          JSON.stringify(record.allowedScopes),
          record.expiresAtMs,
          nextVersion,
          record.updatedAtMs
        ]);
      }
      const saved = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_UPSTREAM_CRED_FULL,
        [record.providerId]
      )!;
      return this.mapUpstreamCredentialRow(saved);
    });
  }

  async getUpstreamCredential(providerId: string): Promise<UpstreamCredentialRecord | null> {
    const row = this.getProved<Record<string, unknown>>(
      PROVED_SQL_COMPLETE.SELECT_UPSTREAM_CRED_FULL,
      [providerId]
    );
    return row ? this.mapUpstreamCredentialRow(row) : null;
  }

  async commitUpstreamRefreshCas(
    input: CommitUpstreamRefreshInput
  ): Promise<CommitUpstreamRefreshResult> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_UPSTREAM_CRED_FULL,
        [input.providerId]
      );
      const current = row ? this.mapUpstreamCredentialRow(row) : null;
      const versionMatch = current !== null && current.version === input.expectedVersion;
      const scopeWithinAllowed =
        current !== null && isScopeSubset(input.grantedScopes, current.allowedScopes);

      // Authoritative Lean-lowered upstream refresh CAS gate (`verifyUpstreamRefreshCas`)
      const casAction = decideUpstreamRefreshCas({
        credExists: current !== null,
        active: current !== null && current.active,
        versionMatch,
        scopeWithinGranted: scopeWithinAllowed,
        upstreamOk: true,
        otherIsolateRotated: false,
        latestActiveAndFresh: false
      });

      if (casAction !== "commit_cas" || !current) {
        if (!current) return { ok: false, reason: "not_found" };
        if (!current.active) return { ok: false, reason: "inactive" };
        if (!versionMatch) return { ok: false, reason: "stale_version" };
        return { ok: false, reason: "scope_escalation" };
      }
      if (current.version >= Number.MAX_SAFE_INTEGER) {
        throw new Error("Upstream credential version reached MAX_SAFE_INTEGER");
      }
      const nextVersion = current.version + 1;
      const updated = this.runProved(PROVED_SQL.COMMIT_UPSTREAM_REFRESH_CAS, [
        input.encryptedAccessToken,
        input.encryptedRefreshToken,
        JSON.stringify(input.grantedScopes),
        input.expiresAtMs,
        nextVersion,
        input.nowMs,
        input.providerId,
        input.expectedVersion
      ]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "stale_version" };
      }
      const saved = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_UPSTREAM_CRED_FULL,
        [input.providerId]
      )!;
      return { ok: true, record: this.mapUpstreamCredentialRow(saved) };
    });
  }

  async invalidateUpstreamCredential(
    providerId: string,
    expectedVersion: number | null,
    nowMs: number
  ): Promise<boolean> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_SQL_COMPLETE.SELECT_UPSTREAM_CRED_VERSION,
        [providerId]
      );
      const currentVersion = row ? parseValidGeneration(row.version) : 0;
      // Authoritative Lean-proved upstream credential invalidation gate (`verifyInvalidateUpstreamCred`)
      const invalDecision = verifyInvalidateUpstreamCred({
        credExists: row !== undefined,
        expectedVersionPresent: expectedVersion !== null,
        versionMatch: expectedVersion !== null && currentVersion === expectedVersion,
        currentVersion
      });
      if (!invalDecision.allow) {
        if (invalDecision.reason === "version_overflow") {
          throw new Error("Upstream credential version reached MAX_SAFE_INTEGER");
        }
        return false;
      }
      const res = this.runProved(PROVED_SQL.INVALIDATE_UPSTREAM_CRED, [
        invalDecision.nextVersion,
        nowMs,
        providerId
      ]);
      return res.changes === 1;
    });
  }

  private mapStagedSessionRow(row: Record<string, unknown>): StagedUploadSessionRecord {
    return {
      sessionId: String(row.session_id),
      ownerPrincipal: String(row.owner_principal),
      serviceId: String(row.service_id),
      targetKind: String(row.target_kind) as StagedTargetKind,
      targetOrigin: String(row.target_origin),
      targetParams: JSON.parse(String(row.target_params_json)) as Record<string, unknown>,
      filename: String(row.filename),
      contentType: String(row.content_type),
      expectedChunks: Number(row.expected_chunks),
      maxTotalBytes: Number(row.max_total_bytes),
      receivedChunks: Number(row.received_chunks),
      receivedBytes: Number(row.received_bytes),
      revocationGeneration: Number(row.revocation_generation),
      state: String(row.state) as StagedSessionState,
      createdAtMs: Number(row.created_at_ms),
      expiresAtMs: Number(row.expires_at_ms),
      finalizedAtMs: row.finalized_at_ms === null ? null : Number(row.finalized_at_ms)
    };
  }

  async startStagedUploadSession(input: {
    sessionId: string;
    ownerPrincipal: string;
    serviceId: string;
    targetKind: StagedTargetKind;
    targetOrigin: string;
    sandboxOptIn: boolean;
    targetParams: Record<string, unknown>;
    filename: string;
    contentType: string;
    expectedChunks: number;
    maxTotalBytes: number;
    revocationGeneration: number;
    nowMs: number;
    ttlMs: number;
  }): Promise<StagedUploadSessionRecord> {
    return this.driver.transaction(() => {
      this.runProved(PROVED_UPLOAD_SQL.DELETE_EXPIRED_STAGED_CHUNKS, [input.nowMs]);
      this.runProved(PROVED_UPLOAD_SQL.DELETE_EXPIRED_STAGED_SESSIONS, [input.nowMs]);
      this.runProved(PROVED_PHASE12_SQL.DELETE_EXPIRED_FINALIZING_CHUNKS, [input.nowMs]);
      this.runProved(PROVED_PHASE12_SQL.RECONCILE_EXPIRED_FINALIZING_TO_UNKNOWN, [
        input.nowMs,
        input.nowMs
      ]);
      const countRow = this.getProved<Record<string, unknown>>(
        PROVED_UPLOAD_SQL.COUNT_OPEN_STAGED_SESSIONS,
        [input.ownerPrincipal]
      );
      const activeSessions = decodeCountRowProved(countRow);
      const gate = verifyStagedSessionStartProved({
        activeSessions,
        targetKind: input.targetKind,
        isSandboxOrigin: input.targetOrigin === "https://sandbox.zenodo.org",
        sandboxOptIn: input.sandboxOptIn,
        allowWrite: true,
        explicitWriteApproval: true,
        hasScope: true,
        expectedChunks: input.expectedChunks,
        maxTotalBytes: input.maxTotalBytes,
        ttlMs: input.ttlMs
      });
      if (!gate.accept) {
        throw new XenoError(gate.reason, `Staged upload start rejected (${gate.reason})`, 400);
      }
      const expiresAtMs = input.nowMs + input.ttlMs;
      this.runProved(PROVED_UPLOAD_SQL.INSERT_STAGED_SESSION, [
        input.sessionId,
        input.ownerPrincipal,
        input.serviceId,
        input.targetKind,
        input.targetOrigin,
        JSON.stringify(input.targetParams),
        input.filename,
        input.contentType,
        input.expectedChunks,
        input.maxTotalBytes,
        input.revocationGeneration,
        input.nowMs,
        expiresAtMs
      ]);
      const saved = this.getProved<Record<string, unknown>>(
        PROVED_UPLOAD_SQL.SELECT_STAGED_SESSION,
        [input.sessionId]
      )!;
      return this.mapStagedSessionRow(saved);
    });
  }

  async appendStagedUploadChunk(input: {
    sessionId: string;
    ownerPrincipal: string;
    revocationGeneration: number;
    nowMs: number;
    chunkIndex: number;
    chunkSha256: string;
    computedSha256: string;
    byteLength: number;
    dataBase64: string;
  }): Promise<StagedUploadSessionRecord> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_UPLOAD_SQL.SELECT_STAGED_SESSION,
        [input.sessionId]
      );
      if (!row) {
        throw new XenoError("staged_session_not_found", "Staged upload session not found", 404);
      }
      const session = this.mapStagedSessionRow(row);
      const gate = verifyStagedChunkAppendProved({
        state: session.state,
        ownerMatch: session.ownerPrincipal === input.ownerPrincipal,
        genMatch: session.revocationGeneration === input.revocationGeneration,
        nowMs: input.nowMs,
        expiresAtMs: session.expiresAtMs,
        chunkIndex: input.chunkIndex,
        receivedChunks: session.receivedChunks,
        expectedChunks: session.expectedChunks,
        chunkBytes: input.byteLength,
        receivedBytes: session.receivedBytes,
        maxTotalBytes: session.maxTotalBytes,
        sha256Match: compareFixedDigestStrings(input.chunkSha256.toLowerCase(), input.computedSha256.toLowerCase())
      });
      if (!gate.accept) {
        throw new XenoError(gate.reason, `Staged chunk append rejected (${gate.reason})`, 400);
      }
      this.runProved(PROVED_UPLOAD_SQL.INSERT_STAGED_CHUNK, [
        input.sessionId,
        input.chunkIndex,
        input.computedSha256.toLowerCase(),
        input.byteLength,
        input.dataBase64
      ]);
      const updated = this.runProved(PROVED_UPLOAD_SQL.ADVANCE_STAGED_SESSION_PROGRESS, [
        session.receivedChunks + 1,
        session.receivedBytes + input.byteLength,
        input.sessionId,
        session.receivedChunks
      ]);
      if (updated.changes !== 1) {
        throw new XenoError("chunk_race_conflict", "Concurrent chunk append conflict", 409);
      }
      const fresh = this.getProved<Record<string, unknown>>(
        PROVED_UPLOAD_SQL.SELECT_STAGED_SESSION,
        [input.sessionId]
      )!;
      return this.mapStagedSessionRow(fresh);
    });
  }

  async beginStagedUploadFinalize(input: {
    sessionId: string;
    ownerPrincipal: string;
    revocationGeneration: number;
    nowMs: number;
  }): Promise<{
    session: StagedUploadSessionRecord;
    chunks: StagedUploadChunkRecord[];
  }> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_UPLOAD_SQL.SELECT_STAGED_SESSION,
        [input.sessionId]
      );
      if (!row) {
        throw new XenoError("staged_session_not_found", "Staged upload session not found", 404);
      }
      const session = this.mapStagedSessionRow(row);
      const gate = verifyStagedFinalizeProved({
        state: session.state,
        ownerMatch: session.ownerPrincipal === input.ownerPrincipal,
        genMatch: session.revocationGeneration === input.revocationGeneration,
        nowMs: input.nowMs,
        expiresAtMs: session.expiresAtMs,
        receivedChunks: session.receivedChunks,
        expectedChunks: session.expectedChunks,
        receivedBytes: session.receivedBytes,
        maxTotalBytes: session.maxTotalBytes
      });
      if (!gate.accept) {
        throw new XenoError(gate.reason, `Staged finalize rejected (${gate.reason})`, 400);
      }
      const transitioned = this.runProved(PROVED_UPLOAD_SQL.TRANSITION_STAGED_TO_FINALIZING, [
        input.sessionId,
        input.ownerPrincipal,
        input.revocationGeneration
      ]);
      if (transitioned.changes !== 1) {
        throw new XenoError("session_already_finalizing", "Staged upload session already finalizing or spent", 409);
      }
      const chunkRows = queryProvedRows<Record<string, unknown>>(
        this.driver,
        PROVED_UPLOAD_SQL.SELECT_STAGED_CHUNKS_ORDERED,
        [input.sessionId]
      );
      const chunks: StagedUploadChunkRecord[] = chunkRows.map((c) => ({
        chunkIndex: Number(c.chunk_index),
        chunkSha256: String(c.chunk_sha256),
        byteLength: Number(c.byte_length),
        dataBase64: String(c.data_base64)
      }));
      let actualBytesSum = 0;
      let indicesSequential = true;
      for (let i = 0; i < chunks.length; i++) {
        const ch = chunks[i]!;
        if (ch.chunkIndex !== i || ch.byteLength < 1) {
          indicesSequential = false;
        }
        actualBytesSum += ch.byteLength;
      }
      if (
        !verifyStagedFinalizeIntegrityProved({
          actualChunks: chunks.length,
          expectedChunks: session.expectedChunks,
          actualBytesSum,
          receivedBytes: session.receivedBytes,
          indicesSequential,
          allChunkHashesValid: chunks.every((c) => /^[0-9a-f]{64}$/.test(c.chunkSha256))
        })
      ) {
        throw new XenoError(
          "staged_chunk_integrity_mismatch",
          "Staged upload chunk rows failed DB integrity verification prior to streaming finalize",
          500
        );
      }
      return {
        session: { ...session, state: "finalizing" },
        chunks
      };
    });
  }

  async reconcileExpiredStagedUploads(nowMs: number): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_UPLOAD_SQL.DELETE_EXPIRED_STAGED_CHUNKS, [nowMs]);
      this.runProved(PROVED_UPLOAD_SQL.DELETE_EXPIRED_STAGED_SESSIONS, [nowMs]);
      this.runProved(PROVED_PHASE12_SQL.DELETE_EXPIRED_FINALIZING_CHUNKS, [nowMs]);
      this.runProved(PROVED_PHASE12_SQL.RECONCILE_EXPIRED_FINALIZING_TO_UNKNOWN, [nowMs, nowMs]);
    });
  }

  async ensureInstallHandoffToken(record: {
    tokenHash: string;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_INSTALL_HANDOFF_SQL.UPSERT_INSTALL_HANDOFF, [
        record.tokenHash,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeInstallHandoffToken(
    tokenHash: string,
    nowMs: number
  ): Promise<{ ok: boolean; reason?: string }> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      const row = this.getProved<Record<string, unknown>>(
        PROVED_INSTALL_HANDOFF_SQL.SELECT_INSTALL_HANDOFF,
        [tokenHash]
      );
      const decision = verifyInstallHandoffClaimProved({
        secretInUrl: false,
        ownerAlreadyBound: owner !== null,
        handoffExists: row !== undefined,
        handoffSpent: row !== undefined && Number(row.spent) !== 0,
        nowMs,
        expiresAtMs: row !== undefined ? Number(row.expires_at_ms) : 0,
        tokenHashMatch: row !== undefined && compareFixedDigestStrings(String(row.token_hash), tokenHash),
        originAndCsrfOk: true
      });
      if (!decision.accept || !row) {
        return { ok: false, reason: decision.reason };
      }
      const updated = this.runProved(PROVED_INSTALL_HANDOFF_SQL.CONSUME_INSTALL_HANDOFF, [
        nowMs,
        tokenHash
      ]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "handoff_already_used" };
      }
      return { ok: true };
    });
  }

  async completeStagedUploadFinalize(input: {
    sessionId: string;
    terminalState: "finalized" | "unknown_outcome" | "aborted";
    nowMs: number;
  }): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_UPLOAD_SQL.MARK_STAGED_TERMINAL_STATE, [
        input.terminalState,
        input.nowMs,
        input.sessionId
      ]);
      this.runProved(PROVED_UPLOAD_SQL.DELETE_STAGED_CHUNKS_FOR_SESSION, [input.sessionId]);
    });
  }

  async abortStagedUploadSession(input: {
    sessionId: string;
    ownerPrincipal: string;
    nowMs: number;
  }): Promise<boolean> {
    return this.driver.transaction(() => {
      const res = this.runProved(PROVED_UPLOAD_SQL.ABORT_STAGED_SESSION, [
        input.nowMs,
        input.sessionId,
        input.ownerPrincipal
      ]);
      if (res.changes === 1) {
        this.runProved(PROVED_UPLOAD_SQL.DELETE_STAGED_CHUNKS_FOR_SESSION, [input.sessionId]);
        return true;
      }
      return false;
    });
  }

  async getStagedUploadSession(sessionId: string): Promise<StagedUploadSessionRecord | null> {
    const row = this.getProved<Record<string, unknown>>(
      PROVED_UPLOAD_SQL.SELECT_STAGED_SESSION,
      [sessionId]
    );
    return row ? this.mapStagedSessionRow(row) : null;
  }

  // ===== Phase 14 Multi-Service Control Plane Store =====

  private connectionOwnerMutationFailure(input: {
    ownerPrincipal: string; expectedOwnerGeneration?: number; expectedOwnerSessionHash?: string; nowMs: number;
  }): string | undefined {
    if (input.expectedOwnerGeneration === undefined && input.expectedOwnerSessionHash === undefined) return;
    const owner = this.getOwnerSync();
    if (owner?.principal !== input.ownerPrincipal || owner.revocationGeneration !== input.expectedOwnerGeneration) {
      return "owner_generation_changed";
    }
    if (input.expectedOwnerSessionHash !== undefined) {
      if (!this.getActiveOwnerSessionSync(input.expectedOwnerSessionHash, input.nowMs, owner)) {
        return "owner_session_changed";
      }
      if (this.getOwnerAuthStateSync(owner.principal)?.requirePasskeyEnrollment) {
        return "passkey_enrollment_required";
      }
    }
  }

  private checkMigrationAuthority(
    authority: MigrationAuthority, session: MigrationSession, versions?: MigrationCredentialVersions
  ): void {
    if (this.connectionOwnerMutationFailure({
      ownerPrincipal: authority.ownerPrincipal, expectedOwnerGeneration: authority.ownerGeneration,
      expectedOwnerSessionHash: session.idHash, nowMs: session.nowMs
    })) {
      throw new XenoError("migration_authority_changed", "Owner authorization changed. Create a new preview.", 409);
    }
    for (const [id, generation, version] of [
      [authority.sourceConnection, authority.sourceGeneration, versions?.source],
      [authority.targetConnection, authority.targetGeneration, versions?.target]
    ] as const) {
      const row = this.getProved<Record<string, unknown>>(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID, [id]);
      if (!row || row.owner_principal !== authority.ownerPrincipal || row.status !== "active" || Number(row.connection_generation) !== generation) {
        throw new XenoError("migration_authority_changed", "A connection changed. Create a new preview.", 409);
      }
      if (version === undefined) continue;
      const expiry = Number(row.credential_expires_at_ms);
      if (Number(row.credential_version) !== version || !row.encrypted_credential_json) {
        throw new XenoError("migration_credential_changed", "A provider credential changed. Review the preview and try again.", 409);
      }
      if ((expiry !== 0 && (!Number.isSafeInteger(expiry) || expiry <= session.nowMs)) ||
          (row.auth_mode === "oauth2_graph_managed" && expiry === 0)) {
        throw new XenoError("migration_credential_expired", "A provider credential expired. Review the connection before trying again.", 409);
      }
    }
  }

  private matchesConnectionSnapshot(
    row: Record<string, unknown> | undefined, connection: ConnectionContractSnapshot
  ): row is Record<string, unknown> {
    return row !== undefined && row.owner_principal === connection.ownerPrincipal && row.status === "active" &&
      row.connection_generation === connection.connectionGeneration &&
      row.credential_version === connection.credentialVersion && row.contract_revision === connection.contractRevision;
  }

  assertConnectionDispatchAuthority(input: {
    token: Pick<AuthenticatedTokenContext, "tokenHash" | "resource">;
    requiredGrant: XenoScope;
    connection: ConnectionContractSnapshot;
    nowMs: number;
  }): void {
    this.driver.transaction(() => {
      const { token, connection, nowMs, requiredGrant } = input;
      const current = this.authenticateAccessTokenSync(token.tokenHash, token.resource, nowMs);
      if (!current || current.ownerPrincipal !== connection.ownerPrincipal || !current.scopes.includes(requiredGrant) ||
          this.getOwnerAuthStateSync(current.ownerPrincipal)?.requirePasskeyEnrollment) {
        throw new XenoError("token_invalid_or_revoked", "Downstream authorization changed before dispatch", 401);
      }
      const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_DISPATCH_SNAPSHOT, [connection.connectionId]);
      if (!this.matchesConnectionSnapshot(row, connection)) {
        throw new XenoError("stale_connection", "Connection changed before dispatch", 409);
      }
      const expiry = Number(row.credential_expires_at_ms);
      if (expiry !== 0 && (!Number.isSafeInteger(expiry) || expiry <= nowMs)) {
        throw new XenoError("connection_token_expired", "Connection credential expired before dispatch", 401);
      }
    });
  }

  assertGraphRefreshAuthority(connection: ConnectionContractSnapshot, ownerGeneration: number, nowMs: number): void {
    this.driver.transaction(() => {
      const failure = this.connectionOwnerMutationFailure({
        ownerPrincipal: connection.ownerPrincipal, expectedOwnerGeneration: ownerGeneration, nowMs
      });
      const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_DISPATCH_SNAPSHOT, [connection.connectionId]);
      if (failure || this.getOwnerAuthStateSync(connection.ownerPrincipal)?.requirePasskeyEnrollment ||
          !this.matchesConnectionSnapshot(row, connection)) {
        throw new XenoError("stale_connection", "Microsoft authorization changed before refresh dispatch.", 409);
      }
    });
  }

  assertConnectionContractAuthority(input: ConnectionContractAuthority): void {
    const { connection, nowMs, expectedOwnerGeneration, expectedOwnerSessionHash } = input;
    const failure = this.connectionOwnerMutationFailure({
      ownerPrincipal: connection.ownerPrincipal, expectedOwnerGeneration, expectedOwnerSessionHash, nowMs
    });
    if (failure) throw new XenoError(failure, "Administrator authorization changed. Review the contract again.", 409);
    const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_DISPATCH_SNAPSHOT, [connection.connectionId]);
    if (!this.matchesConnectionSnapshot(row, connection)) {
      throw new XenoError("stale_connection", "The connection changed. Review the contract again.", 409);
    }
  }

  listConnectionContractHistory(connectionId: string, ownerPrincipal: string): ConnectionContractRevision[] {
    const rows = queryProvedRows<Record<string, unknown>>(
      this.driver, PROVED_CONTROL_PLANE_SQL.LIST_CONNECTION_CONTRACT_REVISIONS, [connectionId, ownerPrincipal]
    );
    return rows.map(row => ({
      revision: Number(row.revision), generation: Number(row.generation), changedAtMs: Number(row.changed_at_ms),
      rollbackOf: Number(row.rollback_of) || null
    }));
  }

  readConnectionContractRevision(connectionId: string, ownerPrincipal: string, revision: number): string | null {
    const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_CONTRACT_REVISION,
      [connectionId, ownerPrincipal, revision]);
    return row ? String(row.configuration) : null;
  }

  replaceConnectionContract(input: ConnectionContractAuthority & {
    expiresAtMs: number;
    compiledIr: CompiledServiceIR;
    previousConfiguration: string;
    configuration: string;
    rollbackOf: number | null;
  }): ServiceConnectionRecord {
    return this.driver.transaction(() => {
      const { connection, compiledIr, configuration, nowMs, expiresAtMs, rollbackOf } = input;
      if (expiresAtMs <= nowMs) {
        throw new XenoError("invalid_contract_review", "The review expired. Review the contract again.", 409);
      }
      this.assertConnectionContractAuthority(input);
      const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID, [connection.connectionId])!;
      const current = this.mapConnectionRow(row);
      const revision = current.contractRevision + 1;
      const generation = current.connectionGeneration + 1;
      if (!Number.isSafeInteger(revision) || !Number.isSafeInteger(generation)) {
        throw new XenoError("contract_revision_limit", "The connection cannot advance to another revision.", 409);
      }
      if (rollbackOf !== null && (rollbackOf >= current.contractRevision ||
          this.readConnectionContractRevision(connection.connectionId, connection.ownerPrincipal, rollbackOf) !== configuration)) {
        throw new XenoError("contract_revision_not_found", "That contract revision is unavailable.", 409);
      }
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.REPLACE_CONNECTION_CONTRACT_CAS, [
        JSON.stringify(compiledIr), nowMs, connection.connectionId, connection.ownerPrincipal,
        connection.connectionGeneration, connection.credentialVersion, connection.contractRevision
      ]);
      if (updated.changes !== 1) {
        throw new XenoError("stale_connection", "The connection changed. Review the contract again.", 409);
      }
      if (current.contractRevision === 1) {
        this.runProved(PROVED_CONTROL_PLANE_SQL.INSERT_CONNECTION_CONTRACT_REVISION, [
          connection.connectionId, 1, current.connectionGeneration, current.createdAtMs, 0, input.previousConfiguration
        ]);
      }
      this.runProved(PROVED_CONTROL_PLANE_SQL.INSERT_CONNECTION_CONTRACT_REVISION, [
        connection.connectionId, revision, generation, nowMs, rollbackOf ?? 0, configuration
      ]);
      this.runProved(PROVED_CONTROL_PLANE_SQL.PRUNE_CONNECTION_CONTRACT_REVISIONS, [
        connection.connectionId, Math.max(0, revision - MAX_CONNECTION_CONTRACT_REVISIONS)
      ]);
      return { ...current, compiledIr, contractRevision: revision, connectionGeneration: generation, updatedAtMs: nowMs };
    });
  }

  private mapConnectionRow(row: Record<string, unknown>): ServiceConnectionRecord {
    return {
      connectionId: String(row.connection_id),
      ownerPrincipal: String(row.owner_principal),
      alias: String(row.alias),
      providerId: String(row.provider_id),
      displayName: String(row.display_name),
      providerSubject: String(row.provider_subject),
      authMode: String(row.auth_mode) as ConnectionAuthMode,
      compiledIr: JSON.parse(String(row.compiled_ir_json)) as CompiledServiceIR,
      approvedScopes: JSON.parse(String(row.approved_scopes_json)) as string[],
      encryptedCredentialJson:
        row.encrypted_credential_json === null ? null : String(row.encrypted_credential_json),
      credentialExpiresAtMs:
        row.credential_expires_at_ms === null || Number(row.credential_expires_at_ms) === 0
          ? null
          : Number(row.credential_expires_at_ms),
      credentialVersion: Number(row.credential_version),
      connectionGeneration: Number(row.connection_generation),
      contractRevision: Number(row.contract_revision),
      status: String(row.status) as ConnectionStatus,
      createdAtMs: Number(row.created_at_ms),
      updatedAtMs: Number(row.updated_at_ms)
    };
  }

  async listConnections(ownerPrincipal: string): Promise<ServiceConnectionRecord[]> {
    const rows = queryProvedRows<Record<string, unknown>>(
      this.driver,
      PROVED_CONTROL_PLANE_SQL.LIST_OWNER_CONNECTIONS,
      [ownerPrincipal]
    );
    return rows.map((r) => this.mapConnectionRow(r));
  }

  async getConnection(connectionId: string): Promise<ServiceConnectionRecord | null> {
    const row = this.getProved<Record<string, unknown>>(
      PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
      [connectionId]
    );
    return row ? this.mapConnectionRow(row) : null;
  }

  async listConnectionIcons(ownerPrincipal: string) {
    const rows = queryProvedRows(this.driver, CONNECTION_ICON_SQL.LIST, [ownerPrincipal]);
    return new Map(rows.map((row) => {
      const { connectionId, revision, hasIcon } = decodeIconListRowProved(row);
      return [connectionId, { revision, hasIcon }] as const;
    }));
  }

  private assertIconAuthority(authority: IconAuthority): void {
    if (this.connectionOwnerMutationFailure({ ...authority, nowMs: authority.now() })) {
      throw new XenoError("icon_authority_changed", "Sign in again to manage this icon.", 403);
    }
    const row = this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID, [authority.connectionId]);
    if (!row || row.owner_principal !== authority.ownerPrincipal || row.status === "deleted") {
      throw new XenoError("connection_not_found", "Connection not found.", 404);
    }
    // Disabled and reauthentication-required connections can have icons too.
    if (row.status !== authority.status || row.connection_generation !== authority.connectionGeneration) {
      throw new XenoError("icon_connection_changed", "Reload this connection before managing its icon.", 409);
    }
  }

  readConnectionIcon(authority: IconAuthority) {
    return this.driver.transaction(() => {
      this.assertIconAuthority(authority);
      const row = this.getProved(CONNECTION_ICON_SQL.READ, [authority.connectionId]);
      return row ? { revision: decodeIconRevisionProved(row.revision), png: decodeIconPngProved(row.png) }
        : { revision: 0, png: null };
    });
  }

  writeConnectionIcon(authority: IconAuthority, revision: number, rgba: Uint8Array | null) {
    if (!Number.isSafeInteger(revision) || revision < 0 || revision >= Number.MAX_SAFE_INTEGER) {
      throw new XenoError("invalid_icon_revision", "Reload the icon settings and try again.", 400);
    }
    const png = rgba === null ? null : encodeConnectionIcon(rgba);
    return this.driver.transaction(() => {
      this.assertIconAuthority(authority);
      const result = revision === 0
        ? this.runProved(CONNECTION_ICON_SQL.INSERT, [authority.connectionId, png])
        : this.runProved(CONNECTION_ICON_SQL.UPDATE, [png, authority.connectionId, revision]);
      if (result.changes !== 1) {
        throw new XenoError("stale_icon_revision", "The icon changed. Reload the page before trying again.", 409);
      }
      return { revision: revision + 1, hasIcon: png !== null };
    });
  }

  private assertConnectionCapacity(ownerPrincipal: string, alias: string, status: ConnectionStatus = "active"): void {
    if (status !== "deleted" && this.getProved(PROVED_CONTROL_PLANE_SQL.SELECT_OCCUPIED_CONNECTION_ALIAS, [ownerPrincipal, alias])) {
      throw new XenoError("connection_alias_conflict", "This alias is already in use. Choose a different alias.", 409);
    }
    const count = this.getProved<Record<string, unknown>>(PROVED_CONTROL_PLANE_SQL.COUNT_OWNER_CONNECTIONS, [ownerPrincipal]);
    if (decodeCountRowProved(count) >= MAX_CONTROL_PLANE_CONNECTIONS) {
      throw new XenoError("connection_quota_exceeded", `Maximum active connections (${MAX_CONTROL_PLANE_CONNECTIONS}) exceeded`, 400);
    }
  }

  readZoteroProviderSettings(): ZoteroProviderSettingsRecord {
    const row = this.getProved(ZOTERO_SETTINGS_SQL.READ, []);
    if (!row) return { revision: 0, sealedPair: null };
    if (!validProviderRevisionProved(row.revision) || row.revision === 0 ||
        (row.sealed_pair !== null && typeof row.sealed_pair !== "string")) {
      throw new XenoError("provider_settings_unavailable", "Zotero provider settings are unavailable", 503);
    }
    return { revision: row.revision, sealedPair: row.sealed_pair };
  }

  assertZoteroDispatch(ownerPrincipal: string, generation: number, sessionHash: string, revision: number, now: () => number) {
    this.driver.transaction(() => {
      if (this.connectionOwnerMutationFailure({ ownerPrincipal, expectedOwnerGeneration: generation,
        expectedOwnerSessionHash: sessionHash, nowMs: now() })) {
        throw new XenoError("owner_session_changed", "Sign in again to authorize Zotero", 403);
      }
      this.assertZoteroSettingsRevision(revision);
    });
  }

  writeZoteroProviderSettings(request: ZoteroProviderSettingsWrite): void {
    this.driver.transaction(() => {
      const input = { ...request, nowMs: request.now() };
      const ownerLive = Boolean(input.expectedOwnerSessionHash) && !this.connectionOwnerMutationFailure(input);
      if (!ownerLive) {
        throw new XenoError("owner_session_changed", "Sign in again to change provider settings", 403);
      }
      if (!validProviderRevisionProved(input.expectedRevision) || input.expectedRevision === Number.MAX_SAFE_INTEGER) {
        throw new XenoError("invalid_provider_revision", "Reload Provider settings and try again", 400);
      }
      const current = this.readZoteroProviderSettings();
      if (current.revision !== input.expectedRevision) {
        throw new XenoError("stale_provider_settings", "Zotero settings changed. Reload and try again", 409);
      }
      if (input.environmentManaged) {
        throw new XenoError("zotero_environment_managed", "Manage these Zotero credentials on the host", 409);
      }
      if (!providerActionAllowedProved(current.sealedPair !== null, input.sealedPair === null, input.confirmed)) {
        if (current.sealedPair === null) {
          throw new XenoError("zotero_oauth_unconfigured", "There is no stored Zotero app to remove", 409);
        }
        throw new XenoError("provider_confirmation_required", "Confirm the change to the stored app credentials", 400);
      }
      const csrf = this.consumeFormCsrfSync(input.csrfTokenHash, input.cookieBindingHash, "provider_settings", input.nowMs);
      const stepUp = this.consumeFormCsrfSync(input.stepUpGrantHash, input.expectedOwnerSessionHash,
        "provider_step_up", input.nowMs);
      if (!providerWriteAllowedProved(ownerLive, stepUp.ok, csrf.ok, input.environmentManaged, current.revision, input.expectedRevision)) {
        throw new XenoError("provider_step_up_required", "Verify with a passkey on Provider settings and try again", 403);
      }
      const result = current.revision === 0
        ? this.runProved(ZOTERO_SETTINGS_SQL.INSERT, [input.sealedPair])
        : this.runProved(ZOTERO_SETTINGS_SQL.UPDATE, [input.sealedPair, input.expectedRevision]);
      if (result.changes !== 1) {
        throw new XenoError("stale_provider_settings", "Zotero settings changed. Reload and try again", 409);
      }
    });
  }

  private assertZoteroSettingsRevision(expected: number | undefined): void {
    if (expected !== undefined && !providerOAuthMatchesProved(this.readZoteroProviderSettings().revision, expected, true)) {
      throw new XenoError("stale_provider_settings", "Zotero settings changed. Start again", 409);
    }
  }

  async createConnection(request: {
    connectionId: string;
    ownerPrincipal: string;
    alias: string;
    providerId: string;
    displayName: string;
    providerSubject: string;
    authMode: ConnectionAuthMode;
    compiledIr: CompiledServiceIR;
    approvedScopes: readonly string[];
    encryptedCredentialJson: string | null;
    credentialExpiresAtMs: number | null;
    connectionGeneration?: number;
    expectedOwnerGeneration?: number;
    expectedOwnerSessionHash?: string;
    graphDeviceTicket?: GraphDeviceTicket;
    expectedZoteroSettingsRevision?: number;
    now?: () => number;
    status?: ConnectionStatus;
    nowMs: number;
  }): Promise<ServiceConnectionRecord> {
    assertValidConnectionId(request.connectionId);
    if (!isValidConnectionAliasProved(request.alias)) {
      throw new XenoError(
        "invalid_connection_alias",
        "Connection alias must match ^[a-z][a-z0-9_]{1,31}$ without double underscores",
        400
      );
    }
    return this.driver.transaction(() => {
      const input = { ...request, nowMs: request.now?.() ?? request.nowMs };
      const authorityFailure = this.connectionOwnerMutationFailure(input);
      if (authorityFailure) throw new XenoError(authorityFailure, "Owner authorization changed", 409);
      this.assertZoteroSettingsRevision(input.expectedZoteroSettingsRevision);
      if (input.compiledIr.graphGrant === "manual" &&
          (!input.expectedOwnerSessionHash || !input.encryptedCredentialJson ||
          !graphAccessLeaseLiveProved(input.nowMs, input.credentialExpiresAtMs))) {
        throw new XenoError("graph_access_stale", "Start Microsoft Graph verification again", 409);
      }
      const status = input.status ?? "active";
      this.assertConnectionCapacity(input.ownerPrincipal, input.alias, status);
      this.consumeGraphDeviceForConnection(input, input.compiledIr.graphGrant === "device");
      this.runProved(PROVED_CONTROL_PLANE_SQL.INSERT_SERVICE_CONNECTION, [
        input.connectionId,
        input.ownerPrincipal,
        input.alias,
        input.providerId,
        input.displayName.slice(0, 128),
        input.providerSubject,
        input.authMode,
        JSON.stringify(input.compiledIr),
        JSON.stringify([...new Set(input.approvedScopes)]),
        input.encryptedCredentialJson,
        input.credentialExpiresAtMs ?? 0,
        input.connectionGeneration ?? 1,
        status,
        input.nowMs,
        input.nowMs
      ]);
      const saved = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [input.connectionId]
      )!;
      return this.mapConnectionRow(saved);
    });
  }

  async disableConnection(
    connectionId: string,
    ownerPrincipal: string,
    nowMs: number
  ): Promise<ServiceConnectionRecord | null> {
    return this.driver.transaction(() => {
      const existing = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [connectionId]
      );
      if (!existing || String(existing.owner_principal) !== ownerPrincipal) return null;
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.DISABLE_CONNECTION_BUMP_GEN, [
        nowMs,
        connectionId,
        ownerPrincipal
      ]);
      if (updated.changes !== 1) return null;
      this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_CONNECTION_OAUTH_PENDING_FOR_CONN, [connectionId]);
      this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_BY_CONNECTION, [connectionId]);
      // Purge any open staged uploads scoped to this connection's service key
      this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_STAGED_CHUNKS_FOR_SERVICE, [
        ownerPrincipal,
        connectionId
      ]);
      this.runProved(PROVED_CONTROL_PLANE_SQL.ABORT_STAGED_SESSIONS_FOR_SERVICE, [
        nowMs,
        ownerPrincipal,
        connectionId
      ]);
      const fresh = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [connectionId]
      );
      return fresh ? this.mapConnectionRow(fresh) : null;
    });
  }

  async enableConnection(
    connectionId: string,
    ownerPrincipal: string,
    nowMs: number
  ): Promise<ServiceConnectionRecord | null> {
    return this.driver.transaction(() => {
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.ENABLE_CONNECTION, [
        nowMs,
        connectionId,
        ownerPrincipal
      ]);
      if (updated.changes !== 1) return null;
      const fresh = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [connectionId]
      );
      return fresh ? this.mapConnectionRow(fresh) : null;
    });
  }

  async deleteConnectionAtomic(
    connectionId: string,
    ownerPrincipal: string,
    nowMs: number
  ): Promise<boolean> {
    return this.driver.transaction(() => {
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_CONNECTION_ATOMIC, [
        nowMs,
        connectionId,
        ownerPrincipal
      ]);
      if (updated.changes !== 1) return false;
      this.runProved(CONNECTION_ICON_SQL.DELETE, [connectionId]);
      this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_CONNECTION_CONTRACT_REVISIONS, [connectionId]);
      this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_CONNECTION_OAUTH_PENDING_FOR_CONN, [connectionId]);
      this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_BY_CONNECTION, [connectionId]);
      this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_STAGED_CHUNKS_FOR_SERVICE, [
        ownerPrincipal,
        connectionId
      ]);
      this.runProved(PROVED_CONTROL_PLANE_SQL.ABORT_STAGED_SESSIONS_FOR_SERVICE, [
        nowMs,
        ownerPrincipal,
        connectionId
      ]);
      return true;
    });
  }

  async reconnectConnectionCredential(request: {
    connectionId: string;
    ownerPrincipal: string;
    presentedSubject: string;
    presentedScopes: readonly string[];
    expectedGeneration: number;
    expectedVersion: number;
    expectedOwnerGeneration: number;
    expectedOwnerSessionHash: string;
    graphDeviceTicket?: GraphDeviceTicket;
    expectedZoteroSettingsRevision?: number;
    now?: () => number;
    encryptedCredentialJson: string;
    credentialExpiresAtMs: number | null;
    nowMs: number;
  }): Promise<{ ok: true; record: ServiceConnectionRecord } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const input = { ...request, nowMs: request.now?.() ?? request.nowMs };
      const row = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [input.connectionId]
      );
      if (!row) return { ok: false, reason: "connection_not_found" };
      const conn = this.mapConnectionRow(row);
      const authorityFailure = this.connectionOwnerMutationFailure(input);
      if (authorityFailure) return { ok: false, reason: authorityFailure };
      this.assertZoteroSettingsRevision(input.expectedZoteroSettingsRevision);
      const gate = verifyConnectionReconnectProved({
        ownerMatch: conn.ownerPrincipal === input.ownerPrincipal,
        eligible: conn.status === "active" || conn.status === "needs_reauth",
        versionMatch: conn.credentialVersion === input.expectedVersion,
        subjectMatch: conn.providerSubject === input.presentedSubject,
        scopesWithinApproved: isScopeSubset(input.presentedScopes, conn.approvedScopes),
        genMatch: conn.connectionGeneration === input.expectedGeneration
      });
      if (!gate.accept) {
        return { ok: false, reason: gate.reason };
      }
      if (conn.compiledIr.graphGrant === "manual" && !graphAccessMayReplaceProved({
        subject: conn.providerSubject, generation: conn.connectionGeneration, version: conn.credentialVersion
      }, { generation: input.expectedGeneration, version: input.expectedVersion }, input.presentedSubject,
      Boolean(input.expectedOwnerSessionHash), conn.status === "active" || conn.status === "needs_reauth",
      input.nowMs, input.credentialExpiresAtMs)) {
        return { ok: false, reason: "graph_access_stale" };
      }
      this.consumeGraphDeviceForConnection(input, conn.compiledIr.graphGrant === "device");
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.RECONNECT_CONNECTION_CREDENTIAL, [
        input.encryptedCredentialJson,
        input.credentialExpiresAtMs ?? 0,
        input.nowMs,
        input.connectionId,
        input.ownerPrincipal,
        conn.providerSubject,
        input.expectedGeneration,
        input.expectedVersion
      ]);
      if (updated.changes !== 1) {
        if (input.graphDeviceTicket) throw new XenoError("reconnect_conflict", "Connection changed during authorization", 409);
        return { ok: false, reason: "reconnect_conflict" };
      }
      const fresh = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [input.connectionId]
      )!;
      return { ok: true, record: this.mapConnectionRow(fresh) };
    });
  }

  async commitConnectionRefreshCas(input: {
    connectionId: string;
    expectedVersion: number;
    expectedGeneration: number;
    expectedOwnerGeneration?: number;
    presentedSubject: string;
    presentedScopes: readonly string[];
    encryptedCredentialJson: string;
    credentialExpiresAtMs: number | null;
    nowMs: number;
  }): Promise<{ ok: true; record: ServiceConnectionRecord } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [input.connectionId]
      );
      if (!row) return { ok: false, reason: "connection_not_found" };
      const conn = this.mapConnectionRow(row);
      if (input.expectedOwnerGeneration !== undefined) {
        const owner = this.getOwnerSync();
        if (owner?.principal !== conn.ownerPrincipal || owner.revocationGeneration !== input.expectedOwnerGeneration) {
          return { ok: false, reason: "owner_generation_changed" };
        }
      }
      const gate = verifyConnectionRefreshCasProved({
        isActive: conn.status === "active",
        versionMatch: conn.credentialVersion === input.expectedVersion,
        generationMatch: conn.connectionGeneration === input.expectedGeneration,
        subjectMatch: conn.providerSubject === input.presentedSubject,
        scopesWithinApproved: isScopeSubset(input.presentedScopes, conn.approvedScopes)
      });
      if (!gate.accept) {
        return { ok: false, reason: gate.reason };
      }
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.COMMIT_CONNECTION_REFRESH_CAS, [
        input.encryptedCredentialJson,
        input.credentialExpiresAtMs ?? 0,
        input.nowMs,
        input.connectionId,
        input.expectedVersion,
        input.expectedGeneration
      ]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "stale_credential_version" };
      }
      const fresh = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID,
        [input.connectionId]
      )!;
      return { ok: true, record: this.mapConnectionRow(fresh) };
    });
  }

  async markConnectionNeedsReauth(
    connectionId: string,
    expectedVersion: number,
    nowMs: number,
    expectedGeneration: number,
    expectedOwnerGeneration: number
  ): Promise<boolean> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID, [connectionId]);
      const owner = this.getOwnerSync();
      if (!row || owner?.principal !== row.owner_principal || owner?.revocationGeneration !== expectedOwnerGeneration) return false;
      const res = this.runProved(PROVED_CONTROL_PLANE_SQL.MARK_CONNECTION_NEEDS_REAUTH, [
        nowMs,
        connectionId,
        expectedVersion,
        expectedGeneration
      ]);
      return res.changes === 1;
    });
  }

  private graphDeviceOwnerLive(input: GraphDeviceKey): boolean {
    return !this.connectionOwnerMutationFailure({
      ownerPrincipal: input.owner, expectedOwnerGeneration: input.generation,
      expectedOwnerSessionHash: input.session, nowMs: input.nowMs
    });
  }

  private readGraphDevice(input: GraphDeviceKey) {
    const row = this.getProved(PROVED_GRAPH_DEVICE_SQL.SELECT_BY_FLOW, [input.flowHash]);
    if (!row) return null;
    const device = decodeGraphDeviceRowProved(row);
    if (!graphDeviceBindingProved(device.binding, input, this.graphDeviceOwnerLive(input))) return null;
    return device;
  }

  private assertGraphDeviceReconnect(connectionId: string, owner: string, expected: GraphDeviceReconnect): void {
    const row = this.getProved<Record<string, unknown>>(PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_BY_ID, [connectionId]);
    if (!row || row.owner_principal !== owner || (row.status !== "active" && row.status !== "needs_reauth") ||
        row.provider_subject !== expected.providerSubject || Number(row.connection_generation) !== expected.connectionGeneration ||
        Number(row.credential_version) !== expected.credentialVersion) {
      throw new XenoError("stale_connection", "Connection changed during Microsoft authorization", 409);
    }
  }

  reserveGraphDevice(input: GraphDeviceKey & GraphDeviceTarget): void {
    this.driver.transaction(() => {
      const live = this.graphDeviceOwnerLive(input);
      if (!live) throw new XenoError("graph_device_closed", "Microsoft device sign-in requires a live owner session", 409);
      if (input.reconnect) this.assertGraphDeviceReconnect(input.connectionId, input.owner, input.reconnect);
      else this.assertConnectionCapacity(input.owner, input.alias);
      this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_STALE, [input.nowMs, input.owner, input.generation]);
      const count = decodeGraphDeviceCountProved(this.getProved(PROVED_GRAPH_DEVICE_SQL.COUNT_PENDING, []));
      if (!graphDeviceMayReserveProved(live, count)) throw new XenoError("graph_device_limit", "Too many pending Microsoft device sign-ins", 429);
      this.runProved(PROVED_GRAPH_DEVICE_SQL.INSERT_RESERVATION, [
        input.flowHash, input.owner, input.session, input.generation, input.connectionId, input.nowMs + GRAPH_DEVICE_RESERVATION_MS
      ]);
    });
  }

  activateGraphDevice(input: GraphDeviceKey & GraphDeviceTarget & { encrypted: string; expires: number; interval: number }): void {
    this.driver.transaction(() => {
      const row = this.readGraphDevice(input);
      if (!row || row.connectionId !== input.connectionId ||
          !graphDeviceMayActivateProved(row.poll, input.nowMs, input.expires, input.interval, true)) {
        throw new XenoError("graph_device_closed", "Microsoft device sign-in expired or the owner session changed", 409);
      }
      if (input.reconnect) this.assertGraphDeviceReconnect(input.connectionId, input.owner, input.reconnect);
      this.runProved(PROVED_GRAPH_DEVICE_SQL.ACTIVATE, [
        input.encrypted, input.expires, input.nowMs + input.interval, input.interval, input.flowHash
      ]);
    });
  }

  async claimGraphDevice(input: GraphDeviceKey): Promise<GraphDeviceClaim> {
    return this.driver.transaction(() => {
      const row = this.readGraphDevice(input);
      if (!row) return { status: "closed" };
      const { poll } = row;
      if (input.nowMs >= poll.expires || (poll.phase === "waiting" && poll.attempt >= GRAPH_DEVICE_MAX_POLLS)) {
        this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_BY_FLOW, [input.flowHash]);
        return { status: "closed" };
      }
      if (poll.phase === "starting") return { status: "closed" };
      if (!graphDeviceMayPollProved(poll, input.nowMs, true)) {
        return { status: "waiting", retryAfterMs: poll.phase === "polling" ? 1000 : poll.due - input.nowMs };
      }
      this.runProved(PROVED_GRAPH_DEVICE_SQL.CLAIM_POLL, [input.flowHash]);
      return { status: "claimed", attempt: poll.attempt + 1, connectionId: row.connectionId, encrypted: row.encrypted };
    });
  }

  assertGraphDevicePollLive(input: GraphDeviceKey & GraphDeviceTicket & { reconnect?: GraphDeviceReconnect }): void {
    this.driver.transaction(() => {
      const row = this.readGraphDevice(input);
      if (!row || !graphDeviceMaySettleProved(row.poll, input.nowMs, input.attempt, true)) {
        throw new XenoError("graph_device_closed", "Microsoft device sign-in expired, was canceled, or was already used", 409);
      }
      if (input.reconnect) this.assertGraphDeviceReconnect(row.connectionId, input.owner, input.reconnect);
    });
  }

  async retryGraphDevice(input: GraphDeviceKey & { attempt: number; retry: DeviceRetry }): Promise<number | null> {
    return this.driver.transaction(() => {
      const row = this.readGraphDevice(input);
      if (!row || !graphDeviceMaySettleProved(row.poll, input.nowMs, input.attempt, true)) return null;
      const interval = graphDeviceIntervalProved(row.poll.interval, input.retry);
      const due = input.nowMs + interval;
      if (due >= row.poll.expires || row.poll.attempt >= GRAPH_DEVICE_MAX_POLLS) {
        this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_BY_FLOW, [input.flowHash]);
        return null;
      }
      this.runProved(PROVED_GRAPH_DEVICE_SQL.SCHEDULE_RETRY, [due, interval, input.flowHash]);
      return interval;
    });
  }

  async closeGraphDevice(input: GraphDeviceKey & { attempt?: number }): Promise<boolean> {
    return this.driver.transaction(() => {
      const row = this.readGraphDevice(input);
      if (!row || (input.attempt !== undefined && (row.poll.phase !== "polling" || row.poll.attempt !== input.attempt))) return false;
      return this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_BY_FLOW, [input.flowHash]).changes === 1;
    });
  }

  private consumeGraphDeviceForConnection(input: {
    graphDeviceTicket?: GraphDeviceTicket; connectionId: string; ownerPrincipal: string;
    expectedOwnerSessionHash?: string; expectedOwnerGeneration?: number; nowMs: number;
    credentialExpiresAtMs: number | null;
  }, deviceGrant: boolean): void {
    const ticket = input.graphDeviceTicket;
    if (deviceGrant !== Boolean(ticket)) {
      throw new XenoError("graph_device_closed", "Microsoft device sign-in requires a matching authorization claim", 409);
    }
    if (!ticket) return;
    const { expectedOwnerSessionHash, expectedOwnerGeneration } = input;
    if (expectedOwnerSessionHash === undefined || expectedOwnerGeneration === undefined) {
      throw new XenoError("graph_device_closed", "Microsoft device sign-in requires a live owner session", 409);
    }
    const key = { flowHash: ticket.flowHash, owner: input.ownerPrincipal, session: expectedOwnerSessionHash,
      generation: expectedOwnerGeneration, nowMs: input.nowMs };
    const row = this.readGraphDevice(key);
    if (!row || row.connectionId !== input.connectionId ||
        !graphDeviceMayCommitProved(row.poll, key.nowMs, ticket.attempt, input.credentialExpiresAtMs ?? 0, true)) {
      throw new XenoError("graph_device_closed", "Microsoft device sign-in expired, was canceled, or was already used", 409);
    }
    const consumed = this.runProved(PROVED_GRAPH_DEVICE_SQL.DELETE_BY_FLOW, [key.flowHash]);
    if (consumed.changes !== 1) throw new XenoError("graph_device_closed", "Microsoft device sign-in could not be consumed", 409);
  }

  async saveConnectionOAuthPending(record: Omit<ConnectionOAuthPendingRecord, "spent">, expectedZoteroSettingsRevision?: number): Promise<void> {
    this.driver.transaction(() => {
      this.assertZoteroSettingsRevision(expectedZoteroSettingsRevision);
      this.runProved(PROVED_CONTROL_PLANE_SQL.DELETE_EXPIRED_CONNECTION_OAUTH_PENDING, [record.createdAtMs]);
      const count = this.getProved<Record<string, unknown>>(PROVED_CONTROL_PLANE_SQL.COUNT_ACTIVE_CONNECTION_OAUTH_PENDING, []);
      if (decodeCountRowProved(count) >= MAX_ACTIVE_PENDING_TXS) {
        throw new XenoError("connection_oauth_pending_limit", "Too many pending connection authorizations", 429);
      }
      this.runProved(PROVED_CONTROL_PLANE_SQL.INSERT_CONNECTION_OAUTH_PENDING, [
        record.stateHash,
        record.connectionId,
        record.ownerPrincipal,
        record.providerId,
        record.expectedSubject,
        record.issuer,
        record.cookieBindingHash,
        record.encryptedVerifier,
        JSON.stringify([...record.requestedScopes]),
        record.purpose,
        record.connectionGeneration,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeConnectionOAuthPending(input: {
    stateHash: string;
    connectionId?: string;
    ownerPrincipal: string;
    issuer: string;
    cookieBindingHash: string;
    nowMs: number;
  }): Promise<{ ok: true; record: ConnectionOAuthPendingRecord } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_OAUTH_PENDING,
        [input.stateHash]
      );
      if (!row) return { ok: false, reason: "state_not_found" };
      if (Number(row.spent) !== 0) return { ok: false, reason: "state_already_spent" };
      if (input.nowMs >= Number(row.expires_at_ms)) return { ok: false, reason: "state_expired" };
      if (input.connectionId !== undefined && String(row.connection_id) !== input.connectionId) {
        return { ok: false, reason: "connection_id_mismatch" };
      }
      if (String(row.owner_principal) !== input.ownerPrincipal) {
        return { ok: false, reason: "owner_mismatch" };
      }
      if (String(row.issuer) !== input.issuer) return { ok: false, reason: "issuer_mismatch" };
      if (!compareFixedDigestStrings(String(row.cookie_binding_hash), input.cookieBindingHash)) {
        return { ok: false, reason: "cookie_mismatch" };
      }
      const updated = this.runProved(PROVED_CONTROL_PLANE_SQL.CONSUME_CONNECTION_OAUTH_PENDING, [
        input.stateHash,
        String(row.connection_id)
      ]);
      if (updated.changes !== 1) return { ok: false, reason: "state_already_spent" };
      return {
        ok: true,
        record: {
          stateHash: String(row.state_hash),
          connectionId: String(row.connection_id),
          ownerPrincipal: String(row.owner_principal),
          providerId: String(row.provider_id),
          expectedSubject: row.expected_subject === null ? null : String(row.expected_subject),
          issuer: String(row.issuer),
          cookieBindingHash: String(row.cookie_binding_hash),
          encryptedVerifier: String(row.encrypted_verifier),
          requestedScopes: JSON.parse(String(row.requested_scopes_json)) as string[],
          purpose: String(row.purpose) === "reconnect" ? "reconnect" : "connect",
          connectionGeneration: Number(row.connection_generation),
          createdAtMs: Number(row.created_at_ms),
          expiresAtMs: Number(row.expires_at_ms),
          spent: true
        }
      };
    });
  }

  // ==================== Phase 17 Optional WebAuthn Passkeys ====================

  async saveWebAuthnChallenge(record: {
    challengeHash: string;
    purpose: "register" | "login";
    ownerPrincipal: string | null;
    sessionIdHash: string | null;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_PASSKEY_SQL.INSERT_WEBAUTHN_CHALLENGE, [
        record.challengeHash,
        record.purpose,
        record.ownerPrincipal ?? "",
        record.sessionIdHash ?? "",
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeWebAuthnChallenge(input: {
    challengeHash: string;
    purpose: "register" | "login";
    expectedOwnerPrincipal?: string | null;
    expectedSessionIdHash?: string | null;
    nowMs: number;
  }): Promise<{ ok: boolean; reason?: string }> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_PASSKEY_SQL.SELECT_WEBAUTHN_CHALLENGE,
        [input.challengeHash]
      );
      if (!row) return { ok: false, reason: "challenge_not_found" };
      if (Number(row.spent) !== 0) return { ok: false, reason: "challenge_already_spent" };
      if (String(row.purpose) !== input.purpose) return { ok: false, reason: "challenge_purpose_mismatch" };
      if (input.nowMs > Number(row.expires_at_ms)) return { ok: false, reason: "challenge_expired" };
      if (
        input.expectedOwnerPrincipal &&
        String(row.owner_principal ?? "") !== input.expectedOwnerPrincipal
      ) {
        return { ok: false, reason: "challenge_owner_mismatch" };
      }
      if (
        input.expectedSessionIdHash &&
        !compareFixedDigestStrings(String(row.session_id_hash ?? ""), input.expectedSessionIdHash)
      ) {
        return { ok: false, reason: "challenge_session_mismatch" };
      }
      const res = this.runProved(PROVED_PASSKEY_SQL.CONSUME_WEBAUTHN_CHALLENGE, [
        input.challengeHash,
        input.purpose,
        input.nowMs
      ]);
      if (res.changes !== 1) return { ok: false, reason: "challenge_already_spent" };
      return { ok: true };
    });
  }

  async saveOwnerPasskey(record: OwnerPasskeyRecord): Promise<{ ok: boolean; reason?: string }> {
    return this.driver.transaction(() => {
      const existing = queryProvedRows<Record<string, unknown>>(
        this.driver,
        PROVED_PASSKEY_SQL.LIST_OWNER_PASSKEYS,
        [record.ownerPrincipal]
      );
      if (existing.length >= MAX_OWNER_PASSKEYS) {
        return { ok: false, reason: "passkey_limit_reached" };
      }
      const dup = this.getProved<Record<string, unknown>>(
        PROVED_PASSKEY_SQL.SELECT_OWNER_PASSKEY_BY_ID,
        [record.credentialId]
      );
      if (dup) {
        return { ok: false, reason: "credential_id_exists" };
      }
      this.runProved(PROVED_PASSKEY_SQL.INSERT_OWNER_PASSKEY, [
        record.credentialId,
        record.ownerPrincipal,
        record.label,
        String(record.coseAlg),
        record.publicKeyJwkJson,
        record.signCount,
        record.createdAtMs
      ]);
      return { ok: true };
    });
  }

  async getOwnerPasskey(credentialId: string): Promise<OwnerPasskeyRecord | null> {
    const row = this.getProved<Record<string, unknown>>(
      PROVED_PASSKEY_SQL.SELECT_OWNER_PASSKEY_BY_ID,
      [credentialId]
    );
    if (!row) return null;
    return {
      credentialId: String(row.credential_id),
      ownerPrincipal: String(row.owner_principal),
      label: String(row.label),
      coseAlg: Number(row.cose_alg),
      publicKeyJwkJson: String(row.public_key_jwk),
      signCount: Number(row.sign_count),
      createdAtMs: Number(row.created_at_ms),
      lastUsedAtMs: row.last_used_at_ms === null ? null : Number(row.last_used_at_ms)
    };
  }

  async listOwnerPasskeys(ownerPrincipal: string): Promise<OwnerPasskeyRecord[]> {
    const rows = queryProvedRows<Record<string, unknown>>(
      this.driver,
      PROVED_PASSKEY_SQL.LIST_OWNER_PASSKEYS,
      [ownerPrincipal]
    );
    return rows.map((row: Record<string, unknown>) => ({
      credentialId: String(row.credential_id),
      ownerPrincipal: String(row.owner_principal),
      label: String(row.label),
      coseAlg: Number(row.cose_alg),
      publicKeyJwkJson: String(row.public_key_jwk),
      signCount: Number(row.sign_count),
      createdAtMs: Number(row.created_at_ms),
      lastUsedAtMs: row.last_used_at_ms === null ? null : Number(row.last_used_at_ms)
    }));
  }

  async commitPasskeyLoginAndSession(input: {
    credentialId: string;
    ownerPrincipal: string;
    expectedSignCount: number;
    newSignCount: number;
    nowMs: number;
    sessionIdHash: string;
    sessionExpiresAtMs: number;
  }): Promise<{ ok: boolean; reason?: string }> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      if (!owner || owner.principal !== input.ownerPrincipal) {
        return { ok: false, reason: "owner_mismatch" };
      }
      const updated = this.runProved(PROVED_PASSKEY_SQL.UPDATE_PASSKEY_SIGN_COUNT, [
        input.newSignCount,
        input.nowMs,
        input.credentialId,
        input.ownerPrincipal,
        input.expectedSignCount
      ]);
      if (updated.changes !== 1) {
        return { ok: false, reason: "sign_count_conflict" };
      }
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.sessionIdHash,
        owner.principal,
        owner.zoteroUserId,
        owner.revocationGeneration,
        input.nowMs,
        input.sessionExpiresAtMs
      ]);
      return { ok: true };
    });
  }

  async deleteOwnerPasskey(credentialId: string, ownerPrincipal: string): Promise<boolean> {
    return this.driver.transaction(() => {
      const res = this.runProved(PROVED_PASSKEY_SQL.DELETE_OWNER_PASSKEY, [
        credentialId,
        ownerPrincipal
      ]);
      return res.changes === 1;
    });
  }

  async bindIndependentOwnerWithRecoveryCode(input: {
    accountId: string;
    displayName: string;
    recoveryCodeHash: string;
    bootstrapTokenHash?: string;
    nowMs: number;
    sessionIdHash: string;
    sessionExpiresAtMs: number;
  }): Promise<BindOwnerFromOAuth1Result> {
    return this.driver.transaction(() => {
      this.requireBootstrapConsumption(input.bootstrapTokenHash, input.nowMs);
      const existing = this.getOwnerSync();
      const decision = verifyBindOperatorOwner({
        ownerExists: existing !== null,
        serviceValid: INDEPENDENT_OWNER_SERVICE_ID.length > 0,
        accountIdValid: input.accountId.trim().length > 0
      });
      if (!decision.accept) {
        return { ok: false, reason: "already_enrolled" as const };
      }
      const principal = `${INDEPENDENT_OWNER_SERVICE_ID}:owner:${input.accountId}`;
      const resourceScopeId = `${INDEPENDENT_OWNER_SERVICE_ID}/control-plane`;
      this.runProved(PROVED_SQL.INSERT_OPERATOR_OWNER, [
        principal,
        INDEPENDENT_OWNER_SERVICE_ID,
        input.accountId,
        input.displayName,
        resourceScopeId,
        input.nowMs,
        input.nowMs
      ]);
      this.runProved(PROVED_INSTALL_HANDOFF_SQL.INVALIDATE_ALL_INSTALL_HANDOFFS, [input.nowMs]);
      this.runProved(PROVED_RECOVERY_SQL.INSERT_OWNER_RECOVERY_CODE, [
        input.recoveryCodeHash,
        principal,
        input.nowMs
      ]);
      const owner = this.getOwnerSync()!;
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.sessionIdHash,
        principal,
        input.accountId,
        owner.revocationGeneration,
        input.nowMs,
        input.sessionExpiresAtMs
      ]);
      return { ok: true as const, owner };
    });
  }

  async hasActiveOwnerRecoveryCode(ownerPrincipal: string): Promise<boolean> {
    const row = this.getProved<Record<string, unknown>>(
      PROVED_RECOVERY_SQL.SELECT_ACTIVE_OWNER_RECOVERY_CODE_COUNT,
      [ownerPrincipal]
    );
    return decodeCountRowProved(row) > 0;
  }

  async consumeOwnerRecoveryCodeAndCreateSession(input: {
    recoveryCodeHash: string;
    nowMs: number;
    sessionIdHash: string;
    sessionExpiresAtMs: number;
  }): Promise<{ ok: true; owner: OwnerBinding } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      if (!owner) {
        return { ok: false as const, reason: "owner_missing" };
      }
      const consumed = this.runProved(PROVED_RECOVERY_SQL.CONSUME_OWNER_RECOVERY_CODE, [
        input.nowMs,
        input.recoveryCodeHash,
        owner.principal
      ]);
      if (consumed.changes !== 1) {
        return { ok: false as const, reason: "invalid_or_spent_recovery_code" };
      }
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.sessionIdHash,
        owner.principal,
        owner.zoteroUserId,
        owner.revocationGeneration,
        input.nowMs,
        input.sessionExpiresAtMs
      ]);
      return { ok: true as const, owner };
    });
  }

  async rotateOwnerRecoveryCode(input: {
    ownerPrincipal: string;
    newRecoveryCodeHash: string;
    nowMs: number;
  }): Promise<boolean> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      if (!owner || owner.principal !== input.ownerPrincipal) {
        return false;
      }
      this.runProved(PROVED_RECOVERY_SQL.REVOKE_ALL_OWNER_RECOVERY_CODES, [owner.principal]);
      this.runProved(PROVED_RECOVERY_SQL.INSERT_OWNER_RECOVERY_CODE, [
        input.newRecoveryCodeHash,
        owner.principal,
        input.nowMs
      ]);
      return true;
    });
  }

  private getOwnerAuthStateSync(ownerPrincipal: string): OwnerAuthStateRecord | null {
    const row = this.getProved<Record<string, unknown>>(
      PROVED_PHASE21_SQL.SELECT_OWNER_AUTH_STATE,
      [ownerPrincipal]
    );
    if (!row) return null;
    return {
      ownerPrincipal: String(row.owner_principal),
      cfAccountId: row.cf_account_id === null ? null : String(row.cf_account_id),
      cfSubjectId: row.cf_subject_id === null ? null : String(row.cf_subject_id),
      requirePasskeyEnrollment: Number(row.require_passkey_enrollment) !== 0,
      lastStepUpAtMs: Number(row.last_step_up_at_ms),
      resetCount: Number(row.reset_count),
      updatedAtMs: Number(row.updated_at_ms)
    };
  }

  async getOwnerAuthState(ownerPrincipal: string): Promise<OwnerAuthStateRecord | null> {
    return this.getOwnerAuthStateSync(ownerPrincipal);
  }

  async upsertOwnerAuthState(record: OwnerAuthStateRecord): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_PHASE21_SQL.UPSERT_OWNER_AUTH_STATE, [
        record.ownerPrincipal,
        record.cfAccountId,
        record.cfSubjectId,
        record.requirePasskeyEnrollment ? 1 : 0,
        record.lastStepUpAtMs,
        record.resetCount,
        record.updatedAtMs
      ]);
    });
  }

  async renameOwnerPasskey(
    credentialId: string,
    ownerPrincipal: string,
    newLabel: string
  ): Promise<boolean> {
    return this.driver.transaction(() => {
      const res = this.runProved(PROVED_PHASE21_SQL.RENAME_OWNER_PASSKEY, [
        newLabel,
        credentialId,
        ownerPrincipal
      ]);
      return res.changes === 1;
    });
  }

  async deleteOwnerPasskeyWithLastKeyGuard(input: {
    credentialId: string;
    ownerPrincipal: string;
    protectLastKey: boolean;
  }): Promise<{ ok: true } | { ok: false; reason: "not_found" | "last_passkey_protected" }> {
    return this.driver.transaction(() => {
      const existing = queryProvedRows<Record<string, unknown>>(
        this.driver,
        PROVED_PASSKEY_SQL.LIST_OWNER_PASSKEYS,
        [input.ownerPrincipal]
      );
      const targetExists = existing.some((r) => String(r.credential_id) === input.credentialId);
      if (!targetExists) {
        return { ok: false as const, reason: "not_found" as const };
      }
      if (input.protectLastKey && existing.length <= 1) {
        return { ok: false as const, reason: "last_passkey_protected" as const };
      }
      const res = this.runProved(PROVED_PASSKEY_SQL.DELETE_OWNER_PASSKEY, [
        input.credentialId,
        input.ownerPrincipal
      ]);
      if (res.changes !== 1) {
        return { ok: false as const, reason: "not_found" as const };
      }
      return { ok: true as const };
    });
  }

  async saveOwnerPasskeyAndUnlockReset(input: {
    record: OwnerPasskeyRecord;
    nowMs: number;
  }): Promise<{ ok: boolean; reason?: string }> {
    return this.driver.transaction(() => {
      const existing = queryProvedRows<Record<string, unknown>>(
        this.driver,
        PROVED_PASSKEY_SQL.LIST_OWNER_PASSKEYS,
        [input.record.ownerPrincipal]
      );
      if (existing.length >= MAX_OWNER_PASSKEYS) {
        return { ok: false, reason: "passkey_limit_reached" };
      }
      const dup = this.getProved<Record<string, unknown>>(
        PROVED_PASSKEY_SQL.SELECT_OWNER_PASSKEY_BY_ID,
        [input.record.credentialId]
      );
      if (dup) {
        return { ok: false, reason: "credential_id_exists" };
      }
      this.runProved(PROVED_PASSKEY_SQL.INSERT_OWNER_PASSKEY, [
        input.record.credentialId,
        input.record.ownerPrincipal,
        input.record.label,
        String(input.record.coseAlg),
        input.record.publicKeyJwkJson,
        input.record.signCount,
        input.record.createdAtMs
      ]);
      const prev = this.getOwnerAuthStateSync(input.record.ownerPrincipal);
      this.runProved(PROVED_PHASE21_SQL.UPSERT_OWNER_AUTH_STATE, [
        input.record.ownerPrincipal,
        prev?.cfAccountId ?? null,
        prev?.cfSubjectId ?? null,
        0,
        input.nowMs,
        prev?.resetCount ?? 0,
        input.nowMs
      ]);
      return { ok: true };
    });
  }

  async recordAdminStepUp(ownerPrincipal: string, nowMs: number): Promise<void> {
    this.driver.transaction(() => {
      const prev = this.getOwnerAuthStateSync(ownerPrincipal);
      this.runProved(PROVED_PHASE21_SQL.UPSERT_OWNER_AUTH_STATE, [
        ownerPrincipal,
        prev?.cfAccountId ?? null,
        prev?.cfSubjectId ?? null,
        prev?.requirePasskeyEnrollment ? 1 : 0,
        nowMs,
        prev?.resetCount ?? 0,
        nowMs
      ]);
    });
  }

  async saveAdminOAuthPending(record: {
    stateHash: string;
    purpose: "login" | "reset";
    cookieBindingHash: string;
    encryptedCodeVerifier: string;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_PHASE21_SQL.INSERT_ADMIN_OAUTH_PENDING, [
        record.stateHash,
        record.purpose,
        record.cookieBindingHash,
        record.encryptedCodeVerifier,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeAdminOAuthPending(input: {
    stateHash: string;
    purpose: "login" | "reset";
    cookieBindingHash: string;
    nowMs: number;
  }): Promise<{ ok: true; encryptedCodeVerifier: string } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_PHASE21_SQL.SELECT_ADMIN_OAUTH_PENDING,
        [input.stateHash]
      );
      if (!row) return { ok: false as const, reason: "oauth_state_not_found" };
      if (Number(row.spent) !== 0) return { ok: false as const, reason: "oauth_state_replayed" };
      if (String(row.purpose) !== input.purpose) return { ok: false as const, reason: "oauth_purpose_mismatch" };
      if (input.nowMs > Number(row.expires_at_ms)) return { ok: false as const, reason: "oauth_state_expired" };
      if (!compareFixedDigestStrings(String(row.cookie_binding_hash), input.cookieBindingHash)) {
        return { ok: false as const, reason: "oauth_cookie_mismatch" };
      }
      const res = this.runProved(PROVED_PHASE21_SQL.CONSUME_ADMIN_OAUTH_PENDING, [
        input.stateHash,
        input.purpose,
        input.cookieBindingHash,
        input.nowMs
      ]);
      if (res.changes !== 1) return { ok: false as const, reason: "oauth_state_replayed" };
      return { ok: true as const, encryptedCodeVerifier: String(row.encrypted_code_verifier) };
    });
  }

  async saveAdminOAuthVerifiedGrant(record: {
    grantHash: string;
    purpose: "login" | "reset";
    ownerPrincipal: string;
    cfAccountId: string;
    cfSubjectId: string | null;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_PHASE21_SQL.INSERT_ADMIN_OAUTH_VERIFIED, [
        record.grantHash,
        record.purpose,
        record.ownerPrincipal,
        record.cfAccountId,
        record.cfSubjectId,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  async consumeAdminOAuthVerifiedGrant(input: {
    grantHash: string;
    purpose: "login" | "reset";
    ownerPrincipal: string;
    expectedAccountId: string;
    expectedSubjectId: string | null;
    nowMs: number;
  }): Promise<{ ok: true; cfAccountId: string; cfSubjectId: string | null } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const row = this.getProved<Record<string, unknown>>(
        PROVED_PHASE21_SQL.SELECT_ADMIN_OAUTH_VERIFIED,
        [input.grantHash]
      );
      if (!row) return { ok: false as const, reason: "cf_oauth_grant_not_found" };
      if (Number(row.spent) !== 0) return { ok: false as const, reason: "cf_oauth_grant_replayed" };
      if (String(row.purpose) !== input.purpose) return { ok: false as const, reason: "cf_oauth_grant_purpose_mismatch" };
      if (String(row.owner_principal) !== input.ownerPrincipal) return { ok: false as const, reason: "cf_oauth_grant_owner_mismatch" };
      if (String(row.cf_account_id).toLowerCase() !== input.expectedAccountId.toLowerCase()) {
        return { ok: false as const, reason: "cf_oauth_account_mismatch" };
      }
      const rowSubject = row.cf_subject_id === null ? null : String(row.cf_subject_id);
      if (input.expectedSubjectId !== null && rowSubject !== input.expectedSubjectId) {
        return { ok: false as const, reason: "cf_oauth_subject_mismatch" };
      }
      if (input.nowMs > Number(row.expires_at_ms)) return { ok: false as const, reason: "cf_oauth_grant_expired" };
      const res = this.runProved(PROVED_PHASE21_SQL.CONSUME_ADMIN_OAUTH_VERIFIED, [
        input.grantHash,
        input.purpose,
        input.ownerPrincipal,
        String(row.cf_account_id),
        input.nowMs
      ]);
      if (res.changes !== 1) return { ok: false as const, reason: "cf_oauth_grant_replayed" };
      return { ok: true as const, cfAccountId: String(row.cf_account_id), cfSubjectId: rowSubject };
    });
  }

  async ensureAdminResetToken(record: {
    tokenHash: string;
    createdAtMs: number;
    expiresAtMs: number;
  }): Promise<void> {
    this.driver.transaction(() => {
      this.runProved(PROVED_PHASE21_SQL.INSERT_OR_IGNORE_ADMIN_RESET_TOKEN, [
        record.tokenHash,
        record.createdAtMs,
        record.expiresAtMs
      ]);
    });
  }

  /**
   * Atomically resets ONLY administrator authentication credentials (passkeys, WebAuthn challenges,
   * and admin browser sessions) and sets `require_passkey_enrollment = 1`.
   * STRICTLY PRESERVES: `service_connections`, `upstream_credentials`, `oauth_clients`,
   * `access_tokens`, `refresh_tokens`, `staged_upload_sessions`, and `owner_binding`!
   */
  async resetAdminAuthCredentialsAtomic(input: {
    ownerPrincipal: string;
    resetTokenHash: string;
    nowMs: number;
    newSessionIdHash: string;
    newSessionExpiresAtMs: number;
  }): Promise<{ ok: true; resetCount: number } | { ok: false; reason: string }> {
    return this.driver.transaction(() => {
      const owner = this.getOwnerSync();
      if (!owner || owner.principal !== input.ownerPrincipal) {
        return { ok: false as const, reason: "owner_mismatch" };
      }
      const consumed = this.runProved(PROVED_PHASE21_SQL.CONSUME_ADMIN_RESET_TOKEN, [
        input.nowMs,
        input.resetTokenHash,
        input.nowMs
      ]);
      if (consumed.changes !== 1) {
        return { ok: false as const, reason: "invalid_or_spent_reset_token" };
      }
      // Clear ONLY admin passkeys, WebAuthn challenges, and admin sessions (preserve services/MCP/DO!)
      this.runProved(PROVED_PHASE21_SQL.DELETE_ALL_OWNER_PASSKEYS, [owner.principal]);
      this.runProved(PROVED_PHASE21_SQL.INVALIDATE_OWNER_WEBAUTHN_CHALLENGES, [owner.principal]);
      this.runProved(PROVED_PHASE21_SQL.REVOKE_ALL_OWNER_SESSIONS_ONLY, [owner.principal]);

      const prev = this.getOwnerAuthStateSync(owner.principal);
      const nextResetCount = (prev?.resetCount ?? 0) + 1;
      this.runProved(PROVED_PHASE21_SQL.UPSERT_OWNER_AUTH_STATE, [
        owner.principal,
        prev?.cfAccountId ?? null,
        prev?.cfSubjectId ?? null,
        1,
        0,
        nextResetCount,
        input.nowMs
      ]);
      // Create a restricted enrollment-only session (cannot access /admin/connections or normal admin actions
      // until a replacement passkey is registered and clears require_passkey_enrollment!)
      this.runProved(PROVED_SQL.INSERT_OWNER_SESSION, [
        input.newSessionIdHash,
        owner.principal,
        owner.zoteroUserId,
        owner.revocationGeneration,
        input.nowMs,
        input.newSessionExpiresAtMs
      ]);
      return { ok: true as const, resetCount: nextResetCount };
    });
  }
}
