/**
 * XENO — Multi-Service Control Plane Store Contracts, Safe Projections & Scoped Grant Codecs.
 * Supports arbitrary OpenAPI/Swagger compiled providers AND multiple accounts of the same provider
 * within a single personal deployment, bounded only by documented resource limits (`MAX_CONTROL_PLANE_CONNECTIONS = 64`).
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { AcademicSettings } from "../services/academic/contract.js";
import type { DeviceBinding, DeviceRetry } from "../verified/proved-graph-device.js";
import type { CompiledServiceIR } from "../compiler/ir.js";
import type { ConnectionStatus } from "../verified/proved-control-plane.js";
import { XenoError, type AuthenticatedTokenContext, type XenoScope } from "./types.js";

export type ConnectionAuthMode =
  | "oauth2_authorization_code"
  | "oauth2_graph_managed"
  | "zotero_personal_read"
  | "academic_search"
  | "zenodo_public"
  | "oauth1_zotero"
  | "bearer_secret"
  | "api_key_header"
  | "api_key_authorization"
  | "none";

export interface StoredConnectionCredentialPayload {
  /** Bearer access token or API key */
  readonly accessToken?: string;
  readonly refreshToken?: string | null;
  readonly apiKey?: string;
  readonly oauthClientId?: string;
  readonly notesAccess?: boolean;
  readonly academic?: AcademicSettings;
  /** Effective upstream scopes available to operations on this connection. */
  readonly grantedScopes: readonly string[];
  /** Actual Graph resource scopes reported by Microsoft for this token. */
  readonly actualGrantedScopes?: readonly string[];
}

export interface ServiceConnectionRecord {
  readonly connectionId: string;
  readonly ownerPrincipal: string;
  readonly alias: string;
  readonly providerId: string;
  readonly displayName: string;
  readonly providerSubject: string;
  readonly authMode: ConnectionAuthMode;
  readonly compiledIr: CompiledServiceIR;
  readonly approvedScopes: readonly string[];
  /** AES-256-GCM (v2 with connection-bound AAD) ciphertext — NEVER exposed in UI/JSON responses */
  readonly encryptedCredentialJson: string | null;
  readonly credentialExpiresAtMs: number | null;
  readonly credentialVersion: number;
  readonly connectionGeneration: number;
  readonly contractRevision: number;
  readonly status: ConnectionStatus;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
}

/**
 * Safe credential-free summary returned to dashboard HTML and `/admin/connections` JSON APIs.
 * Structurally omits `encryptedCredentialJson` so credentials can never leak to UI/clients.
 */
export interface PublicConnectionSummary {
  readonly connectionId: string;
  readonly alias: string;
  readonly providerId: string;
  readonly displayName: string;
  readonly providerSubject: string;
  readonly graphGrant?: "device" | "manual";
  readonly authMode: ConnectionAuthMode;
  readonly status: ConnectionStatus;
  readonly connectionGeneration: number;
  readonly contractRevision: number;
  readonly credentialVersion: number;
  readonly hasCredential: boolean;
  /** Present only if XENO can compare both keys at an approved account endpoint. */
  readonly verificationUrl?: string;
  readonly credentialExpiresAtMs: number | null;
  readonly approvedScopes: readonly string[];
  readonly toolCount: number;
  readonly toolPrefix: string;
  readonly perConnectionMcpPath: string;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
}

export interface ConnectionOAuthPendingRecord {
  readonly stateHash: string;
  readonly connectionId: string;
  readonly ownerPrincipal: string;
  readonly providerId: string;
  readonly expectedSubject: string | null;
  readonly issuer: string;
  readonly cookieBindingHash: string;
  readonly encryptedVerifier: string;
  readonly requestedScopes: readonly string[];
  readonly purpose: "connect" | "reconnect";
  readonly connectionGeneration: number;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  readonly spent: boolean;
}

export interface ZoteroProviderSettingsRecord {
  readonly revision: number;
  readonly sealedPair: string | null;
}

export interface ZoteroProviderSettingsWrite {
  ownerPrincipal: string;
  expectedOwnerGeneration: number;
  expectedOwnerSessionHash: string;
  expectedRevision: number;
  environmentManaged: boolean;
  confirmed: boolean;
  csrfTokenHash: string;
  cookieBindingHash: string;
  stepUpGrantHash: string;
  sealedPair: string | null;
  now: () => number;
}

export function sanitizeConnectionForDisplay(rec: ServiceConnectionRecord): PublicConnectionSummary {
  return {
    connectionId: rec.connectionId,
    alias: rec.alias,
    providerId: rec.providerId,
    displayName: rec.displayName,
    providerSubject: rec.providerSubject,
    ...(rec.compiledIr.graphGrant ? { graphGrant: rec.compiledIr.graphGrant } : {}),
    authMode: rec.authMode,
    status: rec.status,
    connectionGeneration: rec.connectionGeneration,
    contractRevision: rec.contractRevision,
    credentialVersion: rec.credentialVersion,
    hasCredential: rec.encryptedCredentialJson !== null,
    credentialExpiresAtMs: rec.credentialExpiresAtMs,
    approvedScopes: [...rec.approvedScopes],
    toolCount: rec.compiledIr.operations.length,
    toolPrefix: `${rec.alias}__`,
    perConnectionMcpPath: `/mcp/c/${rec.connectionId}`,
    createdAtMs: rec.createdAtMs,
    updatedAtMs: rec.updatedAtMs
  };
}

const CONNECTION_ID_RE = /^conn_[0-9a-f]{16}$/;
const CONN_GRANT_SCOPE_RE = /^(conn_[0-9a-f]{16}):g([1-9][0-9]*)\.([a-z][a-z0-9_-]{0,31})\.([a-z][a-z0-9_-]{0,31})$/;

export function assertValidConnectionId(connectionId: string): string {
  if (!CONNECTION_ID_RE.test(connectionId)) {
    throw new XenoError("invalid_connection_id", "Invalid immutable connection ID format", 400);
  }
  return connectionId;
}

/**
 * Format a strict per-connection downstream OAuth 2.1 scope grant encoding:
 *   `<connectionId>:g<connectionGeneration>.<serviceId>.<action>`
 * Fits strictly within `SCOPE_IDENTIFIER_RE` without relaxing wildcard/syntax rules.
 */
export function formatConnectionScopeGrant(
  connectionId: string,
  connectionGeneration: number,
  baseScope: string
): string {
  assertValidConnectionId(connectionId);
  if (!Number.isSafeInteger(connectionGeneration) || connectionGeneration < 1) {
    throw new XenoError("invalid_connection_generation", "Invalid connection generation", 400);
  }
  const colonIdx = baseScope.indexOf(":");
  if (colonIdx <= 0 || colonIdx === baseScope.length - 1) {
    throw new XenoError("invalid_scope", `Invalid base scope '${baseScope}'`, 400);
  }
  const servicePart = baseScope.slice(0, colonIdx);
  const actionPart = baseScope.slice(colonIdx + 1);
  return `${connectionId}:g${connectionGeneration}.${servicePart}.${actionPart}`;
}

export interface ParsedConnectionScopeGrant {
  readonly connectionId: string;
  readonly connectionGeneration: number;
  readonly baseScope: string;
}

export function parseConnectionScopeGrant(rawScope: string): ParsedConnectionScopeGrant | null {
  const m = CONN_GRANT_SCOPE_RE.exec(rawScope);
  if (!m) return null;
  const gen = Number(m[2]);
  if (!Number.isSafeInteger(gen) || gen < 1) return null;
  return {
    connectionId: m[1]!,
    connectionGeneration: gen,
    baseScope: `${m[3]!}:${m[4]!}`
  };
}

export type GraphDeviceKey = DeviceBinding & { flowHash: string; nowMs: number };
export type GraphDeviceTicket = Pick<GraphDeviceKey, "flowHash"> & { attempt: number };
export type GraphDeviceReconnect = Pick<ServiceConnectionRecord, "providerSubject" | "connectionGeneration" | "credentialVersion">;
export type GraphDeviceTarget = { connectionId: string; alias: string; reconnect?: GraphDeviceReconnect };
export type GraphDeviceClaim =
  | { status: "closed" }
  | { status: "waiting"; retryAfterMs: number }
  | { status: "claimed"; attempt: number; connectionId: string; encrypted: string };

export type ConnectionContractSnapshot = Pick<ServiceConnectionRecord,
  "connectionId" | "ownerPrincipal" | "connectionGeneration" | "credentialVersion" | "contractRevision">;

export interface ConnectionContractAuthority {
  readonly connection: ConnectionContractSnapshot;
  readonly expectedOwnerGeneration: number;
  readonly expectedOwnerSessionHash: string;
  readonly nowMs: number;
}

export interface ConnectionContractRevision {
  readonly revision: number;
  readonly generation: number;
  readonly changedAtMs: number;
  readonly rollbackOf: number | null;
}

export interface ControlPlaneStore {
  listConnectionContractHistory(connectionId: string, ownerPrincipal: string): ConnectionContractRevision[];
  readConnectionContractRevision(connectionId: string, ownerPrincipal: string, revision: number): string | null;
  assertGraphRefreshAuthority(connection: ConnectionContractSnapshot, ownerGeneration: number, nowMs: number): void;
  assertConnectionContractAuthority(input: ConnectionContractAuthority): void;
  replaceConnectionContract(input: ConnectionContractAuthority & {
    readonly expiresAtMs: number;
    readonly compiledIr: CompiledServiceIR;
    readonly previousConfiguration: string;
    readonly configuration: string;
    readonly rollbackOf: number | null;
  }): ServiceConnectionRecord;
  assertConnectionDispatchAuthority(input: {
    readonly token: Pick<AuthenticatedTokenContext, "tokenHash" | "resource">;
    readonly requiredGrant: XenoScope;
    readonly connection: ConnectionContractSnapshot;
    readonly nowMs: number;
  }): void;

  reserveGraphDevice(input: GraphDeviceKey & GraphDeviceTarget): void;
  activateGraphDevice(input: GraphDeviceKey & GraphDeviceTarget & { encrypted: string; expires: number; interval: number }): void;
  claimGraphDevice(input: GraphDeviceKey): Promise<GraphDeviceClaim>;
  assertGraphDevicePollLive(input: GraphDeviceKey & GraphDeviceTicket & { reconnect?: GraphDeviceReconnect }): void;
  retryGraphDevice(input: GraphDeviceKey & { attempt: number; retry: DeviceRetry }): Promise<number | null>;
  closeGraphDevice(input: GraphDeviceKey & { attempt?: number }): Promise<boolean>;
  readonly academicRate?: import("./academic-rate-store.js").SqlAcademicRateStore;
  readonly batches?: import("./batch-store.js").SqlBatchStore;
  readonly todoMigrations?: import("./todo-migration-store.js").SqlTodoMigrationStore;
  listConnections(ownerPrincipal: string): Promise<ServiceConnectionRecord[]>;
  getConnection(connectionId: string): Promise<ServiceConnectionRecord | null>;

  createConnection(input: {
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
  }): Promise<ServiceConnectionRecord>;

  disableConnection(
    connectionId: string,
    ownerPrincipal: string,
    nowMs: number
  ): Promise<ServiceConnectionRecord | null>;

  enableConnection(
    connectionId: string,
    ownerPrincipal: string,
    nowMs: number
  ): Promise<ServiceConnectionRecord | null>;

  deleteConnectionAtomic(
    connectionId: string,
    ownerPrincipal: string,
    nowMs: number
  ): Promise<boolean>;

  reconnectConnectionCredential(input: {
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
  }): Promise<{ ok: true; record: ServiceConnectionRecord } | { ok: false; reason: string }>;

  commitConnectionRefreshCas(input: {
    connectionId: string;
    expectedVersion: number;
    expectedGeneration: number;
    expectedOwnerGeneration?: number;
    presentedSubject: string;
    presentedScopes: readonly string[];
    encryptedCredentialJson: string;
    credentialExpiresAtMs: number | null;
    nowMs: number;
  }): Promise<{ ok: true; record: ServiceConnectionRecord } | { ok: false; reason: string }>;

  markConnectionNeedsReauth(
    connectionId: string,
    expectedVersion: number,
    nowMs: number,
    expectedGeneration: number,
    expectedOwnerGeneration: number
  ): Promise<boolean>;

  /** Implement together with atomic expectedZoteroSettingsRevision checks on pending and connection writes. */
  assertZoteroDispatch?(ownerPrincipal: string, generation: number, sessionHash: string,
    revision: number, now: () => number): void;
  readZoteroProviderSettings?(): ZoteroProviderSettingsRecord;
  writeZoteroProviderSettings?(input: ZoteroProviderSettingsWrite): void;

  saveConnectionOAuthPending(record: Omit<ConnectionOAuthPendingRecord, "spent">, expectedZoteroSettingsRevision?: number): Promise<void>;

  consumeConnectionOAuthPending(input: {
    stateHash: string;
    connectionId?: string;
    ownerPrincipal: string;
    issuer: string;
    cookieBindingHash: string;
    nowMs: number;
  }): Promise<{ ok: true; record: ConnectionOAuthPendingRecord } | { ok: false; reason: string }>;
}

export function isControlPlaneStore(store: unknown): store is ControlPlaneStore {
  return (
    store !== null &&
    typeof store === "object" &&
    typeof (store as Record<string, unknown>).listConnections === "function" &&
    typeof (store as Record<string, unknown>).createConnection === "function" &&
    typeof (store as Record<string, unknown>).deleteConnectionAtomic === "function"
  );
}
