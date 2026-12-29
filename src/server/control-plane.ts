/**
 * XENO — Multi-Service Control Plane Manager & Collision-Free Unified / Per-Connection MCP Router.
 *
 * Enforces:
 *   - Arbitrary OpenAPI 3.0/3.1 & Swagger 2.0 profiles + multiple accounts of the SAME provider
 *     (zero hardcoded provider count; bounded only by `MAX_CONTROL_PLANE_CONNECTIONS = 64`).
 *   - AES-256-GCM connection-bound AAD (`ownerPrincipal | connectionId | providerId | providerSubject`)
 *     so credentials can never be transplanted across accounts, connections, or providers.
 *   - Per-connection immutable random IDs (`conn_<16hex>`), per-connection generation bumps on
 *     disable/delete/reconnect, atomic OAuth 2.0 refresh CAS, and subject-pinned reconnects.
 *   - Collision-free unified `/mcp` (`${alias}__${toolName}`) and isolated per-connection
 *     `/mcp/c/:connectionId` endpoints gated by Lean-proved `verifyConnectionDispatchProved`
 *     and one-use `DispatchCapabilityMachine`.
 *   - Explicit consent: newly added connections are NEVER auto-granted to existing tokens.
 *   - Legacy single-owner migration preserving subject, owner, and revocation generation.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { compileOpenApiToIR, IMPORT_VAULT_SECRET_REF } from "../compiler/compile.js";
import type { CompiledServiceIR, CompilerPolicy } from "../compiler/ir.js";
import { buildPinnedOperationUrl, parseRetrySeconds, WriteOutcomeUnknownError } from "../compiler/runtime-adapter.js";
import { buildOperationInputShape, compiledSchemaToZod } from "../compiler/schema.js";
import { describeResponseIssues } from "../compiler/response-diagnostics.js";
import {
  buildConnectionCredentialAad,
  bytesToHex,
  type CryptoProvider
} from "../core/crypto.js";
import {
  assertValidConnectionId,
  formatConnectionScopeGrant,
  isControlPlaneStore,
  parseConnectionScopeGrant,
  sanitizeConnectionForDisplay,
  type ConnectionAuthMode,
  type ControlPlaneStore,
  type GraphDeviceTicket,
  type PublicConnectionSummary,
  type ServiceConnectionRecord,
  type StoredConnectionCredentialPayload
} from "../core/control-plane-store.js";
import type { HostEnvironment, ServiceAdapter, ServiceAdapterContext } from "../core/host.js";
import { PinnedEgressTransport } from "../core/runtime.js";
import {
  type AuthenticatedTokenContext,
  type OwnerBinding,
  type XenoScope,
  XenoError
} from "../core/types.js";
import { applyOutboundCredentialHeader, assertNoRawAuthorizationEcho, sanitizeRawAuthorizationError } from "../core/outbound-credentials.js";
import { isRawAuthorizationCredentialProved } from "../verified/proved-phase9-codecs.js";
import { isScopeSubset, validatePublicOrigin } from "../core/validation.js";
import {
  createZoteroDeclarativeFullPolicy,
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy
} from "../services/zotero/declarative-spec.js";
import { freshCredential, identityProbe, newConnectionRequired, readConnectionHostCredential,
  verifySameAccount } from "./connection-credentials.js";
import { GraphOAuth, GRAPH_PROFILES, graphDeviceConfig, isGraphProfileId, type GraphGrant, type GraphProfileId } from "../services/microsoft/graph-oauth.js";
import { graphAccessOperationAllowed, graphAccessProfile, isGraphAccessConnection, isGraphAccessToken,
  verifyGraphAccessToken } from "../services/microsoft/graph-access-token.js";
import { ZoteroServiceAdapter } from "../services/zotero/adapter.js";
import { projectZoteroRead, projectZoteroCitationMetadata } from "../services/zotero/results.js";
import { ZOTERO_EGRESS_RULES } from "../services/zotero/oauth1.js";
import { verifyZoteroPersonalKey } from "../services/zotero/personal-read.js";
import { ZoteroBackoffState } from "../services/zotero/client.js";
import { connectionBatchCooldown, registerConnectionBatchTools, registerUnifiedBatchTools } from "../services/batch/service.js";
import { registerZenodoTools, zenodoPolicy, zenodoSpec, ZENODO_MODE, ZENODO_SUBJECT } from "../services/zenodo/public-records.js";
import { registerAcademicTools } from "../services/academic/adapter.js";
import { ACADEMIC_MODE, ACADEMIC_SCOPE, ACADEMIC_SUBJECT, academicPolicy, academicSettings,
  academicSpec, type AcademicSettings } from "../services/academic/contract.js";
import { registeredClickUpResponseSchema } from "../services/clickup/response-contracts.js";
import { DispatchCapabilityMachine } from "../verified/effect-runtime.js";
import {
  buildUnifiedToolNameProved,
  isValidConnectionAliasProved,
  verifyConnectionDispatchProved
} from "../verified/proved-control-plane.js";
import { classifyZoteroStatusProvedHelper } from "../verified/proved-helpers.js";
import { graphAccessLeaseLiveProved } from "../verified/proved-graph-access-token.js";

const CONNECTION_AUTH_MODES: Record<CompiledServiceIR["auth"]["type"], ConnectionAuthMode> = {
  none: "none",
  bearer: "bearer_secret",
  apiKeyHeader: "api_key_header",
  apiKeyAuthorization: "api_key_authorization",
  oauth2AuthorizationCode: "oauth2_authorization_code"
};

export function validateRawAuthorizationConnectionCredential(
  payload: StoredConnectionCredentialPayload,
  approvedScopes: readonly string[]
): void {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload) ||
      !isRawAuthorizationCredentialProved(payload.apiKey) || payload.accessToken !== undefined ||
      payload.refreshToken != null || !Array.isArray(payload.grantedScopes) ||
      payload.grantedScopes.some((scope) => typeof scope !== "string")) {
    throw new XenoError("invalid_outbound_credential", "Raw Authorization connection requires an opaque API key and concrete granted scopes", 400);
  }
  if (!isScopeSubset(payload.grantedScopes, approvedScopes)) {
    throw new XenoError("scope_escalation_forbidden", "Credential scopes exceed policy-approved scopes", 400);
  }
}

// Recognize only the unchanged built-in OAuth policy for this bound library.
// Imported/custom contracts and the personal-key adapter keep their own results.
function stockZoteroReadUser(conn: ServiceConnectionRecord): string | null {
  const ir = conn.compiledIr;
  const userId = /^\/users\/([0-9]{1,20})$/.exec(ir.basePath)?.[1];
  if (conn.authMode !== "oauth1_zotero" || conn.providerId !== "zotero" || !userId ||
      conn.providerSubject !== "zotero:" + userId || ir.auth.type !== "apiKeyHeader" ||
      ir.baseOrigin !== "https://api.zotero.org") return null;
  const reads = new Set(ir.operations.filter(op => op.effect === "read").map(op => op.toolName));
  if (!reads.size) return null;
  const factory = ir.writeScopes.includes("zotero:write")
    ? createZoteroDeclarativeFullPolicy : createZoteroDeclarativeReadPolicy;
  const policy = factory(userId, ir.auth.secretRef);
  const operations = policy.operations.filter(op => op.effect === "write" || reads.has(op.toolName!));
  if (operations.filter(op => op.effect === "read").length !== reads.size) return null;
  const stock = compileOpenApiToIR(createZoteroDeclarativeOpenApiSpec(userId), { ...policy, operations });
  return JSON.stringify(stock) === JSON.stringify(ir) ? userId : null;
}

function jsonToolResult(data: unknown): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

function errorToolResult(err: unknown, context: ServiceAdapterContext): CallToolResult {
  if (err instanceof XenoError) {
    context.logger.warn("control_plane_tool_error", { code: err.code, httpStatus: err.httpStatus });
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify({ error: err.code, message: err.message }) }]
    };
  }
  context.logger.error("control_plane_tool_unexpected_error", {
    name: err instanceof Error ? err.name : "unknown"
  });
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({
          error: "internal_tool_error",
          message: "Control-plane tool failed safely without exposing credentials"
        })
      }
    ]
  };
}

function requireAadCrypto(crypto: CryptoProvider): Required<
  Pick<CryptoProvider, "encryptSecretWithAad" | "decryptSecretWithAad">
> {
  if (!crypto.encryptSecretWithAad || !crypto.decryptSecretWithAad) {
    throw new XenoError(
      "aad_crypto_unavailable",
      "CryptoProvider must implement AES-GCM connection-bound AAD encryption",
      500
    );
  }
  return {
    encryptSecretWithAad: crypto.encryptSecretWithAad.bind(crypto),
    decryptSecretWithAad: crypto.decryptSecretWithAad.bind(crypto)
  };
}

interface ConnectionRegistration {
  ownerPrincipal: string;
  alias: string;
  displayName?: string;
  providerSubject: string;
  specInput: string | Record<string, unknown>;
  policy: CompilerPolicy;
  specFormat?: "json" | "yaml" | "auto";
  initialCredential?: StoredConnectionCredentialPayload | null;
  credentialExpiresAtMs?: number | null;
  authModeOverride?: ConnectionAuthMode;
  connectionId?: string;
  expectedOwnerGeneration?: number;
  expectedOwnerSessionHash?: string;
  graphDeviceTicket?: GraphDeviceTicket;
  expectedZoteroSettingsRevision?: number;
  graphGrant?: "manual";
}

export class MultiServiceControlPlane {
  private readonly env: HostEnvironment;
  private readonly cpStore: ControlPlaneStore;
  private readonly refreshes = new Map<string, Promise<ServiceConnectionRecord>>();
  private readonly backoffs = new Map<string, ZoteroBackoffState>();

  constructor(env: HostEnvironment) {
    if (!isControlPlaneStore(env.store)) {
      throw new XenoError(
        "control_plane_store_unavailable",
        "Host store does not implement ControlPlaneStore",
        500
      );
    }
    this.env = env;
    this.cpStore = env.store;
  }

  graph(profile: GraphProfileId, grant: GraphGrant = "code"): GraphOAuth {
    const config = grant === "device" ? this.env.microsoftGraphDevice ?? graphDeviceConfig() : this.env.microsoftGraphOAuth;
    if (!config) {
      throw new XenoError("graph_oauth_unconfigured", "Configure a Microsoft app on the XENO host for this sign-in method", 503);
    }
    return new GraphOAuth(this.env, validatePublicOrigin(this.env.adminOrigin ?? this.env.publicOrigin), config, profile, grant);
  }

  async chooseGraphAlias(ownerPrincipal: string, profile: GraphProfileId): Promise<string> {
    const taken = new Set((await this.cpStore.listConnections(ownerPrincipal)).map(row => row.alias));
    const base = profile.replace("-", "_");
    let alias = base;
    for (let n = 2; taken.has(alias); n++) alias = `${base}_${n}`;
    return alias;
  }

  graphForConnection(conn: ServiceConnectionRecord): GraphOAuth {
    if (conn.authMode !== "oauth2_graph_managed" || !isGraphProfileId(conn.providerId) ||
        conn.compiledIr.serviceId !== conn.providerId || conn.compiledIr.auth.type !== "oauth2AuthorizationCode" ||
        conn.compiledIr.graphGrant === "manual") {
      throw new XenoError("graph_connection_required", "Select a verified Microsoft connection", 409);
    }
    const graph = this.graph(conn.providerId, conn.compiledIr.graphGrant ?? "code").bindSubject(conn.providerSubject, conn.compiledIr.auth);
    if (!graph.matchesAuthority(conn.compiledIr.auth) || conn.compiledIr.graphClientId !== graph.clientId ||
        conn.approvedScopes.length !== 1 || conn.approvedScopes[0] !== graph.scope ||
        conn.compiledIr.auth.allowedScopes.length !== 1 || conn.compiledIr.auth.allowedScopes[0] !== graph.scope) {
      throw new XenoError("graph_app_changed", "Register a new connection after changing the Microsoft app, tenant or profile", 409);
    }
    return graph;
  }

  private async requireStorageKey(): Promise<string> {
    const key = await this.env.secrets.get("XENO_STORAGE_KEY");
    if (!key) {
      throw new XenoError("missing_storage_key", "XENO_STORAGE_KEY is required", 500);
    }
    return key;
  }

  async encryptPayloadForConnection(
    meta: {
      ownerPrincipal: string;
      connectionId: string;
      providerId: string;
      providerSubject: string;
    },
    payload: StoredConnectionCredentialPayload
  ): Promise<string> {
    return this.sealConnectionData(meta, payload);
  }

  async sealConnectionData(meta: Parameters<typeof buildConnectionCredentialAad>[0], data: unknown): Promise<string> {
    const key = await this.requireStorageKey();
    const aadCrypto = requireAadCrypto(this.env.crypto);
    return aadCrypto.encryptSecretWithAad(JSON.stringify(data), key, buildConnectionCredentialAad(meta));
  }

  async openConnectionData<T>(meta: Parameters<typeof buildConnectionCredentialAad>[0], encrypted: string): Promise<T> {
    const key = await this.requireStorageKey();
    const aadCrypto = requireAadCrypto(this.env.crypto);
    return JSON.parse(await aadCrypto.decryptSecretWithAad(encrypted, key, buildConnectionCredentialAad(meta))) as T;
  }

  async decryptPayloadForConnection(conn: ServiceConnectionRecord): Promise<StoredConnectionCredentialPayload | null> {
    return conn.encryptedCredentialJson ? this.openConnectionData(conn, conn.encryptedCredentialJson) : null;
  }

  async listPublicConnections(ownerPrincipal: string): Promise<PublicConnectionSummary[]> {
    return (await this.cpStore.listConnections(ownerPrincipal)).map(conn => this.describeConnection(conn));
  }

  describeConnection(conn: ServiceConnectionRecord): PublicConnectionSummary {
    const probe = conn.status === "active" && conn.encryptedCredentialJson &&
      (conn.credentialExpiresAtMs === null || conn.credentialExpiresAtMs > this.env.clock.nowMs()) && identityProbe(conn);
    return { ...sanitizeConnectionForDisplay(conn), ...(probe ? { verificationUrl: probe.origin + probe.path } : {}) };
  }

  /**
   * Add a new arbitrary OpenAPI/Swagger service connection (supporting multiple accounts of the
   * same provider). Defaults strictly to read-only unless policy explicitly approves writes.
   */
  async addConnection(input: ConnectionRegistration): Promise<PublicConnectionSummary> {
    if (input.graphDeviceTicket || input.graphGrant || (input.authModeOverride === ACADEMIC_MODE || input.authModeOverride === ZENODO_MODE) || input.authModeOverride === "oauth2_graph_managed" || input.authModeOverride === "zotero_personal_read" ||
        (input.policy?.auth?.type === "oauth2AuthorizationCode" && input.policy.auth.clientIdSecretRef === "MS_GRAPH_CLIENT_ID")) {
      throw new XenoError("verified_onboarding_required", "Use the provider onboarding flow", 400);
    }
    return this.registerConnection(input);
  }

  private async registerConnection(input: ConnectionRegistration): Promise<PublicConnectionSummary> {

    if (!isValidConnectionAliasProved(input.alias)) {
      throw new XenoError(
        "invalid_connection_alias",
        "Alias must match ^[a-z][a-z0-9_]{1,31}$ and must not contain '__'",
        400
      );
    }
    if (!input.providerSubject || input.providerSubject.length > 256 || /[\x00-\x1f\x7f]/.test(input.providerSubject)) {
      throw new XenoError("invalid_provider_subject", "Valid non-empty providerSubject is required", 400);
    }

    const compiled = compileOpenApiToIR(input.specInput, input.policy, input.specFormat ?? "auto");
    let compiledIr = compiled;
    if (input.graphGrant === "manual") {
      compiledIr = { ...compiled, graphGrant: input.graphGrant };
    } else if (input.authModeOverride === "oauth2_graph_managed") {
      compiledIr = { ...compiled, graphClientId: input.initialCredential?.oauthClientId,
        ...(input.graphDeviceTicket ? { graphGrant: "device" } : {}) };
    }
    const connectionId = input.connectionId ?? `conn_${bytesToHex(this.env.crypto.randomBytes(8))}`;
    const authMode = input.authModeOverride ?? CONNECTION_AUTH_MODES[compiledIr.auth.type];

    if ((compiledIr.auth.type === "apiKeyAuthorization") !== (authMode === "api_key_authorization")) {
      throw new XenoError("invalid_auth_policy", "Raw Authorization connection auth mode must match the compiled policy", 400);
    }

    const approvedScopes =
      compiledIr.auth.type === "oauth2AuthorizationCode"
        ? [...compiledIr.auth.allowedScopes]
        : [...compiledIr.supportedScopes];

    const credential = input.graphGrant === "manual" && input.initialCredential
      ? { ...input.initialCredential, grantedScopes: approvedScopes } : input.initialCredential;
    if (compiledIr.operations.some(op => op.batchEffect) && !credential) {
      throw new XenoError("connection_credential_missing", "Batch effects require a vault credential", 400);
    }
    if ("secretRef" in compiledIr.auth && compiledIr.auth.secretRef === IMPORT_VAULT_SECRET_REF && !credential) {
      throw new XenoError("connection_credential_missing", "Imported connection requires a vault credential", 400);
    }
    let encryptedCredentialJson: string | null = null;
    if (credential != null) {
      if (compiledIr.auth.type === "apiKeyAuthorization") {
        validateRawAuthorizationConnectionCredential(credential, approvedScopes);
      } else if (!isScopeSubset(credential.grantedScopes, approvedScopes)) {
        throw new XenoError(
          "scope_escalation_forbidden",
          "Initial credential scopes exceed policy-approved scopes",
          400
        );
      }
      encryptedCredentialJson = await this.encryptPayloadForConnection(
        {
          ownerPrincipal: input.ownerPrincipal,
          connectionId,
          providerId: compiledIr.serviceId,
          providerSubject: input.providerSubject
        },
        credential
      );
    }

    const saved = await this.cpStore.createConnection({
      connectionId,
      ownerPrincipal: input.ownerPrincipal,
      alias: input.alias,
      providerId: compiledIr.serviceId,
      displayName: (input.displayName ?? `${compiledIr.serviceId} (${input.alias})`).trim(),
      providerSubject: input.providerSubject,
      authMode,
      compiledIr,
      approvedScopes,
      encryptedCredentialJson,
      credentialExpiresAtMs: input.credentialExpiresAtMs ?? null,
      expectedOwnerGeneration: input.expectedOwnerGeneration,
      expectedOwnerSessionHash: input.expectedOwnerSessionHash,
      graphDeviceTicket: input.graphDeviceTicket,
      expectedZoteroSettingsRevision: input.expectedZoteroSettingsRevision,
      now: () => this.env.clock.nowMs(),
      nowMs: this.env.clock.nowMs()
    });

    this.env.logger.info("control_plane_connection_added", {
      connectionId: saved.connectionId,
      ...(!input.graphDeviceTicket && !input.graphGrant ? { alias: saved.alias } : {}),
      providerId: saved.providerId,
      toolCount: saved.compiledIr.operations.length
    });
    return sanitizeConnectionForDisplay(saved);
  }

  /**
   * Idempotent migration of a legacy single-owner deployment into the Multi-Service Control Plane.
   * Preserves owner principal, service, providerSubject, and revocationGeneration without
   * lowering epoch or escalating scopes; re-encrypts legacy v1 API key with connection-bound AAD.
   */
  async migrateLegacySingleOwner(options?: { allowWrite?: boolean }): Promise<PublicConnectionSummary> {
    const owner = await this.env.store.getOwner();
    if (!owner) {
      throw new XenoError("owner_not_enrolled", "Cannot migrate before an owner is enrolled", 409);
    }
    const existing = await this.cpStore.listConnections(owner.principal);
    const canonical = existing.find((connection) => connection.providerId === owner.service &&
      connection.providerSubject === `${owner.service}:${owner.zoteroUserId}` &&
      (owner.service === "zotero" ? connection.authMode === "oauth1_zotero" &&
        connection.compiledIr.baseOrigin === "https://api.zotero.org" &&
        connection.compiledIr.basePath === `/users/${owner.zoteroUserId}` : connection.authMode === "none"));
    if (canonical) return sanitizeConnectionForDisplay(canonical);

    const connectionId = `conn_${bytesToHex(this.env.crypto.randomBytes(8))}`;
    const storageKey = await this.requireStorageKey();
    const isZotero = owner.service === "zotero";
    let compiledIr: CompiledServiceIR;
    let encryptedCredentialJson: string | null = null;

    if (isZotero) {
      const zoteroSpec = createZoteroDeclarativeOpenApiSpec(owner.zoteroUserId);
      const zoteroPolicy = options?.allowWrite
        ? createZoteroDeclarativeFullPolicy(owner.zoteroUserId)
        : createZoteroDeclarativeReadPolicy(owner.zoteroUserId);
      compiledIr = compileOpenApiToIR(zoteroSpec, zoteroPolicy);
      if (owner.encryptedApiKey && owner.encryptedApiKey.startsWith("v1:")) {
        const plainApiKey = await this.env.crypto.decryptSecret(owner.encryptedApiKey, storageKey);
        encryptedCredentialJson = await this.encryptPayloadForConnection(
          {
            ownerPrincipal: owner.principal,
            connectionId,
            providerId: "zotero",
            providerSubject: `zotero:${owner.zoteroUserId}`
          },
          {
            apiKey: plainApiKey,
            grantedScopes: [...compiledIr.supportedScopes]
          }
        );
      }
    } else {
      // Minimal read-only placeholder IR if legacy owner used a non-Zotero custom adapter
      compiledIr = {
        irVersion: "xeno-ir-v1",
        serviceId: owner.service,
        sourceSpecVersion: "openapi-3.1",
        baseOrigin: "https://api.example.invalid",
        basePath: "",
        auth: { type: "none" },
        staticHeaders: {},
        respectBackoffHeaders: false,
        supportedScopes: [`${owner.service}:read`],
        readScopes: [`${owner.service}:read`],
        writeScopes: [],
        egressRules: [],
        oauthTokenEgressRules: [],
        operations: []
      };
    }

    const defaultAlias = isZotero ? "zotero_primary" : `${owner.service.replace(/-/g, "_")}_primary`;
    const alias = existing.some((row) => row.alias === defaultAlias)
      ? `legacy_${connectionId.slice(5)}` : defaultAlias;
    const saved = await this.cpStore.createConnection({
      connectionId,
      ownerPrincipal: owner.principal,
      alias,
      providerId: owner.service,
      displayName: `${owner.zoteroUsername} (migrated)`,
      providerSubject: isZotero ? `zotero:${owner.zoteroUserId}` : `${owner.service}:${owner.zoteroUserId}`,
      authMode: isZotero ? "oauth1_zotero" : "none",
      compiledIr,
      approvedScopes: [...compiledIr.supportedScopes],
      encryptedCredentialJson,
      credentialExpiresAtMs: null,
      connectionGeneration: owner.revocationGeneration,
      expectedOwnerGeneration: owner.revocationGeneration,
      status: "active",
      nowMs: this.env.clock.nowMs()
    });
    this.env.logger.info("control_plane_legacy_migrated", {
      connectionId: saved.connectionId,
      providerId: saved.providerId,
      connectionGeneration: saved.connectionGeneration
    });
    return sanitizeConnectionForDisplay(saved);
  }

  /**
   * Perform per-connection OAuth 2.0 refresh token exchange with strict atomic CAS,
   * subject preservation, and scope-escalation blocking. Marks `needs_reauth` on failure.
   */
  async refreshConnectionOAuth2(
    connectionId: string,
    ownerPrincipal: string,
    expectedOwnerGeneration?: number
  ): Promise<PublicConnectionSummary> {
    assertValidConnectionId(connectionId);
    const conn = await this.cpStore.getConnection(connectionId);
    if (!conn || conn.ownerPrincipal !== ownerPrincipal || conn.status === "deleted") {
      throw new XenoError("connection_not_found", "Connection not found", 404);
    }
    if (conn.compiledIr.graphGrant === "manual") {
      throw new XenoError("graph_access_manual", "Replace the Microsoft Graph Access Token in Connected Services", 400);
    }
    if (conn.status !== "active") {
      throw new XenoError("connection_inactive", `Connection '${connectionId}' is ${conn.status}`, 409);
    }
    if (conn.authMode === "oauth2_graph_managed") {
      const owner = await this.requireRefreshOwner(conn, expectedOwnerGeneration);
      const refreshed = await this.refreshGraph(conn, owner.revocationGeneration);
      await this.requireRefreshOwner(refreshed, owner.revocationGeneration);
      return sanitizeConnectionForDisplay(refreshed);
    }
    if (conn.authMode !== "oauth2_authorization_code" || conn.compiledIr.auth.type !== "oauth2AuthorizationCode") {
      throw new XenoError(
        "refresh_unsupported_for_auth_mode",
        `Refresh is only supported for oauth2_authorization_code connections`,
        400
      );
    }
    const owner = await this.requireRefreshOwner(conn, expectedOwnerGeneration);
    const payload = await this.decryptPayloadForConnection(conn);
    if (!payload || !payload.refreshToken) {
      await this.cpStore.markConnectionNeedsReauth(conn.connectionId, conn.credentialVersion,
        this.env.clock.nowMs(), conn.connectionGeneration, owner.revocationGeneration);
      throw new XenoError("missing_refresh_token", "No refresh token stored; reconnect required", 401);
    }

    const authCfg = conn.compiledIr.auth;
    const clientId = await this.env.secrets.get(authCfg.clientIdSecretRef);
    if (!clientId) {
      throw new XenoError("missing_client_id", `Secret '${authCfg.clientIdSecretRef}' not configured`, 500);
    }
    const clientSecret = authCfg.clientSecretRef
      ? await this.env.secrets.get(authCfg.clientSecretRef)
      : undefined;

    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: payload.refreshToken,
      client_id: clientId
    });
    if (clientSecret) form.set("client_secret", clientSecret);

    const tokenTransport = this.env.connectionHttp?.(conn.compiledIr.oauthTokenEgressRules) ?? this.env.http;
    const tokenRes = await tokenTransport.send({
      url: authCfg.tokenUrl,
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString()
    });

    if (tokenRes.status !== 200) {
      await this.cpStore.markConnectionNeedsReauth(conn.connectionId, conn.credentialVersion,
        this.env.clock.nowMs(), conn.connectionGeneration, owner.revocationGeneration);
      throw new XenoError(
        "connection_refresh_failed",
        `Upstream refresh failed (HTTP ${tokenRes.status}); connection marked needs_reauth`,
        401
      );
    }

    const tokJson = JSON.parse(tokenRes.bodyText) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
      subject?: string;
    };
    if (!tokJson.access_token || typeof tokJson.expires_in !== "number" || tokJson.expires_in <= 0) {
      await this.cpStore.markConnectionNeedsReauth(conn.connectionId, conn.credentialVersion,
        this.env.clock.nowMs(), conn.connectionGeneration, owner.revocationGeneration);
      throw new XenoError("invalid_refresh_response", "Malformed upstream refresh token response", 502);
    }

    const returnedScopes = tokJson.scope
      ? tokJson.scope.trim().split(/\s+/).filter(Boolean)
      : [...payload.grantedScopes];
    const presentedSubject =
      typeof tokJson.subject === "string" && tokJson.subject.length > 0
        ? tokJson.subject
        : conn.providerSubject;

    const nowMs = this.env.clock.nowMs();
    const nextEncrypted = await this.encryptPayloadForConnection(
      {
        ownerPrincipal: conn.ownerPrincipal,
        connectionId: conn.connectionId,
        providerId: conn.providerId,
        providerSubject: conn.providerSubject
      },
      {
        accessToken: tokJson.access_token,
        refreshToken: tokJson.refresh_token ?? payload.refreshToken,
        grantedScopes: returnedScopes
      }
    );

    const cas = await this.cpStore.commitConnectionRefreshCas({
      connectionId: conn.connectionId,
      expectedVersion: conn.credentialVersion,
      expectedGeneration: conn.connectionGeneration,
      expectedOwnerGeneration: owner.revocationGeneration,
      presentedSubject,
      presentedScopes: returnedScopes,
      encryptedCredentialJson: nextEncrypted,
      credentialExpiresAtMs: nowMs + Math.floor(tokJson.expires_in) * 1000,
      nowMs
    });
    if (!cas.ok) {
      throw new XenoError(cas.reason, `Connection refresh CAS rejected (${cas.reason})`, 409);
    }
    return sanitizeConnectionForDisplay(cas.record);
  }

  private async replaceVerifiedCredential(owner: OwnerBinding, sessionHash: string, expected: ServiceConnectionRecord,
    subject: string, credential: StoredConnectionCredentialPayload, expiresAtMs: number | null = null,
    graphDeviceTicket?: GraphDeviceTicket, expectedZoteroSettingsRevision?: number) {
    if (subject !== expected.providerSubject) {
      throw new XenoError("provider_subject_mismatch", "Different account. Register a new connection using Duplicate.", 403);
    }
    const encryptedCredentialJson = await this.encryptPayloadForConnection(expected, credential);
    const saved = await this.cpStore.reconnectConnectionCredential({
      connectionId: expected.connectionId, ownerPrincipal: owner.principal, expectedOwnerGeneration: owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, expectedGeneration: expected.connectionGeneration, expectedVersion: expected.credentialVersion,
      presentedSubject: subject, presentedScopes: credential.grantedScopes, encryptedCredentialJson, graphDeviceTicket,
      expectedZoteroSettingsRevision, now: () => this.env.clock.nowMs(),
      credentialExpiresAtMs: expiresAtMs, nowMs: this.env.clock.nowMs()
    });
    if (!saved.ok) throw new XenoError(saved.reason, "Connection changed during authorization. Start again.", 409);
    return sanitizeConnectionForDisplay(saved.record);
  }

  async connectZenodo(owner: OwnerBinding, sessionHash: string): Promise<PublicConnectionSummary> {
    if (!this.cpStore.academicRate || !this.env.connectionHttp) {
      throw new XenoError("zenodo_host_unsupported", "This host does not support Zenodo public metadata.", 501);
    }
    const existing = (await this.cpStore.listConnections(owner.principal)).find((row) => row.authMode === ZENODO_MODE);
    if (existing) return sanitizeConnectionForDisplay(existing);
    return this.registerConnection({
      ownerPrincipal: owner.principal, expectedOwnerGeneration: owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, alias: "zenodo_public", displayName: "Zenodo public records",
      providerSubject: ZENODO_SUBJECT, specInput: zenodoSpec, policy: zenodoPolicy, authModeOverride: ZENODO_MODE
    });
  }

  async readAcademicSettings(conn: ServiceConnectionRecord): Promise<AcademicSettings> {
    try {
      const payload = await this.decryptPayloadForConnection(conn);
      if (conn.authMode === ACADEMIC_MODE && conn.providerId === academicPolicy.serviceId &&
          conn.providerSubject === ACADEMIC_SUBJECT && payload?.grantedScopes.includes(ACADEMIC_SCOPE)) {
        return academicSettings(payload.academic);
      }
    } catch {
      // Vault errors can contain private input.
    }
    throw new XenoError("academic_settings_unavailable", "Academic Search settings could not be read.", 500);
  }

  async connectAcademic(owner: OwnerBinding, sessionHash: string, alias: string, input: AcademicSettings,
    expected?: ServiceConnectionRecord): Promise<PublicConnectionSummary> {
    if (!this.cpStore.academicRate || !this.env.connectionHttp) {
      throw new XenoError("academic_host_unsupported", "This host does not support Academic Search.", 501);
    }
    const settings = academicSettings(input);
    if (Object.values(settings).some(value => alias.includes(value))) {
      throw new XenoError("invalid_connection_alias", "Choose an alias separate from the credentials.", 400);
    }
    const credential = { academic: settings, grantedScopes: [ACADEMIC_SCOPE] };
    if (expected) {
      if (expected.authMode !== ACADEMIC_MODE || expected.providerId !== academicPolicy.serviceId ||
          expected.providerSubject !== ACADEMIC_SUBJECT || expected.ownerPrincipal !== owner.principal ||
          expected.status !== "active") {
        throw new XenoError("academic_connection_required", "Select an active Academic Search connection.", 409);
      }
      return this.replaceVerifiedCredential(owner, sessionHash, expected, ACADEMIC_SUBJECT, credential);
    }
    return this.registerConnection({
      ownerPrincipal: owner.principal, expectedOwnerGeneration: owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, alias, displayName: "Academic Search", providerSubject: ACADEMIC_SUBJECT,
      specInput: academicSpec, policy: academicPolicy, initialCredential: credential, authModeOverride: ACADEMIC_MODE
    });
  }

  async rotateKey(owner: OwnerBinding, sessionHash: string, conn: ServiceConnectionRecord, key: string,
    scopes?: readonly string[], expiresAtMs?: number) {
    if (conn.ownerPrincipal !== owner.principal || conn.status !== "active" ||
        !identityProbe(conn)) return newConnectionRequired();
    const previous = await this.decryptPayloadForConnection(conn);
    if (!previous || (conn.credentialExpiresAtMs !== null && conn.credentialExpiresAtMs <= this.env.clock.nowMs())) {
      return newConnectionRequired();
    }
    const effective = scopes ?? previous.grantedScopes;
    if (!isScopeSubset(effective, previous.grantedScopes) || !isScopeSubset(effective, conn.approvedScopes)) {
      throw new XenoError("scope_escalation_forbidden", "Rotation cannot add scopes", 403);
    }
    const next = freshCredential(conn.compiledIr.auth, key, effective);
    if (!next || JSON.stringify([conn.alias, conn.displayName, conn.providerSubject, conn.compiledIr]).includes(JSON.stringify(key).slice(1, -1))) {
      throw new XenoError("invalid_credential", "Keep credentials separate from account metadata", 400);
    }
    await verifySameAccount(this.env, conn, previous, next);
    return this.replaceVerifiedCredential(owner, sessionHash, conn, conn.providerSubject, next, expiresAtMs);
  }

  async connectZotero(owner: OwnerBinding, sessionHash: string, alias: string, key: string, expectedUserId?: string,
    expected?: ServiceConnectionRecord, settings?: { revision: number; check: () => Promise<unknown>; beforeDispatch: () => void }): Promise<PublicConnectionSummary> {
    if (key && alias.includes(key)) {
      throw new XenoError("invalid_credential", "Keep credentials separate from the alias", 400);
    }
    const verified = await verifyZoteroPersonalKey(this.env, key, settings?.beforeDispatch);
    if (expectedUserId !== undefined && verified.userId !== expectedUserId) {
      throw new XenoError("provider_subject_mismatch", "Zotero returned a different personal library", 403);
    }
    if (settings) await settings.check();
    const credential = { apiKey: key, grantedScopes: ["zotero:read"], notesAccess: verified.notesAccess };
    if (expected) {
      if (expected.authMode !== "zotero_personal_read" || expected.providerId !== "zotero") return newConnectionRequired();
      return this.replaceVerifiedCredential(owner, sessionHash, expected, `zotero:${verified.userId}`, credential,
        null, undefined, settings?.revision);
    }
    return this.registerConnection({
      ownerPrincipal: owner.principal, expectedOwnerGeneration: owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, alias, displayName: "Zotero personal library", providerSubject: `zotero:${verified.userId}`,
      specInput: createZoteroDeclarativeOpenApiSpec(verified.userId),
      policy: createZoteroDeclarativeReadPolicy(verified.userId, IMPORT_VAULT_SECRET_REF),
      initialCredential: credential,
      expectedZoteroSettingsRevision: settings?.revision,
      authModeOverride: "zotero_personal_read"
    });
  }

  async connectGraphAccessToken(owner: OwnerBinding, sessionHash: string, alias: string, profile: string,
    token: string, expected?: ServiceConnectionRecord): Promise<PublicConnectionSummary> {
    if (!isGraphProfileId(profile) || (expected && (!isGraphAccessConnection(expected) ||
        expected.ownerPrincipal !== owner.principal || expected.providerId !== profile ||
        (expected.status !== "active" && expected.status !== "needs_reauth")))) {
      throw new XenoError("graph_profile_mismatch", "Select the Microsoft profile for this Access Token connection", 400);
    }
    alias ||= await this.chooseGraphAlias(owner.principal, profile);
    if (!isValidConnectionAliasProved(alias) || (token && alias.includes(token))) {
      throw new XenoError("invalid_connection_alias", "Choose a separate, valid connection alias", 400);
    }
    const verified = await verifyGraphAccessToken(this.env, profile, token);
    if (expected) {
      return this.replaceVerifiedCredential(owner, sessionHash, expected, verified.subject,
        { accessToken: token, grantedScopes: expected.approvedScopes }, verified.expiresAtMs);
    }
    const { spec, policy } = graphAccessProfile(profile);
    return this.registerConnection({
      ownerPrincipal: owner.principal, expectedOwnerGeneration: owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, alias, displayName: GRAPH_PROFILES[profile].name, providerSubject: verified.subject,
      specInput: spec, policy, initialCredential: { accessToken: token, grantedScopes: [] },
      credentialExpiresAtMs: verified.expiresAtMs, authModeOverride: "oauth2_graph_managed", graphGrant: "manual"
    });
  }

  async completeGraph(
    owner: OwnerBinding, sessionHash: string, graph: GraphOAuth, connectionId: string, alias: string,
    result: Awaited<ReturnType<GraphOAuth["exchange"]>>,
    expected?: ServiceConnectionRecord, graphDeviceTicket?: GraphDeviceTicket
  ): Promise<PublicConnectionSummary> {
    if ((graph.grant === "device") !== Boolean(graphDeviceTicket) || result.payload.oauthClientId !== graph.clientId || result.payload.grantedScopes.length !== 1 ||
        result.payload.grantedScopes[0] !== graph.scope) {
      throw new XenoError("graph_profile_mismatch", "Microsoft authorization did not grant the selected profile", 403);
    }
    if (expected) {
      if (this.graphForConnection(expected).grant !== graph.grant || expected.providerId !== graph.profileId ||
          expected.connectionId !== connectionId) {
        return newConnectionRequired();
      }
      return this.replaceVerifiedCredential(owner, sessionHash, expected, result.subject, result.payload, result.expiresAtMs, graphDeviceTicket);
    }
    const { spec, policy } = graph.bindSubject(result.subject).profile();
    return this.registerConnection({
      ownerPrincipal: owner.principal, expectedOwnerGeneration: owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, connectionId, alias, displayName: GRAPH_PROFILES[graph.profileId].name, providerSubject: result.subject,
      specInput: spec, policy, initialCredential: result.payload,
      credentialExpiresAtMs: result.expiresAtMs, authModeOverride: "oauth2_graph_managed", graphDeviceTicket
    });
  }

  private async requireRefreshOwner(conn: ServiceConnectionRecord, expectedGeneration?: number): Promise<OwnerBinding> {
    const owner = await this.env.store.getOwner();
    if (owner?.principal !== conn.ownerPrincipal ||
        (expectedGeneration !== undefined && owner.revocationGeneration !== expectedGeneration)) {
      throw new XenoError("owner_generation_changed", "Owner authorization changed", 409);
    }
    return owner;
  }

  private refreshGraph(conn: ServiceConnectionRecord, ownerGeneration: number): Promise<ServiceConnectionRecord> {
    const key = `${conn.connectionId}:${conn.connectionGeneration}:${conn.credentialVersion}:${ownerGeneration}`;
    const running = this.refreshes.get(key);
    if (running) return running;
    const refresh = this.exchangeGraphRefresh(conn, ownerGeneration).finally(() => this.refreshes.delete(key));
    this.refreshes.set(key, refresh);
    return refresh;
  }

  private async exchangeGraphRefresh(conn: ServiceConnectionRecord, ownerGeneration: number): Promise<ServiceConnectionRecord> {
    const graph = this.graphForConnection(conn);
    const payload = await this.decryptPayloadForConnection(conn);
    if (!payload?.refreshToken || payload.oauthClientId !== graph.clientId ||
        payload.grantedScopes.length !== 1 || payload.grantedScopes[0] !== graph.scope) {
      throw new XenoError("graph_reconnect_required", "Reconnect this connection with the configured Microsoft app", 401);
    }
    await this.requireRefreshOwner(conn, ownerGeneration);
    const current = await this.cpStore.getConnection(conn.connectionId);
    if (!current || current.status !== "active" || current.connectionGeneration !== conn.connectionGeneration) {
      throw new XenoError("stale_connection", "Connection changed before refresh", 409);
    }
    if (current.credentialVersion !== conn.credentialVersion) return current;
    let result;
    try {
      result = await graph.exchange({ refreshToken: payload.refreshToken, expectedSubject: conn.providerSubject },
        () => this.cpStore.assertGraphRefreshAuthority(conn, ownerGeneration, this.env.clock.nowMs()));
    } catch (error) {
      if (error instanceof XenoError && error.code === "graph_invalid_grant") {
        const marked = await this.cpStore.markConnectionNeedsReauth(conn.connectionId, conn.credentialVersion,
          this.env.clock.nowMs(), conn.connectionGeneration, ownerGeneration);
        if (!marked) throw new XenoError("stale_connection", "Connection or owner authorization changed during refresh", 409);
      }
      throw error;
    }
    const committed = await this.cpStore.commitConnectionRefreshCas({
      connectionId: conn.connectionId, expectedVersion: conn.credentialVersion,
      expectedGeneration: conn.connectionGeneration, expectedOwnerGeneration: ownerGeneration,
      presentedSubject: result.subject, presentedScopes: result.payload.grantedScopes,
      encryptedCredentialJson: await this.encryptPayloadForConnection(conn, result.payload),
      credentialExpiresAtMs: result.expiresAtMs, nowMs: this.env.clock.nowMs()
    });
    if (!committed.ok) throw new XenoError(committed.reason, "Connection changed during refresh", 409);
    return committed.record;
  }

  async graphCredential(conn: ServiceConnectionRecord, ownerGeneration: number, refresh = true): Promise<{
    conn: ServiceConnectionRecord; token: string; grantedScopes: readonly string[];
  }> {
    if (conn.status !== "active") throw new XenoError("connection_inactive", "Select an active Microsoft connection", 409);
    const manual = conn.compiledIr.graphGrant === "manual";
    if (manual && !isGraphAccessConnection(conn)) throw new XenoError("graph_connection_required", "Select a verified Microsoft connection", 409);
    const graph = manual ? null : this.graphForConnection(conn);
    await this.requireRefreshOwner(conn, ownerGeneration);
    if (manual && !graphAccessLeaseLiveProved(this.env.clock.nowMs(), conn.credentialExpiresAtMs)) {
      return this.rejectGraphAccessToken(conn, ownerGeneration);
    }
    const current = refresh && !manual && (conn.credentialExpiresAtMs ?? 0) <= this.env.clock.nowMs() + 30_000
      ? await this.refreshGraph(conn, ownerGeneration) : conn;
    const payload = await this.decryptPayloadForConnection(current);
    await this.requireRefreshOwner(conn, ownerGeneration);
    const latest = await this.cpStore.getConnection(conn.connectionId);
    if (!latest || latest.status !== "active" || latest.connectionGeneration !== conn.connectionGeneration ||
        latest.credentialVersion !== current.credentialVersion) {
      throw new XenoError("stale_connection", "Connection changed during credential acquisition", 409);
    }
    if (manual) {
      if (!graphAccessLeaseLiveProved(this.env.clock.nowMs(), latest.credentialExpiresAtMs)) {
        return this.rejectGraphAccessToken(latest, ownerGeneration);
      }
      if (!payload || !isGraphAccessToken(payload.accessToken) || payload.oauthClientId !== undefined ||
          payload.refreshToken !== undefined || !isScopeSubset(payload.grantedScopes, latest.approvedScopes) ||
          !isScopeSubset(latest.approvedScopes, payload.grantedScopes)) {
        throw new XenoError("graph_access_replace_required", "Replace the Microsoft Graph Access Token in Connected Services", 401);
      }
      return { conn: latest, token: payload.accessToken, grantedScopes: payload.grantedScopes };
    }
    if (!graph || !payload?.accessToken || payload.oauthClientId !== graph.clientId ||
        payload.grantedScopes.length !== 1 || payload.grantedScopes[0] !== graph.scope) {
      throw new XenoError("graph_reconnect_required", "Reconnect this connection with the configured Microsoft app", 401);
    }
    return { conn: latest, token: payload.accessToken, grantedScopes: payload.grantedScopes };
  }

  async rejectGraphAccessToken(conn: ServiceConnectionRecord, ownerGeneration: number): Promise<never> {
    const marked = isGraphAccessConnection(conn) && await this.cpStore.markConnectionNeedsReauth(
      conn.connectionId, conn.credentialVersion, this.env.clock.nowMs(), conn.connectionGeneration, ownerGeneration
    );
    if (!marked) throw new XenoError("stale_connection", "Connection changed during Microsoft Graph access", 409);
    throw new XenoError("graph_access_replace_required", "Replace the Microsoft Graph Access Token in Connected Services", 401);
  }

  /**
   * Collect all valid downstream connection-scoped grant strings for an owner's active connections
   * (used by `/oauth/authorize` and `/oauth/token` so explicit consent can grant specific connections).
   */
  async listGrantableConnectionScopes(
    ownerPrincipal: string,
    restrictToConnectionId?: string
  ): Promise<{
    allowedScopes: string[];
    defaultReadScopes: string[];
    writeScopes: string[];
    descriptions: Record<string, string>;
  }> {
    const conns = await this.cpStore.listConnections(ownerPrincipal);
    const allowedScopes: string[] = [];
    const defaultReadScopes: string[] = [];
    const writeScopes: string[] = [];
    const descriptions: Record<string, string> = {};

    for (const conn of conns) {
      if (conn.status !== "active") continue;
      if (conn.compiledIr.graphGrant === "manual" &&
          !graphAccessLeaseLiveProved(this.env.clock.nowMs(), conn.credentialExpiresAtMs)) continue;
      if (restrictToConnectionId && conn.connectionId !== restrictToConnectionId) continue;
      const writeSet = new Set(conn.compiledIr.writeScopes);
      for (const baseScope of conn.compiledIr.supportedScopes) {
        const formatted = formatConnectionScopeGrant(
          conn.connectionId,
          conn.connectionGeneration,
          baseScope
        );
        allowedScopes.push(formatted);
        if (writeSet.has(baseScope)) {
          writeScopes.push(formatted);
        } else {
          defaultReadScopes.push(formatted);
        }
        descriptions[formatted] = `${conn.alias} (${conn.providerId}, subject ${conn.providerSubject}) — ${baseScope}`;
      }
    }
    return { allowedScopes, defaultReadScopes, writeScopes, descriptions };
  }

  /**
   * Build a dynamic ServiceAdapter for EITHER:
   *   - Unified `/mcp` (`targetConnectionId = null`): registers ONLY active connections explicitly
   *     granted on `token.scopes`, using collision-free `${alias}__${toolName}` names!
   *   - Per-connection `/mcp/c/:connectionId` (`targetConnectionId = connId`): registers ONLY
   *     `connId`'s tools (`op.toolName`), enforcing strict single-connection isolation!
   */
  async createMcpAdapterForToken(
    owner: OwnerBinding,
    token: AuthenticatedTokenContext,
    targetConnectionId: string | null
  ): Promise<ServiceAdapter> {
    const grantedByConn = new Map<string, Array<{ generation: number; baseScope: string; rawScope: string }>>();
    for (const rawScope of token.scopes) {
      const parsed = parseConnectionScopeGrant(rawScope);
      if (!parsed) continue;
      if (targetConnectionId && parsed.connectionId !== targetConnectionId) continue;
      const list = grantedByConn.get(parsed.connectionId) ?? [];
      list.push({
        generation: parsed.connectionGeneration,
        baseScope: parsed.baseScope,
        rawScope
      });
      grantedByConn.set(parsed.connectionId, list);
    }

    const connections = await this.cpStore.listConnections(owner.principal);
    const active = new Set(connections.filter((c) => c.status === "active").map((c) => c.connectionId));
    for (const id of this.backoffs.keys()) {
      if (!active.has(id)) this.backoffs.delete(id);
    }
    const activeConns = connections.filter((c) => {
      if (c.status !== "active") return false;
      if (targetConnectionId && c.connectionId !== targetConnectionId) return false;
      const grants = grantedByConn.get(c.connectionId);
      if (!grants || grants.length === 0) return false;
      return grants.some((g) => g.generation === c.connectionGeneration);
    });

    const cp = this;
    const cpStore = this.cpStore;

    return {
      id: targetConnectionId ? `control-plane:${targetConnectionId}` : "control-plane:unified",
      supportedScopes: [...token.scopes],
      defaultReadScopes: [],
      writeScopes: [],
      authMode: "host_secret_ref",
      registerTools(mcpServer: McpServer, context: ServiceAdapterContext, verifyLiveAuthority) {
        if (targetConnectionId === null) {
          registerUnifiedBatchTools({ server: mcpServer, env: cp.env, store: cpStore, controlPlane: cp,
            connections: activeConns, owner, token, requestSignal: context.requestSignal });
        }
        for (const conn of activeConns) {
          if (conn.authMode === ZENODO_MODE) {
            if (conn.providerId === "zenodo" && conn.providerSubject === ZENODO_SUBJECT) {
              registerZenodoTools({
                server: mcpServer, conn, token, env: cp.env, store: cpStore, signal: context.requestSignal,
                name: (name) => targetConnectionId ? name : buildUnifiedToolNameProved(conn.alias, name),
                verifyLiveAuthority, failure: (error) => errorToolResult(error, context)
              });
            }
            continue;
          }
          if (conn.authMode === ACADEMIC_MODE) {
            registerAcademicTools({
              server: mcpServer, conn, token, env: cp.env, store: cpStore, signal: context.requestSignal,
              name: name => targetConnectionId ? name : buildUnifiedToolNameProved(conn.alias, name),
              verifyLiveAuthority, settings: () => cp.readAcademicSettings(conn),
              failure: error => errorToolResult(error, context)
            });
            continue;
          }
          registerConnectionBatchTools({
            server: mcpServer, env: cp.env, store: cpStore, controlPlane: cp, conn, owner, token,
            requestSignal: context.requestSignal,
            name: (localName) => targetConnectionId ? localName : buildUnifiedToolNameProved(conn.alias, localName)
          });
          if (conn.authMode === "zotero_personal_read") {
            const requiredGrant = formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, "zotero:read");
            const sharedCooldown = connectionBatchCooldown(cpStore, conn, () => context.clock.nowMs());
            const zoteroHttp = cp.env.connectionHttp?.(ZOTERO_EGRESS_RULES) ?? context.http;
            const backoff = cp.backoffs.get(conn.connectionId) ?? new ZoteroBackoffState();
            cp.backoffs.set(conn.connectionId, backoff);
            new ZoteroServiceAdapter({
              toolName: (name) => targetConnectionId ? name : buildUnifiedToolNameProved(conn.alias, name),
              credential: async () => {
                const current = await cpStore.getConnection(conn.connectionId);
                if (!current || current.ownerPrincipal !== owner.principal || current.status !== "active" ||
                    current.connectionGeneration !== conn.connectionGeneration ||
                    current.providerSubject !== conn.providerSubject) {
                  throw new XenoError("stale_connection", "Zotero connection changed", 403);
                }
                const credential = await cp.decryptPayloadForConnection(current);
                if (!credential?.apiKey || !credential.grantedScopes.includes("zotero:read")) {
                  throw new XenoError("connection_credential_missing", "Zotero read credential is missing", 401);
                }
                await verifyLiveAuthority(requiredGrant);
                const live = await cpStore.getConnection(conn.connectionId);
                if (!live || live.status !== "active" || live.connectionGeneration !== current.connectionGeneration) {
                  throw new XenoError("stale_connection", "Zotero connection changed", 403);
                }
                return { userId: current.providerSubject.slice("zotero:".length),
                  apiKey: credential.apiKey, notesAccess: credential.notesAccess === true };
              }
            }, backoff).registerTools(mcpServer, {
              ...context, http: { send: async (request) => {
                sharedCooldown?.check();
                const response = await zoteroHttp.send({
                  ...request,
                  beforeDispatch: () => {
                    request.beforeDispatch?.();
                    sharedCooldown?.check();
                  }
                });
                sharedCooldown?.observe(response.status, response.headers);
                return response;
              } }
            }, () => verifyLiveAuthority(requiredGrant));
            continue;
          }
          for (const op of conn.compiledIr.operations) {
            // Explicit opt-in makes this tool available only through the reviewed unified protocol.
            if (op.batchEffect !== undefined) continue;
            if (conn.compiledIr.graphGrant === "manual" && !graphAccessOperationAllowed(conn, op)) continue;
            const exposedToolName = targetConnectionId
              ? op.toolName
              : buildUnifiedToolNameProved(conn.alias, op.toolName);
            const requiredGrantScope = formatConnectionScopeGrant(
              conn.connectionId,
              conn.connectionGeneration,
              op.requiredScope
            );
            const inputShape = buildOperationInputShape(op);
            const strictValidator = z.object(inputShape).strict();
            const responseSchema = registeredClickUpResponseSchema(conn.compiledIr, op);
            const responseValidator = responseSchema
              ? compiledSchemaToZod(responseSchema)
              : null;

            mcpServer.registerTool(
              exposedToolName,
              {
                title: `[${conn.alias}] ${op.operationId}`,
                description: `${op.description} [connection=${conn.alias}, provider=${conn.providerId}, subject=${conn.providerSubject}]`,
                inputSchema: strictValidator,
                ...(op.effect === "read" && (op.method === "GET" || op.method === "HEAD")
                  ? { annotations: { readOnlyHint: true, destructiveHint: false } }
                  : {})
              },
              async (rawArgs) => {
                let outboundSecret: string | undefined;
                try {
                  // 1. Live downstream token + owner verification for the exact connection-scoped grant
                  const { token: liveToken, owner: liveOwner } =
                    await verifyLiveAuthority(requiredGrantScope);

                  // 2. Re-fetch live connection from SQLite/DO and verify EVERY isolation invariant via Lean-proved gate
                  let liveConn = await cpStore.getConnection(conn.connectionId);
                  const liveGrant = liveToken.scopes
                    .map(parseConnectionScopeGrant)
                    .find(g =>
                      g !== null && g.connectionId === conn.connectionId &&
                      g.connectionGeneration === conn.connectionGeneration && g.baseScope === op.requiredScope
                    );
                  const expectedAad = buildConnectionCredentialAad({
                    ownerPrincipal: liveOwner.principal,
                    connectionId: conn.connectionId,
                    providerId: conn.providerId,
                    providerSubject: conn.providerSubject
                  });
                  const liveAad = liveConn
                    ? buildConnectionCredentialAad({
                        ownerPrincipal: liveConn.ownerPrincipal,
                        connectionId: liveConn.connectionId,
                        providerId: liveConn.providerId,
                        providerSubject: liveConn.providerSubject
                      })
                    : "";

                  const dispatchGate = verifyConnectionDispatchProved({
                    ownerMatch:
                      liveConn !== null && liveConn.ownerPrincipal === liveOwner.principal,
                    connectionActive: liveConn !== null && liveConn.status === "active",
                    targetConnectionMatch:
                      targetConnectionId === null || targetConnectionId === conn.connectionId,
                    tokenExplicitlyGrantsConnection:
                      liveGrant !== undefined && liveGrant !== null,
                    connectionGenMatch:
                      liveConn !== null &&
                      liveConn.connectionGeneration === conn.connectionGeneration &&
                      liveConn.contractRevision === conn.contractRevision,
                    ownerRevocationGenMatch:
                      liveOwner.revocationGeneration === liveToken.revocationGeneration,
                    scopeAllowed: liveToken.scopes.includes(requiredGrantScope),
                    subjectMatch:
                      liveConn !== null && liveConn.providerSubject === conn.providerSubject,
                    aadMatch: liveAad === expectedAad
                  });
                  if (!dispatchGate.accept || !liveConn) {
                    throw new XenoError(
                      dispatchGate.reason,
                      `Control-plane dispatch denied (${dispatchGate.reason})`,
                      403
                    );
                  }

                  // 3. Strict closed-object input validation
                  const parsed = strictValidator.safeParse(rawArgs ?? {});
                  if (!parsed.success) {
                    throw new XenoError(
                      "invalid_tool_arguments",
                      "Tool arguments failed strict compiled schema validation",
                      400
                    );
                  }

                  const backoff = cp.backoffs.get(liveConn.connectionId);
                  if (conn.compiledIr.respectBackoffHeaders && backoff?.getRemainingSeconds(context.clock.nowMs())) {
                    throw new XenoError("upstream_backoff_active", "Upstream cooldown is active", 429);
                  }
                  // 4. Decrypt ONLY this connection's AAD-bound credential (never another account's!)
                  let managedCredential: StoredConnectionCredentialPayload | undefined;
                  const manualGraph = conn.compiledIr.graphGrant === "manual";
                  if (manualGraph && !graphAccessOperationAllowed(liveConn, op)) {
                    throw new XenoError("graph_read_denied", "This Microsoft Graph operation is outside the approved read profile", 403);
                  }
                  if (liveConn.authMode === "oauth2_graph_managed") {
                    const lease = await cp.graphCredential(liveConn, liveOwner.revocationGeneration);
                    await verifyLiveAuthority(requiredGrantScope);
                    const latest = await cpStore.getConnection(liveConn.connectionId);
                    if (!latest || latest.status !== "active" ||
                        latest.ownerPrincipal !== conn.ownerPrincipal ||
                        latest.connectionGeneration !== conn.connectionGeneration ||
                        latest.contractRevision !== conn.contractRevision ||
                        latest.connectionGeneration !== lease.conn.connectionGeneration ||
                        latest.credentialVersion !== lease.conn.credentialVersion) {
                      throw new XenoError("stale_connection", "Connection changed during credential acquisition", 409);
                    }
                    liveConn = latest;
                    managedCredential = { accessToken: lease.token, grantedScopes: lease.grantedScopes };
                  }
                  const credPayload = managedCredential ?? await cp.decryptPayloadForConnection(liveConn);
                  const headers: Record<string, string> = {
                    Accept: "application/json",
                    ...conn.compiledIr.staticHeaders
                  };
                  const irAuth = conn.compiledIr.auth;
                  if ("secretRef" in irAuth && irAuth.secretRef === IMPORT_VAULT_SECRET_REF &&
                      (!credPayload || !credPayload.grantedScopes.includes(op.requiredScope))) {
                    throw new XenoError("connection_credential_missing", "Connection vault credential or approved scope is missing", 401);
                  }
                  if (credPayload && (irAuth.type === "bearer" || irAuth.type === "apiKeyHeader" ||
                      irAuth.type === "apiKeyAuthorization") && !credPayload.grantedScopes.includes(op.requiredScope)) {
                    throw new XenoError("upstream_insufficient_scope", "Connection lacks required credential scope", 403);
                  }
                  if (irAuth.type === "bearer") {
                    const tok =
                      credPayload === null ? await readConnectionHostCredential(context.secrets, irAuth) : credPayload.accessToken;
                    outboundSecret = tok;
                    if (!tok) throw new XenoError("connection_credential_missing", "Bearer token missing", 401);
                    applyOutboundCredentialHeader(headers, { type: "bearer", token: tok });
                  } else if (irAuth.type === "apiKeyHeader" || irAuth.type === "apiKeyAuthorization") {
                    const rawAuthorization = irAuth.type === "apiKeyAuthorization";
                    const key = credPayload !== null
                      ? credPayload.apiKey
                      : await readConnectionHostCredential(context.secrets, irAuth);
                    outboundSecret = key;
                    if (!key) throw new XenoError("connection_credential_missing", "API key missing", 401);
                    if (rawAuthorization && credPayload !== null) {
                      validateRawAuthorizationConnectionCredential(credPayload, liveConn.approvedScopes);
                    }
                    applyOutboundCredentialHeader(headers, rawAuthorization
                      ? { type: "apiKeyAuthorization", apiKey: key }
                      : { type: "apiKeyHeader", headerName: irAuth.headerName, apiKey: key });
                  } else if (irAuth.type === "oauth2AuthorizationCode") {
                    if (!credPayload?.accessToken) {
                      throw new XenoError("connection_credential_missing", "OAuth 2.0 access token missing", 401);
                    }
                    if (
                      liveConn.credentialExpiresAtMs !== null &&
                      context.clock.nowMs() >= liveConn.credentialExpiresAtMs
                    ) {
                      throw new XenoError("connection_token_expired", "Connection access token expired; refresh required", 401);
                    }
                    if (!isScopeSubset(op.upstreamRequiredScopes, credPayload.grantedScopes)) {
                      throw new XenoError("upstream_insufficient_scope", "Connection lacks required upstream OAuth scope", 403);
                    }
                    outboundSecret = credPayload.accessToken;
                    applyOutboundCredentialHeader(headers, {
                      type: "bearer",
                      token: credPayload.accessToken
                    });
                  } else if (irAuth.type !== "none") {
                    throw new XenoError(
                      "unsupported_outbound_auth",
                      "Unsupported outbound credential strategy",
                      500
                    );
                  }

                  // 5. Authorize one-use DispatchCapabilityMachine & build pinned URL
                  const cap = new DispatchCapabilityMachine();
                  const allowed = cap.authorize({
                    compiledAdmissible: true,
                    downstreamAuthorized: true,
                    inputSchemaValid: true,
                    backoffActive: false,
                    upstreamCredActive: true,
                    upstreamIssuerMatch: true,
                    upstreamNowMs: context.clock.nowMs(),
                    upstreamExpiresAtMs:
                      liveConn.credentialExpiresAtMs ?? context.clock.nowMs() + 60_000,
                    upstreamScopeOk: true,
                    isWrite: op.effect === "write"
                  });
                  if (!allowed) {
                    throw new XenoError("verified_dispatch_denied", "Verified dispatch capability denied", 403);
                  }

                  const args = parsed.data as {
                    path?: Record<string, string | number>;
                    query?: Record<string, string | number | boolean | undefined>;
                    body?: unknown;
                  };
                  const targetUrl = buildPinnedOperationUrl(
                    conn.compiledIr,
                    op,
                    args.path ?? {},
                    args.query ?? {}
                  );
                  let bodyText: string | undefined;
                  if (op.requestBody !== null && args.body !== undefined) {
                    headers["Content-Type"] = "application/json";
                    bodyText = JSON.stringify(args.body);
                  }

                  if (op.fixedDeleteJsonContentType) headers["Content-Type"] = "application/json";

                  // Enforce connection-specific egress rules even over shared injected HttpTransport
                  const transport = cp.env.connectionHttp?.(conn.compiledIr.egressRules);
                  if (manualGraph && !transport) {
                    throw new XenoError("graph_transport_required", "Microsoft Graph requires a pinned host transport", 503);
                  }
                  const sharedCooldown = connectionBatchCooldown(cpStore, conn, () => context.clock.nowMs());
                  const beforeDispatch = () => {
                    cpStore.assertConnectionDispatchAuthority({
                      token: liveToken, requiredGrant: requiredGrantScope,
                      connection: liveConn, nowMs: context.clock.nowMs()
                    });
                    sharedCooldown?.check();
                  };
                  const egressGuard = transport ?? new PinnedEgressTransport({
                    rules: conn.compiledIr.egressRules,
                    fetchImpl: async (u, init) => {
                      const sent = await context.http.send({
                        url: String(u),
                        method: (init?.method ?? op.method) as "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE",
                        headers,
                        beforeDispatch,
                        ...(bodyText !== undefined ? { body: bodyText } : {})
                      });
                      return new Response([204, 205, 304].includes(sent.status) ? null : sent.bodyText, {
                        status: sent.status,
                        headers: sent.headers
                      });
                    }
                  });

                  // Check all gates here for injected transports. The pinned transports also
                  // recheck after DNS immediately before dispatch.
                  beforeDispatch();
                  let res;
                  try {
                    res = await cap.dispatchOnce(() =>
                      egressGuard.send({
                        url: targetUrl,
                        method: op.method,
                        headers,
                        beforeDispatch,
                        ...(bodyText !== undefined ? { body: bodyText } : {})
                      })
                    );
                  } catch (err) {
                    if (!(err instanceof XenoError) || err.code === "upstream_timeout" || err.code === "upstream_network_error") {
                      const outcome = cap.finalize({ transportTimedOut: true, httpStatus: 0, responseSchemaValid: false });
                      if (outcome === "write_outcome_unknown") throw new WriteOutcomeUnknownError(exposedToolName);
                    }
                    throw err;
                  }

                  sharedCooldown?.observe(res.status, res.headers);
                  if (conn.compiledIr.respectBackoffHeaders) {
                    const now = context.clock.nowMs();
                    for (const [id, state] of cp.backoffs) {
                      if (!state.getRemainingSeconds(now)) cp.backoffs.delete(id);
                    }
                    const backoffDelay = parseRetrySeconds(res.headers.get("backoff"), now);
                    const retryAfter = [429, 503].includes(res.status)
                      ? parseRetrySeconds(res.headers.get("retry-after"), now) : null;
                    if (backoffDelay !== null || retryAfter !== null) {
                      const state = cp.backoffs.get(liveConn.connectionId) ?? new ZoteroBackoffState();
                      if (backoffDelay !== null) state.recordDelaySeconds(now, backoffDelay);
                      if (retryAfter !== null) state.recordDelaySeconds(now, retryAfter);
                      cp.backoffs.set(liveConn.connectionId, state);
                    }
                  }
                  if (res.status < 200 || res.status >= 300) {
                    cap.finalize({
                      transportTimedOut: false,
                      httpStatus: res.status,
                      responseSchemaValid: false
                    });
                    if (manualGraph && res.status === 401) return await cp.rejectGraphAccessToken(liveConn, liveOwner.revocationGeneration);
                    const cls = classifyZoteroStatusProvedHelper(res.status);
                    throw new XenoError(
                      `upstream_${cls}`,
                      `Upstream API failed for '${exposedToolName}' (HTTP ${res.status})`,
                      res.status >= 400 && res.status < 500 ? res.status : 502
                    );
                  }

                  let data: unknown = null;
                  const hasJsonBody = res.bodyText.trim().length > 0;
                  if (hasJsonBody) {
                    try {
                      data = JSON.parse(res.bodyText);
                    } catch {
                      throw new XenoError("upstream_invalid_json", "Upstream returned invalid JSON", 502);
                    }
                  }
                  assertNoRawAuthorizationEcho(data, outboundSecret);
                  const rawProviderData = data;
                  const zoteroUser = op.effect === "read" && responseValidator
                    ? stockZoteroReadUser(liveConn) : null;
                  if (zoteroUser) {
                    data = projectZoteroRead(op.operationId, data, zoteroUser, args.path?.itemKey);
                  }
                  const responseValue = hasJsonBody ? data : undefined;
                  const checked = responseValidator?.safeParse(responseValue);
                  if (checked?.success) data = checked.data;
                  let citationMetadata: ReturnType<typeof projectZoteroCitationMetadata> | undefined;
                  if (checked?.success && zoteroUser &&
                      (op.operationId === "searchItems" || op.operationId === "getItem")) {
                    citationMetadata = projectZoteroCitationMetadata(
                      op.operationId, rawProviderData, zoteroUser, args.path?.itemKey
                    );
                  }
                  const outcome = cap.finalize({
                    transportTimedOut: false,
                    httpStatus: res.status,
                    responseSchemaValid: (checked?.success ?? true) && citationMetadata !== null
                  });
                  if (outcome === "response_schema_mismatch") {
                    const issues = checked && !checked.success
                      ? describeResponseIssues(checked.error, responseValue)
                      : "Zotero citation metadata failed bounded validation";
                    throw new XenoError(
                      "upstream_response_schema_mismatch",
                      `Upstream response validation failed (HTTP ${res.status}): ${issues}`,
                      502
                    );
                  }
                  if (outcome !== "ok_normalized") {
                    throw new XenoError(
                      "verified_dispatch_outcome_rejected",
                      `Upstream response validation failed (${outcome})`,
                      502
                    );
                  }

                  return jsonToolResult({
                    untrustedContent: true,
                    source: "control_plane",
                    connectionId: liveConn.connectionId,
                    connectionAlias: liveConn.alias,
                    providerId: liveConn.providerId,
                    providerSubject: liveConn.providerSubject,
                    operation: exposedToolName,
                    status: res.status,
                    data,
                    ...(citationMetadata ? { citationMetadata } : {})
                  });
                } catch (err) {
                  return errorToolResult(sanitizeRawAuthorizationError(err, outboundSecret), context);
                }
              }
            );
          }
        }
      }
    };
  }
}
