/**
 * XENO / XENOMORPH — Provider-neutral runtime MCP adapter executing a CompiledServiceIR.
 * Separates upstream credential acquisition (secret-ref or UpstreamOAuth2Manager) from
 * outbound header application (`applyOutboundCredentialHeader`) and downstream MCP OAuth 2.1.
 * Enforces live authority + per-operation scope, strict Zod input/response validation,
 * path-injection defense, fixed HTTPS origin/segment matching, optional Backoff/Retry-After
 * cooldowns, zero automatic replay, sanitized errors, and untrusted-content framing.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { ServiceAdapter, ServiceAdapterContext } from "../core/host.js";
import {
  assertValidSecretRefName,
  PinnedEgressTransport,
  type Clock,
  type EgressRule,
  type HttpFetchResponse,
  type HttpTransport
} from "../core/runtime.js";
import {
  type AuthenticatedTokenContext,
  type OwnerBinding,
  type XenoScope,
  XenoError
} from "../core/types.js";
import {
  applyOutboundCredentialHeader,
  assertNoRawAuthorizationEcho,
  sanitizeRawAuthorizationError,
  type OutboundCredentialStrategy
} from "../core/outbound-credentials.js";
import type { UpstreamOAuth2Manager } from "../core/upstream-oauth2.js";
import { ZoteroBackoffState, ZoteroRateLimitError, parseRetrySeconds } from "../services/zotero/client.js";
import { zoteroUpdateReceipt } from "../services/zotero/results.js";
import type { CompiledOperationIR, CompiledServiceIR, TrustedOperationExtension } from "./ir.js";
import { buildOperationInputShape, compiledSchemaToZod } from "./schema.js";
import { DispatchCapabilityMachine } from "../verified/effect-runtime.js";
import {
  buildZoteroCreateItemWireProved,
  buildZoteroCreateNoteWireProved
} from "../verified/proved-impl.js";
import {
  classifyZoteroStatusProvedHelper,
  isSafePathSegmentProvedHelper
} from "../verified/proved-helpers.js";
import {
  buildSafeOneNoteHtmlPageProved,
  isSafeUploadFilenameProved,
  verifyZenodoBucketUploadProved
} from "../verified/proved-bounded-ext.js";
import {
  ALLOWED_ONENOTE_ATTACHMENT_MIMES,
  buildSafeOneNoteMultipartProved,
  verifyZenodoStreamingUploadProved,
  type OneNoteAttachmentInput
} from "../verified/proved-phase10-ext.js";
import {
  MAX_STAGED_CHUNK_BYTES,
  MAX_STAGED_SESSION_TTL_MS
} from "../verified/proved-staged-streaming.js";
import {
  createStagedByteStream,
  createStagedOneNoteMultipartStream,
  decodeBase64Strict,
  isStagedUploadStore,
  sha256HexBytes
} from "../core/upload-sessions.js";

export { parseRetrySeconds } from "../services/zotero/client.js";

const ZOTERO_KEY_RE = /^[A-Za-z0-9]{4,32}$/;
const zoteroCreatorSchema = z
  .object({
    creatorType: z.string().min(1).max(64),
    firstName: z.string().max(256).optional(),
    lastName: z.string().max(256).optional(),
    name: z.string().max(256).optional()
  })
  .strict();

function makeHexWriteToken(crypto: ServiceAdapterContext["crypto"], byteLength = 16): string {
  const bytes = crypto.randomBytes(byteLength);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

function buildTrustedExtensionInputShape(ext: TrustedOperationExtension): Record<string, z.ZodTypeAny> {
  if (ext.kind === "zotero_batch_create_item") {
    return {
      itemType: z.string().min(1).max(64),
      title: z.string().min(1).max(2000),
      creators: z.array(zoteroCreatorSchema).max(50).optional(),
      abstractNote: z.string().max(20000).optional(),
      date: z.string().max(128).optional(),
      url: z.string().max(2048).optional(),
      tags: z.array(z.string().min(1).max(256)).max(50).optional(),
      collections: z.array(z.string().regex(ZOTERO_KEY_RE)).max(20).optional(),
      extra: z.string().max(10000).optional()
    };
  }
  if (ext.kind === "zotero_batch_create_note") {
    return {
      note: z.string().min(1).max(50000),
      parentItemKey: z.string().regex(ZOTERO_KEY_RE).optional(),
      tags: z.array(z.string().min(1).max(256)).max(50).optional(),
      collections: z.array(z.string().regex(ZOTERO_KEY_RE)).max(20).optional()
    };
  }
  if (ext.kind === "zotero_versioned_update_item") {
    return {
      itemKey: z.string().regex(ZOTERO_KEY_RE),
      expectedVersion: z.number().int().min(0),
      title: z.string().min(1).max(2000).optional(),
      creators: z.array(zoteroCreatorSchema).max(50).optional(),
      abstractNote: z.string().max(20000).optional(),
      date: z.string().max(128).optional(),
      url: z.string().max(2048).optional(),
      tags: z.array(z.string().min(1).max(256)).max(50).optional(),
      collections: z.array(z.string().regex(ZOTERO_KEY_RE)).max(20).optional(),
      extra: z.string().max(10000).optional()
    };
  }
  if (ext.kind === "onenote_bounded_html_page") {
    return {
      sectionId: z.string().min(1).max(128),
      title: z.string().min(1).max(ext.maxTitleChars),
      paragraphs: z.array(z.string().max(ext.maxBodyChars)).min(1).max(50),
      createdDateTime: z.string().max(64).optional()
    };
  }
  if (ext.kind === "zenodo_sandbox_bucket_upload") {
    return {
      bucketId: z.string().regex(/^[0-9a-fA-F-]{8,64}$/),
      filename: z.string().min(1).max(128),
      contentUtf8: z.string().min(1).max(ext.maxBytes)
    };
  }
  if (ext.kind === "onenote_bounded_multipart_page") {
    return {
      sectionId: z.string().min(1).max(128),
      title: z.string().min(1).max(256),
      paragraphs: z.array(z.string().max(16384)).min(1).max(50),
      attachments: z
        .array(
          z
            .object({
              filename: z.string().min(1).max(128),
              contentType: z.string().min(1).max(64),
              contentBase64: z.string().min(1).max(22000)
            })
            .strict()
        )
        .min(1)
        .max(ext.maxAttachments)
    };
  }
  if (ext.kind === "zenodo_sandbox_streaming_upload") {
    return {
      bucketId: z.string().regex(/^[0-9a-fA-F-]{8,64}$/),
      filename: z.string().min(1).max(128),
      chunksUtf8: z.array(z.string().min(1).max(ext.maxChunkBytes)).min(1).max(ext.maxChunks)
    };
  }
  return {
    itemKey: z.string().regex(ZOTERO_KEY_RE),
    expectedVersion: z.number().int().min(0),
    note: z.string().min(1).max(50000),
    tags: z.array(z.string().min(1).max(256)).max(50).optional()
  };
}

export class WriteOutcomeUnknownError extends XenoError {
  readonly outcomeUnknown = true;
  readonly noAutoReplay = true;
  constructor(opName: string) {
    super(
      "write_outcome_unknown",
      `Write operation '${opName}' timed out or disconnected after dispatch; remote mutation outcome is unknown — inspect upstream state before manual retry (no automatic replay)`,
      504
    );
  }
}

/**
 * Strictly reject path traversal, slash/backslash injection, percent-encoding smuggling,
 * query/fragment delimiters, whitespace, and control characters in path parameter values
 * via Lean-proved `isSafePathSegmentProved`.
 */
export function assertSafePathSegmentValue(raw: string | number, paramName: string): string {
  const str = String(raw);
  if (!isSafePathSegmentProvedHelper(str)) {
    throw new XenoError(
      "invalid_path_param_value",
      `Rejected unsafe path parameter '${paramName}'`,
      400
    );
  }
  return str;
}

/**
 * Build and verify the exact HTTPS request URL from the compiled IR operation template.
 * Guarantees the resolved URL stays pinned to `ir.baseOrigin` and matches `op.pathSegments` 1-to-1.
 */
export function buildPinnedOperationUrl(
  ir: CompiledServiceIR,
  op: CompiledOperationIR,
  pathValues: Record<string, string | number>,
  queryValues: Record<string, string | number | boolean | undefined>
): string {
  const builtSegments: string[] = [];
  for (const seg of op.pathSegments) {
    if (seg.kind === "literal") {
      builtSegments.push(seg.value);
    } else {
      const raw = pathValues[seg.name];
      if (raw === undefined) {
        throw new XenoError("missing_path_param", `Missing required path parameter '${seg.name}'`, 400);
      }
      const safe = assertSafePathSegmentValue(raw, seg.name);
      builtSegments.push(encodeURIComponent(safe));
    }
  }

  const pathname = `/${builtSegments.join("/")}`;
  const url = new URL(`${ir.baseOrigin}${pathname}`);

  // Defense-in-depth verification after URL parsing/normalization
  if (url.protocol !== "https:" || url.origin !== ir.baseOrigin) {
    throw new XenoError("egress_origin_violation", "Compiled request escaped pinned HTTPS origin", 500);
  }
  if (url.username || url.password || url.hash) {
    throw new XenoError("egress_url_violation", "Compiled request contained forbidden URL components", 500);
  }
  const normalizedSegments = url.pathname.split("/").slice(1);
  if (normalizedSegments.length !== builtSegments.length) {
    throw new XenoError("egress_path_violation", "Compiled request path segment count mismatch", 500);
  }
  for (let i = 0; i < op.pathSegments.length; i++) {
    const specSeg = op.pathSegments[i]!;
    if (specSeg.kind === "literal" && normalizedSegments[i] !== specSeg.value) {
      throw new XenoError("egress_path_violation", "Compiled request literal path segment mismatch", 500);
    }
  }

  // Append only explicitly compiled query parameters
  const allowedQueryNames = new Set(op.queryParams.map((q) => q.name));
  for (const [k, v] of Object.entries(queryValues)) {
    if (v === undefined) continue;
    if (!allowedQueryNames.has(k)) {
      throw new XenoError("unexpected_query_param", `Unexpected query parameter '${k}'`, 400);
    }
    url.searchParams.set(k, String(v));
  }

  return url.toString();
}

function mapCompiledUpstreamError(
  status: number,
  opName: string,
  retryAfterSeconds?: number | null
): XenoError {
  const cls = classifyZoteroStatusProvedHelper(status);
  if (cls === "bad_request") {
    return new XenoError("upstream_bad_request", `Upstream API rejected '${opName}' (HTTP 400)`, 400);
  }
  if (cls === "upstream_unauthorized") {
    return new XenoError("upstream_unauthorized", `Upstream API denied '${opName}' (HTTP ${status})`, 502);
  }
  if (cls === "not_found") {
    return new XenoError("upstream_not_found", `Upstream resource not found for '${opName}' (HTTP 404)`, 404);
  }
  if (cls === "library_locked") {
    return new XenoError("upstream_conflict", `Upstream conflict during '${opName}' (HTTP 409)`, 409);
  }
  if (cls === "version_conflict") {
    return new XenoError("upstream_precondition_failed", `Upstream precondition failed during '${opName}' (HTTP 412)`, 412);
  }
  if (status === 429 || status === 503) {
    if (retryAfterSeconds && retryAfterSeconds > 0) {
      const secs = Math.ceil(retryAfterSeconds);
      return new ZoteroRateLimitError(
        "upstream_rate_limited",
        `Upstream API requested backoff during '${opName}' (HTTP ${status}); retry after ${secs}s`,
        secs,
        status === 429 ? 429 : 503
      );
    }
    return new XenoError(
      status === 429 ? "upstream_rate_limited" : "upstream_error",
      `Upstream API failed during '${opName}' (HTTP ${status})`,
      status === 429 ? 429 : 502
    );
  }
  return new XenoError("upstream_error", `Upstream API failed during '${opName}' (HTTP ${status})`, 502);
}

function jsonToolResult(data: unknown): CallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }]
  };
}

function errorToolResult(err: unknown, context: ServiceAdapterContext): CallToolResult {
  if (err instanceof WriteOutcomeUnknownError) {
    context.logger.warn("compiled_write_outcome_unknown", { code: err.code });
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            error: err.code,
            outcomeUnknown: true,
            noAutoReplay: true,
            message: err.message
          })
        }
      ]
    };
  }
  if (err instanceof ZoteroRateLimitError) {
    context.logger.warn("compiled_tool_rate_limited", {
      code: err.code,
      httpStatus: err.httpStatus,
      retryAfterSeconds: err.retryAfterSeconds
    });
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            error: err.code,
            message: err.message,
            retryAfterSeconds: err.retryAfterSeconds
          })
        }
      ]
    };
  }
  if (err instanceof XenoError) {
    context.logger.warn("compiled_tool_error", { code: err.code, httpStatus: err.httpStatus });
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify({ error: err.code, message: err.message }) }]
    };
  }
  context.logger.error("compiled_tool_unexpected_error", {
    name: err instanceof Error ? err.name : "unknown"
  });
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({
          error: "internal_tool_error",
          message: "Compiled API operation failed safely without exposing credentials"
        })
      }
    ]
  };
}

/**
 * Create a PinnedEgressTransport strictly locked to a CompiledServiceIR's API egress rules.
 * Note: OAuth 2.0 token endpoints use separate egress rules inside UpstreamOAuth2Manager so
 * API bearer tokens are never sent to token endpoints and client secrets never go to API paths.
 */
export function createCompiledEgressTransport(
  ir: CompiledServiceIR,
  options?: {
    fetchImpl?: typeof fetch;
    maxResponseBytes?: number;
    defaultTimeoutMs?: number;
    transportFactory?: (rules: readonly EgressRule[]) => HttpTransport;
  }
): HttpTransport {
  if (options?.transportFactory) {
    return options.transportFactory(ir.egressRules);
  }
  return new PinnedEgressTransport({
    rules: ir.egressRules,
    fetchImpl: options?.fetchImpl,
    maxResponseBytes: options?.maxResponseBytes,
    defaultTimeoutMs: options?.defaultTimeoutMs
  });
}

export interface CompiledAdapterOptions {
  /** Required when ir.auth.type === "oauth2AuthorizationCode" */
  readonly upstreamOAuth2?: UpstreamOAuth2Manager;
}

export class CompiledApiServiceAdapter implements ServiceAdapter {
  readonly ir: CompiledServiceIR;
  readonly id: string;
  readonly supportedScopes: readonly XenoScope[];
  readonly defaultReadScopes: readonly XenoScope[];
  readonly writeScopes: readonly XenoScope[];
  readonly authMode = "host_secret_ref" as const;
  readonly requiredSecretRefs: readonly string[];
  private readonly upstreamOAuth2?: UpstreamOAuth2Manager;
  private readonly backoff = new ZoteroBackoffState();

  constructor(ir: CompiledServiceIR, options?: CompiledAdapterOptions) {
    if (ir.operations.some(op => op.batchEffect !== undefined)) {
      throw new XenoError("unified_batch_required", "Batch effects require the unified connection control plane", 400);
    }
    this.ir = ir;
    this.id = ir.serviceId;
    this.supportedScopes = ir.supportedScopes;
    this.defaultReadScopes = ir.readScopes;
    this.writeScopes = ir.writeScopes;
    this.upstreamOAuth2 = options?.upstreamOAuth2;

    if (ir.auth.type === "none") {
      this.requiredSecretRefs = [];
    } else if (ir.auth.type === "oauth2AuthorizationCode") {
      this.requiredSecretRefs = [
        ir.auth.clientIdSecretRef,
        ...(ir.auth.clientSecretRef ? [ir.auth.clientSecretRef] : [])
      ];
    } else {
      this.requiredSecretRefs = [ir.auth.secretRef];
    }
  }

  private recordBackoff(res: HttpFetchResponse, clock: Clock): number | null {
    if (!this.ir.respectBackoffHeaders) return null;
    const now = clock.nowMs();
    let retrySecs = parseRetrySeconds(res.headers.get("backoff"), now);
    if (retrySecs !== null) {
      this.backoff.recordDelaySeconds(now, retrySecs);
    }
    if (res.status === 429 || res.status === 503) {
      const retryAfter = parseRetrySeconds(res.headers.get("retry-after"), now);
      if (retryAfter !== null) {
        this.backoff.recordDelaySeconds(now, retryAfter);
        retrySecs = retrySecs !== null ? Math.max(retrySecs, retryAfter) : retryAfter;
      }
    }
    return retrySecs;
  }

  private async resolveOutboundCredential(
    context: ServiceAdapterContext,
    op: CompiledOperationIR
  ): Promise<{
    readonly strategy: OutboundCredentialStrategy;
    readonly upstreamNowMs: number;
    readonly upstreamExpiresAtMs: number;
    readonly upstreamIssuerMatch: boolean;
    readonly upstreamScopeOk: boolean;
  }> {
    const nowMs = context.clock.nowMs();
    if (this.ir.auth.type === "none") {
      return {
        strategy: { type: "none" },
        upstreamNowMs: nowMs,
        upstreamExpiresAtMs: nowMs + 1,
        upstreamIssuerMatch: true,
        upstreamScopeOk: true
      };
    }
    if (this.ir.auth.type === "bearer") {
      const ref = assertValidSecretRefName(this.ir.auth.secretRef);
      const token = await context.secrets.get(ref);
      if (!token) {
        throw new XenoError(
          "provider_secret_missing",
          `Host secret reference '${ref}' is not configured`,
          500
        );
      }
      return {
        strategy: { type: "bearer", token },
        upstreamNowMs: nowMs,
        upstreamExpiresAtMs: nowMs + 1,
        upstreamIssuerMatch: true,
        upstreamScopeOk: true
      };
    }
    if (this.ir.auth.type === "apiKeyHeader" || this.ir.auth.type === "apiKeyAuthorization") {
      const ref = assertValidSecretRefName(this.ir.auth.secretRef);
      const apiKey = this.ir.auth.type === "apiKeyAuthorization"
        ? await context.secrets.get(ref, { raw: true })
        : await context.secrets.get(ref);
      if (!apiKey) {
        throw new XenoError(
          "provider_secret_missing",
          `Host secret reference '${ref}' is not configured`,
          500
        );
      }
      return {
        strategy: this.ir.auth.type === "apiKeyAuthorization"
          ? { type: "apiKeyAuthorization", apiKey }
          : { type: "apiKeyHeader", headerName: this.ir.auth.headerName, apiKey },
        upstreamNowMs: nowMs,
        upstreamExpiresAtMs: nowMs + 1,
        upstreamIssuerMatch: true,
        upstreamScopeOk: true
      };
    }

    // Separate upstream OAuth 2.0 acquisition (never coupled to downstream MCP OAuth)
    if (!this.upstreamOAuth2) {
      throw new XenoError(
        "upstream_oauth2_unconfigured",
        `Compiled service '${this.ir.serviceId}' requires an UpstreamOAuth2Manager`,
        500
      );
    }
    const lease = await this.upstreamOAuth2.getValidAccessToken(op.upstreamRequiredScopes);
    return {
      strategy: { type: "bearer", token: lease.accessToken },
      upstreamNowMs: context.clock.nowMs(),
      upstreamExpiresAtMs: lease.expiresAtMs,
      upstreamIssuerMatch: this.upstreamOAuth2.config.issuer === this.ir.auth.issuer,
      upstreamScopeOk: op.upstreamRequiredScopes.every((s) => lease.grantedScopes.includes(s))
    };
  }

  registerTools(
    mcpServer: McpServer,
    context: ServiceAdapterContext,
    verifyLiveAuthority: (requiredScope: XenoScope) => Promise<{
      token: AuthenticatedTokenContext;
      owner: OwnerBinding;
    }>
  ): void {
    for (const op of this.ir.operations) {
      const ext = op.trustedExtension;
      if (
        ext !== null &&
        (ext.kind === "zenodo_sandbox_staged_stream_upload" ||
          ext.kind === "onenote_staged_multipart_page")
      ) {
        this.registerStagedStreamingTools(mcpServer, context, verifyLiveAuthority, op, ext);
        continue;
      }
      const inputShape = ext ? buildTrustedExtensionInputShape(ext) : buildOperationInputShape(op);
      const strictValidator = z.object(inputShape).strict();
      const responseValidator = op.responseSchema ? compiledSchemaToZod(op.responseSchema) : null;

      mcpServer.registerTool(
        op.toolName,
        {
          title: op.operationId,
          description: op.description,
          ...(this.ir.serviceId === "zotero" && op.effect === "read" && op.method === "GET"
            ? { annotations: { readOnlyHint: true, destructiveHint: false } } : {}),
          inputSchema: strictValidator
        },
        async (rawArgs) => {
          let rawAuthorizationKey: string | undefined;
          try {
            // 1. Live downstream MCP capability & scope verification BEFORE touching upstream secrets
            await verifyLiveAuthority(op.requiredScope);

            // 2. Strict closed-object input validation
            const parsed = strictValidator.safeParse(rawArgs ?? {});
            if (!parsed.success) {
              throw new XenoError(
                "invalid_tool_arguments",
                "Tool arguments failed strict compiled schema validation",
                400
              );
            }

            // 3. Shared backoff cooldown check before egress (when enabled by policy)
            if (this.ir.respectBackoffHeaders) {
              const remaining = this.backoff.getRemainingSeconds(context.clock.nowMs());
              if (remaining > 0) {
                throw new ZoteroRateLimitError(
                  "upstream_backoff_active",
                  `Upstream backoff cooldown is active; retry after ${remaining}s`,
                  remaining,
                  429
                );
              }
            }

            // 4. Separate credential acquisition + CRLF-checked outbound header application
            const headers: Record<string, string> = {
              Accept: "application/json",
              ...this.ir.staticHeaders
            };
            const resolvedCred = await this.resolveOutboundCredential(context, op);
            if (resolvedCred.strategy.type === "apiKeyAuthorization") rawAuthorizationKey = resolvedCred.strategy.apiKey;
            applyOutboundCredentialHeader(headers, resolvedCred.strategy);

            // Authoritative Lean-proved pre-dispatch gate + One-Use Effect Capability (`DispatchCapabilityMachine`)
            const cap = new DispatchCapabilityMachine();
            const permitted = cap.authorize({
              compiledAdmissible: true,
              downstreamAuthorized: true,
              inputSchemaValid: parsed.success,
              backoffActive: false,
              upstreamCredActive: true,
              upstreamIssuerMatch: resolvedCred.upstreamIssuerMatch,
              upstreamNowMs: resolvedCred.upstreamNowMs,
              upstreamExpiresAtMs: resolvedCred.upstreamExpiresAtMs,
              upstreamScopeOk: resolvedCred.upstreamScopeOk,
              isWrite: op.effect === "write"
            });
            if (!permitted) {
              throw new XenoError(
                "verified_dispatch_denied",
                `Verified mediation core denied dispatch for '${op.toolName}'`,
                403
              );
            }

            let targetUrl: string;
            let bodyText: string | undefined;

            if (ext !== null) {
              const extArgs = parsed.data as Record<string, unknown>;
              if (ext.kind === "zotero_batch_create_item") {
                targetUrl = buildPinnedOperationUrl(this.ir, op, {}, {});
                const wire = buildZoteroCreateItemWireProved(
                  {
                    itemType: String(extArgs.itemType),
                    title: String(extArgs.title),
                    ...(extArgs.creators
                      ? { creators: extArgs.creators as ReadonlyArray<Record<string, unknown>> }
                      : {}),
                    ...(extArgs.abstractNote !== undefined
                      ? { abstractNote: String(extArgs.abstractNote) }
                      : {}),
                    ...(extArgs.date !== undefined ? { date: String(extArgs.date) } : {}),
                    ...(extArgs.url !== undefined ? { url: String(extArgs.url) } : {}),
                    ...(extArgs.tags !== undefined ? { tags: extArgs.tags as string[] } : {}),
                    ...(extArgs.extra !== undefined ? { extra: String(extArgs.extra) } : {})
                  },
                  (extArgs.collections as string[] | undefined) ?? [],
                  makeHexWriteToken(context.crypto, 16)
                );
                headers["Content-Type"] = "application/json";
                headers[ext.writeTokenHeader] = wire.writeTokenHeader;
                bodyText = wire.bodyJson;
              } else if (ext.kind === "zotero_batch_create_note") {
                targetUrl = buildPinnedOperationUrl(this.ir, op, {}, {});
                const wire = buildZoteroCreateNoteWireProved(
                  String(extArgs.note),
                  extArgs.parentItemKey ? String(extArgs.parentItemKey) : undefined,
                  extArgs.tags as string[] | undefined,
                  (extArgs.collections as string[] | undefined) ?? [],
                  makeHexWriteToken(context.crypto, 16)
                );
                headers["Content-Type"] = "application/json";
                headers[ext.writeTokenHeader] = wire.writeTokenHeader;
                bodyText = wire.bodyJson;
              } else if (ext.kind === "zotero_versioned_update_item") {
                const itemKey = String(extArgs.itemKey);
                const expectedVersion = Number(extArgs.expectedVersion);
                targetUrl = buildPinnedOperationUrl(this.ir, op, { itemKey }, {});
                const patch: Record<string, unknown> = {};
                if (extArgs.title !== undefined) patch.title = extArgs.title;
                if (extArgs.creators !== undefined) patch.creators = extArgs.creators;
                if (extArgs.abstractNote !== undefined) patch.abstractNote = extArgs.abstractNote;
                if (extArgs.date !== undefined) patch.date = extArgs.date;
                if (extArgs.url !== undefined) patch.url = extArgs.url;
                if (extArgs.tags !== undefined) {
                  patch.tags = (extArgs.tags as string[]).map((tag) => ({ tag }));
                }
                if (extArgs.collections !== undefined) patch.collections = extArgs.collections;
                if (extArgs.extra !== undefined) patch.extra = extArgs.extra;
                if (Object.keys(patch).length === 0) {
                  throw new XenoError(
                    "empty_update",
                    "At least one updatable field must be provided",
                    400
                  );
                }
                headers["Content-Type"] = "application/json";
                headers[ext.preconditionHeader] = String(expectedVersion);
                bodyText = JSON.stringify(patch);
              } else if (ext.kind === "onenote_bounded_html_page") {
                const sectionId = String(extArgs.sectionId);
                targetUrl = buildPinnedOperationUrl(this.ir, op, { sectionId }, {});
                const builtHtml = buildSafeOneNoteHtmlPageProved({
                  title: String(extArgs.title),
                  paragraphs: extArgs.paragraphs as string[],
                  ...(extArgs.createdDateTime !== undefined
                    ? { createdDateTime: String(extArgs.createdDateTime) }
                    : {})
                });
                headers["Content-Type"] = ext.contentType;
                bodyText = builtHtml.html;
              } else if (ext.kind === "zenodo_sandbox_bucket_upload") {
                const bucketId = String(extArgs.bucketId);
                const filename = String(extArgs.filename);
                const contentUtf8 = String(extArgs.contentUtf8);
                const payloadBytes = new TextEncoder().encode(contentUtf8).byteLength;
                const uploadGate = verifyZenodoBucketUploadProved({
                  isSandboxOrigin: this.ir.baseOrigin === "https://sandbox.zenodo.org",
                  sandboxOptIn: ext.sandboxOptIn === true,
                  allowWrite: true,
                  explicitWriteApproval: true,
                  noAutoReplay: op.noAutoReplay === true,
                  hasDepositWriteScope:
                    this.ir.auth.type !== "oauth2AuthorizationCode" ||
                    this.ir.auth.allowedScopes.includes("deposit:write"),
                  bucketIdValid: /^[0-9a-fA-F-]{8,64}$/.test(bucketId),
                  filenameSafe: isSafeUploadFilenameProved(filename),
                  payloadBytes,
                  isRawMultipart: false
                });
                if (!uploadGate.accept) {
                  throw new XenoError(
                    uploadGate.reason,
                    `Zenodo Sandbox bucket upload rejected by proved helper (${uploadGate.reason})`,
                    400
                  );
                }
                targetUrl = buildPinnedOperationUrl(this.ir, op, { bucketId, filename }, {});
                headers["Content-Type"] = ext.contentType;
                bodyText = contentUtf8;
              } else if (ext.kind === "onenote_bounded_multipart_page") {
                const sectionId = String(extArgs.sectionId);
                targetUrl = buildPinnedOperationUrl(this.ir, op, { sectionId }, {});
                const mp = buildSafeOneNoteMultipartProved({
                  title: String(extArgs.title),
                  paragraphs: extArgs.paragraphs as string[],
                  attachments: extArgs.attachments as OneNoteAttachmentInput[],
                  boundaryHex: makeHexWriteToken(context.crypto, 16)
                });
                headers["Content-Type"] = mp.contentTypeHeader;
                bodyText = mp.bodyText;
              } else if (ext.kind === "zenodo_sandbox_streaming_upload") {
                const bucketId = String(extArgs.bucketId);
                const filename = String(extArgs.filename);
                const chunks = extArgs.chunksUtf8 as string[];
                const enc = new TextEncoder();
                let totalBytes = 0;
                let maxChunkBytes = 0;
                for (const ch of chunks) {
                  const sz = enc.encode(ch).byteLength;
                  totalBytes += sz;
                  if (sz > maxChunkBytes) maxChunkBytes = sz;
                }
                const streamGate = verifyZenodoStreamingUploadProved({
                  isSandboxOrigin: this.ir.baseOrigin === "https://sandbox.zenodo.org",
                  sandboxOptIn: ext.sandboxOptIn === true,
                  allowWrite: true,
                  explicitWriteApproval: true,
                  noAutoReplay: op.noAutoReplay === true,
                  hasDepositWriteScope:
                    this.ir.auth.type !== "oauth2AuthorizationCode" ||
                    this.ir.auth.allowedScopes.includes("deposit:write"),
                  bucketIdValid: /^[0-9a-fA-F-]{8,64}$/.test(bucketId),
                  filenameSafe: isSafeUploadFilenameProved(filename),
                  chunkCount: chunks.length,
                  maxChunkBytes,
                  totalBytes
                });
                if (!streamGate.accept) {
                  throw new XenoError(
                    streamGate.reason,
                    `Zenodo Sandbox streaming upload rejected by proved helper (${streamGate.reason})`,
                    400
                  );
                }
                targetUrl = buildPinnedOperationUrl(this.ir, op, { bucketId, filename }, {});
                headers["Content-Type"] = ext.contentType;
                bodyText = chunks.join("");
              } else {
                const itemKey = String(extArgs.itemKey);
                const expectedVersion = Number(extArgs.expectedVersion);
                targetUrl = buildPinnedOperationUrl(this.ir, op, { itemKey }, {});
                const patch: Record<string, unknown> = {
                  note: extArgs.note,
                  ...(extArgs.tags !== undefined
                    ? { tags: (extArgs.tags as string[]).map((tag) => ({ tag })) }
                    : {})
                };
                headers["Content-Type"] = "application/json";
                headers[ext.preconditionHeader] = String(expectedVersion);
                bodyText = JSON.stringify(patch);
              }
            } else {
              const args = parsed.data as {
                path?: Record<string, string | number>;
                query?: Record<string, string | number | boolean | undefined>;
                body?: unknown;
              };
              targetUrl = buildPinnedOperationUrl(this.ir, op, args.path ?? {}, args.query ?? {});
              if (op.requestBody !== null && args.body !== undefined) {
                headers["Content-Type"] = "application/json";
                bodyText = JSON.stringify(args.body);
              }
            }

            if (op.fixedDeleteJsonContentType) headers["Content-Type"] = "application/json";

            // 5. Execute AT MOST ONE upstream call via the one-use dispatch capability (never retries/replays).
            // For write operations, transport timeout/disconnect after dispatch is an UNKNOWN outcome!
            let res;
            try {
              res = await cap.dispatchOnce(() =>
                context.http.send({
                  url: targetUrl,
                  method: op.method,
                  headers,
                  ...(bodyText !== undefined ? { body: bodyText } : {})
                })
              );
            } catch (err) {
              const isPostDispatchTransportFailure =
                !(err instanceof XenoError) ||
                err.code === "upstream_timeout" ||
                err.code === "upstream_network_error";
              if (isPostDispatchTransportFailure) {
                const timeoutOutcome = cap.finalize({
                  transportTimedOut: true,
                  httpStatus: 0,
                  responseSchemaValid: false
                });
                if (timeoutOutcome === "write_outcome_unknown") {
                  throw new WriteOutcomeUnknownError(op.toolName);
                }
              }
              throw err;
            }

            // Track Backoff / Retry-After cooldown when enabled (even on 200 OK!)
            const retrySecs = this.recordBackoff(res, context.clock);

            // Classify non-2xx outcomes via Lean-proved capability finalization (`verifyMediatedDispatch`)
            if (res.status < 200 || res.status >= 300) {
              const errOutcome = cap.finalize({
                transportTimedOut: false,
                httpStatus: res.status,
                responseSchemaValid: false
              });
              if (
                ext !== null &&
                (ext.kind === "zotero_versioned_update_item" ||
                  ext.kind === "zotero_versioned_update_note")
              ) {
                if (errOutcome === "upstream_locked_409") {
                  throw new XenoError(
                    "zotero_library_locked",
                    `Zotero library is temporarily locked during ${op.toolName} (HTTP 409); retry later`,
                    409
                  );
                }
                if (errOutcome === "upstream_conflict_412") {
                  throw new XenoError(
                    "zotero_version_conflict",
                    `Optimistic concurrency conflict during ${op.toolName} (HTTP 412); refetch item version and retry`,
                    412
                  );
                }
              }
              throw mapCompiledUpstreamError(res.status, op.toolName, retrySecs);
            }

            // 6. Zotero trusted extension structured response mapping (matches ZoteroApiClient semantics)
            if (
              ext !== null &&
              (ext.kind === "zotero_batch_create_item" ||
                ext.kind === "zotero_batch_create_note" ||
                ext.kind === "zotero_versioned_update_item" ||
                ext.kind === "zotero_versioned_update_note")
            ) {
              const extOutcome = cap.finalize({
                transportTimedOut: false,
                httpStatus: res.status,
                responseSchemaValid: true
              });
              if (extOutcome !== "ok_normalized") {
                throw new XenoError(
                  "verified_dispatch_outcome_rejected",
                  `Verified mediation core rejected response outcome (${extOutcome})`,
                  502
                );
              }
              const library = this.ir.basePath.replace(/^\/+/, "");
              if (ext.kind === "zotero_batch_create_item" || ext.kind === "zotero_batch_create_note") {
                let parsedResp: Record<string, unknown> | null = null;
                try {
                  parsedResp = JSON.parse(res.bodyText) as Record<string, unknown>;
                } catch {
                  throw new XenoError(
                    "zotero_invalid_json",
                    `Zotero returned malformed JSON during ${op.toolName}`,
                    502
                  );
                }
                assertNoRawAuthorizationEcho(parsedResp, rawAuthorizationKey);
                const successful = (parsedResp?.successful ?? {}) as Record<string, Record<string, unknown>>;
                const first = successful["0"];
                if (!first || typeof first.key !== "string") {
                  throw new XenoError("zotero_create_failed", `Zotero did not report a created key for ${op.toolName}`, 502);
                }
                const version =
                  typeof first.version === "number"
                    ? first.version
                    : typeof (first.data as Record<string, unknown> | undefined)?.version === "number"
                      ? Number((first.data as Record<string, unknown>).version)
                      : null;
                return jsonToolResult({ library, createdKey: first.key, version });
              }
              const itemKey = String((parsed.data as Record<string, unknown>).itemKey);
              const receipt = zoteroUpdateReceipt(library, itemKey, res.headers);
              assertNoRawAuthorizationEcho(receipt, rawAuthorizationKey);
              return jsonToolResult(receipt);
            }

            let data: unknown = null;
            const hasJsonBody = res.bodyText.trim().length > 0;
            if (hasJsonBody) {
              try {
                data = JSON.parse(res.bodyText);
              } catch {
                throw new XenoError(
                  "upstream_invalid_json",
                  `Upstream API returned non-JSON payload for '${op.toolName}'`,
                  502
                );
              }
            }

            assertNoRawAuthorizationEcho(data, rawAuthorizationKey);

            // 7. Strict bounded response schema validation + Lean-proved capability finalization
            let responseSchemaValid = true;
            if (responseValidator !== null) {
              const checked = responseValidator.safeParse(hasJsonBody ? data : undefined);
              responseSchemaValid = checked.success;
              if (checked.success) {
                data = checked.data;
              }
            }
            const postOutcome = cap.finalize({
              transportTimedOut: false,
              httpStatus: res.status,
              responseSchemaValid
            });
            if (postOutcome === "response_schema_mismatch") {
              throw new XenoError(
                "upstream_response_schema_mismatch",
                `Upstream response for '${op.toolName}' failed compiled response schema validation`,
                502
              );
            }
            if (postOutcome !== "ok_normalized") {
              throw new XenoError(
                "verified_dispatch_outcome_rejected",
                `Verified mediation core rejected response outcome (${postOutcome})`,
                502
              );
            }

            return jsonToolResult({
              untrustedContent: true,
              source: "compiled_api",
              service: this.ir.serviceId,
              operation: op.toolName,
              status: res.status,
              data
            });
          } catch (err) {
            return errorToolResult(sanitizeRawAuthorizationError(err, rawAuthorizationKey), context);
          }
        }
      );
    }
  }

  /**
   * Register the 4-tool bounded multi-call staged streaming lifecycle (`_start`, `_chunk`,
   * `_finalize`, `_abort`) for verified staged upload extensions.
   * Local staging spans multiple MCP calls; remote transmission on `_finalize` is a single
   * atomic Web ReadableStream<Uint8Array> request with `unknown_outcome` on timeout and zero replay.
   */
  private registerStagedStreamingTools(
    mcpServer: McpServer,
    context: ServiceAdapterContext,
    verifyLiveAuthority: (requiredScope: XenoScope) => Promise<{
      token: AuthenticatedTokenContext;
      owner: OwnerBinding;
    }>,
    op: CompiledOperationIR,
    ext: Extract<
      TrustedOperationExtension,
      { kind: "zenodo_sandbox_staged_stream_upload" | "onenote_staged_multipart_page" }
    >
  ): void {
    const responseValidator = op.responseSchema ? compiledSchemaToZod(op.responseSchema) : null;
    const isZenodo = ext.kind === "zenodo_sandbox_staged_stream_upload";
    const expectedTargetKind = isZenodo ? "zenodo_sandbox_bucket" : "onenote_multipart_page";
    const sessionIdSchema = z.string().regex(/^st_[0-9a-f]{32}$/);

    // 1. _start tool
    const startInputShape: Record<string, z.ZodTypeAny> = isZenodo
      ? {
          bucketId: z.string().regex(/^[0-9a-fA-F-]{8,64}$/),
          filename: z.string().min(1).max(128),
          expectedChunks: z.number().int().min(1).max(ext.maxChunks),
          maxTotalBytes: z.number().int().min(1).max(ext.maxTotalBytes),
          ttlMs: z.number().int().min(1000).max(MAX_STAGED_SESSION_TTL_MS).optional()
        }
      : {
          sectionId: z.string().regex(/^[A-Za-z0-9._-]{1,128}$/),
          title: z.string().min(1).max(256),
          paragraphs: z.array(z.string().max(16384)).min(1).max(50),
          filename: z.string().min(1).max(128),
          contentType: z.string().min(1).max(64),
          expectedChunks: z.number().int().min(1).max(ext.maxChunks),
          maxTotalBytes: z.number().int().min(1).max(ext.maxAttachmentBytes),
          ttlMs: z.number().int().min(1000).max(MAX_STAGED_SESSION_TTL_MS).optional()
        };
    const startValidator = z.object(startInputShape).strict();

    mcpServer.registerTool(
      `${op.toolName}_start`,
      {
        title: `${op.operationId} (Start Staged Upload)`,
        description: `Open a bounded persistent staged upload session for '${op.toolName}' (requires '${op.requiredScope}'; local staging only, atomic remote upload on finalize).`,
        inputSchema: startValidator
      },
      async (rawArgs) => {
        try {
          const { owner } = await verifyLiveAuthority(op.requiredScope);
          if (!isStagedUploadStore(context.store)) {
            throw new XenoError(
              "staged_upload_store_unavailable",
              "Host store does not support persistent staged upload sessions",
              500
            );
          }
          const parsed = startValidator.safeParse(rawArgs ?? {});
          if (!parsed.success) {
            throw new XenoError("invalid_tool_arguments", "Invalid staged upload start arguments", 400);
          }
          const a = parsed.data as Record<string, unknown>;
          const filename = String(a.filename);
          if (!isSafeUploadFilenameProved(filename)) {
            throw new XenoError("invalid_upload_filename", `Unsafe upload filename '${filename}'`, 400);
          }
          let contentType: string;
          let targetParams: Record<string, unknown>;
          if (isZenodo) {
            contentType = ext.contentType;
            targetParams = { bucketId: String(a.bucketId) };
          } else {
            contentType = String(a.contentType);
            if (!(ALLOWED_ONENOTE_ATTACHMENT_MIMES as readonly string[]).includes(contentType)) {
              throw new XenoError(
                "disallowed_attachment_mime",
                `Disallowed OneNote attachment MIME '${contentType}'`,
                400
              );
            }
            targetParams = {
              sectionId: String(a.sectionId),
              title: String(a.title),
              paragraphs: a.paragraphs as string[]
            };
          }

          const sessionId = `st_${makeHexWriteToken(context.crypto, 16)}`;
          const session = await context.store.startStagedUploadSession({
            sessionId,
            ownerPrincipal: owner.principal,
            serviceId: this.ir.serviceId,
            targetKind: expectedTargetKind,
            targetOrigin: this.ir.baseOrigin,
            sandboxOptIn: isZenodo ? ext.sandboxOptIn : false,
            targetParams,
            filename,
            contentType,
            expectedChunks: Number(a.expectedChunks),
            maxTotalBytes: Number(a.maxTotalBytes),
            revocationGeneration: owner.revocationGeneration,
            nowMs: context.clock.nowMs(),
            ttlMs: a.ttlMs !== undefined ? Number(a.ttlMs) : 300_000
          });
          return jsonToolResult({
            sessionId: session.sessionId,
            targetKind: session.targetKind,
            expectedChunks: session.expectedChunks,
            maxTotalBytes: session.maxTotalBytes,
            maxChunkBytes: MAX_STAGED_CHUNK_BYTES,
            expiresAtMs: session.expiresAtMs,
            state: session.state
          });
        } catch (err) {
          return errorToolResult(err, context);
        }
      }
    );

    // 2. _chunk tool
    const chunkInputShape: Record<string, z.ZodTypeAny> = {
      sessionId: sessionIdSchema,
      chunkIndex: z.number().int().min(0).max(ext.maxChunks - 1),
      dataBase64: z.string().min(1).max(180_000),
      sha256Hex: z.string().regex(/^[0-9a-f]{64}$/)
    };
    const chunkValidator = z.object(chunkInputShape).strict();

    mcpServer.registerTool(
      `${op.toolName}_chunk`,
      {
        title: `${op.operationId} (Append Staged Chunk)`,
        description: `Append sequential SHA-256 verified chunk to staged upload session for '${op.toolName}' (requires '${op.requiredScope}').`,
        inputSchema: chunkValidator
      },
      async (rawArgs) => {
        try {
          const { owner } = await verifyLiveAuthority(op.requiredScope);
          if (!isStagedUploadStore(context.store)) {
            throw new XenoError(
              "staged_upload_store_unavailable",
              "Host store does not support persistent staged upload sessions",
              500
            );
          }
          const parsed = chunkValidator.safeParse(rawArgs ?? {});
          if (!parsed.success) {
            throw new XenoError("invalid_tool_arguments", "Invalid staged chunk arguments", 400);
          }
          const a = parsed.data as {
            sessionId: string;
            chunkIndex: number;
            dataBase64: string;
            sha256Hex: string;
          };
          const bytes = decodeBase64Strict(a.dataBase64);
          const computedSha256 = await sha256HexBytes(bytes);
          const updated = await context.store.appendStagedUploadChunk({
            sessionId: a.sessionId,
            ownerPrincipal: owner.principal,
            revocationGeneration: owner.revocationGeneration,
            nowMs: context.clock.nowMs(),
            chunkIndex: a.chunkIndex,
            chunkSha256: a.sha256Hex,
            computedSha256,
            byteLength: bytes.byteLength,
            dataBase64: a.dataBase64
          });
          return jsonToolResult({
            sessionId: updated.sessionId,
            chunkIndex: a.chunkIndex,
            receivedChunks: updated.receivedChunks,
            expectedChunks: updated.expectedChunks,
            receivedBytes: updated.receivedBytes,
            state: updated.state
          });
        } catch (err) {
          return errorToolResult(err, context);
        }
      }
    );

    // 3. _finalize tool (atomic single-use streaming dispatch, no automatic replay)
    const finalizeInputShape: Record<string, z.ZodTypeAny> = {
      sessionId: sessionIdSchema
    };
    const finalizeValidator = z.object(finalizeInputShape).strict();

    mcpServer.registerTool(
      `${op.toolName}_finalize`,
      {
        title: `${op.operationId} (Finalize & Stream Upload)`,
        description: `Atomically finalize staged upload session and stream bytes once over HTTPS for '${op.toolName}' (requires '${op.requiredScope}'; no automatic replay; timeout yields unknown_outcome).`,
        inputSchema: finalizeValidator
      },
      async (rawArgs) => {
        let rawAuthorizationKey: string | undefined;
        try {
          const { owner } = await verifyLiveAuthority(op.requiredScope);
          if (!isStagedUploadStore(context.store)) {
            throw new XenoError(
              "staged_upload_store_unavailable",
              "Host store does not support persistent staged upload sessions",
              500
            );
          }
          const parsed = finalizeValidator.safeParse(rawArgs ?? {});
          if (!parsed.success) {
            throw new XenoError("invalid_tool_arguments", "Invalid staged finalize arguments", 400);
          }
          const { sessionId } = parsed.data as { sessionId: string };

          if (this.ir.respectBackoffHeaders) {
            const remaining = this.backoff.getRemainingSeconds(context.clock.nowMs());
            if (remaining > 0) {
              throw new ZoteroRateLimitError(
                "upstream_backoff_active",
                `Upstream backoff cooldown is active; retry after ${remaining}s`,
                remaining,
                429
              );
            }
          }

          // Atomic open -> finalizing transition (prevents double-finalize / replay)
          const { session, chunks } = await context.store.beginStagedUploadFinalize({
            sessionId,
            ownerPrincipal: owner.principal,
            revocationGeneration: owner.revocationGeneration,
            nowMs: context.clock.nowMs()
          });

          let dispatched = false;
          try {
            if (
              session.serviceId !== this.ir.serviceId ||
              session.targetOrigin !== this.ir.baseOrigin ||
              session.targetKind !== expectedTargetKind
            ) {
              throw new XenoError(
                "staged_session_target_mismatch",
                "Staged upload session does not match this service or target origin",
                400
              );
            }

            const headers: Record<string, string> = {
              Accept: "application/json",
              ...this.ir.staticHeaders
            };
            const resolvedCred = await this.resolveOutboundCredential(context, op);
            if (resolvedCred.strategy.type === "apiKeyAuthorization") rawAuthorizationKey = resolvedCred.strategy.apiKey;
            applyOutboundCredentialHeader(headers, resolvedCred.strategy);

            const cap = new DispatchCapabilityMachine();
            const permitted = cap.authorize({
              compiledAdmissible: true,
              downstreamAuthorized: true,
              inputSchemaValid: true,
              backoffActive: false,
              upstreamCredActive: true,
              upstreamIssuerMatch: resolvedCred.upstreamIssuerMatch,
              upstreamNowMs: resolvedCred.upstreamNowMs,
              upstreamExpiresAtMs: resolvedCred.upstreamExpiresAtMs,
              upstreamScopeOk: resolvedCred.upstreamScopeOk,
              isWrite: true
            });
            if (!permitted) {
              throw new XenoError(
                "verified_dispatch_denied",
                `Verified mediation core denied staged finalize for '${op.toolName}'`,
                403
              );
            }

            let targetUrl: string;
            let bodyStream: ReadableStream<Uint8Array>;
            let totalStreamBytes: number;

            if (isZenodo) {
              const bucketId = String(session.targetParams.bucketId ?? "");
              targetUrl = buildPinnedOperationUrl(
                this.ir,
                op,
                { bucketId, filename: session.filename },
                {}
              );
              const built = createStagedByteStream(chunks);
              bodyStream = built.stream;
              totalStreamBytes = built.totalBytes;
              headers["Content-Type"] = ext.contentType;
              headers["Content-Length"] = String(totalStreamBytes);
            } else {
              const sectionId = String(session.targetParams.sectionId ?? "");
              const title = String(session.targetParams.title ?? "");
              const paragraphs = Array.isArray(session.targetParams.paragraphs)
                ? (session.targetParams.paragraphs as string[])
                : [];
              targetUrl = buildPinnedOperationUrl(this.ir, op, { sectionId }, {});
              const built = createStagedOneNoteMultipartStream({
                title,
                paragraphs,
                filename: session.filename,
                contentType: session.contentType,
                chunks,
                boundaryHex: makeHexWriteToken(context.crypto, 16)
              });
              bodyStream = built.stream;
              totalStreamBytes = built.totalBytes;
              headers["Content-Type"] = built.contentTypeHeader;
              headers["Content-Length"] = String(totalStreamBytes);
            }

            dispatched = true;
            let res;
            try {
              res = await cap.dispatchOnce(() =>
                context.http.send({
                  url: targetUrl,
                  method: op.method,
                  headers,
                  body: bodyStream
                })
              );
            } catch (err) {
              const isPostDispatchTransportFailure =
                !(err instanceof XenoError) ||
                err.code === "upstream_timeout" ||
                err.code === "upstream_network_error";
              if (isPostDispatchTransportFailure) {
                cap.finalize({
                  transportTimedOut: true,
                  httpStatus: 0,
                  responseSchemaValid: false
                });
                await context.store.completeStagedUploadFinalize({
                  sessionId,
                  terminalState: "unknown_outcome",
                  nowMs: context.clock.nowMs()
                });
                throw new WriteOutcomeUnknownError(op.toolName);
              }
              await context.store.completeStagedUploadFinalize({
                sessionId,
                terminalState: "aborted",
                nowMs: context.clock.nowMs()
              });
              throw err;
            }

            const retrySecs = this.recordBackoff(res, context.clock);

            if (res.status < 200 || res.status >= 300) {
              cap.finalize({
                transportTimedOut: false,
                httpStatus: res.status,
                responseSchemaValid: false
              });
              await context.store.completeStagedUploadFinalize({
                sessionId,
                terminalState: "aborted",
                nowMs: context.clock.nowMs()
              });
              throw mapCompiledUpstreamError(res.status, op.toolName, retrySecs);
            }

            let data: unknown = null;
            const hasJsonBody = res.bodyText.trim().length > 0;
            if (hasJsonBody) {
              try {
                data = JSON.parse(res.bodyText);
              } catch {
                await context.store.completeStagedUploadFinalize({
                  sessionId,
                  terminalState: "unknown_outcome",
                  nowMs: context.clock.nowMs()
                });
                throw new XenoError(
                  "upstream_invalid_json",
                  `Upstream API returned non-JSON payload for '${op.toolName}'`,
                  502
                );
              }
            }

            let responseSchemaValid = true;
            if (responseValidator !== null) {
              const checked = responseValidator.safeParse(hasJsonBody ? data : undefined);
              responseSchemaValid = checked.success;
              if (checked.success) data = checked.data;
            }
            const postOutcome = cap.finalize({
              transportTimedOut: false,
              httpStatus: res.status,
              responseSchemaValid
            });
            if (postOutcome !== "ok_normalized") {
              await context.store.completeStagedUploadFinalize({
                sessionId,
                terminalState: "unknown_outcome",
                nowMs: context.clock.nowMs()
              });
              throw new XenoError(
                postOutcome === "response_schema_mismatch"
                  ? "upstream_response_schema_mismatch"
                  : "verified_dispatch_outcome_rejected",
                `Upstream response for '${op.toolName}' failed verified validation (${postOutcome})`,
                502
              );
            }

            await context.store.completeStagedUploadFinalize({
              sessionId,
              terminalState: "finalized",
              nowMs: context.clock.nowMs()
            });

            assertNoRawAuthorizationEcho(data, rawAuthorizationKey);

            return jsonToolResult({
              untrustedContent: true,
              source: "compiled_api",
              service: this.ir.serviceId,
              operation: op.toolName,
              sessionId,
              streamedBytes: totalStreamBytes,
              chunkCount: chunks.length,
              remoteResumable: false,
              status: res.status,
              data
            });
          } catch (innerErr) {
            if (!dispatched) {
              await context.store
                .completeStagedUploadFinalize({
                  sessionId,
                  terminalState: "aborted",
                  nowMs: context.clock.nowMs()
                })
                .catch(() => {});
            }
            throw innerErr;
          }
        } catch (err) {
          return errorToolResult(sanitizeRawAuthorizationError(err, rawAuthorizationKey), context);
        }
      }
    );

    // 4. _abort tool
    const abortInputShape: Record<string, z.ZodTypeAny> = {
      sessionId: sessionIdSchema
    };
    const abortValidator = z.object(abortInputShape).strict();

    mcpServer.registerTool(
      `${op.toolName}_abort`,
      {
        title: `${op.operationId} (Abort Staged Upload)`,
        description: `Abort an open staged upload session and delete its staged chunks for '${op.toolName}' (requires '${op.requiredScope}').`,
        inputSchema: abortValidator
      },
      async (rawArgs) => {
        try {
          const { owner } = await verifyLiveAuthority(op.requiredScope);
          if (!isStagedUploadStore(context.store)) {
            throw new XenoError(
              "staged_upload_store_unavailable",
              "Host store does not support persistent staged upload sessions",
              500
            );
          }
          const parsed = abortValidator.safeParse(rawArgs ?? {});
          if (!parsed.success) {
            throw new XenoError("invalid_tool_arguments", "Invalid staged abort arguments", 400);
          }
          const { sessionId } = parsed.data as { sessionId: string };
          const aborted = await context.store.abortStagedUploadSession({
            sessionId,
            ownerPrincipal: owner.principal,
            nowMs: context.clock.nowMs()
          });
          return jsonToolResult({ sessionId, aborted });
        } catch (err) {
          return errorToolResult(err, context);
        }
      }
    );
  }
}
