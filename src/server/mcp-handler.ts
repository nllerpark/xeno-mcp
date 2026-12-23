/**
 * XENO — Authenticated MCP Streamable HTTP endpoint handler (stateless JSON response mode).
 * Uses official @modelcontextprotocol/sdk WebStandardStreamableHTTPServerTransport.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { isInitializeRequest, LATEST_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS } from "@modelcontextprotocol/sdk/types.js";
import type { HostEnvironment, ServiceAdapter } from "../core/host.js";
import { type AuthenticatedTokenContext, type OwnerBinding, type XenoScope, XenoError } from "../core/types.js";
import { readBoundedBodyText } from "../core/validation.js";
import { decideAuthorizeAccess, decideMcpRequestGate } from "../verified/bridge.js";
import { parseBearerHeaderProved } from "../verified/proved-impl.js";
import { mcpBrandIcons } from "./branding.js";

const MAX_MCP_BODY_BYTES = 256 * 1024;
const FORBIDDEN_QUERY_SECRET_KEYS = ["access_token", "token", "api_key", "key", "secret"];

function buildWwwAuthenticateHeader(resource: string, error?: string): string {
  const url = new URL(resource);
  const metadataUrl = `${url.origin}/.well-known/oauth-protected-resource${url.pathname === "/mcp" ? "" : url.pathname}`;
  const base = `Bearer realm="xeno", resource_metadata="${metadataUrl}"`;
  return error ? `${base}, error="${error}"` : base;
}

function jsonErrorResponse(
  status: number,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...extraHeaders
    }
  });
}

export async function handleMcpRequest(
  request: Request,
  env: HostEnvironment,
  canonicalResource: string,
  serviceAdapter: ServiceAdapter,
  resolveAdapter?: (
    owner: OwnerBinding,
    token: AuthenticatedTokenContext
  ) => Promise<ServiceAdapter>
): Promise<Response> {
  const url = new URL(request.url);
  const hasForbiddenQuerySecret = FORBIDDEN_QUERY_SECRET_KEYS.some((key) =>
    url.searchParams.has(key)
  );
  const originHeader = request.headers.get("origin");
  const allowedOrigins = env.allowedMcpOrigins ?? [env.mcpOrigin ?? env.adminOrigin ?? env.publicOrigin];
  const authHeader = request.headers.get("authorization");
  const parsedBearer = parseBearerHeaderProved(authHeader);
  const bearerToken = parsedBearer ?? "";
  const bearerFormatValid = parsedBearer !== null;

  // Authoritative Lean-proved MCP ingress gate (`verifyMcpRequestGate`)
  const ingress = decideMcpRequestGate({
    hasForbiddenQuerySecret,
    originPresent: originHeader !== null,
    originIsNull: originHeader === "null",
    originAllowed: originHeader !== null && allowedOrigins.includes(originHeader),
    isPostMethod: request.method === "POST",
    hasAuthHeader: authHeader !== null,
    bearerFormatValid
  });
  if (!ingress.accept) {
    if (ingress.reason === "query_secret_forbidden") {
      return jsonErrorResponse(400, {
        error: "invalid_request",
        error_description: "Credentials must never be passed in URL query parameters"
      });
    }
    if (ingress.reason === "forbidden_origin") {
      return jsonErrorResponse(403, {
        error: "forbidden_origin",
        error_description: "Origin header is not allowlisted for this MCP endpoint"
      });
    }
    if (ingress.reason === "method_not_allowed") {
      return jsonErrorResponse(
        405,
        {
          error: "method_not_allowed",
          error_description: "MCP endpoint supports POST in stateless JSON response mode"
        },
        { Allow: "POST" }
      );
    }
    if (ingress.reason === "unauthorized") {
      return jsonErrorResponse(
        401,
        {
          error: "unauthorized",
          error_description: "Bearer access token is required"
        },
        { "WWW-Authenticate": buildWwwAuthenticateHeader(canonicalResource) }
      );
    }
    return jsonErrorResponse(
      401,
      {
        error: "invalid_token",
        error_description: "Malformed bearer access token"
      },
      { "WWW-Authenticate": buildWwwAuthenticateHeader(canonicalResource, "invalid_token") }
    );
  }

  const tokenHash = await env.crypto.sha256Hex(bearerToken);
  const nowMs = env.clock.nowMs();
  const initialToken = await env.store.authenticateAccessToken(tokenHash, canonicalResource, nowMs);
  if (!initialToken) {
    return jsonErrorResponse(
      401,
      {
        error: "invalid_token",
        error_description: "Access token is invalid, expired, revoked, or bound to another resource"
      },
      { "WWW-Authenticate": buildWwwAuthenticateHeader(canonicalResource, "invalid_token") }
    );
  }

  const initialOwner = await env.store.getOwner();
  if (
    !initialOwner ||
    initialOwner.principal !== initialToken.ownerPrincipal ||
    initialOwner.zoteroUserId !== initialToken.zoteroUserId ||
    initialOwner.libraryId !== initialToken.libraryId ||
    initialOwner.revocationGeneration !== initialToken.revocationGeneration
  ) {
    return jsonErrorResponse(
      401,
      {
        error: "invalid_token",
        error_description: "Access token no longer matches the active deployment owner"
      },
      { "WWW-Authenticate": buildWwwAuthenticateHeader(canonicalResource, "invalid_token") }
    );
  }

  // The SDK and adapters may turn thrown errors into successful HTTP tool
  // responses. Only the downstream verifier can set this request-local signal.
  let downstreamAuthFailed = false;
  function rejectDownstream(code: string, message: string): never {
    downstreamAuthFailed = true;
    throw new XenoError(code, message, 401);
  }

  // Re-verify live token state and required scope inside every tool call via Lean-lowered kernel
  const verifyLiveAuthority = async (
    requiredScope: XenoScope
  ): Promise<{ token: AuthenticatedTokenContext; owner: OwnerBinding }> => {
    const checkNow = env.clock.nowMs();
    const liveToken = await env.store.authenticateAccessToken(
      tokenHash,
      canonicalResource,
      checkNow
    );
    if (!liveToken) {
      rejectDownstream("token_invalid_or_revoked", "Access token is expired or has been revoked");
    }
    const liveOwner = await env.store.getOwner();
    const ownerAndResourceOk =
      liveToken.resource === canonicalResource && checkNow < liveToken.expiresAtMs &&
      liveOwner !== null &&
      liveOwner.principal === liveToken.ownerPrincipal &&
      liveOwner.zoteroUserId === liveToken.zoteroUserId &&
      liveOwner.libraryId === liveToken.libraryId &&
      liveOwner.revocationGeneration === liveToken.revocationGeneration;
    const scopeAllowed = liveToken.scopes.includes(requiredScope);

    const allowed = decideAuthorizeAccess({
      ownerExists: liveOwner !== null,
      tokenExists: true,
      revoked: false,
      nowMs: checkNow,
      expiresAtMs: liveToken.expiresAtMs,
      resourceMatch: liveToken.resource === canonicalResource,
      ownerMatch: liveOwner !== null && liveOwner.principal === liveToken.ownerPrincipal,
      accountMatch: liveOwner !== null && liveOwner.zoteroUserId === liveToken.zoteroUserId,
      libraryMatch: liveOwner !== null && liveOwner.libraryId === liveToken.libraryId,
      genMatch: liveOwner !== null && liveOwner.revocationGeneration === liveToken.revocationGeneration,
      scopeAllowed
    });

    if (!allowed || !liveOwner) {
      if (!ownerAndResourceOk) {
        rejectDownstream("owner_binding_mismatch", "Token no longer valid for this owner and resource");
      }
      if (!scopeAllowed) {
        throw new XenoError(
          "insufficient_scope",
          `Tool requires scope '${requiredScope}' which is not granted to this token`,
          403
        );
      }
      rejectDownstream("token_invalid_or_revoked", "Access token is expired or has been revoked");
    }
    return { token: liveToken, owner: liveOwner };
  };

  // Bound and parse the JSON body before passing it to the SDK.
  const bodyTimeoutMs = env.inboundBodyTimeoutMs ?? 10_000;
  const rawBody = await readBoundedBodyText(request, MAX_MCP_BODY_BYTES, bodyTimeoutMs);
  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(rawBody);
  } catch {
    return jsonErrorResponse(400, {
      jsonrpc: "2.0",
      error: { code: -32700, message: "Parse error: invalid JSON" },
      id: null
    });
  }

  // A transport auth retry must never replay earlier messages from one HTTP
  // request. Grouped execution remains available through XENO batch tools.
  if (Array.isArray(parsedBody)) {
    return jsonErrorResponse(400, {
      jsonrpc: "2.0",
      error: { code: -32600, message: "Invalid Request: JSON-RPC batch messages are not supported" },
      id: null
    });
  }

  // Match the SDK's initialization version selection. Implementation icons
  // were added in 2025-11-25, so omit them for older negotiated versions.
  const requestedVersion = isInitializeRequest(parsedBody) ? parsedBody.params.protocolVersion : undefined;
  const negotiatedVersion = requestedVersion && SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
    ? requestedVersion
    : LATEST_PROTOCOL_VERSION;
  const mcpServer = new McpServer(
    {
      name: "xeno-mcp",
      version: "0.1.0",
      ...(requestedVersion !== undefined && negotiatedVersion >= "2025-11-25"
        ? { icons: mcpBrandIcons(canonicalResource) }
        : {})
    },
    {
      capabilities: {
        tools: {}
      }
    }
  );

  const effectiveAdapter = resolveAdapter
    ? await resolveAdapter(initialOwner, initialToken)
    : serviceAdapter;

  effectiveAdapter.registerTools(
    mcpServer,
    {
      token: initialToken,
      owner: initialOwner,
      store: env.store,
      secrets: env.secrets,
      crypto: env.crypto,
      clock: env.clock,
      http: env.http,
      logger: env.logger,
      canonicalResource,
      requestSignal: request.signal
    },
    verifyLiveAuthority
  );

  // Strip Authorization/Cookie headers from the synthetic Request passed to SDK so
  // raw bearer tokens and browser cookies are never copied into SDK requestInfo metadata.
  const sanitizedHeaders = new Headers(request.headers);
  sanitizedHeaders.delete("authorization");
  sanitizedHeaders.delete("cookie");
  const sanitizedRequest = new Request(request.url, {
    method: request.method,
    headers: sanitizedHeaders
  });

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
    maxRequestBodySize: MAX_MCP_BODY_BYTES
  });

  await mcpServer.connect(transport);
  try {
    const res = await transport.handleRequest(sanitizedRequest, {
      parsedBody,
      authInfo: {
        token: tokenHash, // Hash-only identifier; raw bearer token stripped above
        clientId: initialToken.clientId,
        scopes: [...initialToken.scopes],
        expiresAt: Math.floor(initialToken.expiresAtMs / 1000),
        resource: new URL(canonicalResource)
      }
    });

    if (downstreamAuthFailed) {
      return jsonErrorResponse(401, {
        error: "invalid_token",
        error_description: "Reconnect to XENO. Check any pending write outcomes before retrying."
      }, { "WWW-Authenticate": buildWwwAuthenticateHeader(canonicalResource, "invalid_token") });
    }
    const headers = new Headers(res.headers);
    headers.set("Cache-Control", "no-store");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "no-referrer");
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers
    });
  } finally {
    await mcpServer.close().catch(() => {});
  }
}
