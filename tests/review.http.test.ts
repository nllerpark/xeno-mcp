/**
 * Independent HTTP/MCP regressions from the XENO implementation review.
 * Copyright (c) 2026 Park Junhu. BSD-3-Clause.
 *
 * This suite isolates the real dispatcher and official SDK transports. Its
 * trusted store fixture deliberately does not claim to test SQL/OAuth issuance.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { HostEnvironment, ServiceAdapter } from "../src/core/host.js";
import type { AtomicStateStore } from "../src/core/store.js";
import type { CryptoProvider } from "../src/core/crypto.js";
import { type AuthenticatedTokenContext, type OwnerBinding, XenoError } from "../src/core/types.js";
import { handleMcpRequest } from "../src/server/mcp-handler.js";
import { brandIconRevision } from "../src/server/brand-assets.generated.js";

const ORIGIN = "https://xeno.example";
const RESOURCE = `${ORIGIN}/mcp`;
const BEARER = "xeno_at_HTTP_REVIEW_VALID_CAPABILITY";
const TOKEN_HASH = "a".repeat(64);

function fixture(overrides: Partial<HostEnvironment> = {}, canonicalResource = RESOURCE) {
  const owner: OwnerBinding = {
    principal: "zotero:user:42", service: "zotero", zoteroUserId: "42",
    zoteroUsername: "review-owner", libraryId: "users/42",
    encryptedApiKey: "NOT_A_REAL_KEY", revocationGeneration: 1,
    enrolledAtMs: 0, updatedAtMs: 0,
  };
  const token: AuthenticatedTokenContext = {
    tokenHash: TOKEN_HASH, familyId: "review-family", ownerPrincipal: owner.principal,
    zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
    clientId: "review-client", resource: canonicalResource,
    scopes: ["zotero:read", "zotero:write"], revocationGeneration: 1,
    expiresAtMs: 100_000,
  };
  const authenticate = vi.fn(async (hash: string, resource: string, nowMs: number) =>
    hash === TOKEN_HASH && resource === canonicalResource && nowMs < token.expiresAtMs ? token : null);
  const getOwner = vi.fn(async () => owner);
  const store = {
    backendName: "trusted-dispatcher-fixture", authenticateAccessToken: authenticate, getOwner,
  } as unknown as AtomicStateStore;
  const crypto = {
    sha256Hex: async (value: string) => value === BEARER ? TOKEN_HASH : "invalid",
  } as unknown as CryptoProvider;
  const metadata: Array<{ headers: Record<string, unknown>; authToken: string | undefined }> = [];
  let executions = 0;
  const adapter: ServiceAdapter = {
    id: "review", supportedScopes: ["zotero:read"],
    registerTools(server, _context, verifyLiveAuthority) {
      server.registerTool("review_ping", {
        description: "Synthetic test-only tool; no upstream effects",
        inputSchema: {},
      }, async (_args, extra) => {
        await verifyLiveAuthority("zotero:read");
        executions += 1;
        metadata.push({ headers: { ...(extra.requestInfo?.headers ?? {}) }, authToken: extra.authInfo?.token });
        return { content: [{ type: "text" as const, text: "pong" }] };
      });
    },
  };
  const env: HostEnvironment = {
    hostName: "review", publicOrigin: ORIGIN, store, crypto,
    clock: { nowMs: () => 1_000 },
    secrets: { get: async () => undefined },
    logger: { info() {}, warn() {}, error() {} },
    http: { send: async () => { throw new Error("No upstream request is permitted in dispatcher tests"); } },
    inboundBodyTimeoutMs: 25,
    ...overrides,
  };
  return {
    env, adapter, metadata, authenticate,
    executions: () => executions,
    dispatch: (request: Request) => handleMcpRequest(request, env, canonicalResource, adapter),
  };
}

function rpcRequest(body: unknown, headers: Record<string, string> = {}, url = RESOURCE) {
  return new Request(url, {
    method: "POST",
    headers: {
      authorization: `Bearer ${BEARER}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2025-11-25",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

const initialize = {
  jsonrpc: "2.0", id: 1, method: "initialize",
  params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "review", version: "1" } },
};

/** The top-level router may convert typed dispatcher errors to HTTP responses. */
async function responseStatus(result: Promise<Response>): Promise<number> {
  try { return (await result).status; }
  catch (error) { if (error instanceof XenoError) return error.httpStatus; throw error; }
}

describe("review: authenticated MCP HTTP boundary", () => {
  it("rejects an untrusted browser Origin even with a valid bearer", async () => {
    const f = fixture();
    const response = await f.dispatch(rpcRequest(initialize, { origin: "https://evil.invalid" }));
    expect(response.status).toBe(403);
    expect(f.executions()).toBe(0);
  });

  it("rejects the opaque null Origin", async () => {
    const f = fixture();
    expect((await f.dispatch(rpcRequest(initialize, { origin: "null" }))).status).toBe(403);
  });

  it("allows a server client without an Origin header", async () => {
    const f = fixture();
    const response = await f.dispatch(rpcRequest(initialize));
    expect(response.status).toBe(200);
    const data = await response.json();
    expect(data).toMatchObject({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-11-25" } });
  });

  it("omits server icons when the SDK negotiates a protocol revision before 2025-11-25", async () => {
    const protocolVersion = "2025-06-18";
    const response = await fixture().dispatch(rpcRequest({
      ...initialize, params: { ...initialize.params, protocolVersion },
    }, { "mcp-protocol-version": protocolVersion }));
    expect(response.status).toBe(200);
    const { result } = await response.json();
    expect(result.protocolVersion).toBe(protocolVersion);
    expect(result.serverInfo).not.toHaveProperty("icons");
  });

  it("advertises the generated PNG inline when initializing on HTTP loopback", async () => {
    const origin = "http://127.0.0.1:8787";
    const resource = `${origin}/mcp`;
    const response = await fixture({ publicOrigin: origin }, resource).dispatch(rpcRequest(initialize, {}, resource));
    expect(response.status).toBe(200);
    const { result } = await response.json();
    const png = readFileSync(new URL("../public/apple-touch-icon.png", import.meta.url));
    expect(result.serverInfo).toEqual({
      name: "xeno-mcp", version: "0.1.0",
      icons: [{ src: `data:image/png;base64,${png.toString("base64")}`, mimeType: "image/png", sizes: ["180x180"] }]
    });
  });

  it("allows an explicitly configured additional browser Origin", async () => {
    const f = fixture({ allowedMcpOrigins: [ORIGIN, "https://trusted-client.example"] });
    const response = await f.dispatch(rpcRequest(initialize, { origin: "https://trusted-client.example" }));
    expect(response.status).toBe(200);
  });

  it.each(["Bearer", "bearer", "bEaReR"])("accepts the case-insensitive %s scheme without changing the token", async (scheme) => {
    const f = fixture();
    const response = await f.dispatch(rpcRequest(initialize, { authorization: `${scheme} ${BEARER}` }));
    expect(response.status).toBe(200);
    expect(f.authenticate).toHaveBeenCalledWith(TOKEN_HASH, RESOURCE, 1_000);
  });

  it("advertises protected-resource metadata when bearer authentication is missing", async () => {
    const f = fixture();
    const request = rpcRequest(initialize);
    request.headers.delete("authorization");
    const response = await f.dispatch(request);
    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toContain("resource_metadata=");
  });

  it("completes an official SDK client lifecycle and strips credential headers from tool metadata", async () => {
    const f = fixture();
    const messages: string[] = [];
    const client = new Client({ name: "independent-http-review", version: "1.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(RESOURCE), {
      requestInit: { headers: { authorization: `Bearer ${BEARER}`, cookie: "owner_session=SECRET_COOKIE_SENTINEL" } },
      fetch: async (input, init) => {
        const request = new Request(input, init);
        if (request.method === "POST") {
          const body = await request.clone().json();
          if (typeof body?.method === "string") messages.push(body.method);
        }
        return f.dispatch(request);
      },
    });
    try {
      await client.connect(transport);
      expect(client.getServerVersion()?.icons).toEqual([
        { src: `${ORIGIN}/apple-touch-icon.png?v=${brandIconRevision}`, mimeType: "image/png", sizes: ["180x180"] },
        { src: `${ORIGIN}/favicon.svg?v=${brandIconRevision}`, mimeType: "image/svg+xml", sizes: ["any"] },
      ]);
      const tools = await client.listTools();
      expect(tools.tools.some(tool => tool.name === "review_ping")).toBe(true);
      const result = await client.callTool({ name: "review_ping", arguments: {} });
      expect(result).toMatchObject({ content: [{ type: "text", text: "pong" }] });
      expect(messages).toEqual(expect.arrayContaining(["initialize", "notifications/initialized", "tools/list", "tools/call"]));
      expect(f.executions()).toBe(1);
      expect(f.metadata).toHaveLength(1);
      const headers = new Headers(f.metadata[0]!.headers as Record<string, string>);
      expect(headers.has("authorization")).toBe(false);
      expect(headers.has("cookie")).toBe(false);
      expect(f.metadata[0]!.authToken).toBe(TOKEN_HASH);
      expect(JSON.stringify(f.metadata)).not.toContain(BEARER);
      expect(JSON.stringify(f.metadata)).not.toContain("SECRET_COOKIE_SENTINEL");
    } finally {
      await client.close();
    }
  }, 3_000);

  it("times out a stalled authenticated body after headers are accepted", async () => {
    const f = fixture();
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode('{"jsonrpc":"2.0",')); },
      cancel() { cancelled = true; },
    });
    const headers = rpcRequest(initialize).headers;
    const request = new Request(RESOURCE, { method: "POST", headers, body, duplex: "half" } as RequestInit);
    expect(await responseStatus(f.dispatch(request))).toBe(408);
    expect(cancelled).toBe(true);
    expect(f.executions()).toBe(0);
  }, 1_000);

  it("rejects oversized streamed bodies even when cancellation never finishes", async () => {
    const f = fixture();
    const body = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new Uint8Array(256 * 1024 + 1)); },
      cancel() { return new Promise<void>(() => {}); },
    });
    const headers = rpcRequest(initialize).headers;
    const request = new Request(RESOURCE, { method: "POST", headers, body, duplex: "half" } as RequestInit);
    expect(await responseStatus(f.dispatch(request))).toBe(413);
    expect(f.executions()).toBe(0);
  }, 1_000);
});
