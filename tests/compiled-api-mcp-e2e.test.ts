/**
 * XENO / XENOMORPH — End-to-end MCP Streamable HTTP tests for a compiled generic OpenAPI service.
 * Exercises provider-neutral operator enrollment, dynamic scopes, official MCP SDK client,
 * bearer & header API key secret references, read/write scope confinement, no auto replay,
 * redirect refusal, path-injection defense, strict schema rejection, and zero secret leakage.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  createCompiledEgressTransport
} from "../src/compiler/index.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RecordSecretStore, RedactingLogger } from "../src/core/runtime.js";
import { type RunningNodeHost, startNodeXenoHost } from "../src/hosts/node/server.js";

const BEARER_SECRET_SENTINEL = "CATALOG_LIVE_BEARER_SECRET_987654";
const HEADER_KEY_SENTINEL = "LEGACY_HEADER_API_KEY_SECRET_456789";

const GENERIC_OPENAPI_YAML = `
openapi: "3.1.0"
info:
  title: Generic Research Registry
  version: "1.0.0"
servers:
  - url: https://api.registry.example/v2
components:
  securitySchemes:
    registryBearer:
      type: http
      scheme: bearer
  schemas:
    NewEntry:
      type: object
      additionalProperties: false
      required:
        - title
      properties:
        title:
          type: string
          minLength: 1
          maxLength: 200
        year:
          type: integer
          minimum: 1900
          maximum: 2100
paths:
  /entries:
    get:
      operationId: listEntries
      summary: List registry entries
      security:
        - registryBearer: []
      parameters:
        - name: q
          in: query
          required: false
          schema:
            type: string
            maxLength: 120
      responses:
        "200":
          description: OK
    post:
      operationId: createEntry
      summary: Create a registry entry
      security:
        - registryBearer: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/NewEntry"
      responses:
        "201":
          description: Created
  /entries/{entryId}:
    get:
      operationId: getEntry
      summary: Get one entry
      security:
        - registryBearer: []
      parameters:
        - name: entryId
          in: path
          required: true
          schema:
            type: string
            minLength: 1
            maxLength: 64
      responses:
        "200":
          description: OK
  /internal/wipe:
    delete:
      operationId: wipeAll
      security:
        - registryBearer: []
      responses:
        "204":
          description: Wiped
`;

function extractCookieValue(res: Response, name: string): string {
  const headersAny = res.headers as Headers & { getSetCookie?: () => string[] };
  const list =
    typeof headersAny.getSetCookie === "function"
      ? headersAny.getSetCookie()
      : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
  for (const h of list) {
    const first = h.split(";")[0] ?? "";
    const idx = first.indexOf("=");
    if (idx > 0 && first.slice(0, idx).trim() === name) {
      return first.slice(idx + 1).trim();
    }
  }
  return "";
}

function extractHidden(html: string, name: string): string {
  const m = new RegExp(`name="${name}"\\s+value="([^"]+)"`).exec(html);
  if (!m?.[1]) throw new Error(`Missing hidden field ${name}`);
  return m[1];
}

describe("Compiled Generic API-to-MCP End-to-End Integration", () => {
  const hosts: RunningNodeHost[] = [];

  afterEach(async () => {
    while (hosts.length > 0) {
      await hosts.pop()!.close();
    }
  });

  it("runs full provider-neutral enrollment, OAuth 2.1 PKCE, MCP handshake, read/write scopes, no auto replay, redirect refusal, and zero secret leaks", async () => {
    const crypto = new WebCryptoProvider();
    const bootstrapPlain = crypto.randomToken("xeno_boot_", 24);
    const bootstrapHash = await crypto.sha256Hex(bootstrapPlain);

    const ir = compileOpenApiToIR(
      GENERIC_OPENAPI_YAML,
      {
        serviceId: "registry",
        baseOrigin: "https://api.registry.example",
        basePath: "/v2",
        allowWrite: true,
        auth: {
          type: "bearer",
          schemeName: "registryBearer",
          secretRef: "REGISTRY_BEARER_TOKEN"
        },
        operations: [
          { operationKey: "listEntries", effect: "read" },
          { operationKey: "getEntry", effect: "read" },
          { operationKey: "createEntry", effect: "write", explicitWriteApproval: true }
        ]
      },
      "yaml"
    );
    const adapter = new CompiledApiServiceAdapter(ir);

    const entries = new Map<string, Record<string, unknown>>([
      ["ENT_01", { id: "ENT_01", title: "Compiled Mediation Paper", year: 2026 }]
    ]);
    let upstreamCallCount = 0;
    let nextStatusOverride: number | null = null;
    const logLines: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      upstreamCallCount += 1;
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      const headers = new Headers(init?.headers);

      // Verify egress pinning and secret-ref injection
      expect(url.origin).toBe("https://api.registry.example");
      expect(url.pathname.startsWith("/v2/entries")).toBe(true);
      expect(headers.get("authorization")).toBe(`Bearer ${BEARER_SECRET_SENTINEL}`);

      if (nextStatusOverride !== null) {
        const st = nextStatusOverride;
        nextStatusOverride = null;
        if (st === 302) {
          return new Response(null, {
            status: 302,
            headers: { Location: "https://evil.example/steal-bearer" }
          });
        }
        return new Response("upstream failure", { status: st });
      }

      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.pathname === "/v2/entries") {
        return new Response(JSON.stringify(Array.from(entries.values())), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      if (method === "GET" && url.pathname.startsWith("/v2/entries/")) {
        const id = url.pathname.split("/").pop()!;
        const found = entries.get(id);
        if (!found) return new Response("Not found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      if (method === "POST" && url.pathname === "/v2/entries") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        const created = { id: "ENT_02", ...body };
        entries.set("ENT_02", created);
        return new Response(JSON.stringify(created), {
          status: 201,
          headers: { "Content-Type": "application/json" }
        });
      }
      return new Response("unexpected", { status: 404 });
    };

    const port = 21000 + Math.floor(Math.random() * 800);
    const origin = `http://127.0.0.1:${port}`;

    const host = await startNodeXenoHost({
      publicOrigin: origin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port,
      serviceAdapter: adapter,
      secrets: new RecordSecretStore({
        XENO_BOOTSTRAP_TOKEN_HASH: bootstrapHash,
        REGISTRY_BEARER_TOKEN: BEARER_SECRET_SENTINEL
      }),
      http: createCompiledEgressTransport(ir, { fetchImpl: mockFetch }),
      logger: new RedactingLogger(
        (_l, line) => logLines.push(line),
        () => [BEARER_SECRET_SENTINEL, bootstrapPlain]
      )
    });
    hosts.push(host);

    // 1. Metadata advertises provider-neutral compiled scopes (NOT Zotero scopes!)
    const prm = await (await fetch(`${origin}/.well-known/oauth-protected-resource`)).json() as {
      scopes_supported: string[];
      resource: string;
    };
    expect(prm.resource).toBe(`${origin}/mcp`);
    expect(prm.scopes_supported).toEqual(["registry:read", "registry:write"]);

    // 2. Zotero-specific routes are disabled (404) on non-Zotero providers
    expect((await fetch(`${origin}/admin/zotero/callback`)).status).toBe(404);
    expect((await fetch(`${origin}/admin/login`)).status).toBe(404);

    // 3. Operator enrollment via one-time bootstrap header (no Zotero OAuth 1.0a!)
    const enrollRes = await fetch(`${origin}/admin/enroll`, {
      method: "POST",
      headers: {
        "X-Xeno-Bootstrap-Token": bootstrapPlain,
        Accept: "application/json"
      }
    });
    expect(enrollRes.status).toBe(200);
    const ownerSession = extractCookieValue(enrollRes, "xeno_owner_session");
    expect(ownerSession).toBeTruthy();

    // 4. Register OAuth client and mint (a) default read-only token (omitted scope) and (b) read+write token
    const reg = (await (
      await fetch(`${origin}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["https://client.example/cb"] })
      })
    ).json()) as { client_id: string };

    const mintViaOAuth21 = async (scope?: string) => {
      const verifier = crypto.randomToken("v", 40);
      const challenge = await crypto.sha256Base64Url(verifier);
      const authUrl = new URL(`${origin}/oauth/authorize`);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", reg.client_id);
      authUrl.searchParams.set("redirect_uri", "https://client.example/cb");
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
      authUrl.searchParams.set("resource", `${origin}/mcp`);
      if (scope) authUrl.searchParams.set("scope", scope);

      const consentRes = await fetch(authUrl.toString(), {
        headers: { Cookie: `xeno_owner_session=${ownerSession}` }
      });
      expect(consentRes.status).toBe(200);
      const html = await consentRes.text();
      if (scope?.includes("write")) {
        expect(html).toContain("Write access requested");
      } else {
        expect(html).not.toContain("Write access requested");
      }

      const txId = extractHidden(html, "tx_id");
      const csrfToken = extractHidden(html, "csrf_token");
      const approveRes = await fetch(`${origin}/oauth/authorize/decision`, {
        method: "POST",
        redirect: "manual",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `xeno_owner_session=${ownerSession}`,
          Origin: origin
        },
        body: new URLSearchParams({ tx_id: txId, csrf_token: csrfToken, decision: "approve" })
      });
      expect(approveRes.status).toBe(303);
      const code = new URL(approveRes.headers.get("location")!).searchParams.get("code")!;

      const tokRes = await fetch(`${origin}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: reg.client_id,
          redirect_uri: "https://client.example/cb",
          code_verifier: verifier,
          resource: `${origin}/mcp`
        })
      });
      expect(tokRes.status).toBe(200);
      return (await tokRes.json()) as { access_token: string; scope: string };
    };

    const readOnlyGrant = await mintViaOAuth21(undefined); // omitted scope -> defaults to read-only!
    expect(readOnlyGrant.scope).toBe("registry:read");
    const rwGrant = await mintViaOAuth21("registry:read registry:write");
    expect(rwGrant.scope).toBe("registry:read registry:write");

    // 5. Connect official MCP SDK Client with read-only token
    const readClient = new Client({ name: "generic-ro-client", version: "1.0.0" });
    await readClient.connect(
      new StreamableHTTPClientTransport(new URL(`${origin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${readOnlyGrant.access_token}` } }
      })
    );

    const listed = await readClient.listTools();
    expect(listed.tools.map((t) => t.name)).toEqual([
      "registry_create_entry",
      "registry_get_entry",
      "registry_list_entries"
    ]);
    // Unallowlisted wipeAll is NOT exposed
    expect(listed.tools.map((t) => t.name)).not.toContain("registry_wipe_all");

    // Read tool works and frames untrusted content
    const getRes = await readClient.callTool({
      name: "registry_get_entry",
      arguments: { path: { entryId: "ENT_01" } }
    });
    expect(getRes.isError).toBeFalsy();
    const getText = (getRes.content as Array<{ text: string }>)[0]!.text;
    expect(getText).not.toContain(BEARER_SECRET_SENTINEL);
    const getJson = JSON.parse(getText) as { untrustedContent: boolean; service: string; data: { id: string } };
    expect(getJson.untrustedContent).toBe(true);
    expect(getJson.service).toBe("registry");
    expect(getJson.data.id).toBe("ENT_01");

    // Read-only token calling write tool -> DENIED with ZERO upstream calls!
    const callsBeforeDeniedWrite = upstreamCallCount;
    const deniedWrite = await readClient.callTool({
      name: "registry_create_entry",
      arguments: { body: { title: "Unauthorized" } }
    });
    expect(deniedWrite.isError).toBe(true);
    expect((deniedWrite.content as Array<{ text: string }>)[0]!.text).toContain("insufficient_scope");
    expect(upstreamCallCount).toBe(callsBeforeDeniedWrite);

    // Path injection through MCP tool -> DENIED with ZERO upstream calls!
    const pathInjection = await readClient.callTool({
      name: "registry_get_entry",
      arguments: { path: { entryId: "../../internal/wipe" } }
    });
    expect(pathInjection.isError).toBe(true);
    expect(upstreamCallCount).toBe(callsBeforeDeniedWrite);

    await readClient.close();

    // 6. Connect official MCP SDK Client with read+write token
    const rwClient = new Client({ name: "generic-rw-client", version: "1.0.0" });
    await rwClient.connect(
      new StreamableHTTPClientTransport(new URL(`${origin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${rwGrant.access_token}` } }
      })
    );

    // Extra unallowlisted field rejected by strict schema with ZERO upstream calls
    const callsBeforeStrictReject = upstreamCallCount;
    const extraField = await rwClient.callTool({
      name: "registry_create_entry",
      arguments: { body: { title: "Ok", unexpected: "injected" } }
    });
    expect(extraField.isError).toBe(true);
    expect(upstreamCallCount).toBe(callsBeforeStrictReject);

    // Valid write succeeds
    const createdRes = await rwClient.callTool({
      name: "registry_create_entry",
      arguments: { body: { title: "New Compiled Entry", year: 2026 } }
    });
    expect(createdRes.isError).toBeFalsy();

    // Upstream 503 during write -> NO automatic replay (exact single upstream call!)
    const callsBefore503 = upstreamCallCount;
    nextStatusOverride = 503;
    const failedWrite = await rwClient.callTool({
      name: "registry_create_entry",
      arguments: { body: { title: "Do Not Replay" } }
    });
    expect(failedWrite.isError).toBe(true);
    expect(upstreamCallCount).toBe(callsBefore503 + 1);

    // Upstream 302 redirect -> refused to prevent bearer credential forwarding!
    nextStatusOverride = 302;
    const redirBlocked = await rwClient.callTool({
      name: "registry_list_entries",
      arguments: {}
    });
    expect(redirBlocked.isError).toBe(true);
    expect((redirBlocked.content as Array<{ text: string }>)[0]!.text).toContain(
      "upstream_redirect_blocked"
    );

    // Zero secrets anywhere in logs
    expect(logLines.join("\n")).not.toContain(BEARER_SECRET_SENTINEL);
    await rwClient.close();
  });

  it("supports header API key secret-ref strategy compiled from validated Swagger 2.0", async () => {
    const swagger2 = {
      swagger: "2.0",
      info: { title: "Header Key Service", version: "1.0" },
      host: "api.headerkey.example",
      basePath: "/v1",
      schemes: ["https"],
      securityDefinitions: {
        headerKey: { type: "apiKey", in: "header", name: "X-Custom-Api-Key" }
      },
      paths: {
        "/items/{itemId}": {
          get: {
            operationId: "getItem",
            security: [{ headerKey: [] }],
            parameters: [{ name: "itemId", in: "path", required: true, type: "string" }],
            responses: { "200": { description: "ok" } }
          }
        }
      }
    };

    const ir = compileOpenApiToIR(swagger2, {
      serviceId: "hdrsvc",
      baseOrigin: "https://api.headerkey.example",
      auth: {
        type: "apiKeyHeader",
        schemeName: "headerKey",
        headerName: "X-Custom-Api-Key",
        secretRef: "HDRSVC_API_KEY"
      },
      operations: [{ operationKey: "getItem", effect: "read" }]
    });
    const adapter = new CompiledApiServiceAdapter(ir);

    let seenHeaderKey: string | null = null;
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      seenHeaderKey = headers.get("x-custom-api-key");
      expect(headers.get("authorization")).toBeNull();
      return new Response(JSON.stringify({ id: "IT1", status: "active" }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    };

    const crypto = new WebCryptoProvider();
    const port = 22000 + Math.floor(Math.random() * 800);
    const origin = `http://127.0.0.1:${port}`;
    const host = await startNodeXenoHost({
      publicOrigin: origin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port,
      serviceAdapter: adapter,
      secrets: new RecordSecretStore({ HDRSVC_API_KEY: HEADER_KEY_SENTINEL }),
      http: createCompiledEgressTransport(ir, { fetchImpl: mockFetch }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(host);

    const now = Date.now();
    await host.store.bindOperatorOwner({
      service: "hdrsvc",
      accountId: "primary",
      displayName: "operator:hdrsvc",
      resourceScopeId: "service/hdrsvc",
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("s1"),
      sessionExpiresAtMs: now + 60_000
    });
    const codePlain = crypto.randomToken("xeno_ac_", 24);
    const challenge = await crypto.sha256Base64Url("v".repeat(50));
    await host.store.saveAuthorizationCode({
      codeHash: await crypto.sha256Hex(codePlain),
      ownerPrincipal: "operator:hdrsvc:primary",
      zoteroUserId: "primary",
      libraryId: "service/hdrsvc",
      clientId: "cli_hdr",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      scopes: ["hdrsvc:read"],
      codeChallenge: challenge,
      codeChallengeMethod: "S256",
      revocationGeneration: 1,
      createdAtMs: now,
      expiresAtMs: now + 120_000,
      spent: false
    });
    const accessPlain = crypto.randomToken("xeno_at_", 24);
    await host.store.consumeCodeAndMintTokens({
      codeHash: await crypto.sha256Hex(codePlain),
      clientId: "cli_hdr",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      presentedChallenge: challenge,
      nowMs: now,
      familyId: "fam_hdr",
      newAccessToken: {
        tokenHash: await crypto.sha256Hex(accessPlain),
        createdAtMs: now,
        expiresAtMs: now + 900_000
      },
      newRefreshToken: {
        tokenHash: await crypto.sha256Hex(crypto.randomToken("xeno_rt_", 24)),
        createdAtMs: now,
        expiresAtMs: now + 3_600_000
      }
    });

    const client = new Client({ name: "hdr-client", version: "1.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${origin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${accessPlain}` } }
      })
    );
    const res = await client.callTool({
      name: "hdrsvc_get_item",
      arguments: { path: { itemId: "IT1" } }
    });
    expect(res.isError).toBeFalsy();
    expect(seenHeaderKey).toBe(HEADER_KEY_SENTINEL);
    expect((res.content as Array<{ text: string }>)[0]!.text).not.toContain(HEADER_KEY_SENTINEL);
    await client.close();
  });
});
