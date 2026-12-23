/**
 * Phase 7 Stage B — Least-Privilege Reference Examples E2E Tests:
 *   Zotero + Microsoft To Do + Microsoft OneNote
 * Verified on BOTH real Node SQLite AND real local Cloudflare workerd (Miniflare 5 + DO SQLite)
 * using mocked upstream providers only (zero real credentials or external network traffic).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as esbuild from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  CompilerError,
  createMicrosoftOneNoteOpenApiSpec,
  createMicrosoftOneNoteReadPolicy,
  createMicrosoftOneNoteUnsupportedHtmlPageSpec,
  createMicrosoftOneNoteWritePolicy,
  createMicrosoftTodoOpenApiSpec,
  createMicrosoftTodoReadPolicy,
  createMicrosoftTodoWritePolicy,
  createXenoApp,
  createZoteroDeclarativeFullPolicy,
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL,
  NodeSqliteDriver,
  RecordSecretStore,
  RedactingLogger,
  renderWranglerJsoncProved,
  SqlAtomicStateStore,
  UpstreamOAuth2Manager,
  WebCryptoProvider,
  type HttpTransport,
  type HttpTransportRequest,
  type HttpTransportResponse
} from "../src/index.js";

const ROOT = resolve(process.cwd());
const STORAGE_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeManualClock(initial = 1_770_000_000_000) {
  let now = initial;
  return {
    nowMs: () => now,
    advance: (ms: number) => {
      now += ms;
    }
  };
}

async function mintDirectMcpToken(
  store: SqlAtomicStateStore,
  crypto: WebCryptoProvider,
  nowMs: number,
  options: {
    service: string;
    resource: string;
    scopes: string[];
    tokenPlain: string;
  }
) {
  const existing = await store.getOwner();
  if (!existing) {
    await store.bindOperatorOwner({
      service: options.service,
      accountId: "owner-1",
      displayName: "Local Operator",
      resourceScopeId: `${options.service}:default`,
      sessionIdHash: await crypto.sha256Hex("sess-owner-1"),
      nowMs,
      sessionExpiresAtMs: nowMs + 3_600_000
    });
  }
  const owner = (await store.getOwner())!;
  const codePlain = `code_${options.tokenPlain}`;
  const verifier = "v".repeat(48);
  const challenge = await crypto.sha256Base64Url(verifier);
  const codeHash = await crypto.sha256Hex(codePlain);
  await store.saveAuthorizationCode({
    codeHash,
    ownerPrincipal: owner.principal,
    zoteroUserId: owner.zoteroUserId,
    libraryId: owner.libraryId,
    clientId: "ref-client",
    redirectUri: "https://client.example/cb",
    resource: options.resource,
    scopes: options.scopes,
    codeChallenge: challenge,
    codeChallengeMethod: "S256",
    revocationGeneration: owner.revocationGeneration,
    createdAtMs: nowMs,
    expiresAtMs: nowMs + 60_000,
    spent: false
  });
  const tokenHash = await crypto.sha256Hex(options.tokenPlain);
  const res = await store.consumeCodeAndMintTokens({
    codeHash,
    clientId: "ref-client",
    redirectUri: "https://client.example/cb",
    resource: options.resource,
    presentedChallenge: challenge,
    nowMs: nowMs + 100,
    familyId: `fam_${options.tokenPlain}`,
    newAccessToken: {
      tokenHash,
      createdAtMs: nowMs + 100,
      expiresAtMs: nowMs + 3_600_000
    },
    newRefreshToken: {
      tokenHash: await crypto.sha256Hex(`rt_${options.tokenPlain}`),
      createdAtMs: nowMs + 100,
      expiresAtMs: nowMs + 86_400_000
    }
  });
  expect(res.ok).toBe(true);
}

async function callMcpJsonRpc(
  app: ReturnType<typeof createXenoApp>,
  publicOrigin: string,
  bearerToken: string,
  body: Record<string, unknown>
): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await app.fetch(
    new Request(`${publicOrigin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${bearerToken}`
      },
      body: JSON.stringify(body)
    })
  );
  const text = await res.text();
  return { status: res.status, json: JSON.parse(text) as Record<string, unknown> };
}

describe("Phase 7 Stage B — Least-Privilege Reference Examples (Zotero, Microsoft To Do, OneNote)", () => {
  it("compiles least-privilege read/write reference profiles and rejects OneNote text/html fail-closed", () => {
    // 1. Zotero read-only default & explicit 7-tool full policy
    const zoteroReadIR = compileOpenApiToIR(
      createZoteroDeclarativeOpenApiSpec("123456"),
      createZoteroDeclarativeReadPolicy("123456")
    );
    expect(zoteroReadIR.operations.map((o) => o.effect)).toEqual(["read", "read", "read"]);
    const zoteroFullIR = compileOpenApiToIR(
      createZoteroDeclarativeOpenApiSpec("123456"),
      createZoteroDeclarativeFullPolicy("123456")
    );
    expect(zoteroFullIR.operations).toHaveLength(7);

    // 2. Microsoft To Do read-only default (`Tasks.Read`) & explicit write opt-in (`Tasks.ReadWrite`)
    const todoReadIR = compileOpenApiToIR(
      createMicrosoftTodoOpenApiSpec(),
      createMicrosoftTodoReadPolicy()
    );
    expect(todoReadIR.operations).toHaveLength(3);
    expect(todoReadIR.operations.every((o) => o.effect === "read")).toBe(true);
    expect(todoReadIR.auth.type).toBe("oauth2AuthorizationCode");
    if (todoReadIR.auth.type === "oauth2AuthorizationCode") {
      expect(todoReadIR.auth.allowedScopes).toEqual(["Tasks.Read"]);
    }

    // Attempting to include write operation while allowWrite=false fails closed
    expect(() =>
      compileOpenApiToIR(createMicrosoftTodoOpenApiSpec(), {
        ...createMicrosoftTodoReadPolicy(),
        operations: [
          ...createMicrosoftTodoReadPolicy().operations,
          { operationKey: "createTask", effect: "write", explicitWriteApproval: true }
        ]
      })
    ).toThrow(CompilerError);

    const todoWriteIR = compileOpenApiToIR(
      createMicrosoftTodoOpenApiSpec(),
      createMicrosoftTodoWritePolicy()
    );
    expect(todoWriteIR.operations).toHaveLength(5);
    expect(todoWriteIR.operations.filter((o) => o.effect === "write").every((o) => o.noAutoReplay)).toBe(true);

    // 3. Microsoft OneNote read-only default (`Notes.Read`) & least-privilege write (`Notes.Create`)
    const oneNoteReadIR = compileOpenApiToIR(
      createMicrosoftOneNoteOpenApiSpec(),
      createMicrosoftOneNoteReadPolicy()
    );
    expect(oneNoteReadIR.operations).toHaveLength(3);
    expect(oneNoteReadIR.operations.every((o) => o.effect === "read")).toBe(true);

    const oneNoteWriteIR = compileOpenApiToIR(
      createMicrosoftOneNoteOpenApiSpec(),
      createMicrosoftOneNoteWritePolicy()
    );
    expect(oneNoteWriteIR.operations).toHaveLength(4);
    if (oneNoteWriteIR.auth.type === "oauth2AuthorizationCode") {
      expect(oneNoteWriteIR.auth.allowedScopes).toEqual(["Notes.Read", "Notes.Create"]);
    }

    // 4. Honest fail-closed rejection of unsupported OneNote `text/html` page creation
    expect(() =>
      compileOpenApiToIR(createMicrosoftOneNoteUnsupportedHtmlPageSpec(), {
        ...createMicrosoftOneNoteWritePolicy(),
        operations: [
          ...createMicrosoftOneNoteWritePolicy().operations,
          { operationKey: "createHtmlPage", effect: "write", explicitWriteApproval: true }
        ]
      })
    ).toThrow(CompilerError);

    // 5. Verified Wrangler JSONC emission works for all three service IDs with SQLite DO & zero KV
    for (const sid of ["zotero", "ms-todo", "ms-onenote"]) {
      const wr = JSON.parse(renderWranglerJsoncProved(sid)) as Record<string, unknown>;
      expect(wr.name).toBe(`xeno-${sid}`);
      expect(wr.kv_namespaces).toBeUndefined();
      expect(wr.migrations).toEqual([{ tag: "v1", new_sqlite_classes: ["XenoLedgerDO"] }]);
    }
  });

  it("executes Microsoft To Do E2E on Node SQLite with upstream OAuth 2.0 PKCE, refresh, least privilege, and no-replay timeout", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-mstodo-node-"));
    try {
      const publicOrigin = "https://todo-mcp.example";
      const driver = new NodeSqliteDriver(join(tmp, "todo.sqlite"));
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_TODO_CLIENT_ID: "mock-ms-todo-client",
        MS_TODO_CLIENT_SECRET: "mock-ms-todo-secret"
      });

      const ir = compileOpenApiToIR(
        createMicrosoftTodoOpenApiSpec(),
        createMicrosoftTodoWritePolicy({ clientSecretRef: "MS_TODO_CLIENT_SECRET" })
      );

      let postCreateCount = 0;
      let forceCreateTimeout = false;
      let refreshCount = 0;
      let forceOverBroadRefreshScope = false;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === MS_IDENTITY_TOKEN_URL && req.method === "POST") {
            const form = new URLSearchParams(req.body ?? "");
            if (form.get("grant_type") === "authorization_code") {
              return {
                status: 200,
                headers: new Headers({ "Content-Type": "application/json" }),
                bodyText: JSON.stringify({
                  access_token: "ms_todo_at_v1",
                  refresh_token: "ms_todo_rt_v1",
                  token_type: "Bearer",
                  expires_in: 600,
                  scope: "Tasks.Read Tasks.ReadWrite"
                })
              };
            }
            if (form.get("grant_type") === "refresh_token") {
              refreshCount++;
              return {
                status: 200,
                headers: new Headers({ "Content-Type": "application/json" }),
                bodyText: JSON.stringify({
                  access_token: `ms_todo_at_v${refreshCount + 1}`,
                  refresh_token: `ms_todo_rt_v${refreshCount + 1}`,
                  token_type: "Bearer",
                  expires_in: 600,
                  scope: forceOverBroadRefreshScope
                    ? "Tasks.Read Tasks.ReadWrite Mail.Read"
                    : "Tasks.Read Tasks.ReadWrite"
                })
              };
            }
          }

          // Upstream Microsoft Graph To Do endpoints
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists` && req.method === "GET") {
            expect(req.headers?.Authorization).toMatch(/^Bearer ms_todo_at_v\d+$/);
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                value: [{ id: "list-inbox", displayName: "Tasks", isOwner: true }]
              })
            };
          }
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists/list-inbox/tasks` && req.method === "POST") {
            postCreateCount++;
            if (forceCreateTimeout) {
              throw new Error("Upstream socket timeout");
            }
            const parsedBody = JSON.parse(req.body ?? "{}") as { title: string };
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                id: "task-101",
                title: parsedBody.title,
                status: "notStarted",
                importance: "high"
              })
            };
          }
          throw new Error(`Unexpected mock request: ${req.method} ${req.url}`);
        }
      };

      const upstreamOAuth2 = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-todo",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: `${publicOrigin}/admin/upstream/callback`,
          clientIdSecretRef: "MS_TODO_CLIENT_ID",
          clientSecretRef: "MS_TODO_CLIENT_SECRET",
          allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"],
          requireIssParam: true
        },
        store,
        secrets,
        crypto,
        clock,
        http: mockHttp,
        logger
      });

      // Complete upstream OAuth 2.0 Authorization Code + PKCE S256 with RFC 9207 `iss`
      const start = await upstreamOAuth2.startAuthorization(["Tasks.Read", "Tasks.ReadWrite"]);
      await upstreamOAuth2.completeAuthorization({
        code: "ms-auth-code-1",
        state: start.state,
        iss: MS_IDENTITY_ISSUER,
        cookieBinding: start.cookieBinding
      });

      const adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2 });
      const app = createXenoApp({
        hostName: "node-sqlite-ms-todo",
        publicOrigin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: adapter
      });

      // Mint read-only and write-enabled downstream MCP tokens
      await mintDirectMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-todo",
        resource: `${publicOrigin}/mcp`,
        scopes: ["ms-todo:read"],
        tokenPlain: "mcp_todo_read"
      });
      await mintDirectMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-todo",
        resource: `${publicOrigin}/mcp`,
        scopes: ["ms-todo:read", "ms-todo:write"],
        tokenPlain: "mcp_todo_write"
      });

      // 1. Read-only token lists task lists cleanly
      const readRes = await callMcpJsonRpc(app, publicOrigin, "mcp_todo_read", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ms_todo_list_task_lists", arguments: {} }
      });
      expect(readRes.status).toBe(200);
      const readResult = readRes.json.result as { isError?: boolean; content: Array<{ text: string }> };
      expect(readResult.isError).not.toBe(true);
      expect(readResult.content[0]!.text).toContain("list-inbox");

      // 2. Read-only token is DENIED when attempting to create a task (least privilege)
      const deniedWrite = await callMcpJsonRpc(app, publicOrigin, "mcp_todo_read", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "ms_todo_create_task",
          arguments: { path: { todoTaskListId: "list-inbox" }, body: { title: "Unauthorized task" } }
        }
      });
      expect((deniedWrite.json.result as { isError?: boolean }).isError).toBe(true);
      expect(postCreateCount).toBe(0);

      // 3. Write token creates task cleanly
      const okWrite = await callMcpJsonRpc(app, publicOrigin, "mcp_todo_write", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "ms_todo_create_task",
          arguments: {
            path: { todoTaskListId: "list-inbox" },
            body: { title: "Prepare Phase 7 audit", importance: "high" }
          }
        }
      });
      expect((okWrite.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(postCreateCount).toBe(1);

      // 4. Advance clock past upstream access expiry -> automatic single-flight refresh rotates to v2
      clock.advance(601_000);
      const afterRefresh = await callMcpJsonRpc(app, publicOrigin, "mcp_todo_read", {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "ms_todo_list_task_lists", arguments: {} }
      });
      expect((afterRefresh.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(refreshCount).toBe(1);

      // 5. Timeout during createTask returns unknown outcome with ZERO automatic replay
      forceCreateTimeout = true;
      const beforeTimeoutPosts = postCreateCount;
      const timeoutRes = await callMcpJsonRpc(app, publicOrigin, "mcp_todo_write", {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "ms_todo_create_task",
          arguments: { path: { todoTaskListId: "list-inbox" }, body: { title: "Timeout task" } }
        }
      });
      const timeoutResult = timeoutRes.json.result as { isError?: boolean; content: Array<{ text: string }> };
      expect(timeoutResult.isError).toBe(true);
      expect(timeoutResult.content[0]!.text).toMatch(/outcome is unknown|no automatic replay/i);
      expect(postCreateCount).toBe(beforeTimeoutPosts + 1); // Never replayed!

      // 6. Upstream refresh attempting scope escalation (`Mail.Read`) fails closed
      forceOverBroadRefreshScope = true;
      clock.advance(601_000);
      const escalated = await callMcpJsonRpc(app, publicOrigin, "mcp_todo_read", {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "ms_todo_list_task_lists", arguments: {} }
      });
      expect((escalated.json.result as { isError?: boolean }).isError).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("executes Microsoft OneNote E2E on Node SQLite with least-privilege Notes.Read / Notes.Create and path-injection defense", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-onenote-node-"));
    try {
      const publicOrigin = "https://onenote-mcp.example";
      const driver = new NodeSqliteDriver(join(tmp, "onenote.sqlite"));
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_ONENOTE_CLIENT_ID: "mock-onenote-client"
      });

      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteOpenApiSpec(),
        createMicrosoftOneNoteWritePolicy()
      );

      let graphCallCount = 0;
      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === MS_IDENTITY_TOKEN_URL && req.method === "POST") {
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                access_token: "onenote_at_1",
                refresh_token: "onenote_rt_1",
                token_type: "Bearer",
                expires_in: 3600,
                scope: "Notes.Read Notes.Create"
              })
            };
          }
          graphCallCount++;
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/onenote/notebooks` && req.method === "GET") {
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                value: [{ id: "nb-research", displayName: "Research Notebook", isDefault: true }]
              })
            };
          }
          if (
            req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/onenote/notebooks/nb-research/sections` &&
            req.method === "POST"
          ) {
            const body = JSON.parse(req.body ?? "{}") as { displayName: string };
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                id: "sec-new-1",
                displayName: body.displayName,
                isDefault: false
              })
            };
          }
          throw new Error(`Unexpected OneNote request: ${req.method} ${req.url}`);
        }
      };

      const upstreamOAuth2 = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-onenote",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: `${publicOrigin}/admin/upstream/callback`,
          clientIdSecretRef: "MS_ONENOTE_CLIENT_ID",
          allowedScopes: ["Notes.Read", "Notes.Create"],
          requireIssParam: true
        },
        store,
        secrets,
        crypto,
        clock,
        http: mockHttp,
        logger
      });

      const start = await upstreamOAuth2.startAuthorization(["Notes.Read", "Notes.Create"]);
      await upstreamOAuth2.completeAuthorization({
        code: "onenote-code-1",
        state: start.state,
        iss: MS_IDENTITY_ISSUER,
        cookieBinding: start.cookieBinding
      });

      const app = createXenoApp({
        hostName: "node-sqlite-ms-onenote",
        publicOrigin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(ir, { upstreamOAuth2 })
      });

      await mintDirectMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-onenote",
        resource: `${publicOrigin}/mcp`,
        scopes: ["ms-onenote:read"],
        tokenPlain: "mcp_onenote_read"
      });
      await mintDirectMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-onenote",
        resource: `${publicOrigin}/mcp`,
        scopes: ["ms-onenote:read", "ms-onenote:write"],
        tokenPlain: "mcp_onenote_write"
      });

      // 1. Read notebooks
      const nbRes = await callMcpJsonRpc(app, publicOrigin, "mcp_onenote_read", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ms_onenote_list_notebooks", arguments: {} }
      });
      expect((nbRes.json.result as { isError?: boolean }).isError).not.toBe(true);

      // 2. Read-only token denied on createSection
      const deniedSec = await callMcpJsonRpc(app, publicOrigin, "mcp_onenote_read", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_section",
          arguments: { path: { notebookId: "nb-research" }, body: { displayName: "Blocked" } }
        }
      });
      expect((deniedSec.json.result as { isError?: boolean }).isError).toBe(true);

      // 3. Path traversal in notebookId rejected BEFORE any egress
      const callsBeforeTraversal = graphCallCount;
      const traversalRes = await callMcpJsonRpc(app, publicOrigin, "mcp_onenote_write", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_section",
          arguments: { path: { notebookId: "../mail/messages" }, body: { displayName: "Evil" } }
        }
      });
      expect((traversalRes.json.result as { isError?: boolean }).isError).toBe(true);
      expect(graphCallCount).toBe(callsBeforeTraversal);

      // 4. Write token with valid notebookId creates section cleanly
      const okSec = await callMcpJsonRpc(app, publicOrigin, "mcp_onenote_write", {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_section",
          arguments: { path: { notebookId: "nb-research" }, body: { displayName: "Formal Proofs" } }
        }
      });
      expect((okSec.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect((okSec.json.result as { content: Array<{ text: string }> }).content[0]!.text).toContain(
        "sec-new-1"
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("executes Zotero, Microsoft To Do, and OneNote reference adapters inside actual local Cloudflare workerd (DO SQLite)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-ref-workerd-"));
    try {
      // Build a real Worker entry that mounts all three reference adapters in isolated DO instances
      const entryPath = join(tmp, "ref-worker-entry.ts");
      writeFileSync(
        entryPath,
        `
import { compileOpenApiToIR } from "${join(ROOT, "src", "compiler", "compile.ts").replace(/\\/g, "/")}";
import { CompiledApiServiceAdapter } from "${join(ROOT, "src", "compiler", "runtime-adapter.ts").replace(/\\/g, "/")}";
import { WebCryptoProvider } from "${join(ROOT, "src", "core", "crypto.ts").replace(/\\/g, "/")}";
import { RecordSecretStore, RedactingLogger, type HttpTransport } from "${join(ROOT, "src", "core", "runtime.ts").replace(/\\/g, "/")}";
import { SqlAtomicStateStore } from "${join(ROOT, "src", "core", "sql-store.ts").replace(/\\/g, "/")}";
import { UpstreamOAuth2Manager } from "${join(ROOT, "src", "core", "upstream-oauth2.ts").replace(/\\/g, "/")}";
import {
  createMicrosoftOneNoteOpenApiSpec,
  createMicrosoftOneNoteReadPolicy,
  createMicrosoftTodoOpenApiSpec,
  createMicrosoftTodoReadPolicy,
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL
} from "${join(ROOT, "src", "examples", "reference-examples.ts").replace(/\\/g, "/")}";
import { createXenoApp } from "${join(ROOT, "src", "server", "app.ts").replace(/\\/g, "/")}";
import { DurableObjectSqlDriver, type DurableObjectSqlStorageLike } from "${join(ROOT, "src", "hosts", "cloudflare", "do-sql-driver.ts").replace(/\\/g, "/")}";

const STORAGE_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

export class RefExampleDO {
  private readonly storage: DurableObjectSqlStorageLike;

  constructor(state: DurableObjectState) {
    this.storage = state.storage as unknown as DurableObjectSqlStorageLike;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const provider = url.searchParams.get("provider") ?? "zotero";
    const origin = url.origin;
    const nowMs = 1_770_000_000_000;
    const clock = { nowMs: () => nowMs };
    const crypto = new WebCryptoProvider();
    const driver = new DurableObjectSqlDriver(this.storage);
    const store = new SqlAtomicStateStore(driver);
    const logger = new RedactingLogger(() => {});
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY,
      ZOTERO_API_KEY: "mock-zotero-key",
      MS_TODO_CLIENT_ID: "mock-todo-cid",
      MS_ONENOTE_CLIENT_ID: "mock-onenote-cid"
    });

    const mockHttp: HttpTransport = {
      async send(req) {
        if (req.url.startsWith("https://api.zotero.org/users/999/items")) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify([
              { key: "ITEM0001", version: 1, data: { key: "ITEM0001", version: 1, itemType: "book", title: "Workerd Zotero" } }
            ])
          };
        }
        if (req.url === MS_GRAPH_ORIGIN + "/v1.0/me/todo/lists") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ value: [{ id: "todo-w1", displayName: "Workerd Tasks" }] })
          };
        }
        if (req.url === MS_GRAPH_ORIGIN + "/v1.0/me/onenote/notebooks") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ value: [{ id: "nb-w1", displayName: "Workerd Notebook" }] })
          };
        }
        return { status: 404, headers: new Headers(), bodyText: "{}" };
      }
    };

    let adapter: CompiledApiServiceAdapter;
    let scope: string;
    if (provider === "zotero") {
      const ir = compileOpenApiToIR(createZoteroDeclarativeOpenApiSpec("999"), createZoteroDeclarativeReadPolicy("999"));
      adapter = new CompiledApiServiceAdapter(ir);
      scope = "zotero:read";
    } else if (provider === "ms-todo") {
      const ir = compileOpenApiToIR(createMicrosoftTodoOpenApiSpec(), createMicrosoftTodoReadPolicy());
      const mgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-todo",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: origin + "/admin/upstream/callback",
          clientIdSecretRef: "MS_TODO_CLIENT_ID",
          allowedScopes: ["Tasks.Read"]
        },
        store, secrets, crypto, clock, http: mockHttp, logger
      });
      await store.saveUpstreamCredential({
        providerId: "ms-todo",
        authKind: "oauth2_authorization_code",
        issuer: MS_IDENTITY_ISSUER,
        tokenEndpoint: MS_IDENTITY_TOKEN_URL,
        encryptedAccessToken: await crypto.encryptSecret("workerd-todo-at", STORAGE_KEY),
        encryptedRefreshToken: null,
        grantedScopes: ["Tasks.Read"],
        allowedScopes: ["Tasks.Read"],
        expiresAtMs: nowMs + 3_600_000,
        updatedAtMs: nowMs
      });
      adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr });
      scope = "ms-todo:read";
    } else {
      const ir = compileOpenApiToIR(createMicrosoftOneNoteOpenApiSpec(), createMicrosoftOneNoteReadPolicy());
      const mgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-onenote",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: origin + "/admin/upstream/callback",
          clientIdSecretRef: "MS_ONENOTE_CLIENT_ID",
          allowedScopes: ["Notes.Read"]
        },
        store, secrets, crypto, clock, http: mockHttp, logger
      });
      await store.saveUpstreamCredential({
        providerId: "ms-onenote",
        authKind: "oauth2_authorization_code",
        issuer: MS_IDENTITY_ISSUER,
        tokenEndpoint: MS_IDENTITY_TOKEN_URL,
        encryptedAccessToken: await crypto.encryptSecret("workerd-onenote-at", STORAGE_KEY),
        encryptedRefreshToken: null,
        grantedScopes: ["Notes.Read"],
        allowedScopes: ["Notes.Read"],
        expiresAtMs: nowMs + 3_600_000,
        updatedAtMs: nowMs
      });
      adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr });
      scope = "ms-onenote:read";
    }

    if (!(await store.getOwner())) {
      await store.bindOperatorOwner({
        service: provider,
        accountId: "op-1",
        displayName: "Workerd Op",
        resourceScopeId: provider + ":default",
        sessionIdHash: await crypto.sha256Hex("ws-" + provider),
        nowMs,
        sessionExpiresAtMs: nowMs + 3_600_000
      });
    }
    const owner = (await store.getOwner())!;
    const tokPlain = "wtok_" + provider;
    const tokHash = await crypto.sha256Hex(tokPlain);
    if (!(await store.authenticateAccessToken(tokHash, origin + "/mcp", nowMs + 10))) {
      const codeHash = await crypto.sha256Hex("wcode_" + provider);
      const challenge = await crypto.sha256Base64Url("v".repeat(48));
      await store.saveAuthorizationCode({
        codeHash,
        ownerPrincipal: owner.principal,
        zoteroUserId: owner.zoteroUserId,
        libraryId: owner.libraryId,
        clientId: "w-client",
        redirectUri: "https://client.example/cb",
        resource: origin + "/mcp",
        scopes: [scope],
        codeChallenge: challenge,
        codeChallengeMethod: "S256",
        revocationGeneration: owner.revocationGeneration,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + 60_000,
        spent: false
      });
      await store.consumeCodeAndMintTokens({
        codeHash,
        clientId: "w-client",
        redirectUri: "https://client.example/cb",
        resource: origin + "/mcp",
        presentedChallenge: challenge,
        nowMs: nowMs + 5,
        familyId: "wfam_" + provider,
        newAccessToken: { tokenHash: tokHash, createdAtMs: nowMs + 5, expiresAtMs: nowMs + 3_600_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex("wrt_" + provider), createdAtMs: nowMs + 5, expiresAtMs: nowMs + 86_400_000 }
      });
    }

    const app = createXenoApp({
      hostName: "workerd-ref-" + provider,
      publicOrigin: origin,
      store, secrets, clock, crypto, http: mockHttp, logger,
      serviceAdapter: adapter
    });

    const toolName =
      provider === "zotero"
        ? "zotero_search_items"
        : provider === "ms-todo"
          ? "ms_todo_list_task_lists"
          : "ms_onenote_list_notebooks";

    return app.fetch(
      new Request(origin + "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: "Bearer " + tokPlain
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: toolName, arguments: {} }
        })
      })
    );
  }
}

export default {
  async fetch(request: Request, env: { REF_DO: DurableObjectNamespace }): Promise<Response> {
    const provider = new URL(request.url).searchParams.get("provider") ?? "zotero";
    const id = env.REF_DO.idFromName("ref-" + provider);
    return env.REF_DO.get(id).fetch(request);
  }
};
        `,
        "utf8"
      );

      const built = await esbuild.build({
        entryPoints: [entryPath],
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        resourcePersistencePath: join(tmp, "persist"),
        resourceTmpPath: join(tmp, "tmp"),
        workers: [
          {
            name: "xeno-ref-examples-worker",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: {
              REF_DO: { className: "RefExampleDO", useSQLite: true }
            },
            outboundService: () => {
              throw new Error("Real outbound network blocked in mocked reference test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;
      try {
        for (const [provider, expectedSnippet] of [
          ["zotero", "Workerd Zotero"],
          ["ms-todo", "Workerd Tasks"],
          ["ms-onenote", "Workerd Notebook"]
        ] as const) {
          const res = await mf.dispatchFetch(`https://ref.example/mcp?provider=${provider}`);
          expect(res.status).toBe(200);
          const body = (await res.json()) as {
            result: { isError?: boolean; content: Array<{ text: string }> };
          };
          expect(body.result.isError).not.toBe(true);
          expect(body.result.content[0]!.text).toContain(expectedSnippet);
        }
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
