/**
 * Phase 10 — Dual-Host Mock E2E Tests for:
 *   1. Microsoft To Do Full Official Graph CRUD (lists, tasks, recurrence, reminders, checklist items,
 *      and explicit destructive DELETE approval with zero auto-replay)
 *   2. Microsoft OneNote Safe Structured Multipart Attachments (allowlisted MIME, bounded budgets,
 *      server-generated boundary, escaped HTML presentation, zero auto-replay)
 *   3. Zenodo Sandbox Bounded Streaming Large Upload (multi-chunk up to 512 KiB, sandbox-only, zero replay)
 * Executed on BOTH real Node SQLite AND actual local Cloudflare workerd (Miniflare 5 + DO SQLite).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as esbuild from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import {
  buildSafeOneNoteMultipartProved,
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  CompilerError,
  createMicrosoftOneNoteBoundedMultipartPolicy,
  createMicrosoftOneNoteBoundedMultipartSpec,
  createMicrosoftTodoFullCrudPolicy,
  createMicrosoftTodoOpenApiSpec,
  createXenoApp,
  createZenodoSandboxBucketUploadSpec,
  createZenodoSandboxStreamingUploadPolicy,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL,
  NodeSqliteDriver,
  RecordSecretStore,
  RedactingLogger,
  SqlAtomicStateStore,
  UpstreamOAuth2Manager,
  verifyZenodoStreamingUploadProved,
  WebCryptoProvider,
  ZENODO_PROD_ORIGIN,
  ZENODO_SANDBOX_ORIGIN,
  type HttpTransport,
  type HttpTransportRequest,
  type HttpTransportResponse
} from "../src/index.js";

const ROOT = resolve(process.cwd());
const STORAGE_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeManualClock(initial = 1_770_400_000_000) {
  let now = initial;
  return { nowMs: () => now, advance: (ms: number) => { now += ms; } };
}

async function mintMcpToken(
  store: SqlAtomicStateStore,
  crypto: WebCryptoProvider,
  nowMs: number,
  options: { service: string; resource: string; scopes: string[]; tokenPlain: string }
) {
  if (!(await store.getOwner())) {
    await store.bindOperatorOwner({
      service: options.service,
      accountId: "op1",
      displayName: "Local Op",
      resourceScopeId: `${options.service}:default`,
      sessionIdHash: await crypto.sha256Hex(`s_${options.service}`),
      nowMs,
      sessionExpiresAtMs: nowMs + 3_600_000
    });
  }
  const owner = (await store.getOwner())!;
  const challenge = await crypto.sha256Base64Url("v".repeat(48));
  const codeHash = await crypto.sha256Hex(`c_${options.tokenPlain}`);
  await store.saveAuthorizationCode({
    codeHash,
    ownerPrincipal: owner.principal,
    zoteroUserId: owner.zoteroUserId,
    libraryId: owner.libraryId,
    clientId: "p10-cli",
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
    clientId: "p10-cli",
    redirectUri: "https://client.example/cb",
    resource: options.resource,
    presentedChallenge: challenge,
    nowMs: nowMs + 5,
    familyId: `f_${options.tokenPlain}`,
    newAccessToken: { tokenHash, createdAtMs: nowMs + 5, expiresAtMs: nowMs + 3_600_000 },
    newRefreshToken: { tokenHash: await crypto.sha256Hex(`rt_${options.tokenPlain}`), createdAtMs: nowMs + 5, expiresAtMs: nowMs + 86_400_000 }
  });
  expect(res.ok).toBe(true);
}

async function callMcp(
  app: ReturnType<typeof createXenoApp>,
  origin: string,
  bearer: string,
  body: Record<string, unknown>
) {
  const res = await app.fetch(
    new Request(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${bearer}`
      },
      body: JSON.stringify(body)
    })
  );
  return { status: res.status, json: JSON.parse(await res.text()) as Record<string, unknown> };
}

describe("Phase 10 — To Do Full CRUD, OneNote Multipart Attachments & Zenodo Streaming Dual-Host E2E", () => {
  it("enforces destructive DELETE gating and runs full Microsoft To Do CRUD (recurrence, reminder, checklist, delete/no-replay) on Node SQLite", async () => {
    // 1. Attempting to compile DELETE operations without allowDestructive: true FAILS CLOSED!
    expect(() =>
      compileOpenApiToIR(
        createMicrosoftTodoOpenApiSpec(),
        createMicrosoftTodoFullCrudPolicy({ allowDestructive: false })
      )
    ).toThrow(/destructive DELETE/i);

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p10-todo-crud-"));
    try {
      const origin = "https://todo-crud.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "todo.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_TODO_CLIENT_ID: "mock-todo-cid"
      });

      let deleteAttempts = 0;
      let forceDeleteTimeout = false;
      let capturedCreateTaskBody: Record<string, unknown> | null = null;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists` && req.method === "POST") {
            const b = JSON.parse(req.body ?? "{}") as { displayName: string };
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ id: "list-p10", displayName: b.displayName, isOwner: true })
            };
          }
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists/list-p10/tasks` && req.method === "POST") {
            capturedCreateTaskBody = JSON.parse(req.body ?? "{}") as Record<string, unknown>;
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                id: "task-rec-1",
                title: capturedCreateTaskBody.title,
                status: "notStarted",
                isReminderOn: capturedCreateTaskBody.isReminderOn,
                recurrence: capturedCreateTaskBody.recurrence
              })
            };
          }
          if (
            req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists/list-p10/tasks/task-rec-1/checklistItems` &&
            req.method === "POST"
          ) {
            const b = JSON.parse(req.body ?? "{}") as { displayName: string };
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ id: "chk-1", displayName: b.displayName, isChecked: false })
            };
          }
          if (
            req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists/list-p10/tasks/task-rec-1/checklistItems/chk-1` &&
            req.method === "PATCH"
          ) {
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ id: "chk-1", displayName: "Verify Lean", isChecked: true })
            };
          }
          if (req.method === "DELETE" && req.url.startsWith(`${MS_GRAPH_ORIGIN}/v1.0/me/todo/lists/list-p10`)) {
            deleteAttempts++;
            if (forceDeleteTimeout) throw new Error("DELETE timeout");
            return { status: 204, headers: new Headers(), bodyText: "" };
          }
          throw new Error(`Unexpected To Do CRUD request: ${req.method} ${req.url}`);
        }
      };

      const mgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-todo",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: `${origin}/admin/upstream/callback`,
          clientIdSecretRef: "MS_TODO_CLIENT_ID",
          allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"]
        },
        store,
        secrets,
        crypto,
        clock,
        http: mockHttp,
        logger
      });
      await store.saveUpstreamCredential({
        providerId: "ms-todo",
        authKind: "oauth2_authorization_code",
        issuer: MS_IDENTITY_ISSUER,
        tokenEndpoint: MS_IDENTITY_TOKEN_URL,
        encryptedAccessToken: await crypto.encryptSecret("todo_at_crud", STORAGE_KEY_HEX),
        encryptedRefreshToken: null,
        grantedScopes: ["Tasks.Read", "Tasks.ReadWrite"],
        allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"],
        expiresAtMs: clock.nowMs() + 3_600_000,
        updatedAtMs: clock.nowMs()
      });

      const ir = compileOpenApiToIR(
        createMicrosoftTodoOpenApiSpec(),
        createMicrosoftTodoFullCrudPolicy({ allowDestructive: true })
      );
      expect(ir.operations).toHaveLength(13);

      const app = createXenoApp({
        hostName: "node-todo-crud",
        publicOrigin: origin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr })
      });

      await mintMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-todo",
        resource: `${origin}/mcp`,
        scopes: ["ms-todo:read", "ms-todo:write"],
        tokenPlain: "todo_crud_tok"
      });

      // 1. Create list
      const listRes = await callMcp(app, origin, "todo_crud_tok", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ms_todo_create_task_list", arguments: { body: { displayName: "Formal Research" } } }
      });
      expect((listRes.json.result as { isError?: boolean }).isError).not.toBe(true);

      // 2. Create recurring task with reminder & dueDateTime
      const taskRes = await callMcp(app, origin, "todo_crud_tok", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "ms_todo_create_task",
          arguments: {
            path: { todoTaskListId: "list-p10" },
            body: {
              title: "Weekly Proof Audit",
              importance: "high",
              isReminderOn: true,
              dueDateTime: { dateTime: "2026-12-21T09:00:00", timeZone: "UTC" },
              reminderDateTime: { dateTime: "2026-12-21T08:30:00", timeZone: "UTC" },
              recurrence: {
                pattern: { type: "weekly", interval: 1, daysOfWeek: ["monday"] },
                range: { type: "numbered", startDate: "2026-12-21", numberOfOccurrences: 4 }
              },
              categories: ["formal", "security"]
            }
          }
        }
      });
      expect((taskRes.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(capturedCreateTaskBody?.isReminderOn).toBe(true);
      expect(
        ((capturedCreateTaskBody?.recurrence as Record<string, Record<string, unknown>>)?.pattern)?.type
      ).toBe("weekly");

      // 3. Checklist create + update + delete
      const chkCreate = await callMcp(app, origin, "todo_crud_tok", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "ms_todo_create_checklist_item",
          arguments: {
            path: { todoTaskListId: "list-p10", taskId: "task-rec-1" },
            body: { displayName: "Verify Lean" }
          }
        }
      });
      expect((chkCreate.json.result as { isError?: boolean }).isError).not.toBe(true);

      const chkUpdate = await callMcp(app, origin, "todo_crud_tok", {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "ms_todo_update_checklist_item",
          arguments: {
            path: { todoTaskListId: "list-p10", taskId: "task-rec-1", checklistItemId: "chk-1" },
            body: { isChecked: true }
          }
        }
      });
      expect((chkUpdate.json.result as { isError?: boolean }).isError).not.toBe(true);

      const chkDel = await callMcp(app, origin, "todo_crud_tok", {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "ms_todo_delete_checklist_item",
          arguments: { path: { todoTaskListId: "list-p10", taskId: "task-rec-1", checklistItemId: "chk-1" } }
        }
      });
      expect((chkDel.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(deleteAttempts).toBe(1);

      // 4. DELETE timeout returns write_outcome_unknown with ZERO automatic replay!
      forceDeleteTimeout = true;
      const delTimeout = await callMcp(app, origin, "todo_crud_tok", {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "ms_todo_delete_task",
          arguments: { path: { todoTaskListId: "list-p10", taskId: "task-rec-1" } }
        }
      });
      expect((delTimeout.json.result as { isError?: boolean }).isError).toBe(true);
      expect((delTimeout.json.result as { content: Array<{ text: string }> }).content[0]!.text).toMatch(
        /outcome is unknown|no automatic replay/i
      );
      expect(deleteAttempts).toBe(2);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("executes OneNote safe structured multipart attachments (rejecting raw multipart & script MIME) on Node SQLite", async () => {
    // 1. Raw unextended multipart STILL fails closed!
    expect(() =>
      compileOpenApiToIR(createMicrosoftOneNoteBoundedMultipartSpec(), {
        ...createMicrosoftOneNoteBoundedMultipartPolicy(),
        operations: [{ operationKey: "createMultipartPage", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrow(CompilerError);

    // 2. Direct builder rejects disallowed MIME & unsafe filename
    expect(() =>
      buildSafeOneNoteMultipartProved({
        title: "Test",
        paragraphs: ["Body"],
        attachments: [{ filename: "evil.js", contentType: "application/javascript", contentBase64: "YQ==" }],
        boundaryHex: "0123456789abcdef"
      })
    ).toThrow(/disallowed attachment MIME/i);
    expect(() =>
      buildSafeOneNoteMultipartProved({
        title: "Test",
        paragraphs: ["Body"],
        attachments: [{ filename: "../escape.txt", contentType: "text/plain", contentBase64: "YQ==" }],
        boundaryHex: "0123456789abcdef"
      })
    ).toThrow(/unsafe attachment filename/i);

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p10-onenote-mp-"));
    try {
      const origin = "https://onenote-mp.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "on-mp.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_ONENOTE_CLIENT_ID: "mock-on-cid"
      });

      let postAttempts = 0;
      let capturedContentType = "";
      let capturedBody = "";
      let forceTimeout = false;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/onenote/sections/sec-mp/pages` && req.method === "POST") {
            postAttempts++;
            capturedContentType = req.headers?.["Content-Type"] ?? "";
            capturedBody = req.body ?? "";
            if (forceTimeout) throw new Error("OneNote multipart timeout");
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ id: "page-mp-1", title: "Attached Page" })
            };
          }
          throw new Error(`Unexpected OneNote multipart request: ${req.method} ${req.url}`);
        }
      };

      const mgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-onenote",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: `${origin}/admin/upstream/callback`,
          clientIdSecretRef: "MS_ONENOTE_CLIENT_ID",
          allowedScopes: ["Notes.Read", "Notes.Create"]
        },
        store,
        secrets,
        crypto,
        clock,
        http: mockHttp,
        logger
      });
      await store.saveUpstreamCredential({
        providerId: "ms-onenote",
        authKind: "oauth2_authorization_code",
        issuer: MS_IDENTITY_ISSUER,
        tokenEndpoint: MS_IDENTITY_TOKEN_URL,
        encryptedAccessToken: await crypto.encryptSecret("on_mp_at", STORAGE_KEY_HEX),
        encryptedRefreshToken: null,
        grantedScopes: ["Notes.Read", "Notes.Create"],
        allowedScopes: ["Notes.Read", "Notes.Create"],
        expiresAtMs: clock.nowMs() + 3_600_000,
        updatedAtMs: clock.nowMs()
      });

      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteBoundedMultipartSpec(),
        createMicrosoftOneNoteBoundedMultipartPolicy()
      );
      const app = createXenoApp({
        hostName: "node-onenote-mp",
        publicOrigin: origin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr })
      });

      await mintMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-onenote",
        resource: `${origin}/mcp`,
        scopes: ["ms-onenote:read", "ms-onenote:write"],
        tokenPlain: "on_mp_write"
      });

      const ok = await callMcp(app, origin, "on_mp_write", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_multipart_page",
          arguments: {
            sectionId: "sec-mp",
            title: "Lab Notes <script>bad()</script>",
            paragraphs: ["See attached report & diagram"],
            attachments: [
              {
                filename: "report.txt",
                contentType: "text/plain",
                contentBase64: Buffer.from("Proof log data").toString("base64")
              },
              {
                filename: "fig1.png",
                contentType: "image/png",
                contentBase64: Buffer.from("PNGDATA").toString("base64")
              }
            ]
          }
        }
      });
      expect((ok.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(capturedContentType).toMatch(/^multipart\/form-data; boundary=xeno_mp_[0-9a-f]{32}$/);
      expect(capturedBody).not.toContain("<script>");
      expect(capturedBody).toContain("&lt;script&gt;bad()&lt;/script&gt;");
      expect(capturedBody).toContain('data="name:att_0" data-attachment="report.txt" type="text/plain"');
      expect(capturedBody).toContain('<img src="name:att_1" alt="fig1.png" />');
      expect(postAttempts).toBe(1);

      // Timeout returns write_outcome_unknown with zero replay
      forceTimeout = true;
      const timed = await callMcp(app, origin, "on_mp_write", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_multipart_page",
          arguments: {
            sectionId: "sec-mp",
            title: "Timeout",
            paragraphs: ["Body"],
            attachments: [{ filename: "a.txt", contentType: "text/plain", contentBase64: "YQ==" }]
          }
        }
      });
      expect((timed.json.result as { isError?: boolean }).isError).toBe(true);
      expect((timed.json.result as { content: Array<{ text: string }> }).content[0]!.text).toMatch(
        /outcome is unknown|no automatic replay/i
      );
      expect(postAttempts).toBe(2);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("executes Zenodo Sandbox bounded streaming large upload (200 KiB multi-chunk, forbids production & >512 KiB, no replay) on Node SQLite", async () => {
    // 1. Production Zenodo streaming upload FAILS CLOSED!
    const prodSpec = createZenodoSandboxBucketUploadSpec("bearer");
    prodSpec.servers = [{ url: `${ZENODO_PROD_ORIGIN}/api` }];
    expect(() =>
      compileOpenApiToIR(prodSpec, {
        ...createZenodoSandboxStreamingUploadPolicy({ sandboxOptIn: true, authMode: "bearer" }),
        baseOrigin: ZENODO_PROD_ORIGIN
      })
    ).toThrow(/strictly forbidden outside https:\/\/sandbox\.zenodo\.org/i);

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p10-zenodo-stream-"));
    try {
      const origin = "https://zenodo-stream.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "zs.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        ZENODO_SANDBOX_ACCESS_TOKEN: "sb_stream_pat"
      });

      let putAttempts = 0;
      let receivedBytes = 0;
      let forceTimeout = false;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (
            req.method === "PUT" &&
            req.url === `${ZENODO_SANDBOX_ORIGIN}/api/files/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/corpus-large.jsonl`
          ) {
            putAttempts++;
            receivedBytes = new TextEncoder().encode(req.body ?? "").byteLength;
            if (forceTimeout) throw new Error("Streaming upload timeout");
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ key: "corpus-large.jsonl", size: receivedBytes })
            };
          }
          throw new Error(`Unexpected Zenodo stream request: ${req.method} ${req.url}`);
        }
      };

      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxStreamingUploadPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      const app = createXenoApp({
        hostName: "node-zenodo-stream",
        publicOrigin: origin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(ir)
      });

      await mintMcpToken(store, crypto, clock.nowMs(), {
        service: "zenodo-sandbox",
        resource: `${origin}/mcp`,
        scopes: ["zenodo-sandbox:read", "zenodo-sandbox:write"],
        tokenPlain: "zs_write"
      });

      // 4 x 50 KiB = 200 KiB multi-chunk streaming upload succeeds (exceeds single-chunk 64 KiB, within 512 KiB budget)
      const chunk50k = "A".repeat(50 * 1024);
      const ok = await callMcp(app, origin, "zs_write", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_stream_upload_file",
          arguments: {
            bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            filename: "corpus-large.jsonl",
            chunksUtf8: [chunk50k, chunk50k, chunk50k, chunk50k]
          }
        }
      });
      expect((ok.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(receivedBytes).toBe(200 * 1024);
      expect(putAttempts).toBe(1);

      // Exceeding 256 KiB MCP HTTP body bound (9 x 60 KiB = 540 KiB) rejected with 413 BEFORE egress!
      const chunk60k = "B".repeat(60 * 1024);
      const tooBig = await callMcp(app, origin, "zs_write", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_stream_upload_file",
          arguments: {
            bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            filename: "corpus-large.jsonl",
            chunksUtf8: Array.from({ length: 9 }, () => chunk60k)
          }
        }
      });
      expect(tooBig.status).toBe(413);
      expect(putAttempts).toBe(1);

      // Direct check on 512 KiB & 16-chunk proved streaming gate
      expect(
        verifyZenodoStreamingUploadProved({
          isSandboxOrigin: true,
          sandboxOptIn: true,
          allowWrite: true,
          explicitWriteApproval: true,
          noAutoReplay: true,
          hasDepositWriteScope: true,
          bucketIdValid: true,
          filenameSafe: true,
          chunkCount: 17,
          maxChunkBytes: 1024,
          totalBytes: 17 * 1024
        })
      ).toEqual({ accept: false, reason: "stream_chunk_count_out_of_bounds" });
      expect(
        verifyZenodoStreamingUploadProved({
          isSandboxOrigin: true,
          sandboxOptIn: true,
          allowWrite: true,
          explicitWriteApproval: true,
          noAutoReplay: true,
          hasDepositWriteScope: true,
          bucketIdValid: true,
          filenameSafe: true,
          chunkCount: 9,
          maxChunkBytes: 65536,
          totalBytes: 524289
        })
      ).toEqual({ accept: false, reason: "stream_total_size_out_of_bounds" });

      // Timeout returns write_outcome_unknown with ZERO automatic replay
      forceTimeout = true;
      const timed = await callMcp(app, origin, "zs_write", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_stream_upload_file",
          arguments: {
            bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            filename: "corpus-large.jsonl",
            chunksUtf8: ["chunk1", "chunk2"]
          }
        }
      });
      expect((timed.json.result as { isError?: boolean }).isError).toBe(true);
      expect((timed.json.result as { content: Array<{ text: string }> }).content[0]!.text).toMatch(
        /outcome is unknown|no automatic replay/i
      );
      expect(putAttempts).toBe(2);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("executes To Do DELETE, OneNote multipart attachments, and Zenodo streaming upload inside actual local Cloudflare workerd (DO SQLite)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p10-workerd-"));
    try {
      const entryPath = join(tmp, "p10-worker.ts");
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
  createMicrosoftOneNoteBoundedMultipartPolicy,
  createMicrosoftOneNoteBoundedMultipartSpec,
  createMicrosoftTodoFullCrudPolicy,
  createMicrosoftTodoOpenApiSpec,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL
} from "${join(ROOT, "src", "examples", "reference-examples.ts").replace(/\\/g, "/")}";
import {
  createZenodoSandboxBucketUploadSpec,
  createZenodoSandboxStreamingUploadPolicy,
  ZENODO_SANDBOX_ORIGIN
} from "${join(ROOT, "src", "examples", "zenodo-example.ts").replace(/\\/g, "/")}";
import { DurableObjectSqlDriver, type DurableObjectSqlStorageLike } from "${join(ROOT, "src", "hosts", "cloudflare", "do-sql-driver.ts").replace(/\\/g, "/")}";
import { createXenoApp } from "${join(ROOT, "src", "server", "app.ts").replace(/\\/g, "/")}";

const STORAGE_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

export class Phase10DO {
  private readonly storage: DurableObjectSqlStorageLike;
  constructor(state: DurableObjectState) {
    this.storage = state.storage as unknown as DurableObjectSqlStorageLike;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const kind = url.searchParams.get("kind") ?? "todo";
    const origin = url.origin;
    const nowMs = 1_770_400_000_000;
    const clock = { nowMs: () => nowMs };
    const crypto = new WebCryptoProvider();
    const store = new SqlAtomicStateStore(new DurableObjectSqlDriver(this.storage));
    const logger = new RedactingLogger(() => {});
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY,
      MS_TODO_CLIENT_ID: "w-todo-cid",
      MS_ONENOTE_CLIENT_ID: "w-on-cid",
      ZENODO_SANDBOX_ACCESS_TOKEN: "w-zs-pat"
    });

    const mockHttp: HttpTransport = {
      async send(req) {
        if (req.method === "DELETE" && req.url === MS_GRAPH_ORIGIN + "/v1.0/me/todo/lists/l1/tasks/t1") {
          return { status: 204, headers: new Headers(), bodyText: "" };
        }
        if (req.method === "POST" && req.url === MS_GRAPH_ORIGIN + "/v1.0/me/onenote/sections/s1/pages") {
          const isMp = (req.headers?.["Content-Type"] ?? "").startsWith("multipart/form-data; boundary=xeno_mp_");
          return {
            status: 201,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ id: "w-mp-1", title: isMp ? "Workerd Multipart OK" : "Bad" })
          };
        }
        if (req.method === "PUT" && req.url === ZENODO_SANDBOX_ORIGIN + "/api/files/11111111-2222-3333-4444-555555555555/stream.bin") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ key: "stream.bin", size: (req.body ?? "").length })
          };
        }
        return { status: 404, headers: new Headers(), bodyText: "{}" };
      }
    };

    const service = kind === "todo" ? "ms-todo" : kind === "onenote" ? "ms-onenote" : "zenodo-sandbox";
    if (!(await store.getOwner())) {
      await store.bindOperatorOwner({
        service, accountId: "op1", displayName: "Op", resourceScopeId: service + ":default",
        sessionIdHash: await crypto.sha256Hex("ws-" + kind), nowMs, sessionExpiresAtMs: nowMs + 3_600_000
      });
    }
    const owner = (await store.getOwner())!;
    const tokPlain = "wtok_" + kind;
    const tokHash = await crypto.sha256Hex(tokPlain);
    if (!(await store.authenticateAccessToken(tokHash, origin + "/mcp", nowMs + 10))) {
      const ch = await crypto.sha256Base64Url("v".repeat(48));
      const cHash = await crypto.sha256Hex("wc_" + kind);
      await store.saveAuthorizationCode({
        codeHash: cHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId,
        libraryId: owner.libraryId, clientId: "wc", redirectUri: "https://c.example/cb",
        resource: origin + "/mcp", scopes: [service + ":read", service + ":write"], codeChallenge: ch,
        codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
        createdAtMs: nowMs, expiresAtMs: nowMs + 60_000, spent: false
      });
      await store.consumeCodeAndMintTokens({
        codeHash: cHash, clientId: "wc", redirectUri: "https://c.example/cb",
        resource: origin + "/mcp", presentedChallenge: ch, nowMs: nowMs + 5, familyId: "wf_" + kind,
        newAccessToken: { tokenHash: tokHash, createdAtMs: nowMs + 5, expiresAtMs: nowMs + 3_600_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex("wrt_" + kind), createdAtMs: nowMs + 5, expiresAtMs: nowMs + 86_400_000 }
      });
    }

    let adapter: CompiledApiServiceAdapter;
    let toolCall: Record<string, unknown>;
    if (kind === "todo") {
      const ir = compileOpenApiToIR(
        createMicrosoftTodoOpenApiSpec(),
        createMicrosoftTodoFullCrudPolicy({ allowDestructive: true })
      );
      const mgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-todo", issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL, tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: origin + "/admin/upstream/callback", clientIdSecretRef: "MS_TODO_CLIENT_ID",
          allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"]
        },
        store, secrets, crypto, clock, http: mockHttp, logger
      });
      await store.saveUpstreamCredential({
        providerId: "ms-todo", authKind: "oauth2_authorization_code",
        issuer: MS_IDENTITY_ISSUER, tokenEndpoint: MS_IDENTITY_TOKEN_URL,
        encryptedAccessToken: await crypto.encryptSecret("w_td_at", STORAGE_KEY),
        encryptedRefreshToken: null,
        grantedScopes: ["Tasks.Read", "Tasks.ReadWrite"], allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"],
        expiresAtMs: nowMs + 3_600_000, updatedAtMs: nowMs
      });
      adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr });
      toolCall = { name: "ms_todo_delete_task", arguments: { path: { todoTaskListId: "l1", taskId: "t1" } } };
    } else if (kind === "onenote") {
      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteBoundedMultipartSpec(),
        createMicrosoftOneNoteBoundedMultipartPolicy()
      );
      const mgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-onenote", issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL, tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: origin + "/admin/upstream/callback", clientIdSecretRef: "MS_ONENOTE_CLIENT_ID",
          allowedScopes: ["Notes.Read", "Notes.Create"]
        },
        store, secrets, crypto, clock, http: mockHttp, logger
      });
      await store.saveUpstreamCredential({
        providerId: "ms-onenote", authKind: "oauth2_authorization_code",
        issuer: MS_IDENTITY_ISSUER, tokenEndpoint: MS_IDENTITY_TOKEN_URL,
        encryptedAccessToken: await crypto.encryptSecret("w_on_at", STORAGE_KEY),
        encryptedRefreshToken: null,
        grantedScopes: ["Notes.Read", "Notes.Create"], allowedScopes: ["Notes.Read", "Notes.Create"],
        expiresAtMs: nowMs + 3_600_000, updatedAtMs: nowMs
      });
      adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr });
      toolCall = {
        name: "ms_onenote_create_multipart_page",
        arguments: {
          sectionId: "s1",
          title: "Workerd MP",
          paragraphs: ["Attached"],
          attachments: [{ filename: "note.txt", contentType: "text/plain", contentBase64: "SGVsbG8=" }]
        }
      };
    } else {
      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxStreamingUploadPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      adapter = new CompiledApiServiceAdapter(ir);
      const c = "Z".repeat(40 * 1024);
      toolCall = {
        name: "zenodo_sandbox_stream_upload_file",
        arguments: {
          bucketId: "11111111-2222-3333-4444-555555555555",
          filename: "stream.bin",
          chunksUtf8: [c, c, c]
        }
      };
    }

    const app = createXenoApp({
      hostName: "workerd-p10-" + kind, publicOrigin: origin, store, secrets, clock, crypto,
      http: mockHttp, logger, serviceAdapter: adapter
    });
    return app.fetch(new Request(origin + "/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: "Bearer " + tokPlain },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: toolCall })
    }));
  }
}

export default {
  async fetch(request: Request, env: { P10_DO: DurableObjectNamespace }): Promise<Response> {
    const kind = new URL(request.url).searchParams.get("kind") ?? "todo";
    return env.P10_DO.get(env.P10_DO.idFromName("p10-" + kind)).fetch(request);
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
      const code = built.outputFiles[0]!.text;
      expect(code).toContain("verifyDestructiveDeleteProved");
      expect(code).toContain("buildSafeOneNoteMultipartProved");
      expect(code).toContain("verifyZenodoStreamingUploadProved");

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        resourcePersistencePath: join(tmp, "persist"),
        resourceTmpPath: join(tmp, "tmp"),
        workers: [
          {
            name: "xeno-p10-worker",
            modules: true,
            script: code,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P10_DO: { className: "Phase10DO", useSQLite: true } },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 10 workerd test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;
      try {
        const todoRes = await mf.dispatchFetch("https://p10.example/mcp?kind=todo");
        expect(todoRes.status).toBe(200);
        expect(((await todoRes.json()) as { result: { isError?: boolean } }).result.isError).not.toBe(true);

        const onRes = await mf.dispatchFetch("https://p10.example/mcp?kind=onenote");
        expect(onRes.status).toBe(200);
        const onBody = (await onRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
        expect(onBody.result.isError).not.toBe(true);
        expect(onBody.result.content[0]!.text).toContain("Workerd Multipart OK");

        const zsRes = await mf.dispatchFetch("https://p10.example/mcp?kind=zenodo");
        expect(zsRes.status).toBe(200);
        const zsBody = (await zsRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
        expect(zsBody.result.isError).not.toBe(true);
        expect(zsBody.result.content[0]!.text).toContain(String(120 * 1024));
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
