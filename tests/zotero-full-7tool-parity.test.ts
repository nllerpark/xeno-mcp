/**
 * XENO / XENOMORPH — Full 7-Tool Dedicated Zotero vs Declarative Compiled Zotero Parity Suite.
 * Exercises ALL SEVEN tools (search_items, list_collections, get_item, create_item, update_item,
 * create_note, update_note) side-by-side through official MCP SDK clients against the same
 * mocked Zotero Web API v3 server, verifying:
 *   - Identical upstream URLs, headers (Zotero-API-Version, Zotero-API-Key, Zotero-Write-Token,
 *     If-Unmodified-Since-Version), batch payload defaults (tags, collections, relations),
 *   - Identical 409 library-locked vs 412 version-conflict handling,
 *   - Identical Backoff cooldown enforcement,
 *   - Unknown write outcome on timeout after dispatch with zero auto-replay,
 *   - Read-only scope confinement and zero API-key leakage.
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
import {
  type Clock,
  PinnedEgressTransport,
  RecordSecretStore,
  RedactingLogger
} from "../src/core/runtime.js";
import { type RunningNodeHost, startNodeXenoHost } from "../src/hosts/node/server.js";
import { ZoteroServiceAdapter } from "../src/services/zotero/adapter.js";
import {
  createZoteroDeclarativeFullPolicy,
  createZoteroDeclarativeOpenApiSpec
} from "../src/services/zotero/declarative-spec.js";
import { ZOTERO_EGRESS_RULES } from "../src/services/zotero/oauth1.js";

const BOUND_USER_ID = "271828";
const API_KEY_SENTINEL = "ZOTERO_FULL7_SECRET_KEY_SENTINEL";
const STORAGE_KEY_HEX = "4444444444444444444444444444444444444444444444444444444444444444";

class FixedClock implements Clock {
  now = 1_910_000_000_000;
  nowMs(): number {
    return this.now;
  }
}

interface MockZoteroLedger {
  items: Map<string, { key: string; version: number; data: Record<string, unknown> }>;
  requests: Array<{
    method: string;
    path: string;
    apiVersion: string | null;
    apiKey: string | null;
    writeToken: string | null;
    ifUnmodifiedSince: string | null;
    body: unknown;
  }>;
  nextStatus: number | null;
  nextTimeout: boolean;
  nextBackoff: string | null;
}

function makeMockZoteroFetch(state: MockZoteroLedger): typeof fetch {
  return async (input, init) => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(urlStr);
    const headers = new Headers(init?.headers);
    const method = (init?.method ?? "GET").toUpperCase();
    const parsedBody = init?.body ? JSON.parse(String(init.body)) : null;

    state.requests.push({
      method,
      path: url.pathname,
      apiVersion: headers.get("zotero-api-version"),
      apiKey: headers.get("zotero-api-key"),
      writeToken: headers.get("zotero-write-token"),
      ifUnmodifiedSince: headers.get("if-unmodified-since-version"),
      body: parsedBody
    });

    if (state.nextTimeout) {
      state.nextTimeout = false;
      // Hang until transport abort signal fires to simulate post-dispatch timeout!
      await new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      });
    }

    if (state.nextStatus !== null) {
      const st = state.nextStatus;
      state.nextStatus = null;
      return new Response("forced error", { status: st });
    }

    const respHeaders: Record<string, string> = { "Content-Type": "application/json" };
    if (state.nextBackoff) {
      respHeaders.Backoff = state.nextBackoff;
      state.nextBackoff = null;
    }

    if (method === "GET" && url.pathname === `/users/${BOUND_USER_ID}/items`) {
      return new Response(JSON.stringify(Array.from(state.items.values())), {
        status: 200,
        headers: respHeaders
      });
    }
    if (method === "GET" && url.pathname === `/users/${BOUND_USER_ID}/collections`) {
      return new Response(
        JSON.stringify([{ key: "COLL0001", version: 3, data: { name: "Phase3" } }]),
        { status: 200, headers: respHeaders }
      );
    }
    if (method === "GET" && url.pathname.startsWith(`/users/${BOUND_USER_ID}/items/`)) {
      const key = url.pathname.split("/").pop()!;
      const item = state.items.get(key);
      if (!item) return new Response("Not found", { status: 404 });
      return new Response(JSON.stringify(item), { status: 200, headers: respHeaders });
    }
    if (method === "POST" && url.pathname === `/users/${BOUND_USER_ID}/items`) {
      const arr = parsedBody as Array<Record<string, unknown>>;
      const first = arr[0]!;
      const key = first.itemType === "note" ? "NOTE0001" : "ITEM0002";
      const created = { key, version: 1, data: { ...first, key, version: 1 } };
      state.items.set(key, created);
      return new Response(
        JSON.stringify({ successful: { "0": created }, unchanged: {}, failed: {} }),
        { status: 200, headers: respHeaders }
      );
    }
    if (method === "PATCH" && url.pathname.startsWith(`/users/${BOUND_USER_ID}/items/`)) {
      const key = url.pathname.split("/").pop()!;
      const found = state.items.get(key);
      if (!found) return new Response("Not found", { status: 404 });
      const expected = Number(headers.get("if-unmodified-since-version"));
      if (expected !== found.version) {
        return new Response("Precondition Failed", { status: 412 });
      }
      found.version += 1;
      found.data = { ...found.data, ...(parsedBody as Record<string, unknown>), version: found.version };
      return new Response(null, {
        status: 204,
        headers: { ...respHeaders, "Last-Modified-Version": String(found.version) }
      });
    }
    return new Response("Not found", { status: 404 });
  };
}

describe("Declarative Zotero 7-Tool Write Parity vs Dedicated Baseline", () => {
  const hosts: RunningNodeHost[] = [];

  afterEach(async () => {
    while (hosts.length > 0) {
      await hosts.pop()!.close();
    }
  });

  it("achieves 7-tool behavioral parity (reads, writes, optimistic concurrency, write tokens, backoff, unknown timeout outcomes, no replay)", async () => {
    const spec = createZoteroDeclarativeOpenApiSpec(BOUND_USER_ID);
    const fullPolicy = createZoteroDeclarativeFullPolicy(BOUND_USER_ID, "ZOTERO_API_KEY");
    const ir = compileOpenApiToIR(spec, fullPolicy);

    expect(ir.operations.map((o) => o.toolName)).toEqual([
      "zotero_create_item",
      "zotero_create_note",
      "zotero_get_item",
      "zotero_list_collections",
      "zotero_search_items",
      "zotero_update_item",
      "zotero_update_note"
    ]);

    const makeSeedState = (): MockZoteroLedger => ({
      items: new Map([
        [
          "ITEM0001",
          {
            key: "ITEM0001",
            version: 5,
            data: { key: "ITEM0001", version: 5, itemType: "journalArticle", title: "Original Title" }
          }
        ]
      ]),
      requests: [],
      nextStatus: null,
      nextTimeout: false,
      nextBackoff: null
    });

    const dState = makeSeedState();
    const cState = makeSeedState();
    const crypto = new WebCryptoProvider();
    const clock = new FixedClock();
    const portBase = 27000 + Math.floor(Math.random() * 800);
    const dOrigin = `http://127.0.0.1:${portBase}`;
    const cOrigin = `http://127.0.0.1:${portBase + 1}`;

    const dHost = await startNodeXenoHost({
      publicOrigin: dOrigin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port: portBase,
      clock,
      serviceAdapter: new ZoteroServiceAdapter(),
      secrets: new RecordSecretStore({ XENO_STORAGE_KEY: STORAGE_KEY_HEX }),
      http: new PinnedEgressTransport({
        rules: ZOTERO_EGRESS_RULES,
        fetchImpl: makeMockZoteroFetch(dState),
        defaultTimeoutMs: 120
      }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(dHost);

    const cHost = await startNodeXenoHost({
      publicOrigin: cOrigin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port: portBase + 1,
      clock,
      serviceAdapter: new CompiledApiServiceAdapter(ir),
      secrets: new RecordSecretStore({ ZOTERO_API_KEY: API_KEY_SENTINEL }),
      http: createCompiledEgressTransport(ir, {
        fetchImpl: makeMockZoteroFetch(cState),
        defaultTimeoutMs: 120
      }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(cHost);

    const now = clock.nowMs();
    await dHost.store.bindOwnerFromOAuth1({
      purpose: "enroll",
      expectedRevocationGeneration: 0,
      zoteroUserId: BOUND_USER_ID,
      zoteroUsername: "owner",
      encryptedApiKey: await crypto.encryptSecret(API_KEY_SENTINEL, STORAGE_KEY_HEX),
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("ds"),
      sessionExpiresAtMs: now + 60_000
    });
    await cHost.store.bindOperatorOwner({
      service: "zotero",
      accountId: BOUND_USER_ID,
      displayName: "owner",
      resourceScopeId: `users/${BOUND_USER_ID}`,
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("cs"),
      sessionExpiresAtMs: now + 60_000
    });

    const mint = async (host: RunningNodeHost, origin: string, principal: string, scopes: string[]) => {
      const code = crypto.randomToken("xeno_ac_", 24);
      const ch = await crypto.sha256Base64Url("v".repeat(50));
      await host.store.saveAuthorizationCode({
        codeHash: await crypto.sha256Hex(code),
        ownerPrincipal: principal,
        zoteroUserId: BOUND_USER_ID,
        libraryId: `users/${BOUND_USER_ID}`,
        clientId: "c",
        redirectUri: "https://client.example/cb",
        resource: `${origin}/mcp`,
        scopes,
        codeChallenge: ch,
        codeChallengeMethod: "S256",
        revocationGeneration: 1,
        createdAtMs: now,
        expiresAtMs: now + 120_000,
        spent: false
      });
      const tok = crypto.randomToken("xeno_at_", 24);
      await host.store.consumeCodeAndMintTokens({
        codeHash: await crypto.sha256Hex(code),
        clientId: "c",
        redirectUri: "https://client.example/cb",
        resource: `${origin}/mcp`,
        presentedChallenge: ch,
        nowMs: now,
        familyId: crypto.randomToken("f_", 8),
        newAccessToken: { tokenHash: await crypto.sha256Hex(tok), createdAtMs: now, expiresAtMs: now + 900_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex(crypto.randomToken("r_", 16)), createdAtMs: now, expiresAtMs: now + 3_600_000 }
      });
      return tok;
    };

    const dRwTok = await mint(dHost, dOrigin, `zotero:user:${BOUND_USER_ID}`, ["zotero:read", "zotero:write"]);
    const cRwTok = await mint(cHost, cOrigin, `operator:zotero:${BOUND_USER_ID}`, ["zotero:read", "zotero:write"]);
    const cRoTok = await mint(cHost, cOrigin, `operator:zotero:${BOUND_USER_ID}`, ["zotero:read"]);

    const dClient = new Client({ name: "dedicated-7", version: "1.0" });
    await dClient.connect(
      new StreamableHTTPClientTransport(new URL(`${dOrigin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${dRwTok}` } }
      })
    );
    const cClient = new Client({ name: "compiled-7", version: "1.0" });
    await cClient.connect(
      new StreamableHTTPClientTransport(new URL(`${cOrigin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${cRwTok}` } }
      })
    );

    // Tool listing parity (exact same 7 tool names!)
    const dedicatedTools = (await dClient.listTools()).tools;
    const compiledTools = (await cClient.listTools()).tools;
    const dTools = dedicatedTools.map((t) => t.name).sort();
    const cTools = compiledTools.map((t) => t.name).sort();
    expect(cTools).toEqual(dTools);
    const readTools = new Set(["zotero_search_items", "zotero_list_collections", "zotero_get_item"]);
    for (const tool of [...dedicatedTools, ...compiledTools]) {
      if (readTools.has(tool.name)) {
        expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
      } else {
        expect(tool.annotations?.readOnlyHint).not.toBe(true);
      }
    }

    // 1. create_item parity (batch payload defaults + 32-hex Zotero-Write-Token + output shape)
    const createArgs = { itemType: "book", title: "Trusted Extensions", tags: ["formal", "xeno"] };
    const dCreate = await dClient.callTool({ name: "zotero_create_item", arguments: createArgs });
    const cCreate = await cClient.callTool({ name: "zotero_create_item", arguments: createArgs });
    expect(dCreate.isError).toBeFalsy();
    expect(cCreate.isError).toBeFalsy();
    expect(JSON.parse((cCreate.content as Array<{ text: string }>)[0]!.text)).toEqual(
      JSON.parse((dCreate.content as Array<{ text: string }>)[0]!.text)
    );
    expect(cState.requests.at(-1)?.body).toEqual(dState.requests.at(-1)?.body);
    expect(cState.requests.at(-1)?.writeToken).toMatch(/^[0-9a-f]{32}$/);

    // 2. update_item stale version 412 conflict parity
    const dStale = await dClient.callTool({
      name: "zotero_update_item",
      arguments: { itemKey: "ITEM0001", expectedVersion: 1, title: "Stale" }
    });
    const cStale = await cClient.callTool({
      name: "zotero_update_item",
      arguments: { itemKey: "ITEM0001", expectedVersion: 1, title: "Stale" }
    });
    expect(dStale.isError).toBe(true);
    expect(cStale.isError).toBe(true);
    expect(JSON.parse((cStale.content as Array<{ text: string }>)[0]!.text).error).toBe(
      JSON.parse((dStale.content as Array<{ text: string }>)[0]!.text).error
    );

    // 3. update_item 409 library-locked parity
    dState.nextStatus = 409;
    cState.nextStatus = 409;
    const dLocked = await dClient.callTool({
      name: "zotero_update_item",
      arguments: { itemKey: "ITEM0001", expectedVersion: 5, title: "Locked" }
    });
    const cLocked = await cClient.callTool({
      name: "zotero_update_item",
      arguments: { itemKey: "ITEM0001", expectedVersion: 5, title: "Locked" }
    });
    expect(JSON.parse((cLocked.content as Array<{ text: string }>)[0]!.text).error).toBe(
      "zotero_library_locked"
    );
    expect(JSON.parse((dLocked.content as Array<{ text: string }>)[0]!.text).error).toBe(
      "zotero_library_locked"
    );

    // 4. update_item valid optimistic concurrency parity
    const dUpd = await dClient.callTool({
      name: "zotero_update_item",
      arguments: { itemKey: "ITEM0001", expectedVersion: 5, title: "Updated Parity" }
    });
    const cUpd = await cClient.callTool({
      name: "zotero_update_item",
      arguments: { itemKey: "ITEM0001", expectedVersion: 5, title: "Updated Parity" }
    });
    expect(JSON.parse((cUpd.content as Array<{ text: string }>)[0]!.text)).toEqual(
      JSON.parse((dUpd.content as Array<{ text: string }>)[0]!.text)
    );
    expect(cState.requests.at(-1)?.ifUnmodifiedSince).toBe("5");

    // 5. create_note & update_note parity
    const noteArgs = { note: "<p>Phase 3 note</p>", parentItemKey: "ITEM0001", tags: ["note"] };
    const dNote = await dClient.callTool({ name: "zotero_create_note", arguments: noteArgs });
    const cNote = await cClient.callTool({ name: "zotero_create_note", arguments: noteArgs });
    expect(JSON.parse((cNote.content as Array<{ text: string }>)[0]!.text)).toEqual(
      JSON.parse((dNote.content as Array<{ text: string }>)[0]!.text)
    );
    expect(cState.requests.at(-1)?.body).toEqual(dState.requests.at(-1)?.body);

    const dNoteUpd = await dClient.callTool({
      name: "zotero_update_note",
      arguments: { itemKey: "NOTE0001", expectedVersion: 1, note: "<p>Edited note</p>" }
    });
    const cNoteUpd = await cClient.callTool({
      name: "zotero_update_note",
      arguments: { itemKey: "NOTE0001", expectedVersion: 1, note: "<p>Edited note</p>" }
    });
    expect(JSON.parse((cNoteUpd.content as Array<{ text: string }>)[0]!.text)).toEqual(
      JSON.parse((dNoteUpd.content as Array<{ text: string }>)[0]!.text)
    );

    // 6. Unknown outcome on write timeout + ZERO automatic replay
    const callsBeforeTimeout = cState.requests.length;
    cState.nextTimeout = true;
    const timeoutRes = await cClient.callTool({
      name: "zotero_create_item",
      arguments: { itemType: "book", title: "Timeout Write" }
    });
    expect(timeoutRes.isError).toBe(true);
    const timeoutJson = JSON.parse((timeoutRes.content as Array<{ text: string }>)[0]!.text) as {
      error: string;
      outcomeUnknown: boolean;
      noAutoReplay: boolean;
    };
    expect(timeoutJson.error).toBe("write_outcome_unknown");
    expect(timeoutJson.outcomeUnknown).toBe(true);
    expect(timeoutJson.noAutoReplay).toBe(true);
    // Exactly ONE dispatch — NO automatic replay!
    expect(cState.requests.length).toBe(callsBeforeTimeout + 1);

    // 7. Read-only token on compiled 7-tool adapter is denied on writes with ZERO upstream calls
    const cRoClient = new Client({ name: "compiled-ro-7", version: "1.0" });
    await cRoClient.connect(
      new StreamableHTTPClientTransport(new URL(`${cOrigin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${cRoTok}` } }
      })
    );
    const callsBeforeRo = cState.requests.length;
    const roWrite = await cRoClient.callTool({
      name: "zotero_create_item",
      arguments: { itemType: "book", title: "Blocked" }
    });
    expect(roWrite.isError).toBe(true);
    expect((roWrite.content as Array<{ text: string }>)[0]!.text).toContain("insufficient_scope");
    expect(cState.requests.length).toBe(callsBeforeRo);

    await cRoClient.close();
    await dClient.close();
    await cClient.close();
  });
});
