/**
 * XENO / XENOMORPH — Dedicated ZoteroServiceAdapter vs Declarative Compiled Zotero Adapter comparison.
 * Proves:
 *   1. For declaratively supported read operations (searchItems, listCollections, getItem),
 *      the compiled adapter matches the dedicated adapter on upstream URL, headers, data,
 *      Backoff cooldown enforcement, malformed-shape rejection, and zero secret leaks.
 *   2. For Zotero write operations requiring optimistic concurrency (`If-Unmodified-Since-Version`)
 *      and idempotency (`Zotero-Write-Token` + batch array), the generic compiler EXPLICITLY REJECTS
 *      compilation fail-closed rather than silently dropping concurrency or write-token semantics.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  CompilerError,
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
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy
} from "../src/services/zotero/declarative-spec.js";
import { ZOTERO_EGRESS_RULES } from "../src/services/zotero/oauth1.js";

const BOUND_USER_ID = "314159";
const API_KEY_SENTINEL = "ZOTERO_COMPARISON_SECRET_KEY_12345";
const STORAGE_KEY_HEX = "2222222222222222222222222222222222222222222222222222222222222222";

class SharedClock implements Clock {
  now = 1_850_000_000_000;
  nowMs(): number {
    return this.now;
  }
}

describe("Dedicated Zotero Adapter vs Declarative Compiled Zotero Spec", () => {
  const hosts: RunningNodeHost[] = [];

  afterEach(async () => {
    while (hosts.length > 0) {
      await hosts.pop()!.close();
    }
  });

  it("explicitly rejects Zotero write operations in the generic compiler rather than weakening optimistic concurrency or write-token semantics", () => {
    const spec = createZoteroDeclarativeOpenApiSpec(BOUND_USER_ID);
    const readPolicy = createZoteroDeclarativeReadPolicy(BOUND_USER_ID);

    // Compiling Zotero PATCH updateItem (requires If-Unmodified-Since-Version header) MUST fail closed
    expect(() =>
      compileOpenApiToIR(spec, {
        ...readPolicy,
        allowWrite: true,
        operations: [{ operationKey: "updateItem", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrowError(CompilerError);

    // Compiling Zotero POST createItem (requires Zotero-Write-Token header + batch array) MUST fail closed
    expect(() =>
      compileOpenApiToIR(spec, {
        ...readPolicy,
        allowWrite: true,
        operations: [{ operationKey: "createItem", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrowError(CompilerError);
  });

  it("matches dedicated vs compiled read behavior, headers, Backoff cooldown, and malformed-shape rejection against the same mocked Zotero server", async () => {
    const spec = createZoteroDeclarativeOpenApiSpec(BOUND_USER_ID);
    const readPolicy = createZoteroDeclarativeReadPolicy(BOUND_USER_ID, "ZOTERO_API_KEY");
    const ir = compileOpenApiToIR(spec, readPolicy);

    const sampleItem = {
      key: "ITEMABCD",
      version: 7,
      data: {
        key: "ITEMABCD",
        version: 7,
        itemType: "journalArticle",
        title: "XENOMORPH Comparison Paper"
      }
    };
    const sampleCollection = {
      key: "COLLABCD",
      version: 2,
      data: { name: "Formal Methods" }
    };

    interface ObservedReq {
      url: string;
      apiVersion: string | null;
      apiKey: string | null;
    }

    const createMockZoteroFetch = (observed: ObservedReq[], state: { backoff: string | null; corruptShape: boolean }): typeof fetch => {
      return async (input, init) => {
        const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const headers = new Headers(init?.headers);
        observed.push({
          url: urlStr,
          apiVersion: headers.get("zotero-api-version"),
          apiKey: headers.get("zotero-api-key")
        });
        const respHeaders: Record<string, string> = { "Content-Type": "application/json" };
        if (state.backoff) {
          respHeaders.Backoff = state.backoff;
          state.backoff = null;
        }
        const url = new URL(urlStr);
        if (state.corruptShape) {
          return new Response(JSON.stringify({ notAnArray: true }), { status: 200, headers: respHeaders });
        }
        if (url.pathname === `/users/${BOUND_USER_ID}/items`) {
          return new Response(JSON.stringify([sampleItem]), { status: 200, headers: respHeaders });
        }
        if (url.pathname === `/users/${BOUND_USER_ID}/collections`) {
          return new Response(JSON.stringify([sampleCollection]), { status: 200, headers: respHeaders });
        }
        if (url.pathname === `/users/${BOUND_USER_ID}/items/ITEMABCD`) {
          return new Response(JSON.stringify(sampleItem), { status: 200, headers: respHeaders });
        }
        return new Response("Not found", { status: 404 });
      };
    };

    const crypto = new WebCryptoProvider();
    const clock = new SharedClock();
    const dedicatedObserved: ObservedReq[] = [];
    const compiledObserved: ObservedReq[] = [];
    const dedicatedMockState = { backoff: null as string | null, corruptShape: false };
    const compiledMockState = { backoff: null as string | null, corruptShape: false };

    const portBase = 26000 + Math.floor(Math.random() * 800);
    const dedicatedOrigin = `http://127.0.0.1:${portBase}`;
    const compiledOrigin = `http://127.0.0.1:${portBase + 1}`;

    const dedicatedHost = await startNodeXenoHost({
      publicOrigin: dedicatedOrigin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port: portBase,
      clock,
      serviceAdapter: new ZoteroServiceAdapter(),
      secrets: new RecordSecretStore({ XENO_STORAGE_KEY: STORAGE_KEY_HEX }),
      http: new PinnedEgressTransport({
        rules: ZOTERO_EGRESS_RULES,
        fetchImpl: createMockZoteroFetch(dedicatedObserved, dedicatedMockState)
      }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(dedicatedHost);

    const compiledHost = await startNodeXenoHost({
      publicOrigin: compiledOrigin,
      dbPath: ":memory:",
      host: "127.0.0.1",
      port: portBase + 1,
      clock,
      serviceAdapter: new CompiledApiServiceAdapter(ir),
      secrets: new RecordSecretStore({ ZOTERO_API_KEY: API_KEY_SENTINEL }),
      http: createCompiledEgressTransport(ir, {
        fetchImpl: createMockZoteroFetch(compiledObserved, compiledMockState)
      }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(compiledHost);

    // Seed identical zotero:read token on both hosts
    const now = clock.nowMs();
    const encKey = await crypto.encryptSecret(API_KEY_SENTINEL, STORAGE_KEY_HEX);
    await dedicatedHost.store.bindOwnerFromOAuth1({
      purpose: "enroll",
      expectedRevocationGeneration: 0,
      zoteroUserId: BOUND_USER_ID,
      zoteroUsername: "alice",
      encryptedApiKey: encKey,
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("ds"),
      sessionExpiresAtMs: now + 60_000
    });
    await compiledHost.store.bindOperatorOwner({
      service: "zotero",
      accountId: BOUND_USER_ID,
      displayName: "alice",
      resourceScopeId: `users/${BOUND_USER_ID}`,
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("cs"),
      sessionExpiresAtMs: now + 60_000
    });

    const mintReadToken = async (host: RunningNodeHost, origin: string, principal: string) => {
      const code = crypto.randomToken("xeno_ac_", 24);
      const ch = await crypto.sha256Base64Url("v".repeat(50));
      await host.store.saveAuthorizationCode({
        codeHash: await crypto.sha256Hex(code),
        ownerPrincipal: principal,
        zoteroUserId: BOUND_USER_ID,
        libraryId: `users/${BOUND_USER_ID}`,
        clientId: "cmp_cli",
        redirectUri: "https://client.example/cb",
        resource: `${origin}/mcp`,
        scopes: ["zotero:read"],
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
        clientId: "cmp_cli",
        redirectUri: "https://client.example/cb",
        resource: `${origin}/mcp`,
        presentedChallenge: ch,
        nowMs: now,
        familyId: "fam_cmp",
        newAccessToken: { tokenHash: await crypto.sha256Hex(tok), createdAtMs: now, expiresAtMs: now + 900_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex("rt_cmp"), createdAtMs: now, expiresAtMs: now + 3_600_000 }
      });
      return tok;
    };

    const dedicatedTok = await mintReadToken(dedicatedHost, dedicatedOrigin, `zotero:user:${BOUND_USER_ID}`);
    const compiledTok = await mintReadToken(compiledHost, compiledOrigin, `operator:zotero:${BOUND_USER_ID}`);

    const dedicatedClient = new Client({ name: "dedicated-cmp", version: "1.0" });
    await dedicatedClient.connect(
      new StreamableHTTPClientTransport(new URL(`${dedicatedOrigin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${dedicatedTok}` } }
      })
    );
    const compiledClient = new Client({ name: "compiled-cmp", version: "1.0" });
    await compiledClient.connect(
      new StreamableHTTPClientTransport(new URL(`${compiledOrigin}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${compiledTok}` } }
      })
    );

    // 1. Compare getItem
    const dGet = await dedicatedClient.callTool({ name: "zotero_get_item", arguments: { itemKey: "ITEMABCD" } });
    const cGet = await compiledClient.callTool({
      name: "zotero_get_item",
      arguments: { path: { itemKey: "ITEMABCD" } }
    });
    expect(dGet.isError).toBeFalsy();
    expect(cGet.isError).toBeFalsy();
    const dGetJson = JSON.parse((dGet.content as Array<{ text: string }>)[0]!.text) as { untrustedContent: boolean; item: unknown };
    const cGetJson = JSON.parse((cGet.content as Array<{ text: string }>)[0]!.text) as { untrustedContent: boolean; data: unknown };
    expect(dGetJson.untrustedContent).toBe(true);
    expect(cGetJson.untrustedContent).toBe(true);
    expect(cGetJson.data).toEqual(dGetJson.item);
    expect(compiledObserved[0]).toEqual(dedicatedObserved[0]);

    // 2. Compare searchItems & listCollections
    const dSearch = await dedicatedClient.callTool({ name: "zotero_search_items", arguments: { q: "XENOMORPH", limit: 10 } });
    const cSearch = await compiledClient.callTool({
      name: "zotero_search_items",
      arguments: { query: { q: "XENOMORPH", limit: 10 } }
    });
    expect(JSON.parse((cSearch.content as Array<{ text: string }>)[0]!.text).data).toEqual(
      JSON.parse((dSearch.content as Array<{ text: string }>)[0]!.text).items
    );

    const dColl = await dedicatedClient.callTool({ name: "zotero_list_collections", arguments: {} });
    const cColl = await compiledClient.callTool({ name: "zotero_list_collections", arguments: {} });
    expect(JSON.parse((cColl.content as Array<{ text: string }>)[0]!.text).data).toEqual(
      JSON.parse((dColl.content as Array<{ text: string }>)[0]!.text).collections
    );

    // 3. Compare malformed non-array response rejection on both adapters
    dedicatedMockState.corruptShape = true;
    compiledMockState.corruptShape = true;
    const dCorrupt = await dedicatedClient.callTool({ name: "zotero_search_items", arguments: {} });
    const cCorrupt = await compiledClient.callTool({ name: "zotero_search_items", arguments: {} });
    expect(dCorrupt.isError).toBe(true);
    expect(cCorrupt.isError).toBe(true);
    dedicatedMockState.corruptShape = false;
    compiledMockState.corruptShape = false;

    // 4. Compare Backoff cooldown on 200 OK (both block next call with zero extra egress!)
    dedicatedMockState.backoff = "25";
    compiledMockState.backoff = "25";
    await dedicatedClient.callTool({ name: "zotero_list_collections", arguments: {} });
    await compiledClient.callTool({ name: "zotero_list_collections", arguments: {} });
    const dCallsBefore = dedicatedObserved.length;
    const cCallsBefore = compiledObserved.length;

    const dBlocked = await dedicatedClient.callTool({ name: "zotero_list_collections", arguments: {} });
    const cBlocked = await compiledClient.callTool({ name: "zotero_list_collections", arguments: {} });
    expect(dBlocked.isError).toBe(true);
    expect(cBlocked.isError).toBe(true);
    expect(dedicatedObserved.length).toBe(dCallsBefore);
    expect(compiledObserved.length).toBe(cCallsBefore);

    // Neither adapter ever leaks API key
    expect((dGet.content as Array<{ text: string }>)[0]!.text).not.toContain(API_KEY_SENTINEL);
    expect((cGet.content as Array<{ text: string }>)[0]!.text).not.toContain(API_KEY_SENTINEL);

    await dedicatedClient.close();
    await compiledClient.close();
  });
});
