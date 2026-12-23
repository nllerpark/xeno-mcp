/**
 * Local workerd integration: real Cloudflare DO SQLite, not a Node SQLite shim.
 * Copyright (c) 2026 Park Junhu. BSD-3-Clause.
 *
 * The production Worker is bundled unchanged. A separate test-only Worker/DO
 * imports the production driver and ledger to exercise otherwise private state.
 * No deployed Cloudflare account, real provider credentials, or upstream network
 * is used. This is local runtime evidence, not live deployment verification.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions, Log, LogLevel } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { brandIconRevision } from "../src/server/brand-assets.generated.js";

const ORIGIN = "https://xeno.test";
const PROBE_WORKER = "xeno-sql-review";
const PROBE_CLASS = "ReviewProbeDO";
const PROBE_OBJECT = "isolated-review-ledger";
const SDK_WORKER = "xeno-sdk-review";
const SDK_BEARER = "xeno_at_WORKERD_SDK_TEST_ONLY_CAPABILITY";

// Deliberately isolated test-only entrypoint. Production wrangler.jsonc does
// not reference this source or export these probe routes.
const PROBE_SOURCE = String.raw`
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { SqlAtomicStateStore } from "./src/core/sql-store.ts";

const NOW = 1900000000000;
export class ReviewProbeDO {
  constructor(state) {
    this.storage = state.storage;
    this.driver = new DurableObjectSqlDriver(state.storage);
    this.store = new SqlAtomicStateStore(this.driver);
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/indexed") {
      this.driver.exec("CREATE TABLE IF NOT EXISTS review_indexed (id INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE)");
      this.driver.run("DELETE FROM review_indexed");
      const inserted = this.driver.run("INSERT INTO review_indexed (id, value) VALUES (1, 'a')").changes;
      const updated = this.driver.run("UPDATE review_indexed SET value = 'b' WHERE id = 1").changes;
      const missing = this.driver.run("UPDATE review_indexed SET value = 'c' WHERE id = 999").changes;
      const cursor = this.storage.sql.exec("UPDATE review_indexed SET value = 'c' WHERE id = 1");
      cursor.toArray();
      return Response.json({ inserted, updated, missing, billingWrites: cursor.rowsWritten });
    }
    if (url.pathname === "/rollback") {
      this.driver.exec("CREATE TABLE IF NOT EXISTS review_rollback (id INTEGER PRIMARY KEY, value TEXT NOT NULL)");
      this.driver.run("DELETE FROM review_rollback");
      this.driver.run("INSERT INTO review_rollback (id, value) VALUES (1, 'original')");
      let failed = false;
      try {
        this.driver.transaction(() => {
          this.driver.run("UPDATE review_rollback SET value = 'changed' WHERE id = 1");
          this.driver.run("INSERT INTO review_rollback (id, value) VALUES (2, 'partial')");
          this.driver.run("INSERT INTO review_rollback (id, value) VALUES (1, 'duplicate')");
        });
      } catch { failed = true; }
      let asyncRejected = false;
      try {
        this.driver.transaction(() => {
          this.driver.run("UPDATE review_rollback SET value = 'async-partial' WHERE id = 1");
          return Promise.resolve(1);
        });
      } catch { asyncRejected = true; }
      return Response.json({
        failed, asyncRejected,
        rows: this.driver.all("SELECT id, value FROM review_rollback ORDER BY id"),
      });
    }
    if (url.pathname === "/seed-code") {
      const owner = await this.store.bindOwnerFromOAuth1({
        purpose: "enroll", expectedRevocationGeneration: 0,
        zoteroUserId: "42", zoteroUsername: "workerd-review",
        encryptedApiKey: "test-ciphertext-never-used-as-credential",
        nowMs: NOW, sessionIdHash: "test-owner-session",
        sessionExpiresAtMs: NOW + 3600000,
      });
      if (!owner.ok) throw new Error("Probe owner initialization failed");
      await this.store.saveAuthorizationCode({
        codeHash: "workerd-code", ownerPrincipal: "zotero:user:42", zoteroUserId: "42",
        libraryId: "users/42", clientId: "workerd-client",
        redirectUri: "https://client.test/cb", resource: "https://xeno.test/mcp",
        scopes: ["zotero:read"], codeChallenge: "test-challenge",
        codeChallengeMethod: "S256", revocationGeneration: 1,
        createdAtMs: NOW, expiresAtMs: NOW + 60000, spent: false,
      });
      return Response.json({ ok: true });
    }
    if (url.pathname === "/redeem") {
      const attempt = url.searchParams.get("attempt");
      if (!attempt || !/^[0-9]+$/.test(attempt)) return new Response("bad attempt", { status: 400 });
      const result = await this.store.consumeCodeAndMintTokens({
        codeHash: "workerd-code", clientId: "workerd-client",
        redirectUri: "https://client.test/cb", resource: "https://xeno.test/mcp",
        presentedChallenge: "test-challenge", nowMs: NOW + 1,
        familyId: "workerd-family-" + attempt,
        newAccessToken: { tokenHash: "workerd-access-" + attempt, createdAtMs: NOW + 1, expiresAtMs: NOW + 300000 },
        newRefreshToken: { tokenHash: "workerd-refresh-" + attempt, createdAtMs: NOW + 1, expiresAtMs: NOW + 3600000 },
      });
      return Response.json(result);
    }
    if (url.pathname === "/counts") {
      return Response.json({
        access: this.driver.get("SELECT COUNT(*) AS n FROM access_tokens").n,
        refresh: this.driver.get("SELECT COUNT(*) AS n FROM refresh_tokens").n,
        spent: this.driver.get("SELECT spent FROM authorization_codes WHERE code_hash = ?", ["workerd-code"]).spent,
      });
    }
    return new Response("unknown probe", { status: 404 });
  }
}

export default {
  fetch(request, env) {
    const id = env.REVIEW_LEDGER.idFromName("isolated-review-ledger");
    return env.REVIEW_LEDGER.get(id).fetch(request);
  },
};
`;

// The only override seeds test state. All /mcp handling below is inherited from
// the actual production Durable Object, including the real MCP server/transport.
const MCP_SOURCE = String.raw`
import productionWorker, { XenoLedgerDO } from "./src/hosts/cloudflare/worker.ts";
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { SqlAtomicStateStore } from "./src/core/sql-store.ts";
import { WebCryptoProvider } from "./src/core/crypto.ts";

export class ReviewMcpDO extends XenoLedgerDO {
  constructor(state, env) {
    super(state, env);
    this.reviewStore = new SqlAtomicStateStore(new DurableObjectSqlDriver(state.storage));
    this.reviewCrypto = new WebCryptoProvider();
  }

  async fetch(request) {
    if (new URL(request.url).pathname === "/__test/seed-sdk-authority") {
      const now = Date.now();
      const owner = await this.reviewStore.bindOwnerFromOAuth1({
        purpose: "enroll", expectedRevocationGeneration: 0,
        zoteroUserId: "42", zoteroUsername: "sdk-workerd-review",
        encryptedApiKey: "unused-test-ciphertext",
        nowMs: now, sessionIdHash: await this.reviewCrypto.sha256Hex("sdk-test-session"),
        sessionExpiresAtMs: now + 600000,
      });
      if (!owner.ok) throw new Error("Test owner initialization failed");
      const challenge = await this.reviewCrypto.sha256Base64Url("v".repeat(64));
      const codeHash = await this.reviewCrypto.sha256Hex("sdk-test-code");
      await this.reviewStore.saveAuthorizationCode({
        codeHash, ownerPrincipal: "zotero:user:42", zoteroUserId: "42", libraryId: "users/42",
        clientId: "sdk-workerd-client", redirectUri: "https://client.test/cb",
        resource: "https://xeno.test/mcp", scopes: ["zotero:read"],
        codeChallenge: challenge, codeChallengeMethod: "S256", revocationGeneration: 1,
        createdAtMs: now, expiresAtMs: now + 60000, spent: false,
      });
      const minted = await this.reviewStore.consumeCodeAndMintTokens({
        codeHash, clientId: "sdk-workerd-client", redirectUri: "https://client.test/cb",
        resource: "https://xeno.test/mcp", presentedChallenge: challenge, nowMs: now,
        familyId: "sdk-workerd-family",
        newAccessToken: {
          tokenHash: await this.reviewCrypto.sha256Hex("xeno_at_WORKERD_SDK_TEST_ONLY_CAPABILITY"),
          createdAtMs: now, expiresAtMs: now + 600000,
        },
        newRefreshToken: {
          tokenHash: await this.reviewCrypto.sha256Hex("sdk-test-refresh"),
          createdAtMs: now, expiresAtMs: now + 3600000,
        },
      });
      if (!minted.ok) throw new Error("Test token issuance failed");
      return Response.json({ ok: true });
    }
    return super.fetch(request);
  }
}
export default productionWorker;
`;

async function bundleSource(projectRoot: string, source?: string): Promise<string> {
  const result = await build({
    absWorkingDir: projectRoot,
    ...(source
      ? { stdin: { contents: source, resolveDir: projectRoot, sourcefile: "workerd-review-probe.js", loader: "js" as const } }
      : { entryPoints: [resolve(projectRoot, "src/hosts/cloudflare/worker.ts")] }),
    bundle: true,
    write: false,
    format: "esm",
    platform: "browser",
    target: "es2022",
    conditions: ["workerd", "worker", "browser"],
    external: ["node:*", "cloudflare:*"],
    logLevel: "silent",
  });
  if (result.outputFiles.length !== 1) throw new Error("Expected one local Worker bundle");
  return result.outputFiles[0]!.text;
}

describe("review: actual local workerd and DO SQLite", () => {
  let mf: Miniflare | undefined;
  let tempDir: string | undefined;
  let probe: Awaited<ReturnType<Miniflare["getWorker"]>>;
  const outboundAttempts: string[] = [];

  beforeAll(async () => {
    const projectRoot = process.cwd();
    tempDir = await mkdtemp(join(tmpdir(), "xeno-workerd-review-"));
    const [productionScript, probeScript, mcpScript] = await Promise.all([
      bundleSource(projectRoot), bundleSource(projectRoot, PROBE_SOURCE), bundleSource(projectRoot, MCP_SOURCE),
    ]);
    // Miniflare 5's installed declaration explicitly exports this conversion
    // helper. The constructor receives v5 options, never legacy raw options.
    const options = convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, cf: false,
      telemetry: { enabled: false },
      log: new Log(LogLevel.ERROR),
      resourcePersistencePath: join(tempDir, "state"),
      resourceTmpPath: join(tempDir, "runtime"),
      workers: [
        {
          name: "xeno-production-review", modules: true, script: productionScript,
          compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
          bindings: { XENO_PUBLIC_ORIGIN: ORIGIN, XENO_STORAGE_KEY: "00".repeat(32) },
          durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } },
          outboundService: request => {
            outboundAttempts.push(request.url);
            throw new Error("Unexpected upstream network in local workerd review");
          },
        },
        {
          name: PROBE_WORKER, modules: true, script: probeScript,
          compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
          durableObjects: { REVIEW_LEDGER: { className: PROBE_CLASS, useSQLite: true } },
          outboundService: request => {
            outboundAttempts.push(request.url);
            throw new Error("Unexpected upstream network in isolated test probe");
          },
        },
        {
          name: SDK_WORKER, modules: true, script: mcpScript,
          compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
          bindings: { XENO_PUBLIC_ORIGIN: ORIGIN, XENO_STORAGE_KEY: "00".repeat(32) },
          durableObjects: { XENO_LEDGER: { className: "ReviewMcpDO", useSQLite: true } },
          outboundService: request => {
            outboundAttempts.push(request.url);
            throw new Error("Unexpected upstream network in SDK runtime review");
          },
        },
      ],
    });
    options.enableDevRegistry = false;
    mf = new Miniflare(options);
    await mf.ready;
    probe = await mf.getWorker(PROBE_WORKER);
  }, 20_000);

  afterAll(async () => {
    try { await mf?.dispose(); }
    finally { if (tempDir) await rm(tempDir, { recursive: true, force: true }); }
  }, 10_000);

  it("runs the unchanged production Worker health, discovery and client registration", async () => {
    const health = await mf!.dispatchFetch(`${ORIGIN}/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({
      status: "ok", host: "cloudflare-workers-do", store: "cloudflare-do-sqlite", enrolled: false,
    });
    const metadata = await mf!.dispatchFetch(`${ORIGIN}/.well-known/oauth-protected-resource`);
    expect(metadata.status).toBe(200);
    expect(await metadata.json()).toMatchObject({ resource: `${ORIGIN}/mcp` });
    const registration = await mf!.dispatchFetch(`${ORIGIN}/oauth/register`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "workerd-local-test", redirect_uris: ["https://client.test/cb"], token_endpoint_auth_method: "none" }),
    });
    expect(registration.status).toBe(201);
    const registered = await registration.json() as { client_id?: string; client_secret?: string };
    expect(registered.client_id).toMatch(/^xeno_cli_/);
    expect(registered.client_secret).toBeUndefined();
    expect(outboundAttempts).toEqual([]);
  });

  it("counts SQL rows correctly when actual SQLite indexes cause extra billing writes", async () => {
    const response = await probe.fetch("https://probe.test/indexed");
    expect(response.status).toBe(200);
    const counts = await response.json() as { inserted: number; updated: number; missing: number; billingWrites: number };
    expect(counts).toMatchObject({ inserted: 1, updated: 1, missing: 0 });
    expect(counts.billingWrites).toBeGreaterThan(1);
  });

  it("rolls back earlier writes on real DO SQLite constraint failure and rejected async callbacks", async () => {
    const response = await probe.fetch("https://probe.test/rollback");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      failed: true, asyncRejected: true, rows: [{ id: 1, value: "original" }],
    });
  });

  it("commits one token pair for eight concurrent requests, and rejects replay after DO eviction", async () => {
    expect((await probe.fetch("https://probe.test/seed-code")).status).toBe(200);
    const results = await Promise.all(Array.from({ length: 8 }, async (_, attempt) => {
      const response = await probe.fetch(`https://probe.test/redeem?attempt=${attempt}`);
      expect(response.status).toBe(200);
      return response.json() as Promise<{ ok: boolean; reason?: string }>;
    }));
    expect(results.filter(result => result.ok)).toHaveLength(1);
    expect(results.filter(result => !result.ok)).toHaveLength(7);
    expect(await (await probe.fetch("https://probe.test/counts")).json()).toEqual({ access: 1, refresh: 1, spent: 1 });
    // This evicts only the isolated test DO. Its SQL state must survive constructor re-entry.
    await mf!.unsafeEvictDurableObject(PROBE_WORKER, PROBE_CLASS, { name: PROBE_OBJECT });
    const replay = await probe.fetch("https://probe.test/redeem?attempt=99");
    expect(await replay.json()).toMatchObject({ ok: false, reason: "already_spent" });
    expect(await (await probe.fetch("https://probe.test/counts")).json()).toEqual({ access: 1, refresh: 1, spent: 1 });
    expect(outboundAttempts).toEqual([]);
  }, 10_000);

  it("executes authenticated MCP initialize and tool listing through the real SDK in workerd", async () => {
    const sdkWorker = await mf!.getWorker(SDK_WORKER);
    const seeded = await sdkWorker.fetch(`${ORIGIN}/__test/seed-sdk-authority`, { method: "POST" });
    expect(seeded.status).toBe(200);
    expect(await seeded.json()).toEqual({ ok: true });
    const rpc = (body: unknown, protocolVersion = "2025-11-25") => sdkWorker.fetch(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${SDK_BEARER}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": protocolVersion,
      },
      body: JSON.stringify(body),
    });
    const initialize = (protocolVersion: string) => rpc({
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: { protocolVersion, capabilities: {}, clientInfo: { name: "workerd-sdk-review", version: "1" } },
    }, protocolVersion);
    const initialized = await initialize("2025-11-25");
    expect(initialized.status).toBe(200);
    expect(await initialized.json()).toMatchObject({
      jsonrpc: "2.0", id: 1,
      result: {
        protocolVersion: "2025-11-25",
        serverInfo: {
          name: "xeno-mcp",
          icons: [
            { src: `${ORIGIN}/apple-touch-icon.png?v=${brandIconRevision}`, mimeType: "image/png", sizes: ["180x180"] },
            { src: `${ORIGIN}/favicon.svg?v=${brandIconRevision}`, mimeType: "image/svg+xml", sizes: ["any"] },
          ],
        },
        capabilities: { tools: {} },
      },
    });
    const legacy = await initialize("2025-06-18");
    expect(legacy.status).toBe(200);
    const { result: legacyResult } = await legacy.json() as { result: { protocolVersion: string; serverInfo: object } };
    expect(legacyResult.protocolVersion).toBe("2025-06-18");
    expect(legacyResult.serverInfo).not.toHaveProperty("icons");
    const notification = await rpc({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(notification.status).toBe(202);
    const listed = await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    expect(listed.status).toBe(200);
    const result = await listed.json() as { result?: { tools?: Array<{ name: string }> } };
    expect(result.result?.tools?.some(tool => tool.name === "zotero_search_items")).toBe(true);
    expect(outboundAttempts).toEqual([]);
  }, 10_000);

  it("serves exact public icon bytes from the production Worker", async () => {
    for (const [name, type] of [
      ["favicon.svg", "image/svg+xml"],
      ["favicon.ico", "image/vnd.microsoft.icon"],
      ["apple-touch-icon.png", "image/png"],
    ] as const) {
      const url = `${ORIGIN}/${name}?v=${brandIconRevision}`;
      const icon = await mf!.dispatchFetch(url);
      expect(icon.status).toBe(200);
      expect(icon.headers.get("content-type")).toBe(type);
      expect(icon.headers.get("cache-control")).toBe("public, no-cache");
      expect(icon.headers.has("set-cookie")).toBe(false);
      expect(Buffer.from(await icon.arrayBuffer())).toEqual(await readFile(join("public", name)));
      const head = await mf!.dispatchFetch(url, { method: "HEAD" });
      expect(head.status).toBe(200);
      expect(await head.text()).toBe("");
    }
    expect((await mf!.dispatchFetch("https://unconfigured.test/favicon.svg")).status).toBe(421);
    expect((await mf!.dispatchFetch(`${ORIGIN}/favicon.svg`, { method: "POST" })).status).toBe(405);
    expect(outboundAttempts).toEqual([]);
  });
});
