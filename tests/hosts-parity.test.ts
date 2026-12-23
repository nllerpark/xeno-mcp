/**
 * XENO — Portable host substitution parity (Node SQLite vs Cloudflare DO SQLite driver),
 * restart durability, real Node HTTP Host/413/408 enforcement, and setup-local CLI tests.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { PinnedEgressTransport, RecordSecretStore, RedactingLogger } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import {
  DurableObjectSqlDriver,
  type DurableObjectSqlStorageLike
} from "../src/hosts/cloudflare/do-sql-driver.js";
import { type RunningNodeHost, startNodeXenoHost } from "../src/hosts/node/server.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { ZOTERO_EGRESS_RULES } from "../src/services/zotero/oauth1.js";

/**
 * Local SQLite-backed shim matching Cloudflare's DurableObjectStorage.sql + transactionSync API,
 * intentionally returning an inflated billing `rowsWritten` to verify DurableObjectSqlDriver
 * relies on `SELECT changes() AS changes` rather than billing `rowsWritten` (item #24).
 */
function createCloudflareDoStorageShim(): {
  storage: DurableObjectSqlStorageLike;
  close: () => void;
} {
  const db = new DatabaseSync(":memory:");
  const storage: DurableObjectSqlStorageLike = {
    sql: {
      exec<T extends Record<string, unknown>>(query: string, ...bindings: unknown[]) {
        const stmt = db.prepare(query);
        const trimmed = query.trim().toUpperCase();
        const isQuery = trimmed.startsWith("SELECT") || trimmed.startsWith("PRAGMA");
        let rows: T[] = [];
        let actualChanges = 0;
        if (isQuery) {
          rows = stmt.all(...(bindings as never[])) as T[];
        } else {
          const res = stmt.run(...(bindings as never[]));
          actualChanges = Number(res.changes);
        }
        return {
          toArray: () => rows,
          // Deliberately inflate billing rowsWritten (e.g. index + table writes) to prove driver ignores it
          rowsWritten: actualChanges === 0 ? 0 : actualChanges + 3
        };
      }
    },
    transactionSync<T>(closure: () => T): T {
      db.exec("BEGIN IMMEDIATE");
      try {
        const res = closure();
        db.exec("COMMIT");
        return res;
      } catch (err) {
        try {
          db.exec("ROLLBACK");
        } catch {
          // ignore
        }
        throw err;
      }
    }
  };
  return { storage, close: () => db.close() };
}

describe("Hosting Substitution Parity, Node HTTP Hardening, and Setup Helper", () => {
  const tempDirs: string[] = [];
  const hosts: RunningNodeHost[] = [];

  afterEach(async () => {
    while (hosts.length > 0) {
      await hosts.pop()!.close();
    }
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("satisfies identical atomic code-consumption, indexed DML changes(), and sync-transaction guards across NodeSqliteDriver and DurableObjectSqlDriver", async () => {
    const crypto = new WebCryptoProvider();
    const doShim = createCloudflareDoStorageShim();
    const nodeDriver = new NodeSqliteDriver(":memory:");
    const doDriver = new DurableObjectSqlDriver(doShim.storage);

    try {
      // Both drivers MUST reject async/thenable callbacks inside transaction()
      expect(() => nodeDriver.transaction((async () => 1) as unknown as () => number)).toThrow(
        /Promise|thenable/i
      );
      expect(() => doDriver.transaction((async () => 1) as unknown as () => number)).toThrow(
        /Promise|thenable/i
      );

      for (const driver of [nodeDriver, doDriver]) {
        const store = new SqlAtomicStateStore(driver);
        const now = 1_750_000_000_000;

        await store.bindOwnerFromOAuth1({
          purpose: "enroll",
          expectedRevocationGeneration: 0,
          zoteroUserId: "12345",
          zoteroUsername: "parity_owner",
          encryptedApiKey: "v1:dummy:dummy",
          nowMs: now,
          sessionIdHash: await crypto.sha256Hex("s1"),
          sessionExpiresAtMs: now + 60_000
        });

        const codeHash = await crypto.sha256Hex("parity_code_1");
        const challenge = await crypto.sha256Base64Url("v".repeat(50));
        await store.saveAuthorizationCode({
          codeHash,
          ownerPrincipal: "zotero:user:12345",
          zoteroUserId: "12345",
          libraryId: "users/12345",
          clientId: "cli_parity",
          redirectUri: "https://client.example/cb",
          resource: "https://xeno.example/mcp",
          scopes: ["zotero:read"],
          codeChallenge: challenge,
          codeChallengeMethod: "S256",
          revocationGeneration: 1,
          createdAtMs: now,
          expiresAtMs: now + 120_000,
          spent: false
        });

        const results = await Promise.all(
          Array.from({ length: 6 }, async (_, idx) =>
            store.consumeCodeAndMintTokens({
              codeHash,
              clientId: "cli_parity",
              redirectUri: "https://client.example/cb",
              resource: "https://xeno.example/mcp",
              presentedChallenge: challenge,
              nowMs: now,
              familyId: `fam_${idx}`,
              newAccessToken: {
                tokenHash: await crypto.sha256Hex(`at_${idx}`),
                createdAtMs: now,
                expiresAtMs: now + 900_000
              },
              newRefreshToken: {
                tokenHash: await crypto.sha256Hex(`rt_${idx}`),
                createdAtMs: now,
                expiresAtMs: now + 3_600_000
              }
            })
          )
        );
        expect(results.filter((r) => r.ok).length).toBe(1);
        expect(results.filter((r) => !r.ok).length).toBe(5);
      }
    } finally {
      nodeDriver.close();
      doShim.close();
    }
  });

  it("persists owner binding, spent codes, and active tokens across real Node SQLite restart and enforces Host/413/408 over HTTP", async () => {
    const dir = mkdtempSync(join(tmpdir(), "xeno-node-test-"));
    tempDirs.push(dir);
    const dbPath = join(dir, "xeno.sqlite");
    const port = 28000 + Math.floor(Math.random() * 800);
    const origin = `http://127.0.0.1:${port}`;
    const crypto = new WebCryptoProvider();
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    });

    const host1 = await startNodeXenoHost({
      publicOrigin: origin,
      dbPath,
      host: "127.0.0.1",
      port,
      secrets,
      inboundBodyTimeoutMs: 250,
      http: new PinnedEgressTransport({ rules: ZOTERO_EGRESS_RULES }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(host1);

    const now = Date.now();
    await host1.store.bindOwnerFromOAuth1({
      purpose: "enroll",
      expectedRevocationGeneration: 0,
      zoteroUserId: "55555",
      zoteroUsername: "durable_owner",
      encryptedApiKey: "v1:iv:ct",
      nowMs: now,
      sessionIdHash: await crypto.sha256Hex("sess_durable"),
      sessionExpiresAtMs: now + 600_000
    });

    // Mint and spend an authorization code before restart to verify spent-code & token persistence
    const codePlain = crypto.randomToken("xeno_ac_", 24);
    const codeHash = await crypto.sha256Hex(codePlain);
    const verifier = "d".repeat(50);
    const challenge = await crypto.sha256Base64Url(verifier);
    await host1.store.saveAuthorizationCode({
      codeHash,
      ownerPrincipal: "zotero:user:55555",
      zoteroUserId: "55555",
      libraryId: "users/55555",
      clientId: "cli_durable",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      scopes: ["zotero:read"],
      codeChallenge: challenge,
      codeChallengeMethod: "S256",
      revocationGeneration: 1,
      createdAtMs: now,
      expiresAtMs: now + 120_000,
      spent: false
    });
    const accessPlain = crypto.randomToken("xeno_at_", 24);
    const accessHash = await crypto.sha256Hex(accessPlain);
    const refreshPlain = crypto.randomToken("xeno_rt_", 24);
    const refreshHash = await crypto.sha256Hex(refreshPlain);
    const mintedBeforeRestart = await host1.store.consumeCodeAndMintTokens({
      codeHash,
      clientId: "cli_durable",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      presentedChallenge: challenge,
      nowMs: now,
      familyId: "fam_durable",
      newAccessToken: { tokenHash: accessHash, createdAtMs: now, expiresAtMs: now + 900_000 },
      newRefreshToken: { tokenHash: refreshHash, createdAtMs: now, expiresAtMs: now + 3_600_000 }
    });
    expect(mintedBeforeRestart.ok).toBe(true);

    // 1. DNS rebinding Host mismatch -> 403
    const badHostRes = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          path: "/health",
          method: "GET",
          headers: { Host: "attacker.example.com" }
        },
        (res) => {
          let body = "";
          res.on("data", (c) => (body += c));
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
        }
      );
      req.on("error", reject);
      req.end();
    });
    expect(badHostRes.status).toBe(403);

    // 2. Real HTTP oversized body (chunked, no Content-Length) returns 413 cleanly without socket reset
    const oversizeRes = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          path: "/oauth/register",
          method: "POST",
          headers: { "Content-Type": "application/json", "Transfer-Encoding": "chunked" }
        },
        (res) => {
          let body = "";
          res.on("data", (c) => (body += c));
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
        }
      );
      req.on("error", reject);
      req.write('{"redirect_uris":["https://a.example/cb"],"padding":"' + "A".repeat(25_000) + '"}');
      req.end();
    });
    expect(oversizeRes.status).toBe(413);

    // 3. Real HTTP stalled body returns 408 cleanly by deadline
    const stalledRes = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          path: "/oauth/register",
          method: "POST",
          headers: { "Content-Type": "application/json", "Transfer-Encoding": "chunked" }
        },
        (res) => {
          let body = "";
          res.on("data", (c) => (body += c));
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
        }
      );
      req.on("error", reject);
      req.write('{"redirect_uris":['); // intentionally never end body
    });
    expect(stalledRes.status).toBe(408);

    // 4. Close and restart host on the SAME SQLite file -> owner binding survives restart!
    await host1.close();
    hosts.pop();

    const host2 = await startNodeXenoHost({
      publicOrigin: origin,
      dbPath,
      host: "127.0.0.1",
      port,
      secrets,
      http: new PinnedEgressTransport({ rules: ZOTERO_EGRESS_RULES }),
      logger: new RedactingLogger(() => {})
    });
    hosts.push(host2);

    const health = await fetch(`${origin}/health`);
    expect(health.status).toBe(200);
    const healthJson = (await health.json()) as { enrolled: boolean; store: string };
    expect(healthJson.enrolled).toBe(true);
    expect(healthJson.store).toBe("node-sqlite");

    // Verify active access token survived restart AND spent code replay remains rejected
    const activeAfterRestart = await host2.store.authenticateAccessToken(
      accessHash,
      `${origin}/mcp`,
      Date.now()
    );
    expect(activeAfterRestart).not.toBeNull();
    expect(activeAfterRestart?.zoteroUserId).toBe("55555");

    const replayAfterRestart = await host2.store.consumeCodeAndMintTokens({
      codeHash,
      clientId: "cli_durable",
      redirectUri: "https://client.example/cb",
      resource: `${origin}/mcp`,
      presentedChallenge: challenge,
      nowMs: Date.now(),
      familyId: "fam_replay",
      newAccessToken: {
        tokenHash: await crypto.sha256Hex("at_replay"),
        createdAtMs: Date.now(),
        expiresAtMs: Date.now() + 900_000
      },
      newRefreshToken: {
        tokenHash: await crypto.sha256Hex("rt_replay"),
        createdAtMs: Date.now(),
        expiresAtMs: Date.now() + 3_600_000
      }
    });
    expect(replayAfterRestart.ok).toBe(false);
    if (!replayAfterRestart.ok) {
      expect(replayAfterRestart.reason).toBe("already_spent");
    }
  });

  it("generates mode-0600 local config, separates public HTTPS origin from loopback bind, and rotates bootstrap without wiping storage/provider secrets", () => {
    const dir = mkdtempSync(join(tmpdir(), "xeno-setup-test-"));
    tempDirs.push(dir);
    const outFile = join(dir, ".env.local");

    // 1. Public HTTPS origin defaults listen bind to 127.0.0.1:8787 (NOT public DNS:443!)
    const stdout = execFileSync(
      process.execPath,
      [
        join(process.cwd(), "scripts/setup-local.mjs"),
        "--origin",
        "https://xeno.operator.example",
        "--out",
        outFile
      ],
      { encoding: "utf8" }
    );

    const tokenMatch = /Private token file: (.+)/.exec(stdout);
    expect(tokenMatch?.[1]).toBeTruthy();
    const plainToken1 = JSON.parse(readFileSync(tokenMatch![1]!, "utf8")).bootstrapToken;
    const expectedHash1 = createHash("sha256").update(plainToken1, "utf8").digest("hex");

    const mode = statSync(outFile).mode & 0o777;
    expect(mode).toBe(0o600);

    const envText1 = readFileSync(outFile, "utf8");
    expect(envText1).toContain("XENO_HOST=127.0.0.1");
    expect(envText1).toContain("XENO_PORT=8787");
    expect(envText1).toContain("XENO_PUBLIC_ORIGIN=https://xeno.operator.example");
    expect(envText1).toContain(`XENO_BOOTSTRAP_TOKEN_HASH=${expectedHash1}`);
    expect(envText1).not.toContain(plainToken1);
    const storageKeyMatch = /XENO_STORAGE_KEY=([0-9a-f]{64})/.exec(envText1);
    expect(storageKeyMatch?.[1]).toBeTruthy();
    const originalStorageKey = storageKeyMatch![1]!;

    // 2. --rotate-bootstrap preserves XENO_STORAGE_KEY and replaces ONLY XENO_BOOTSTRAP_TOKEN_HASH
    const stdout2 = execFileSync(
      process.execPath,
      [join(process.cwd(), "scripts/setup-local.mjs"), "--rotate-bootstrap", "--out", outFile],
      { encoding: "utf8" }
    );
    const tokenMatch2 = /Private token file: (.+)/.exec(stdout2);
    expect(tokenMatch2?.[1]).toBeTruthy();
    const plainToken2 = JSON.parse(readFileSync(tokenMatch2![1]!, "utf8")).bootstrapToken;
    expect(plainToken2).not.toBe(plainToken1);
    const expectedHash2 = createHash("sha256").update(plainToken2, "utf8").digest("hex");

    const envText2 = readFileSync(outFile, "utf8");
    expect(envText2).toContain(`XENO_STORAGE_KEY=${originalStorageKey}`);
    expect(envText2).toContain(`XENO_BOOTSTRAP_TOKEN_HASH=${expectedHash2}`);
    expect(envText2).not.toContain(expectedHash1);
  });
});
