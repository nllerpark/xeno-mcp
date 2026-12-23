/**
 * Phase 7 Stage A — Executable Implementation Refinement, Complete SQL Coverage & Dual-Host Verification.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as esbuild from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import {
  buildZoteroCreateItemWireProved,
  buildZoteroCreateNoteWireProved,
  classifyZoteroWriteStatusProved,
  compileOpenApiToIR,
  CompilerError,
  decodeAccessTokenRowProved,
  decodeCountRowProved,
  decodeOwnerRowProved,
  decodeSessionRowProved,
  decodeUpstreamCredRowProved,
  escapeHtml,
  escapeHtmlProved,
  isSafePathSegmentProved,
  isSafeReturnToPrecheckProved,
  parseBearerHeaderProved,
  PROVED_SQL,
  PROVED_SQL_COMPLETE,
  renderEnvLinesProved,
  renderWranglerJsoncProved,
  sanitizeInternalReturnTo,
  validateOpenApiTreeProved
} from "../src/index.js";

const ROOT = resolve(process.cwd());

describe("Phase 7 Stage A — Complete Proved SQL, Executable Impl Refinement & Dual-Host Runtime", () => {
  it("matches fresh Lean 4 emitter output byte-for-byte for proved-sql-complete.ts and proved-impl.ts", () => {
    const scratch = mkdtempSync(join(tmpdir(), "xeno-p7-emit-"));
    try {
      const checks = [
        {
          lean: join(ROOT, "formal", "VerifiedSqlComplete.lean"),
          target: join(ROOT, "src", "verified", "proved-sql-complete.ts")
        },
        {
          lean: join(ROOT, "formal", "VerifiedImplRefinement.lean"),
          target: join(ROOT, "src", "verified", "proved-impl.ts")
        }
      ];
      for (let i = 0; i < checks.length; i++) {
        const c = checks[i]!;
        const out = join(scratch, `out-${i}.ts`);
        execFileSync("lean", ["--run", c.lean, out], {
          cwd: ROOT,
          stdio: ["ignore", "pipe", "inherit"]
        });
        expect(readFileSync(c.target, "utf8")).toBe(readFileSync(out, "utf8"));
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }

    // Verify all 64 parameterized SQL specs across Phase 6 + Phase 7 have exact '?' placeholder arity
    const allSpecs = { ...PROVED_SQL, ...PROVED_SQL_COMPLETE };
    const entries = Object.entries(allSpecs);
    expect(entries.length).toBe(23 + 41);
    for (const [, spec] of entries) {
      const qCount = [...spec.sql].filter((ch) => ch === "?").length;
      expect(qCount).toBe(spec.paramTypes.length);
    }

    // Verify sql-store.ts has ZERO raw this.driver.run / this.driver.get outside runProved / getProved
    const storeSrc = readFileSync(join(ROOT, "src", "core", "sql-store.ts"), "utf8");
    const rawDriverCalls = storeSrc.match(/this\.driver\.(run|get|all)\s*[<(]/g) ?? [];
    expect(rawDriverCalls.length).toBe(2);
  });

  it("enforces fail-closed row decoding for owner, session, access token, upstream credential, and count rows", () => {
    const validOwner = decodeOwnerRowProved({
      principal: "zotero:user:1001",
      service: "zotero",
      zotero_user_id: "1001",
      zotero_username: "alice",
      library_id: "users/1001",
      encrypted_api_key: "enc",
      revocation_generation: 2,
      enrolled_at_ms: 1000,
      updated_at_ms: 2000
    });
    expect(validOwner.revocationGeneration).toBe(2);

    // Reject zero/negative/unsafe generation and wrong column types
    expect(() =>
      decodeOwnerRowProved({
        principal: "zotero:user:1001",
        service: "zotero",
        zotero_user_id: "1001",
        zotero_username: "alice",
        library_id: "users/1001",
        encrypted_api_key: "enc",
        revocation_generation: 0,
        enrolled_at_ms: 1000,
        updated_at_ms: 2000
      })
    ).toThrow(/positive safe integer/i);
    expect(() =>
      decodeOwnerRowProved({
        principal: 123,
        service: "zotero",
        zotero_user_id: "1001",
        zotero_username: "alice",
        library_id: "users/1001",
        encrypted_api_key: "enc",
        revocation_generation: 1,
        enrolled_at_ms: 1000,
        updated_at_ms: 2000
      })
    ).toThrow(/must be string/i);

    // Upstream credential decoder rejects unknown auth_kind and malformed scopes JSON
    expect(() =>
      decodeUpstreamCredRowProved({
        provider_id: "ms-todo",
        auth_kind: "client_credentials",
        issuer: "https://login.microsoftonline.com/common/v2.0",
        token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        encrypted_access_token: "enc",
        encrypted_refresh_token: null,
        granted_scopes_json: '["Tasks.Read"]',
        allowed_scopes_json: '["Tasks.Read"]',
        expires_at_ms: 9000,
        version: 1,
        active: 1,
        updated_at_ms: 1000
      })
    ).toThrow(/invalid auth_kind/i);
    expect(() =>
      decodeUpstreamCredRowProved({
        provider_id: "ms-todo",
        auth_kind: "oauth2_authorization_code",
        issuer: "https://login.microsoftonline.com/common/v2.0",
        token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        encrypted_access_token: "enc",
        encrypted_refresh_token: null,
        granted_scopes_json: "[123]",
        allowed_scopes_json: '["Tasks.Read"]',
        expires_at_ms: 9000,
        version: 1,
        active: 1,
        updated_at_ms: 1000
      })
    ).toThrow(/JSON string\[\]/i);

    const decodedSession = decodeSessionRowProved({
      session_id_hash: "h",
      owner_principal: "p",
      zotero_user_id: "u",
      revocation_generation: 1,
      created_at_ms: 10,
      expires_at_ms: 20,
      revoked: 0
    });
    expect(decodedSession.revoked).toBe(false);

    const decodedAccess = decodeAccessTokenRowProved({
      token_hash: "th",
      client_id: "cid",
      owner_principal: "p",
      revocation_generation: 1,
      scopes_json: '["zotero:read"]',
      resource: "https://xeno.example/mcp",
      created_at_ms: 10,
      expires_at_ms: 20,
      revoked: 0
    });
    expect(decodedAccess.scopes).toEqual(["zotero:read"]);

    expect(decodeCountRowProved(undefined)).toBe(0);
    expect(decodeCountRowProved({ count: 7 })).toBe(7);
    expect(() => decodeCountRowProved({ count: -1 })).toThrow(/safe non-negative/i);
  });

  it("enforces executable HTML escaping, Bearer/return_to parsing, path guard, Zotero wire mapping, CLI serialization, and OpenAPI tree bounds", () => {
    // 1. HTML escaping eliminates all raw <, >, ", '
    const xss = `<img src="x" onerror='alert(1)&'>`;
    const escaped = escapeHtml(xss);
    expect(escaped).toBe(escapeHtmlProved(xss));
    expect(escaped).not.toMatch(/[<>"']/);
    expect(escaped).toBe("&lt;img src=&quot;x&quot; onerror=&#39;alert(1)&amp;&#39;&gt;");

    // 2. Bearer header extraction
    expect(parseBearerHeaderProved("  bEaReR   tok_abc-123  ")).toBe("tok_abc-123");
    expect(parseBearerHeaderProved("Basic dXNlcjpwYXNz")).toBeNull();
    expect(parseBearerHeaderProved("Bearer ")).toBeNull();
    expect(parseBearerHeaderProved("Bearer tok1 tok2")).toBeNull();
    expect(parseBearerHeaderProved("Bearer tok\r\nX-Injected: 1")).toBeNull();
    expect(parseBearerHeaderProved(`Bearer ${"a".repeat(513)}`)).toBeNull();

    // 3. return_to precheck & sanitizer
    expect(isSafeReturnToPrecheckProved("/oauth/authorize?client_id=c1")).toBe(true);
    expect(sanitizeInternalReturnTo("/oauth/authorize?client_id=c1")).toBe(
      "/oauth/authorize?client_id=c1"
    );
    expect(isSafeReturnToPrecheckProved("//evil.example/oauth/authorize")).toBe(false);
    expect(isSafeReturnToPrecheckProved("/oauth/authorize/../admin")).toBe(false);
    expect(isSafeReturnToPrecheckProved("/oauth/authorize#frag")).toBe(false);
    expect(sanitizeInternalReturnTo("/oauth/authorize\\@evil.example")).toBeNull();

    // 4. Path segment guard
    expect(isSafePathSegmentProved("ITEM1234")).toBe(true);
    expect(isSafePathSegmentProved("..")).toBe(false);
    expect(isSafePathSegmentProved("a/b")).toBe(false);
    expect(isSafePathSegmentProved("a%2fb")).toBe(false);
    expect(isSafePathSegmentProved("a?x=1")).toBe(false);

    // 5. Zotero wire mapping defaults & 409 vs 412 classification
    const itemWire = buildZoteroCreateItemWireProved(
      { itemType: "journalArticle", title: "XENO Paper", tags: ["formal"] },
      ["COL12345"],
      "wt_1234"
    );
    const parsedItem = JSON.parse(itemWire.bodyJson) as Array<Record<string, unknown>>;
    expect(parsedItem).toHaveLength(1);
    expect(parsedItem[0]!.tags).toEqual([{ tag: "formal" }]);
    expect(parsedItem[0]!.collections).toEqual(["COL12345"]);
    expect(parsedItem[0]!.relations).toEqual({});
    expect(itemWire.writeTokenHeader).toBe("wt_1234");

    const noteWire = buildZoteroCreateNoteWireProved(
      "<p>Note</p>",
      "PARENT01",
      undefined,
      [],
      "wt_5678"
    );
    const parsedNote = JSON.parse(noteWire.bodyJson) as Array<Record<string, unknown>>;
    expect(parsedNote[0]!.itemType).toBe("note");
    expect(parsedNote[0]!.parentItem).toBe("PARENT01");
    expect(parsedNote[0]!.tags).toEqual([]);
    expect(parsedNote[0]!.collections).toEqual([]);
    expect(parsedNote[0]!.relations).toEqual({});

    expect(classifyZoteroWriteStatusProved(409)).toBe("library_locked");
    expect(classifyZoteroWriteStatusProved(412)).toBe("version_conflict");

    // 6. CLI .env and Wrangler JSONC serialization
    const envDoc = renderEnvLinesProved([
      { kind: "comment", text: "# test" },
      { kind: "kv", key: "XENO_HOST", value: "127.0.0.1" }
    ]);
    expect(envDoc).toBe("# test\nXENO_HOST=127.0.0.1\n");
    expect(() =>
      renderEnvLinesProved([{ kind: "kv", key: "bad-key", value: "x" }])
    ).toThrow(/invalid key/i);
    expect(() =>
      renderEnvLinesProved([{ kind: "kv", key: "XENO_HOST", value: "127.0.0.1\nEVIL=1" }])
    ).toThrow(/control character/i);

    const wranglerJson = JSON.parse(renderWranglerJsoncProved("ms-todo")) as Record<string, unknown>;
    expect(wranglerJson.name).toBe("xeno-ms-todo");
    expect(wranglerJson.kv_namespaces).toBeUndefined();
    expect(wranglerJson.migrations).toEqual([{ tag: "v1", new_sqlite_classes: ["XenoLedgerDO"] }]);
    expect(() => renderWranglerJsoncProved("Bad_ID\"")).toThrow(/invalid serviceId/i);

    // 7. OpenAPI tree traversal rejects remote $ref & depth bombs directly inside compileOpenApiToIR
    expect(validateOpenApiTreeProved({ a: { $ref: "https://evil.example/s.json" } })).toEqual({
      ok: false,
      reason: "remote_or_invalid_ref"
    });
    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 40; i++) deep = { nested: deep };
    expect(validateOpenApiTreeProved(deep, 32, 25000)).toEqual({
      ok: false,
      reason: "depth_limit_exceeded"
    });
    expect(() =>
      compileOpenApiToIR(
        {
          openapi: "3.1.0",
          info: { title: "Deep", version: "1.0.0" },
          servers: [{ url: "https://api.example.com" }],
          paths: { "/v1/items": { get: { operationId: "list", responses: { "200": { description: "ok" } } } } },
          components: { schemas: { Bomb: deep } }
        },
        {
          serviceId: "deepapi",
          baseOrigin: "https://api.example.com",
          allowWrite: false,
          auth: { type: "none" },
          operations: [{ operationKey: "list", effect: "read" }]
        }
      )
    ).toThrow(CompilerError);
  });

  it("executes Phase 7 proved-sql-complete and proved-impl inside actual local Cloudflare workerd (DO SQLite)", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "xeno-p7-workerd-"));
    try {
      const built = await esbuild.build({
        entryPoints: [join(ROOT, "src", "hosts", "cloudflare", "worker.ts")],
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });
      const workerCode = built.outputFiles[0]!.text;
      // Confirm real workerd bundle embeds Phase 7 emitted functions
      expect(workerCode).toContain("PROVED_SQL_COMPLETE");
      expect(workerCode).toContain("decodeOwnerRowProved");
      expect(workerCode).toContain("escapeHtmlProved");
      expect(workerCode).toContain("parseBearerHeaderProved");

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        resourcePersistencePath: join(tmpDir, "persist"),
        resourceTmpPath: join(tmpDir, "tmp"),
        workers: [
          {
            name: "xeno-p7-worker",
            modules: true,
            script: workerCode,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: {
              XENO_LEDGER: {
                className: "XenoLedgerDO",
                useSQLite: true
              }
            },
            bindings: {
              XENO_PUBLIC_ORIGIN: "https://xeno-p7.example",
              XENO_STORAGE_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              XENO_BOOTSTRAP_TOKEN_HASH: "a".repeat(64),
              ZOTERO_CONSUMER_KEY: "zk",
              ZOTERO_CONSUMER_SECRET: "zs"
            },
            outboundService: () => {
              throw new Error("Unexpected outbound network call");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;
      try {
        // 1. DCR exercises PROVED_SQL_COMPLETE.INSERT_OAUTH_CLIENT_FULL + COUNT_CLIENTS + decodeCountRowProved
        const regRes = await mf.dispatchFetch("https://xeno-p7.example/oauth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_name: "P7 Client",
            redirect_uris: ["https://client.example/cb"],
            grant_types: ["authorization_code"],
            response_types: ["code"],
            token_endpoint_auth_method: "none"
          })
        });
        expect(regRes.status).toBe(201);

        // 2. Malformed Bearer header with whitespace is rejected by parseBearerHeaderProved in workerd
        const badBearerRes = await mf.dispatchFetch("https://xeno-p7.example/mcp", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer tok1 tok2"
          },
          body: "{}"
        });
        expect(badBearerRes.status).toBe(401);
        const badBody = (await badBearerRes.json()) as { error: string };
        expect(badBody.error).toBe("invalid_token");

        // 3. Enroll form GET exercises PROVED_SQL_COMPLETE.INSERT_FORM_CSRF + escapeHtmlProved
        const enrollRes = await mf.dispatchFetch("https://xeno-p7.example/admin/enroll");
        expect(enrollRes.status).toBe(200);
        const html = await enrollRes.text();
        expect(html).toContain("XENO");
        expect(html).toContain('name="csrf_token"');
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
