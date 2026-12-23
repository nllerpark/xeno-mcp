/**
 * Phase 9 — Mechanized DDL/JSON/OAuth1/HTML/Swagger/CLI Codecs +
 * Verified Bounded OneNote HTML Page & Zenodo Sandbox Bucket PUT Upload Dual-Host E2E.
 * Mocked providers ONLY (zero real credentials, zero external writes).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as esbuild from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import {
  buildOAuth1AuthHeaderProved,
  buildOAuth1BaseStringProved,
  buildSafeOneNoteHtmlPageProved,
  CompiledApiServiceAdapter,
  compileOpenApiToIR,
  CompilerError,
  createMicrosoftOneNoteBoundedHtmlWritePolicy,
  createMicrosoftOneNoteUnsupportedHtmlPageSpec,
  createXenoApp,
  createZenodoSandboxBucketUploadPolicy,
  createZenodoSandboxBucketUploadSpec,
  createZenodoUnsupportedMultipartUploadSpec,
  escapeJsonStringProved,
  isSafeHttpHeaderValueProved,
  isSafeUploadFilenameProved,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL,
  NodeSqliteDriver,
  PROVED_HTML_SECURITY_HEADERS,
  PROVED_SCHEMA_STATEMENTS,
  RecordSecretStore,
  RedactingLogger,
  rewriteSwagger2RefProved,
  rfc3986EncodeProved,
  SqlAtomicStateStore,
  UpstreamOAuth2Manager,
  validateCliScaffoldProved,
  verifyZenodoBucketUploadProved,
  WebCryptoProvider,
  ZENODO_PROD_ORIGIN,
  ZENODO_SANDBOX_AUTH_URL,
  ZENODO_SANDBOX_ORIGIN,
  ZENODO_SANDBOX_TOKEN_URL,
  type HttpTransport,
  type HttpTransportRequest,
  type HttpTransportResponse
} from "../src/index.js";

const ROOT = resolve(process.cwd());
const STORAGE_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeManualClock(initial = 1_770_200_000_000) {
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
    clientId: "p9-cli",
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
    clientId: "p9-cli",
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

describe("Phase 9 — Mechanized Codecs & Verified Bounded OneNote HTML / Zenodo Bucket Extensions", () => {
  it("matches fresh Lean 4 output byte-for-byte for Phase 9 modules and enforces DDL, JSON, RFC 3986/OAuth1, HTML, Swagger2, and CLI invariants", () => {
    const scratch = mkdtempSync(join(tmpdir(), "xeno-p9-emit-"));
    try {
      const checks = [
        { lean: "VerifiedPhase9Codecs.lean", target: "proved-phase9-codecs.ts" },
        { lean: "VerifiedBoundedExtensions.lean", target: "proved-bounded-ext.ts" }
      ];
      for (const c of checks) {
        const out = join(scratch, c.target);
        execFileSync("lean", ["--run", join(ROOT, "formal", c.lean), out], {
          cwd: ROOT,
          stdio: ["ignore", "pipe", "inherit"]
        });
        expect(readFileSync(join(ROOT, "src", "verified", c.target), "utf8")).toBe(
          readFileSync(out, "utf8")
        );
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }

    // 1. Proved Schema DDL catalog (12 tables + 2 indexes)
    expect(PROVED_SCHEMA_STATEMENTS).toHaveLength(14);
    expect(PROVED_SCHEMA_STATEMENTS[0]).toContain("owner_binding");
    expect(PROVED_SCHEMA_STATEMENTS[0]).toContain("CHECK (singleton = 1)");

    // 2. Proved JSON string escaper eliminates raw quotes and controls
    const escapedJson = escapeJsonStringProved("a\"b\\c\n\r\t\x01");
    expect(escapedJson).toBe("a\\\"b\\\\c\\n\\r\\t\\u0001");
    expect(JSON.parse(`"${escapedJson}"`)).toBe("a\"b\\c\n\r\t\x01");

    // 3. Proved RFC 3986 & OAuth 1.0a canonical base string (matches Lean theorem vector!)
    expect(rfc3986EncodeProved("a!b'c(d)e*f ~")).toBe("a%21b%27c%28d%29e%2Af%20~");
    expect(
      buildOAuth1BaseStringProved("POST", "https://api.example/req", [
        ["b", "=%3D"],
        ["a", "z"],
        ["c@", ""],
        ["a", "2 q"]
      ])
    ).toBe(
      "POST&https%3A%2F%2Fapi.example%2Freq&a%3D2%2520q%26a%3Dz%26b%3D%253D%25253D%26c%2540%3D"
    );
    const authHdr = buildOAuth1AuthHeaderProved([
      ["oauth_token", "tok\r\ninjected"],
      ["oauth_consumer_key", "ck"]
    ]);
    expect(authHdr).not.toMatch(/[\r\n]/);

    // 4. Proved HTML security headers & Swagger 2.0 $ref rewriter & CLI scaffold validator
    expect(PROVED_HTML_SECURITY_HEADERS["X-Frame-Options"]).toBe("DENY");
    expect(PROVED_HTML_SECURITY_HEADERS["Content-Security-Policy"]).toContain("frame-ancestors 'none'");
    expect(rewriteSwagger2RefProved("#/definitions/Book")).toBe("#/components/schemas/Book");
    expect(rewriteSwagger2RefProved("#/parameters/Limit")).toBe("#/components/parameters/Limit");
    expect(rewriteSwagger2RefProved("https://evil.example/a.json")).toBeNull();
    expect(isSafeHttpHeaderValueProved("Bearer ok_123")).toBe(true);
    expect(isSafeHttpHeaderValueProved("Bearer bad\r\nX: 1")).toBe(false);
    expect(
      validateCliScaffoldProved({
        serviceId: "zenodo-sandbox",
        secretRefs: ["XENO_BOOTSTRAP_TOKEN_HASH", "ZENODO_SANDBOX_CLIENT_ID"],
        hasKvBinding: true,
        usesSqliteDo: true,
        hasPlaintextSecret: false
      })
    ).toEqual({ accept: false, reason: "kv_binding_forbidden" });
  });

  it("executes verified bounded OneNote HTML page creation with strict XSS escaping, least privilege, and no-replay timeout on Node SQLite", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p9-onenote-html-"));
    try {
      // Raw unextended text/html STILL fails closed!
      expect(() =>
        compileOpenApiToIR(createMicrosoftOneNoteUnsupportedHtmlPageSpec(), {
          ...createMicrosoftOneNoteBoundedHtmlWritePolicy(),
          operations: [{ operationKey: "createHtmlPage", effect: "write", explicitWriteApproval: true }]
        })
      ).toThrow(CompilerError);

      // Direct unit check on Lean-proved HTML builder
      const built = buildSafeOneNoteHtmlPageProved({
        title: `Notes <script>alert("x")</script>`,
        paragraphs: [`Line 1 & 'quoted' <img onerror=1>`]
      });
      expect(built.html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
      expect(built.html).not.toContain("<script>");
      expect(built.html).not.toContain("<img");

      const origin = "https://onenote-html.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "on.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_ONENOTE_CLIENT_ID: "mock-on-cid"
      });

      let postAttempts = 0;
      let capturedHtml = "";
      let capturedContentType = "";
      let forceTimeout = false;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/onenote/sections/sec-1/pages` && req.method === "POST") {
            postAttempts++;
            capturedHtml = req.body ?? "";
            capturedContentType = req.headers?.["Content-Type"] ?? "";
            if (forceTimeout) throw new Error("OneNote upstream timeout");
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ id: "page-new-1", title: "Escaped Page" })
            };
          }
          throw new Error(`Unexpected OneNote request: ${req.method} ${req.url}`);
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
        encryptedAccessToken: await crypto.encryptSecret("on_at_1", STORAGE_KEY_HEX),
        encryptedRefreshToken: null,
        grantedScopes: ["Notes.Read", "Notes.Create"],
        allowedScopes: ["Notes.Read", "Notes.Create"],
        expiresAtMs: clock.nowMs() + 3_600_000,
        updatedAtMs: clock.nowMs()
      });

      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteUnsupportedHtmlPageSpec(),
        createMicrosoftOneNoteBoundedHtmlWritePolicy()
      );
      const app = createXenoApp({
        hostName: "node-onenote-html",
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
        scopes: ["ms-onenote:read"],
        tokenPlain: "on_read"
      });
      await mintMcpToken(store, crypto, clock.nowMs(), {
        service: "ms-onenote",
        resource: `${origin}/mcp`,
        scopes: ["ms-onenote:read", "ms-onenote:write"],
        tokenPlain: "on_write"
      });

      // Read-only token denied
      const denied = await callMcp(app, origin, "on_read", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_html_page",
          arguments: { sectionId: "sec-1", title: "Blocked", paragraphs: ["Nope"] }
        }
      });
      expect((denied.json.result as { isError?: boolean }).isError).toBe(true);
      expect(postAttempts).toBe(0);

      // Write token creates escaped XHTML page
      const ok = await callMcp(app, origin, "on_write", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_html_page",
          arguments: {
            sectionId: "sec-1",
            title: `Proof <script>evil()</script>`,
            paragraphs: [`Safe & <iframe src="x">`]
          }
        }
      });
      expect((ok.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(capturedContentType).toBe("text/html; charset=utf-8");
      expect(capturedHtml).not.toContain("<script>");
      expect(capturedHtml).not.toContain("<iframe");
      expect(capturedHtml).toContain("&lt;script&gt;evil()&lt;/script&gt;");
      expect(postAttempts).toBe(1);

      // Timeout returns write_outcome_unknown with ZERO automatic replay
      forceTimeout = true;
      const timed = await callMcp(app, origin, "on_write", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "ms_onenote_create_html_page",
          arguments: { sectionId: "sec-1", title: "Timeout", paragraphs: ["Body"] }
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

  it("executes verified bounded Zenodo Sandbox bucket PUT upload (forbids production & raw multipart) with no-replay on Node SQLite", async () => {
    // 1. Raw multipart STILL rejected fail-closed
    expect(() =>
      compileOpenApiToIR(createZenodoUnsupportedMultipartUploadSpec("sandbox", "oauth2"), {
        ...createZenodoSandboxBucketUploadPolicy({ sandboxOptIn: true }),
        operations: [{ operationKey: "uploadDepositionFile", effect: "write", explicitWriteApproval: true }]
      })
    ).toThrow(CompilerError);

    // 2. Production Zenodo bucket upload STILL rejected fail-closed!
    const prodBucketSpec = createZenodoSandboxBucketUploadSpec("oauth2");
    prodBucketSpec.servers = [{ url: `${ZENODO_PROD_ORIGIN}/api` }];
    expect(() =>
      compileOpenApiToIR(prodBucketSpec, {
        ...createZenodoSandboxBucketUploadPolicy({ sandboxOptIn: true }),
        baseOrigin: ZENODO_PROD_ORIGIN
      })
    ).toThrow(/strictly forbidden outside https:\/\/sandbox\.zenodo\.org/i);

    // 3. Direct check on filename guard & bucket upload gate
    expect(isSafeUploadFilenameProved("dataset-v1_0.csv")).toBe(true);
    for (const bad of ["", ".env", "../a.txt", "a/b.txt", "a%2fb.txt", "a b.txt"]) {
      expect(isSafeUploadFilenameProved(bad)).toBe(false);
    }
    expect(
      verifyZenodoBucketUploadProved({
        isSandboxOrigin: false,
        sandboxOptIn: true,
        allowWrite: true,
        explicitWriteApproval: true,
        noAutoReplay: true,
        hasDepositWriteScope: true,
        bucketIdValid: true,
        filenameSafe: true,
        payloadBytes: 12,
        isRawMultipart: false
      })
    ).toEqual({ accept: false, reason: "production_upload_forbidden" });

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p9-zenodo-bucket-"));
    try {
      const origin = "https://zenodo-bucket.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "zb.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        ZENODO_SANDBOX_ACCESS_TOKEN: "sb_pat_1"
      });

      let putAttempts = 0;
      let capturedPutUrl = "";
      let capturedPutContentType = "";
      let forcePutTimeout = false;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.method === "PUT" && req.url.startsWith(`${ZENODO_SANDBOX_ORIGIN}/api/files/`)) {
            putAttempts++;
            capturedPutUrl = req.url;
            capturedPutContentType = req.headers?.["Content-Type"] ?? "";
            if (forcePutTimeout) throw new Error("Bucket PUT timeout");
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                key: "proof-summary.txt",
                size: new TextEncoder().encode(req.body ?? "").byteLength,
                checksum: "md5:abc123"
              })
            };
          }
          throw new Error(`Unexpected Zenodo bucket request: ${req.method} ${req.url}`);
        }
      };

      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxBucketUploadPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      const app = createXenoApp({
        hostName: "node-zenodo-bucket",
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
        tokenPlain: "zb_write"
      });

      // Traversal filename rejected BEFORE egress
      const badName = await callMcp(app, origin, "zb_write", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_upload_bucket_file",
          arguments: {
            bucketId: "11111111-2222-3333-4444-555555555555",
            filename: "../escape.txt",
            contentUtf8: "nope"
          }
        }
      });
      expect((badName.json.result as { isError?: boolean }).isError).toBe(true);
      expect(putAttempts).toBe(0);

      // Valid bounded PUT succeeds
      const okPut = await callMcp(app, origin, "zb_write", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_upload_bucket_file",
          arguments: {
            bucketId: "11111111-2222-3333-4444-555555555555",
            filename: "proof-summary.txt",
            contentUtf8: "Phase 9 verified summary"
          }
        }
      });
      expect((okPut.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect(capturedPutUrl).toBe(
        `${ZENODO_SANDBOX_ORIGIN}/api/files/11111111-2222-3333-4444-555555555555/proof-summary.txt`
      );
      expect(capturedPutContentType).toBe("application/octet-stream");
      expect(putAttempts).toBe(1);

      // Timeout returns write_outcome_unknown with ZERO automatic replay
      forcePutTimeout = true;
      const timed = await callMcp(app, origin, "zb_write", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_upload_bucket_file",
          arguments: {
            bucketId: "11111111-2222-3333-4444-555555555555",
            filename: "proof-summary.txt",
            contentUtf8: "Timeout payload"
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

  it("executes BOTH bounded OneNote HTML AND Zenodo Sandbox bucket PUT upload inside actual local Cloudflare workerd (DO SQLite)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p9-workerd-"));
    try {
      const entryPath = join(tmp, "p9-worker.ts");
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
  createMicrosoftOneNoteBoundedHtmlWritePolicy,
  createMicrosoftOneNoteUnsupportedHtmlPageSpec,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL
} from "${join(ROOT, "src", "examples", "reference-examples.ts").replace(/\\/g, "/")}";
import {
  createZenodoSandboxBucketUploadPolicy,
  createZenodoSandboxBucketUploadSpec,
  ZENODO_SANDBOX_ORIGIN
} from "${join(ROOT, "src", "examples", "zenodo-example.ts").replace(/\\/g, "/")}";
import { DurableObjectSqlDriver, type DurableObjectSqlStorageLike } from "${join(ROOT, "src", "hosts", "cloudflare", "do-sql-driver.ts").replace(/\\/g, "/")}";
import { createXenoApp } from "${join(ROOT, "src", "server", "app.ts").replace(/\\/g, "/")}";

const STORAGE_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

export class Phase9DO {
  private readonly storage: DurableObjectSqlStorageLike;
  constructor(state: DurableObjectState) {
    this.storage = state.storage as unknown as DurableObjectSqlStorageLike;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const kind = url.searchParams.get("kind") ?? "onenote";
    const origin = url.origin;
    const nowMs = 1_770_200_000_000;
    const clock = { nowMs: () => nowMs };
    const crypto = new WebCryptoProvider();
    const store = new SqlAtomicStateStore(new DurableObjectSqlDriver(this.storage));
    const logger = new RedactingLogger(() => {});
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY,
      MS_ONENOTE_CLIENT_ID: "w-on-cid",
      ZENODO_SANDBOX_ACCESS_TOKEN: "w-zb-pat"
    });

    const mockHttp: HttpTransport = {
      async send(req) {
        if (req.url === MS_GRAPH_ORIGIN + "/v1.0/me/onenote/sections/sec-w/pages" && req.method === "POST") {
          return {
            status: 201,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ id: "w-page-1", echoedSafe: !(req.body ?? "").includes("<script>") })
          };
        }
        if (req.url === ZENODO_SANDBOX_ORIGIN + "/api/files/11111111-2222-3333-4444-555555555555/w.txt" && req.method === "PUT") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ key: "w.txt", size: (req.body ?? "").length })
          };
        }
        return { status: 404, headers: new Headers(), bodyText: "{}" };
      }
    };

    const service = kind === "onenote" ? "ms-onenote" : "zenodo-sandbox";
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
    if (kind === "onenote") {
      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteUnsupportedHtmlPageSpec(),
        createMicrosoftOneNoteBoundedHtmlWritePolicy()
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
        name: "ms_onenote_create_html_page",
        arguments: { sectionId: "sec-w", title: "Workerd <script>x</script>", paragraphs: ["Hello"] }
      };
    } else {
      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxBucketUploadPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      adapter = new CompiledApiServiceAdapter(ir);
      toolCall = {
        name: "zenodo_sandbox_upload_bucket_file",
        arguments: { bucketId: "11111111-2222-3333-4444-555555555555", filename: "w.txt", contentUtf8: "workerd-upload" }
      };
    }

    const app = createXenoApp({
      hostName: "workerd-p9-" + kind, publicOrigin: origin, store, secrets, clock, crypto,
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
  async fetch(request: Request, env: { P9_DO: DurableObjectNamespace }): Promise<Response> {
    const kind = new URL(request.url).searchParams.get("kind") ?? "onenote";
    return env.P9_DO.get(env.P9_DO.idFromName("p9-" + kind)).fetch(request);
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
      const workerCode = built.outputFiles[0]!.text;
      expect(workerCode).toContain("PROVED_SCHEMA_STATEMENTS");
      expect(workerCode).toContain("buildSafeOneNoteHtmlPageProved");
      expect(workerCode).toContain("verifyZenodoBucketUploadProved");

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        resourcePersistencePath: join(tmp, "persist"),
        resourceTmpPath: join(tmp, "tmp"),
        workers: [
          {
            name: "xeno-p9-worker",
            modules: true,
            script: workerCode,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P9_DO: { className: "Phase9DO", useSQLite: true } },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 9 mocked workerd test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;
      try {
        const onRes = await mf.dispatchFetch("https://p9.example/mcp?kind=onenote");
        expect(onRes.status).toBe(200);
        const onBody = (await onRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
        expect(onBody.result.isError).not.toBe(true);
        expect(onBody.result.content[0]!.text).toContain("w-page-1");
        expect(onBody.result.content[0]!.text).toContain('"echoedSafe": true');

        const zbRes = await mf.dispatchFetch("https://p9.example/mcp?kind=zenodo");
        expect(zbRes.status).toBe(200);
        const zbBody = (await zbRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
        expect(zbBody.result.isError).not.toBe(true);
        expect(zbBody.result.content[0]!.text).toContain("w.txt");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
