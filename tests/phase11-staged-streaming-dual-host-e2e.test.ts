/**
 * XENO / XENOMORPH — Phase 11 Genuine Multi-Call Staged Streaming Dual-Host E2E & Adversarial Tests.
 * Covers:
 *   1. Zenodo Sandbox multi-call staged streaming upload (5 x 100 KiB = 500 KiB > 256 KiB MCP body limit)
 *      on Node SQLite, verifying genuine Web ReadableStream<Uint8Array> body, SHA-256 integrity,
 *      atomic single-use finalize, zero auto-replay, and production Zenodo fail-closed rejection.
 *   2. Staged upload adversarial matrix on Node SQLite: out-of-order chunk, bad SHA-256,
 *      incomplete finalize, expiry, post-revokeAllForOwner invalidation, active-session quota + abort,
 *      and timeout -> absorbing `unknown_outcome` with zero replay.
 *   3. Larger OneNote staged multipart attachment (5 x 80 KiB = 400 KiB `application/pdf` + escaped HTML)
 *      on Node SQLite, rejecting disallowed MIME and entering `unknown_outcome` on timeout.
 *   4. Dual-host real local Cloudflare `workerd` (Miniflare 5 + DO SQLite) E2E running BOTH
 *      Zenodo Sandbox 300 KiB multi-call staged streaming AND OneNote 240 KiB staged multipart
 *      attachment across separate MCP calls with zero real network egress.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import * as esbuild from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CompiledApiServiceAdapter,
  CompilerError,
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL,
  NodeSqliteDriver,
  RecordSecretStore,
  RedactingLogger,
  SqlAtomicStateStore,
  UpstreamOAuth2Manager,
  WebCryptoProvider,
  ZENODO_PROD_ORIGIN,
  ZENODO_SANDBOX_ORIGIN,
  compileOpenApiToIR,
  createMicrosoftOneNoteBoundedMultipartSpec,
  createMicrosoftOneNoteStagedMultipartPolicy,
  createXenoApp,
  createZenodoSandboxBucketUploadSpec,
  createZenodoSandboxStagedStreamPolicy,
  readReadableStreamBytes,
  sha256HexBytes,
  type Clock,
  type HttpFetchRequest,
  type HttpFetchResponse,
  type HttpTransport
} from "../src/index.js";

const REPO_ROOT = resolve(process.cwd());
const STORAGE_KEY_HEX = "11".repeat(32);

function makeManualClock(startMs = 1_770_000_000_000): Clock & { advance(ms: number): void } {
  let now = startMs;
  return {
    nowMs: () => now,
    advance(ms: number) {
      now += ms;
    }
  };
}

async function mintMcpToken(
  store: SqlAtomicStateStore,
  crypto: WebCryptoProvider,
  nowMs: number,
  opts: { service: string; resource: string; scopes: string[]; tokenPlain: string }
): Promise<string> {
  let owner = await store.getOwner();
  if (!owner) {
    await store.bindOperatorOwner({
      service: opts.service,
      accountId: `op-${opts.service}`,
      displayName: `Op ${opts.service}`,
      resourceScopeId: `${opts.service}:default`,
      sessionIdHash: await crypto.sha256Hex(`sess-${opts.tokenPlain}`),
      nowMs,
      sessionExpiresAtMs: nowMs + 3_600_000
    });
    owner = (await store.getOwner())!;
  }
  const ch = await crypto.sha256Base64Url("v".repeat(48));
  const cHash = await crypto.sha256Hex(`code-${opts.tokenPlain}`);
  const tHash = await crypto.sha256Hex(opts.tokenPlain);
  await store.saveAuthorizationCode({
    codeHash: cHash,
    ownerPrincipal: owner.principal,
    zoteroUserId: owner.zoteroUserId,
    libraryId: owner.libraryId,
    clientId: "mcp-client-p11",
    redirectUri: "https://client.example/cb",
    resource: opts.resource,
    scopes: opts.scopes,
    codeChallenge: ch,
    codeChallengeMethod: "S256",
    revocationGeneration: owner.revocationGeneration,
    createdAtMs: nowMs,
    expiresAtMs: nowMs + 60_000,
    spent: false
  });
  await store.consumeCodeAndMintTokens({
    codeHash: cHash,
    clientId: "mcp-client-p11",
    redirectUri: "https://client.example/cb",
    resource: opts.resource,
    presentedChallenge: ch,
    nowMs: nowMs + 5,
    familyId: `fam-${opts.tokenPlain}`,
    newAccessToken: {
      tokenHash: tHash,
      createdAtMs: nowMs + 5,
      expiresAtMs: nowMs + 3_600_000
    },
    newRefreshToken: {
      tokenHash: await crypto.sha256Hex(`rt-${opts.tokenPlain}`),
      createdAtMs: nowMs + 5,
      expiresAtMs: nowMs + 86_400_000
    }
  });
  return owner.principal;
}

async function callMcpTool(
  app: ReturnType<typeof createXenoApp>,
  origin: string,
  token: string,
  name: string,
  args: Record<string, unknown>,
  id = 1
): Promise<{ status: number; isError: boolean; payload: Record<string, unknown> }> {
  const res = await app.fetch(
    new Request(`${origin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${token}`
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name, arguments: args }
      })
    })
  );
  const body = (await res.json()) as {
    result?: { isError?: boolean; content?: Array<{ text: string }> };
    error?: Record<string, unknown>;
  };
  if (!body.result) {
    return { status: res.status, isError: true, payload: body.error ?? {} };
  }
  const text = body.result.content?.[0]?.text ?? "{}";
  return {
    status: res.status,
    isError: body.result.isError === true,
    payload: JSON.parse(text) as Record<string, unknown>
  };
}

describe("Phase 11: Genuine multi-call staged streaming uploads (Node SQLite + Cloudflare workerd)", () => {
  it("streams 500 KiB across 5 MCP chunk calls to Zenodo Sandbox as Web ReadableStream and rejects replay & production", async () => {
    // 1. Production Zenodo staged streaming MUST fail closed at compile time
    const prodSpec = createZenodoSandboxBucketUploadSpec("bearer");
    prodSpec.servers = [{ url: `${ZENODO_PROD_ORIGIN}/api` }];
    expect(() =>
      compileOpenApiToIR(prodSpec, {
        ...createZenodoSandboxStagedStreamPolicy({ sandboxOptIn: true, authMode: "bearer" }),
        baseOrigin: ZENODO_PROD_ORIGIN
      })
    ).toThrow(CompilerError);

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p11-zenodo-staged-"));
    try {
      const origin = "https://zenodo-staged.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "zs.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        ZENODO_SANDBOX_ACCESS_TOKEN: "sb_staged_pat"
      });

      let putAttempts = 0;
      let sawReadableStream = false;
      let capturedContentType = "";
      let capturedContentLength = "";
      let receivedHash = "";
      let receivedLen = 0;

      const mockHttp: HttpTransport = {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (
            req.method === "PUT" &&
            req.url ===
              `${ZENODO_SANDBOX_ORIGIN}/api/files/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/dataset-500k.bin`
          ) {
            putAttempts++;
            sawReadableStream = req.body instanceof ReadableStream;
            capturedContentType = req.headers?.["Content-Type"] ?? "";
            capturedContentLength = req.headers?.["Content-Length"] ?? "";
            if (!(req.body instanceof ReadableStream)) {
              throw new Error("Expected genuine ReadableStream<Uint8Array> body");
            }
            const streamed = await readReadableStreamBytes(req.body);
            receivedLen = streamed.byteLength;
            receivedHash = await sha256HexBytes(streamed);
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                key: "dataset-500k.bin",
                size: streamed.byteLength,
                checksum: `sha256:${receivedHash}`
              })
            };
          }
          throw new Error(`Unexpected request: ${req.method} ${req.url}`);
        }
      };

      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxStagedStreamPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      const app = createXenoApp({
        hostName: "node-zenodo-staged",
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
        tokenPlain: "zs_staged_tok"
      });

      // Start staged upload session for 5 x 100 KiB = 500 KiB (> 256 KiB single MCP body cap)
      const chunkSize = 100 * 1024;
      const totalBytes = 5 * chunkSize;
      const start = await callMcpTool(app, origin, "zs_staged_tok", "zenodo_sandbox_staged_upload_start", {
        bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        filename: "dataset-500k.bin",
        expectedChunks: 5,
        maxTotalBytes: totalBytes
      });
      expect(start.isError).toBe(false);
      const sessionId = String(start.payload.sessionId);
      expect(sessionId).toMatch(/^st_[0-9a-f]{32}$/);

      // Stage 5 distinct 100 KiB chunks across 5 separate MCP calls
      const fullPayload = new Uint8Array(totalBytes);
      for (let i = 0; i < 5; i++) {
        const chunkBytes = new Uint8Array(chunkSize);
        chunkBytes.fill(0x30 + i);
        fullPayload.set(chunkBytes, i * chunkSize);
        const sha = await sha256HexBytes(chunkBytes);
        const b64 = Buffer.from(chunkBytes).toString("base64");
        const chRes = await callMcpTool(
          app,
          origin,
          "zs_staged_tok",
          "zenodo_sandbox_staged_upload_chunk",
          {
            sessionId,
            chunkIndex: i,
            dataBase64: b64,
            sha256Hex: sha
          },
          10 + i
        );
        expect(chRes.isError).toBe(false);
        expect(chRes.payload.receivedChunks).toBe(i + 1);
        expect(chRes.payload.receivedBytes).toBe((i + 1) * chunkSize);
      }
      const expectedFullHash = await sha256HexBytes(fullPayload);

      // Finalize -> single atomic streaming PUT
      const fin = await callMcpTool(
        app,
        origin,
        "zs_staged_tok",
        "zenodo_sandbox_staged_upload_finalize",
        { sessionId },
        20
      );
      expect(fin.isError).toBe(false);
      expect(sawReadableStream).toBe(true);
      expect(capturedContentType).toBe("application/octet-stream");
      expect(capturedContentLength).toBe(String(totalBytes));
      expect(receivedLen).toBe(totalBytes);
      expect(receivedHash).toBe(expectedFullHash);
      expect(fin.payload.streamedBytes).toBe(totalBytes);
      expect(fin.payload.chunkCount).toBe(5);
      expect(fin.payload.remoteResumable).toBe(false);
      expect(putAttempts).toBe(1);

      // Atomic single-use finalize: second finalize MUST fail closed with ZERO replay
      const replayFin = await callMcpTool(
        app,
        origin,
        "zs_staged_tok",
        "zenodo_sandbox_staged_upload_finalize",
        { sessionId },
        21
      );
      expect(replayFin.isError).toBe(true);
      expect(String(replayFin.payload.error)).toBe("session_not_open");
      expect(putAttempts).toBe(1);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces staged upload adversarial controls: order, SHA-256, expiry, quota/abort, revocation, and unknown_outcome on timeout", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p11-adv-"));
    try {
      const origin = "https://zenodo-adv.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "adv.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        ZENODO_SANDBOX_ACCESS_TOKEN: "sb_adv_pat"
      });

      let putAttempts = 0;
      const mockHttp: HttpTransport = {
        async send(): Promise<HttpFetchResponse> {
          putAttempts++;
          throw new Error("Simulated upstream socket timeout after streaming dispatch");
        }
      };

      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxStagedStreamPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      const app = createXenoApp({
        hostName: "node-zenodo-adv",
        publicOrigin: origin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(ir)
      });

      const ownerPrincipal = await mintMcpToken(store, crypto, clock.nowMs(), {
        service: "zenodo-sandbox",
        resource: `${origin}/mcp`,
        scopes: ["zenodo-sandbox:read", "zenodo-sandbox:write"],
        tokenPlain: "zs_adv_tok"
      });

      const s1 = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_start", {
        bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        filename: "adv.bin",
        expectedChunks: 2,
        maxTotalBytes: 1024,
        ttlMs: 30_000
      });
      const sid1 = String(s1.payload.sessionId);

      const c0 = new TextEncoder().encode("chunk-zero");
      const c0Sha = await sha256HexBytes(c0);
      const c0B64 = Buffer.from(c0).toString("base64");

      // Out-of-order chunk (index 1 before 0) rejected
      const ooo = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_chunk", {
        sessionId: sid1,
        chunkIndex: 1,
        dataBase64: c0B64,
        sha256Hex: c0Sha
      });
      expect(ooo.isError).toBe(true);
      expect(ooo.payload.error).toBe("chunk_out_of_order");

      // Bad SHA-256 rejected
      const badSha = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_chunk", {
        sessionId: sid1,
        chunkIndex: 0,
        dataBase64: c0B64,
        sha256Hex: "0".repeat(64)
      });
      expect(badSha.isError).toBe(true);
      expect(badSha.payload.error).toBe("chunk_sha256_mismatch");

      // Append chunk 0 properly, then attempt incomplete finalize -> rejected
      const ok0 = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_chunk", {
        sessionId: sid1,
        chunkIndex: 0,
        dataBase64: c0B64,
        sha256Hex: c0Sha
      });
      expect(ok0.isError).toBe(false);

      const incFin = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_finalize", {
        sessionId: sid1
      });
      expect(incFin.isError).toBe(true);
      expect(incFin.payload.error).toBe("incomplete_chunks");

      // Append chunk 1, finalize -> transport timeout -> absorbing unknown_outcome, zero replay!
      const c1 = new TextEncoder().encode("chunk-one");
      const ok1 = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_chunk", {
        sessionId: sid1,
        chunkIndex: 1,
        dataBase64: Buffer.from(c1).toString("base64"),
        sha256Hex: await sha256HexBytes(c1)
      });
      expect(ok1.isError).toBe(false);

      const timedFin = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_finalize", {
        sessionId: sid1
      });
      expect(timedFin.isError).toBe(true);
      expect(timedFin.payload.outcomeUnknown).toBe(true);
      expect(timedFin.payload.noAutoReplay).toBe(true);
      expect(putAttempts).toBe(1);

      const storedAfterTimeout = await store.getStagedUploadSession(sid1);
      expect(storedAfterTimeout?.state).toBe("unknown_outcome");

      // Re-finalize on unknown_outcome MUST fail closed with 0 additional HTTP calls
      const retryUnknown = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_finalize", {
        sessionId: sid1
      });
      expect(retryUnknown.isError).toBe(true);
      expect(retryUnknown.payload.error).toBe("session_not_open");
      expect(putAttempts).toBe(1);

      // Active session quota (max 8): open 8, 9th fails, abort 1 -> next succeeds!
      const openIds: string[] = [];
      for (let k = 0; k < 8; k++) {
        const s = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_start", {
          bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
          filename: `q${k}.bin`,
          expectedChunks: 1,
          maxTotalBytes: 128,
          ttlMs: 10_000
        });
        expect(s.isError).toBe(false);
        openIds.push(String(s.payload.sessionId));
      }
      const q9 = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_start", {
        bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        filename: "q9.bin",
        expectedChunks: 1,
        maxTotalBytes: 128,
        ttlMs: 10_000
      });
      expect(q9.isError).toBe(true);
      expect(q9.payload.error).toBe("staged_session_quota_exceeded");

      // Abort frees slot
      const ab = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_abort", {
        sessionId: openIds[0]!
      });
      expect(ab.isError).toBe(false);
      expect(ab.payload.aborted).toBe(true);

      const sExp = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_start", {
        bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        filename: "exp.bin",
        expectedChunks: 1,
        maxTotalBytes: 128,
        ttlMs: 5_000
      });
      expect(sExp.isError).toBe(false);
      const expSid = String(sExp.payload.sessionId);

      // Advance clock past expiry -> chunk append rejected
      clock.advance(6_000);
      const afterExp = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_chunk", {
        sessionId: expSid,
        chunkIndex: 0,
        dataBase64: c0B64,
        sha256Hex: c0Sha
      });
      expect(afterExp.isError).toBe(true);
      expect(afterExp.payload.error).toBe("session_expired");

      // Start fresh session, then revokeAllForOwner -> open session aborted!
      const sRev = await callMcpTool(app, origin, "zs_adv_tok", "zenodo_sandbox_staged_upload_start", {
        bucketId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        filename: "rev.bin",
        expectedChunks: 1,
        maxTotalBytes: 128,
        ttlMs: 60_000
      });
      expect(sRev.isError).toBe(false);
      const revSid = String(sRev.payload.sessionId);

      await store.revokeAllForOwner(clock.nowMs());
      const afterRev = await store.getStagedUploadSession(revSid);
      expect(afterRev?.state).toBe("aborted");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("streams larger 400 KiB OneNote staged multipart PDF attachment as ReadableStream with escaped HTML and unknown_outcome on timeout", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p11-onenote-staged-"));
    try {
      const origin = "https://onenote-staged.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(tmp, "on.sqlite")));
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_ONENOTE_CLIENT_ID: "mock-on-staged-cid"
      });

      let postAttempts = 0;
      let forceTimeout = false;
      let sawStream = false;
      let capturedCt = "";
      let capturedLen = "";
      let capturedBytes = new Uint8Array(0);

      const mockHttp: HttpTransport = {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (
            req.method === "POST" &&
            req.url === `${MS_GRAPH_ORIGIN}/v1.0/me/onenote/sections/sec-p11/pages`
          ) {
            postAttempts++;
            sawStream = req.body instanceof ReadableStream;
            capturedCt = req.headers?.["Content-Type"] ?? "";
            capturedLen = req.headers?.["Content-Length"] ?? "";
            if (forceTimeout) throw new Error("OneNote staged multipart timeout");
            if (!(req.body instanceof ReadableStream)) {
              throw new Error("Expected ReadableStream<Uint8Array> for OneNote staged multipart");
            }
            capturedBytes = await readReadableStreamBytes(req.body);
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({ id: "page-staged-1", title: "PDF Attached" })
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
        encryptedAccessToken: await crypto.encryptSecret("on_staged_at", STORAGE_KEY_HEX),
        encryptedRefreshToken: null,
        grantedScopes: ["Notes.Read", "Notes.Create"],
        allowedScopes: ["Notes.Read", "Notes.Create"],
        expiresAtMs: clock.nowMs() + 3_600_000,
        updatedAtMs: clock.nowMs()
      });

      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteBoundedMultipartSpec(),
        createMicrosoftOneNoteStagedMultipartPolicy()
      );
      const app = createXenoApp({
        hostName: "node-onenote-staged",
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
        tokenPlain: "on_staged_tok"
      });

      // Disallowed MIME rejected at _start
      const badMime = await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_start", {
        sectionId: "sec-p11",
        title: "Bad",
        paragraphs: ["Body"],
        filename: "payload.js",
        contentType: "application/javascript",
        expectedChunks: 1,
        maxTotalBytes: 1024
      });
      expect(badMime.isError).toBe(true);
      expect(badMime.payload.error).toBe("disallowed_attachment_mime");

      // Stage 5 x 80 KiB = 400 KiB PDF attachment
      const chunkSize = 80 * 1024;
      const attSize = 5 * chunkSize;
      const start = await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_start", {
        sectionId: "sec-p11",
        title: "Paper <script>xss()</script>",
        paragraphs: ["Formal proof PDF attached"],
        filename: "paper.pdf",
        contentType: "application/pdf",
        expectedChunks: 5,
        maxTotalBytes: attSize
      });
      expect(start.isError).toBe(false);
      const sid = String(start.payload.sessionId);

      for (let i = 0; i < 5; i++) {
        const bytes = new Uint8Array(chunkSize).fill(0x50 + i);
        if (i === 0) bytes.set(new TextEncoder().encode("%PDF-1.7\n"), 0);
        const ch = await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_chunk", {
          sessionId: sid,
          chunkIndex: i,
          dataBase64: Buffer.from(bytes).toString("base64"),
          sha256Hex: await sha256HexBytes(bytes)
        });
        expect(ch.isError).toBe(false);
      }

      const fin = await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_finalize", {
        sessionId: sid
      });
      expect(fin.isError).toBe(false);
      expect(sawStream).toBe(true);
      expect(capturedCt).toMatch(/^multipart\/form-data; boundary=xeno_mp_[0-9a-f]{32}$/);
      expect(capturedLen).toBe(String(capturedBytes.byteLength));
      expect(capturedBytes.byteLength).toBeGreaterThan(attSize);
      const decodedText = new TextDecoder("latin1").decode(capturedBytes);
      expect(decodedText).not.toContain("<script>");
      expect(decodedText).toContain("&lt;script&gt;xss()&lt;/script&gt;");
      expect(decodedText).toContain('data="name:att_0" data-attachment="paper.pdf" type="application/pdf"');
      expect(decodedText).toContain("%PDF-1.7\n");
      expect(postAttempts).toBe(1);

      // Timeout on second session -> unknown_outcome, zero replay
      forceTimeout = true;
      const s2 = await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_start", {
        sectionId: "sec-p11",
        title: "Timeout PDF",
        paragraphs: ["Test"],
        filename: "t.pdf",
        contentType: "application/pdf",
        expectedChunks: 1,
        maxTotalBytes: 64
      });
      const sid2 = String(s2.payload.sessionId);
      const b = new TextEncoder().encode("%PDF-1.7");
      await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_chunk", {
        sessionId: sid2,
        chunkIndex: 0,
        dataBase64: Buffer.from(b).toString("base64"),
        sha256Hex: await sha256HexBytes(b)
      });
      const fin2 = await callMcpTool(app, origin, "on_staged_tok", "ms_onenote_staged_multipart_finalize", {
        sessionId: sid2
      });
      expect(fin2.isError).toBe(true);
      expect(fin2.payload.outcomeUnknown).toBe(true);
      expect(fin2.payload.noAutoReplay).toBe(true);
      expect((await store.getStagedUploadSession(sid2))?.state).toBe("unknown_outcome");
      expect(postAttempts).toBe(2);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("executes multi-call staged streaming for Zenodo Sandbox (300 KiB) & OneNote (240 KiB PDF) inside real local Cloudflare workerd DO SQLite", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p11-workerd-"));
    try {
      const entryPath = join(tmp, "worker.ts");
      writeFileSync(
        entryPath,
        `
import { compileOpenApiToIR } from ${JSON.stringify(join(REPO_ROOT, "src/compiler/compile.ts"))};
import { CompiledApiServiceAdapter } from ${JSON.stringify(join(REPO_ROOT, "src/compiler/runtime-adapter.ts"))};
import { WebCryptoProvider } from ${JSON.stringify(join(REPO_ROOT, "src/core/crypto.ts"))};
import { RecordSecretStore, RedactingLogger, type HttpTransport } from ${JSON.stringify(join(REPO_ROOT, "src/core/runtime.ts"))};
import { SqlAtomicStateStore } from ${JSON.stringify(join(REPO_ROOT, "src/core/sql-store.ts"))};
import { UpstreamOAuth2Manager } from ${JSON.stringify(join(REPO_ROOT, "src/core/upstream-oauth2.ts"))};
import { readReadableStreamBytes, sha256HexBytes } from ${JSON.stringify(join(REPO_ROOT, "src/core/upload-sessions.ts"))};
import {
  MS_GRAPH_ORIGIN,
  MS_IDENTITY_AUTH_URL,
  MS_IDENTITY_ISSUER,
  MS_IDENTITY_TOKEN_URL,
  createMicrosoftOneNoteBoundedMultipartSpec,
  createMicrosoftOneNoteStagedMultipartPolicy
} from ${JSON.stringify(join(REPO_ROOT, "src/examples/reference-examples.ts"))};
import {
  ZENODO_SANDBOX_ORIGIN,
  createZenodoSandboxBucketUploadSpec,
  createZenodoSandboxStagedStreamPolicy
} from ${JSON.stringify(join(REPO_ROOT, "src/examples/zenodo-example.ts"))};
import { DurableObjectSqlDriver } from ${JSON.stringify(join(REPO_ROOT, "src/hosts/cloudflare/do-sql-driver.ts"))};
import { createXenoApp } from ${JSON.stringify(join(REPO_ROOT, "src/server/app.ts"))};

const STORAGE_KEY = "22".repeat(32);

export class Phase11DO {
  private readonly state: DurableObjectState;
  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const kind = url.searchParams.get("kind") ?? "zenodo";
    const origin = "https://p11-workerd.example";
    const nowMs = 1_770_000_000_000;
    const store = new SqlAtomicStateStore(new DurableObjectSqlDriver(this.state.storage));
    const crypto = new WebCryptoProvider();
    const clock = { nowMs: () => nowMs };
    const logger = new RedactingLogger(() => {});
    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY,
      MS_ONENOTE_CLIENT_ID: "w11-on-cid",
      ZENODO_SANDBOX_ACCESS_TOKEN: "w11-zs-pat"
    });

    const mockHttp: HttpTransport = {
      async send(req) {
        if (
          req.method === "PUT" &&
          req.url === ZENODO_SANDBOX_ORIGIN + "/api/files/11111111-2222-3333-4444-555555555555/w300k.bin"
        ) {
          if (!(req.body instanceof ReadableStream)) {
            return { status: 400, headers: new Headers(), bodyText: JSON.stringify({ error: "not_stream" }) };
          }
          const bytes = await readReadableStreamBytes(req.body);
          const sha = await sha256HexBytes(bytes);
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ key: "w300k.bin", size: bytes.byteLength, checksum: "sha256:" + sha })
          };
        }
        if (
          req.method === "POST" &&
          req.url === MS_GRAPH_ORIGIN + "/v1.0/me/onenote/sections/sec-w11/pages"
        ) {
          if (!(req.body instanceof ReadableStream)) {
            return { status: 400, headers: new Headers(), bodyText: JSON.stringify({ error: "not_stream" }) };
          }
          const bytes = await readReadableStreamBytes(req.body);
          const txt = new TextDecoder("latin1").decode(bytes);
          const safe = !txt.includes("<script>") && txt.includes("&lt;script&gt;") && txt.includes("%PDF-1.7");
          return {
            status: 201,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ id: "w11-on-page", title: safe ? "Workerd Staged PDF OK:" + bytes.byteLength : "BAD" })
          };
        }
        return { status: 404, headers: new Headers(), bodyText: "{}" };
      }
    };

    const service = kind === "onenote" ? "ms-onenote" : "zenodo-sandbox";
    if (!(await store.getOwner())) {
      await store.bindOperatorOwner({
        service, accountId: "op-w11", displayName: "Op W11", resourceScopeId: service + ":default",
        sessionIdHash: await crypto.sha256Hex("ws11-" + kind), nowMs, sessionExpiresAtMs: nowMs + 3_600_000
      });
    }
    const owner = (await store.getOwner())!;
    const tokPlain = "wtok11_" + kind;
    const tokHash = await crypto.sha256Hex(tokPlain);
    if (!(await store.authenticateAccessToken(tokHash, origin + "/mcp", nowMs + 10))) {
      const ch = await crypto.sha256Base64Url("v".repeat(48));
      const cHash = await crypto.sha256Hex("wc11_" + kind);
      await store.saveAuthorizationCode({
        codeHash: cHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId,
        libraryId: owner.libraryId, clientId: "wc11", redirectUri: "https://c.example/cb",
        resource: origin + "/mcp", scopes: [service + ":read", service + ":write"], codeChallenge: ch,
        codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
        createdAtMs: nowMs, expiresAtMs: nowMs + 60_000, spent: false
      });
      await store.consumeCodeAndMintTokens({
        codeHash: cHash, clientId: "wc11", redirectUri: "https://c.example/cb",
        resource: origin + "/mcp", presentedChallenge: ch, nowMs: nowMs + 5, familyId: "wf11_" + kind,
        newAccessToken: { tokenHash: tokHash, createdAtMs: nowMs + 5, expiresAtMs: nowMs + 3_600_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex("wrt11_" + kind), createdAtMs: nowMs + 5, expiresAtMs: nowMs + 86_400_000 }
      });
    }

    let adapter: CompiledApiServiceAdapter;
    if (kind === "onenote") {
      const ir = compileOpenApiToIR(
        createMicrosoftOneNoteBoundedMultipartSpec(),
        createMicrosoftOneNoteStagedMultipartPolicy()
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
        encryptedAccessToken: await crypto.encryptSecret("w11_on_at", STORAGE_KEY),
        encryptedRefreshToken: null,
        grantedScopes: ["Notes.Read", "Notes.Create"], allowedScopes: ["Notes.Read", "Notes.Create"],
        expiresAtMs: nowMs + 3_600_000, updatedAtMs: nowMs
      });
      adapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr });
    } else {
      const ir = compileOpenApiToIR(
        createZenodoSandboxBucketUploadSpec("bearer"),
        createZenodoSandboxStagedStreamPolicy({ sandboxOptIn: true, authMode: "bearer" })
      );
      adapter = new CompiledApiServiceAdapter(ir);
    }

    const app = createXenoApp({
      hostName: "workerd-p11-" + kind, publicOrigin: origin, store, secrets, clock, crypto,
      http: mockHttp, logger, serviceAdapter: adapter
    });

    const rpcBody = await request.text();
    return app.fetch(new Request(origin + "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: "Bearer " + tokPlain
      },
      body: rpcBody
    }));
  }
}

export default {
  async fetch(request: Request, env: { P11_DO: DurableObjectNamespace }): Promise<Response> {
    const kind = new URL(request.url).searchParams.get("kind") ?? "zenodo";
    return env.P11_DO.get(env.P11_DO.idFromName("p11-" + kind)).fetch(request);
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
      expect(code).toContain("verifyStagedSessionStartProved");
      expect(code).toContain("verifyStagedFinalizeProved");
      expect(code).toContain("PROVED_UPLOAD_SQL");

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        resourcePersistencePath: join(tmp, "persist"),
        resourceTmpPath: join(tmp, "tmp"),
        workers: [
          {
            name: "xeno-p11-worker",
            modules: true,
            script: code,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P11_DO: { className: "Phase11DO", useSQLite: true } },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 11 workerd test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;

      const workerCall = async (kind: string, name: string, args: Record<string, unknown>, id: number) => {
        const res = await mf.dispatchFetch(`https://p11-workerd.example/mcp?kind=${kind}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } })
        });
        expect(res.status).toBe(200);
        const body = (await res.json()) as {
          result: { isError?: boolean; content: Array<{ text: string }> };
        };
        return {
          isError: body.result.isError === true,
          payload: JSON.parse(body.result.content[0]!.text) as Record<string, unknown>
        };
      };

      try {
        // A. Zenodo Sandbox 3 x 100 KiB = 300 KiB multi-call staged streaming in DO SQLite
        const zStart = await workerCall(
          "zenodo",
          "zenodo_sandbox_staged_upload_start",
          {
            bucketId: "11111111-2222-3333-4444-555555555555",
            filename: "w300k.bin",
            expectedChunks: 3,
            maxTotalBytes: 300 * 1024
          },
          1
        );
        expect(zStart.isError).toBe(false);
        const zSid = String(zStart.payload.sessionId);

        const zFull = new Uint8Array(300 * 1024);
        for (let i = 0; i < 3; i++) {
          const ch = new Uint8Array(100 * 1024).fill(0x61 + i);
          zFull.set(ch, i * 100 * 1024);
          const chRes = await workerCall(
            "zenodo",
            "zenodo_sandbox_staged_upload_chunk",
            {
              sessionId: zSid,
              chunkIndex: i,
              dataBase64: Buffer.from(ch).toString("base64"),
              sha256Hex: await sha256HexBytes(ch)
            },
            10 + i
          );
          expect(chRes.isError).toBe(false);
        }
        const zFullHash = await sha256HexBytes(zFull);

        const zFin = await workerCall(
          "zenodo",
          "zenodo_sandbox_staged_upload_finalize",
          { sessionId: zSid },
          20
        );
        expect(zFin.isError).toBe(false);
        expect(zFin.payload.streamedBytes).toBe(300 * 1024);
        expect(zFin.payload.remoteResumable).toBe(false);
        expect((zFin.payload.data as { checksum: string }).checksum).toBe(`sha256:${zFullHash}`);

        // Second finalize on workerd DO SQLite MUST fail closed!
        const zReplay = await workerCall(
          "zenodo",
          "zenodo_sandbox_staged_upload_finalize",
          { sessionId: zSid },
          21
        );
        expect(zReplay.isError).toBe(true);
        expect(zReplay.payload.error).toBe("session_not_open");

        // B. OneNote 3 x 80 KiB = 240 KiB staged multipart PDF attachment in DO SQLite
        const oStart = await workerCall(
          "onenote",
          "ms_onenote_staged_multipart_start",
          {
            sectionId: "sec-w11",
            title: "Workerd <script>bad</script>",
            paragraphs: ["Staged PDF in DO SQLite"],
            filename: "w.pdf",
            contentType: "application/pdf",
            expectedChunks: 3,
            maxTotalBytes: 240 * 1024
          },
          30
        );
        expect(oStart.isError).toBe(false);
        const oSid = String(oStart.payload.sessionId);

        for (let i = 0; i < 3; i++) {
          const ch = new Uint8Array(80 * 1024).fill(0x70 + i);
          if (i === 0) ch.set(new TextEncoder().encode("%PDF-1.7\n"), 0);
          const chRes = await workerCall(
            "onenote",
            "ms_onenote_staged_multipart_chunk",
            {
              sessionId: oSid,
              chunkIndex: i,
              dataBase64: Buffer.from(ch).toString("base64"),
              sha256Hex: await sha256HexBytes(ch)
            },
            40 + i
          );
          expect(chRes.isError).toBe(false);
        }

        const oFin = await workerCall(
          "onenote",
          "ms_onenote_staged_multipart_finalize",
          { sessionId: oSid },
          50
        );
        expect(oFin.isError).toBe(false);
        expect(oFin.payload.remoteResumable).toBe(false);
        expect(String((oFin.payload.data as { title: string }).title)).toContain("Workerd Staged PDF OK:");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
