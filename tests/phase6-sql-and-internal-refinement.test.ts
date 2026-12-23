/**
 * XENO / XENOMORPH — Phase 6 Typed SQL Arity, Store/HTTP/Cookie/Form/OpenAPI/Installer
 * Verified Kernel, and Dual-Host Node vs real Cloudflare workerd Adversarial Test Suite.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Log, LogLevel, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import {
  CompiledApiServiceAdapter,
  createCompiledEgressTransport
} from "../src/compiler/runtime-adapter.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import { RecordSecretStore, RedactingLogger, SystemClock } from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { formatCookie, parseCookies } from "../src/core/validation.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import {
  verifyActiveOwnerSession,
  verifyBindOperatorOwner,
  verifyConsumeBootstrap,
  verifyCookieParsePolicy,
  verifyCreateOwnerSession,
  verifyEnvSerializationSafe,
  verifyFormPostCsrfGate,
  verifyHttpRequestParsing,
  verifyInvalidateUpstreamCred,
  verifyOAuthAuthorizeParams,
  verifyOAuthTokenRequest,
  verifyOpenApiOperationNode,
  verifyOpenApiRootStructure,
  verifyRegisterClient,
  verifyRevokeToken,
  verifySaveUpstreamCred
} from "../src/verified/proved-phase6.js";
import { bindProvedSql, PROVED_SQL } from "../src/verified/proved-sql.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");

describe("Phase 6 — Typed SQL Catalog, Remaining Internal Refinement & Dual-Host Node/workerd Parity", () => {
  it("matches fresh Lean 4 emitter output byte-for-byte for both proved-sql.ts and proved-phase6.ts", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-phase6-emit-"));
    try {
      const freshSql = join(tmp, "proved-sql.ts");
      const freshP6 = join(tmp, "proved-phase6.ts");
      execFileSync("lean", ["--run", join(REPO_ROOT, "formal", "VerifiedRelationalSql.lean"), freshSql], {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "pipe"]
      });
      execFileSync("lean", ["--run", join(REPO_ROOT, "formal", "VerifiedPhase6Core.lean"), freshP6], {
        cwd: REPO_ROOT,
        stdio: ["ignore", "pipe", "pipe"]
      });
      expect(readFileSync(freshSql, "utf8")).toBe(
        readFileSync(join(REPO_ROOT, "src", "verified", "proved-sql.ts"), "utf8")
      );
      expect(readFileSync(freshP6, "utf8")).toBe(
        readFileSync(join(REPO_ROOT, "src", "verified", "proved-phase6.ts"), "utf8")
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces exact SQL placeholder arity and fail-closed parameter type binding on PROVED_SQL", () => {
    const entries = Object.entries(PROVED_SQL);
    expect(entries.length).toBe(23);
    for (const [name, spec] of entries) {
      const qMarks = (spec.sql.match(/\?/g) ?? []).length;
      expect(qMarks, `Placeholder arity mismatch on ${name}`).toBe(spec.paramTypes.length);
    }

    // Valid bind succeeds
    const bound = bindProvedSql(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, [2, 1700000000000]);
    expect(bound.sql).toBe(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN.sql);
    expect(bound.params).toEqual([2, 1700000000000]);

    // Wrong arity throws fail-closed
    expect(() => bindProvedSql(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, [2])).toThrow(/arity mismatch/);
    expect(() => bindProvedSql(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, [2, 10, 99])).toThrow(/arity mismatch/);

    // Wrong parameter types & unsafe integers throw fail-closed
    expect(() => bindProvedSql(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, ["2", 10])).toThrow(/safe non-negative integer/);
    expect(() => bindProvedSql(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, [-1, 10])).toThrow(/safe non-negative integer/);
    expect(() =>
      bindProvedSql(PROVED_SQL.ADVANCE_OWNER_REVOCATION_GEN, [Number.MAX_SAFE_INTEGER + 1, 10])
    ).toThrow(/safe non-negative integer/);
    expect(() => bindProvedSql(PROVED_SQL.MARK_AUTH_CODE_SPENT, [123 as unknown as string])).toThrow(/must be string/);
    expect(() => bindProvedSql(PROVED_SQL.MARK_AUTH_CODE_SPENT, [null])).toThrow(/must be string/);

    // Nullable text accepts both null and string, rejects numbers
    expect(
      bindProvedSql(PROVED_SQL.COMMIT_UPSTREAM_REFRESH_CAS, ["at", null, "[]", 100, 2, 50, "p", 1]).params[1]
    ).toBeNull();
    expect(() =>
      bindProvedSql(PROVED_SQL.COMMIT_UPSTREAM_REFRESH_CAS, ["at", 42 as unknown as string, "[]", 100, 2, 50, "p", 1])
    ).toThrow(/string or null/);
  });

  it("enforces adversarial rejection invariants across all 16 Phase 6 kernels and cookie/form validators", () => {
    // 1. Bootstrap & DCR & Owner/Session & Revoke & Upstream Cred kernels
    expect(
      verifyConsumeBootstrap({
        ownerExists: true,
        tokenExists: true,
        spent: false,
        nowMs: 10,
        expiresAtMs: 100,
        hashMatch: true
      })
    ).toEqual({ reason: "already_enrolled", accept: false, markSpent: false });

    expect(
      verifyRegisterClient({
        activeCount: 256,
        maxClients: 256,
        redirectUriCount: 1,
        allRedirectsValid: true,
        authMethodValid: true,
        grantTypesValid: true
      })
    ).toEqual({ reason: "client_registration_limit", accept: false });

    expect(
      verifyActiveOwnerSession({
        ownerExists: true,
        sessionExists: true,
        sessionRevoked: false,
        nowMs: 100,
        sessionExpiresAtMs: 200,
        ownerMatch: true,
        genMatch: false
      })
    ).toEqual({ accept: false });

    expect(
      verifyBindOperatorOwner({ ownerExists: true, serviceValid: true, accountIdValid: true })
    ).toEqual({ reason: "already_enrolled", accept: false });

    expect(
      verifyCreateOwnerSession({
        ownerExists: true,
        serviceMatch: false,
        nowMs: 100,
        sessionExpiresAtMs: 200
      })
    ).toEqual({ reason: "owner_mismatch", accept: false });

    // Wrong client CANNOT revoke another client's access token or refresh family
    expect(
      verifyRevokeToken({
        foundAccess: false,
        foundRefresh: true,
        clientFilterPresent: true,
        clientMatch: false
      })
    ).toEqual({ reason: "client_mismatch", allow: false, revokeAccessOnly: false, revokeFamily: false });

    // Upstream credential version overflow & scope escalation
    expect(
      verifySaveUpstreamCred({
        exists: true,
        currentVersion: Number.MAX_SAFE_INTEGER,
        scopesNonEmpty: true,
        scopesWithinAllowed: true,
        expiresInFuture: true
      })
    ).toEqual({ reason: "version_overflow", accept: false, nextVersion: Number.MAX_SAFE_INTEGER });

    expect(
      verifyInvalidateUpstreamCred({
        credExists: true,
        expectedVersionPresent: true,
        versionMatch: false,
        currentVersion: 3
      })
    ).toEqual({ reason: "stale_version", allow: false, nextVersion: 3 });

    // 2. HTTP / Cookie / Form / OAuth / OpenAPI / Installer serialization kernels
    expect(
      verifyHttpRequestParsing({
        hostAllowed: false,
        methodAllowed: true,
        contentTypeAllowed: true,
        declaredLength: 0,
        actualBytes: 0,
        maxBodyBytes: 1024,
        hasHeaderControlChar: false
      })
    ).toEqual({ reason: "invalid_host", accept: false });

    // __Host- prefix without Secure or non-root path fails closed!
    expect(() =>
      formatCookie("__Host-session", "abc", { secure: false, path: "/", httpOnly: true, sameSite: "Lax" })
    ).toThrow(/invalid_host_cookie_prefix/);
    expect(() =>
      formatCookie("__Host-session", "abc", { secure: true, path: "/admin", httpOnly: true, sameSite: "Lax" })
    ).toThrow(/invalid_host_cookie_prefix/);
    // Oversized or control-char cookie header fails closed to empty map
    expect(parseCookies("a=1; b=2\r\nSet-Cookie: evil=1")).toEqual({});
    expect(parseCookies("x=".padEnd(5000, "a"))).toEqual({});

    expect(
      verifyCookieParsePolicy({
        headerBytes: 4097,
        pairCount: 1,
        nameAndValueSafe: true,
        usesHostPrefix: false,
        isSecure: true,
        pathIsRoot: true,
        noDomainAttr: true,
        httpOnly: true,
        sameSiteValid: true
      })
    ).toEqual({ reason: "cookie_header_too_large", accept: false });

    expect(
      verifyFormPostCsrfGate({
        originSameOrValid: true,
        isFormUrlEncoded: true,
        bodyBytes: 100,
        maxBodyBytes: 1024,
        hasCsrfToken: true,
        hasBindingCookie: true,
        returnPathSafe: false
      })
    ).toEqual({ reason: "unsafe_return_path", accept: false });

    expect(
      verifyOAuthAuthorizeParams({
        noRawControls: true,
        clientExists: true,
        redirectExactMatch: true,
        responseTypeIsCode: true,
        pkceS256Valid: false,
        resourceCanonicalMatch: true,
        scopesNonEmptyAndAllowed: true
      })
    ).toEqual({ reason: "invalid_code_challenge", accept: false });

    expect(
      verifyOAuthTokenRequest({
        hasClientId: true,
        resourceCanonicalMatch: true,
        isAuthCodeGrant: true,
        isRefreshGrant: false,
        hasCodeAndVerifier: false,
        hasRedirectUri: true,
        hasRefreshToken: false
      })
    ).toEqual({ reason: "invalid_request", accept: false });

    expect(
      verifyOpenApiRootStructure({
        docBytes: 100,
        specVersionSupported: true,
        hasPathsObject: true,
        serverCount: 2,
        hasWebhooksOrCallbacks: false,
        hasForbiddenExecExtensions: false,
        allowlistCount: 1
      })
    ).toEqual({ reason: "invalid_server_count", accept: false });

    expect(
      verifyOpenApiOperationNode({
        methodSupported: true,
        hasOperationServersOverride: false,
        pathTemplateSafe: true,
        hasLeadingStaticSegment: false,
        pathParamBijectionOk: true,
        securityAmbiguityFree: true,
        hasRequestBody: false,
        bodyMethodAllowed: false,
        jsonContentOnly: true,
        hasForbiddenParamLocation: false
      })
    ).toEqual({ reason: "unpinned_root_parameter", accept: false });

    expect(
      verifyEnvSerializationSafe({
        allKeysValid: true,
        hasControlCharsInValues: false,
        fileModeOctal: 0o644,
        hasPlaintextSecretInShellHint: false
      })
    ).toEqual({ reason: "insecure_file_mode", accept: false });
  });

  it("enforces bootstrap single-use, client-isolated revocation, and revoke-all session cutoff identically on Node SQLite and real local workerd DO SQLite", async () => {
    const PUBLIC_ORIGIN = "https://phase6-parity.test";
    const BOOTSTRAP_PLAIN = "xeno_boot_PHASE6_PARITY_SECRET_1234";
    const BOOTSTRAP_HASH = createHash("sha256").update(BOOTSTRAP_PLAIN, "utf8").digest("hex");
    const API_SECRET = "PHASE6_API_SECRET_555";
    const IR = compileOpenApiToIR(
      JSON.stringify({
        openapi: "3.1.0",
        info: { title: "Phase6 Parity API", version: "1.0.0" },
        servers: [{ url: "https://api.phase6-parity.example/v1" }],
        components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
        paths: {
          "/status": {
            get: {
              operationId: "getStatus",
              security: [{ bearerAuth: [] }],
              responses: { "200": { description: "OK" } }
            }
          }
        }
      }),
      {
        serviceId: "p6par",
        baseOrigin: "https://api.phase6-parity.example",
        basePath: "/v1",
        allowWrite: false,
        auth: { type: "bearer", schemeName: "bearerAuth", secretRef: "P6_API_TOKEN" },
        operations: [{ operationKey: "getStatus", effect: "read" }]
      },
      "json"
    );

    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });

    function extractCookie(res: Response, name: string): string {
      const headersAny = res.headers as Headers & { getSetCookie?: () => string[] };
      const list =
        typeof headersAny.getSetCookie === "function"
          ? headersAny.getSetCookie()
          : res.headers.get("set-cookie")
            ? [res.headers.get("set-cookie")!]
            : [];
      for (const entry of list) {
        const pair = entry.split(";")[0]?.trim() ?? "";
        if (pair.startsWith(`${name}=`)) return pair;
      }
      return "";
    }

    async function runPhase6Trace(dispatch: (req: Request) => Promise<Response>) {
      const crypto = new WebCryptoProvider();

      // 1. Bootstrap enroll succeeds once; replay fails closed (409) via verifyConsumeBootstrap
      const enroll1 = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/admin/enroll`, {
          method: "POST",
          headers: { "X-Xeno-Bootstrap-Token": BOOTSTRAP_PLAIN, Accept: "application/json" }
        })
      );
      const ownerCookie = extractCookie(enroll1, "xeno_owner_session");
      const enrollReplay = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/admin/enroll`, {
          method: "POST",
          headers: { "X-Xeno-Bootstrap-Token": BOOTSTRAP_PLAIN, Accept: "application/json" }
        })
      );

      // 2. Register two clients (A and B) via verifyRegisterClient
      const regA = (await (
        await dispatch(
          new Request(`${PUBLIC_ORIGIN}/oauth/register`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ redirect_uris: ["https://a.example/cb"] })
          })
        )
      ).json()) as { client_id: string };
      const regB = (await (
        await dispatch(
          new Request(`${PUBLIC_ORIGIN}/oauth/register`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ redirect_uris: ["https://b.example/cb"] })
          })
        )
      ).json()) as { client_id: string };

      // 3. Mint token pair for Client A
      const verifier = crypto.randomToken("p6v_", 32);
      const challenge = await crypto.sha256Base64Url(verifier);
      const authUrl = new URL(`${PUBLIC_ORIGIN}/oauth/authorize`);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", regA.client_id);
      authUrl.searchParams.set("redirect_uri", "https://a.example/cb");
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
      authUrl.searchParams.set("scope", "p6par:read");
      authUrl.searchParams.set("resource", `${PUBLIC_ORIGIN}/mcp`);

      const consentHtml = await (
        await dispatch(new Request(authUrl.toString(), { headers: { Cookie: ownerCookie } }))
      ).text();
      const txId = /name="tx_id"\s+value="([^"]+)"/.exec(consentHtml)?.[1] ?? "";
      const csrf = /name="csrf_token"\s+value="([^"]+)"/.exec(consentHtml)?.[1] ?? "";
      const approveRes = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/oauth/authorize/decision`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: PUBLIC_ORIGIN,
            Cookie: ownerCookie
          },
          body: new URLSearchParams({ tx_id: txId, csrf_token: csrf, decision: "approve" }).toString()
        })
      );
      const code = new URL(approveRes.headers.get("location")!).searchParams.get("code")!;

      const tokJson = (await (
        await dispatch(
          new Request(`${PUBLIC_ORIGIN}/oauth/token`, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              code,
              redirect_uri: "https://a.example/cb",
              client_id: regA.client_id,
              code_verifier: verifier,
              resource: `${PUBLIC_ORIGIN}/mcp`
            }).toString()
          })
        )
      ).json()) as { access_token: string; refresh_token: string };

      const pingMcp = async (token: string) =>
        (
          await dispatch(
            new Request(`${PUBLIC_ORIGIN}/mcp`, {
              method: "POST",
              headers: {
                Authorization: `Bearer ${token}`,
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream"
              },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name: "p6par_get_status", arguments: {} }
              })
            })
          )
        ).status;

      // 4. Client B tries to revoke Client A's refresh token -> ignored by verifyRevokeToken (client isolation!)
      await dispatch(
        new Request(`${PUBLIC_ORIGIN}/oauth/revoke`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            token: tokJson.refresh_token,
            client_id: regB.client_id
          }).toString()
        })
      );
      const mcpAfterWrongClientRevoke = await pingMcp(tokJson.access_token);

      // 5. Client A revokes its own refresh token -> revokes entire family via PROVED_SQL + verifyRevokeToken!
      await dispatch(
        new Request(`${PUBLIC_ORIGIN}/oauth/revoke`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            token: tokJson.refresh_token,
            client_id: regA.client_id
          }).toString()
        })
      );
      const mcpAfterOwnerClientRevoke = await pingMcp(tokJson.access_token);

      // 6. Owner dashboard works with active session, then /admin/revoke-all invalidates session via verifyActiveOwnerSession!
      const adminGet1 = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/admin`, { headers: { Cookie: ownerCookie } })
      );
      const formBindCookie = extractCookie(adminGet1, "xeno_form_bind");
      const adminHtml = await adminGet1.text();
      const revokeForm = adminHtml.match(/<form[^>]*action="\/admin\/revoke-all"[^>]*>[\s\S]*?<\/form>/)?.[0] ?? "";
      const revokeCsrf = /name="csrf_token"\s+value="([^"]+)"/.exec(revokeForm)?.[1] ?? "";
      expect(revokeCsrf).toBeTruthy();
      const revokeAllRes = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/admin/revoke-all`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: PUBLIC_ORIGIN,
            Cookie: `${ownerCookie}; ${formBindCookie}`
          },
          body: new URLSearchParams({ csrf_token: revokeCsrf }).toString()
        })
      );
      const adminAfterRevokeAll = await dispatch(
        new Request(`${PUBLIC_ORIGIN}/admin`, { headers: { Cookie: ownerCookie } })
      );

      return {
        enroll1: enroll1.status,
        enrollReplay: enrollReplay.status,
        mcpAfterWrongClientRevoke,
        mcpAfterOwnerClientRevoke,
        adminBeforeRevokeAll: adminGet1.status,
        revokeAllStatus: revokeAllRes.status,
        adminAfterRevokeAll: adminAfterRevokeAll.status
      };
    }

    // --- Run 1: Real Node SQLite ---
    const nodeTmp = mkdtempSync(join(tmpdir(), "xeno-phase6-node-"));
    const nodeDriver = new NodeSqliteDriver(join(nodeTmp, "db.sqlite"));
    let nodeOut: Record<string, number>;
    try {
      const app = createXenoApp({
        publicOrigin: PUBLIC_ORIGIN,
        store: new SqlAtomicStateStore(nodeDriver),
        secrets: new RecordSecretStore({
          XENO_BOOTSTRAP_TOKEN_HASH: BOOTSTRAP_HASH,
          P6_API_TOKEN: API_SECRET
        }),
        crypto: new WebCryptoProvider(),
        clock: new SystemClock(),
        http: createCompiledEgressTransport(IR, { fetchImpl: mockFetch }),
        logger: new RedactingLogger(() => {}),
        serviceAdapter: new CompiledApiServiceAdapter(IR)
      });
      nodeOut = await runPhase6Trace((req) => app.fetch(req));
    } finally {
      nodeDriver.close();
      rmSync(nodeTmp, { recursive: true, force: true });
    }

    // --- Run 2: Real local Cloudflare workerd DO SQLite ---
    const wdTmp = mkdtempSync(join(tmpdir(), "xeno-phase6-wd-"));
    const workerSrc = `
import { CompiledApiServiceAdapter, createCompiledEgressTransport } from "./src/compiler/runtime-adapter.ts";
import { WebCryptoProvider } from "./src/core/crypto.ts";
import { RecordSecretStore, RedactingLogger, SystemClock } from "./src/core/runtime.ts";
import { SqlAtomicStateStore } from "./src/core/sql-store.ts";
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { createXenoApp } from "./src/server/app.ts";
const IR = ${JSON.stringify(IR)};
const mockFetch = async () => new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
export class P6ParityDO {
  constructor(state, env) {
    this.app = createXenoApp({
      publicOrigin: env.XENO_PUBLIC_ORIGIN,
      store: new SqlAtomicStateStore(new DurableObjectSqlDriver(state.storage)),
      secrets: new RecordSecretStore({
        XENO_BOOTSTRAP_TOKEN_HASH: env.XENO_BOOTSTRAP_TOKEN_HASH,
        P6_API_TOKEN: env.P6_API_TOKEN
      }),
      crypto: new WebCryptoProvider(),
      clock: new SystemClock(),
      http: createCompiledEgressTransport(IR, { fetchImpl: mockFetch }),
      logger: new RedactingLogger(() => {}),
      serviceAdapter: new CompiledApiServiceAdapter(IR)
    });
  }
  fetch(req) {
    const headers = new Headers(req.headers);
    headers.set("host", new URL(req.url).host);
    return this.app.fetch(new Request(req, { headers }));
  }
}
export default {
  fetch(req, env) { return env.P6_DO.get(env.P6_DO.idFromName("singleton")).fetch(req); }
};
`;
    let mf: Miniflare | null = null;
    let workerdOut: Record<string, number>;
    try {
      const bundled = await build({
        stdin: { contents: workerSrc, resolveDir: REPO_ROOT, loader: "ts" },
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });
      const script = bundled.outputFiles[0]!.text;
      // Confirm Phase 6 proved SQL catalog & Phase 6 kernels are genuinely bundled into workerd!
      expect(script).toContain("bindProvedSql");
      expect(script).toContain("verifyConsumeBootstrap");
      expect(script).toContain("verifyRevokeToken");
      expect(script).toContain("verifyActiveOwnerSession");
      expect(script).toContain("verifyOAuthAuthorizeParams");

      const opts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        log: new Log(LogLevel.NONE),
        resourcePersistencePath: join(wdTmp, "persist"),
        resourceTmpPath: join(wdTmp, "tmp"),
        workers: [
          {
            name: "xeno-phase6-parity",
            modules: true,
            script,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P6_DO: { className: "P6ParityDO", useSQLite: true } },
            bindings: {
              XENO_PUBLIC_ORIGIN: PUBLIC_ORIGIN,
              XENO_BOOTSTRAP_TOKEN_HASH: BOOTSTRAP_HASH,
              P6_API_TOKEN: API_SECRET
            },
            outboundService: () => {
              throw new Error("Unexpected real network egress in Phase 6 local workerd test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      mf = new Miniflare(opts);
      await mf.ready;

      workerdOut = await runPhase6Trace(async (req) => {
        const res = await mf!.dispatchFetch(req.url, {
          method: req.method,
          headers: req.headers,
          body: req.method === "POST" ? await req.text() : undefined,
          redirect: "manual"
        });
        return res as unknown as Response;
      });
    } finally {
      if (mf) await mf.dispose();
      rmSync(wdTmp, { recursive: true, force: true });
    }

    expect(nodeOut).toEqual({
      enroll1: 200,
      enrollReplay: 409,
      mcpAfterWrongClientRevoke: 200,
      mcpAfterOwnerClientRevoke: 401,
      adminBeforeRevokeAll: 200,
      revokeAllStatus: 200,
      adminAfterRevokeAll: 303
    });
    expect(workerdOut).toEqual(nodeOut);
  });
});
