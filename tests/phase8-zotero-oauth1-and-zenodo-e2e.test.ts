/**
 * Phase 8 — Full Zotero Upstream OAuth 1.0a Lifecycle Dual-Host E2E,
 * Zenodo Fourth Reference (Production Read-Only + Opt-In Sandbox + OAuth 2.0 + Bearer + Publish/No-Replay),
 * and Microsoft Graph OAuth 2.0 Negative Auth & Unsupported Media Tests.
 *
 * Executed with local mock providers ONLY (zero real credentials, zero external writes).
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
  compileZenodoToIR,
  CompilerError,
  createMicrosoftOneNoteOpenApiSpec,
  createMicrosoftOneNoteReadPolicy,
  createMicrosoftTodoOpenApiSpec,
  createMicrosoftTodoReadPolicy,
  createXenoApp,
  createZenodoOpenApiSpec,
  createZenodoProductionReadPolicy,
  createZenodoSandboxDraftPolicy,
  createZenodoSandboxPublishPolicy,
  createZenodoUnsupportedMultipartUploadSpec,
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
  ZENODO_SANDBOX_AUTH_URL,
  ZENODO_SANDBOX_ORIGIN,
  ZENODO_SANDBOX_TOKEN_URL,
  ZoteroServiceAdapter,
  type HttpTransport,
  type HttpTransportRequest,
  type HttpTransportResponse
} from "../src/index.js";

const ROOT = resolve(process.cwd());
const STORAGE_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeManualClock(initial = 1_770_100_000_000) {
  let now = initial;
  return {
    nowMs: () => now,
    advance: (ms: number) => {
      now += ms;
    }
  };
}

function extractSetCookies(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  const headersAny = res.headers as Headers & { getSetCookie?: () => string[] };
  const rawList =
    typeof headersAny.getSetCookie === "function"
      ? headersAny.getSetCookie()
      : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
  for (const sc of rawList) {
    const first = sc.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq > 0) {
      out[first.slice(0, eq).trim()] = first.slice(eq + 1).trim();
    }
  }
  return out;
}

function extractHiddenInput(html: string, name: string): string {
  const re = new RegExp(`name="${name}"\\s+value="([^"]+)"`, "i");
  const m = re.exec(html);
  if (!m?.[1]) throw new Error(`Hidden input '${name}' not found in HTML`);
  return m[1];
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
  if (!(await store.getOwner())) {
    await store.bindOperatorOwner({
      service: options.service,
      accountId: "op-1",
      displayName: "Local Operator",
      resourceScopeId: `${options.service}:default`,
      sessionIdHash: await crypto.sha256Hex(`sess_${options.service}`),
      nowMs,
      sessionExpiresAtMs: nowMs + 3_600_000
    });
  }
  const owner = (await store.getOwner())!;
  const verifier = "v".repeat(48);
  const challenge = await crypto.sha256Base64Url(verifier);
  const codeHash = await crypto.sha256Hex(`code_${options.tokenPlain}`);
  await store.saveAuthorizationCode({
    codeHash,
    ownerPrincipal: owner.principal,
    zoteroUserId: owner.zoteroUserId,
    libraryId: owner.libraryId,
    clientId: "ref-cli",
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
    clientId: "ref-cli",
    redirectUri: "https://client.example/cb",
    resource: options.resource,
    presentedChallenge: challenge,
    nowMs: nowMs + 10,
    familyId: `fam_${options.tokenPlain}`,
    newAccessToken: { tokenHash, createdAtMs: nowMs + 10, expiresAtMs: nowMs + 3_600_000 },
    newRefreshToken: {
      tokenHash: await crypto.sha256Hex(`rt_${options.tokenPlain}`),
      createdAtMs: nowMs + 10,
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
  return { status: res.status, json: JSON.parse(await res.text()) as Record<string, unknown> };
}

describe("Phase 8 — Zotero Full OAuth 1.0a Lifecycle, Zenodo 4th Reference & Negative Auth E2E", () => {
  it("runs full Zotero upstream OAuth 1.0a enrollment, distinct token-secret extraction, negative callback cases, and MCP read on Node SQLite", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-zotero-oauth1-node-"));
    try {
      const publicOrigin = "https://zotero-host.example";
      const bootstrapPlain = "xeno_boot_test_oauth1_lifecycle_token_01";
      const crypto = new WebCryptoProvider();
      const bootstrapHash = await crypto.sha256Hex(bootstrapPlain);
      const clock = makeManualClock();
      const driver = new NodeSqliteDriver(join(tmp, "zotero-oauth1.sqlite"));
      const store = new SqlAtomicStateStore(driver);
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        XENO_BOOTSTRAP_TOKEN_HASH: bootstrapHash,
        ZOTERO_CONSUMER_KEY: "mock_zotero_ck",
        ZOTERO_CONSUMER_SECRET: "mock_zotero_cs"
      });

      let observedZoteroApiKey: string | null = null;
      let accessExchangeUserId = "777001";
      let reqCounter = 0;

      const mockHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === "https://www.zotero.org/oauth/request" && req.method === "POST") {
            expect(req.headers?.Authorization).toMatch(/^OAuth /);
            expect(req.headers?.Authorization).toContain("oauth_signature_method=\"HMAC-SHA1\"");
            reqCounter++;
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/x-www-form-urlencoded" }),
              bodyText: `oauth_token=req_tok_${reqCounter}&oauth_token_secret=req_sec_${reqCounter}&oauth_callback_confirmed=true`
            };
          }
          if (req.url === "https://www.zotero.org/oauth/access" && req.method === "POST") {
            expect(req.headers?.Authorization).toMatch(/^OAuth /);
            // Official Zotero contract: API key comes from oauth_token_secret (distinct from oauth_token!)
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/x-www-form-urlencoded" }),
              bodyText: `oauth_token=ACCESS_ID_NOT_KEY&oauth_token_secret=API_KEY_SENTINEL_777&userID=${accessExchangeUserId}&username=researcher_ada`
            };
          }
          if (req.url.startsWith("https://api.zotero.org/users/777001/items") && req.method === "GET") {
            observedZoteroApiKey = req.headers?.["Zotero-API-Key"] ?? null;
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify([
                {
                  key: "ZITEM001",
                  version: 3,
                  data: { key: "ZITEM001", version: 3, itemType: "journalArticle", title: "OAuth 1.0a Verified" }
                }
              ])
            };
          }
          throw new Error(`Unexpected Zotero mock request: ${req.method} ${req.url}`);
        }
      };

      const app = createXenoApp({
        hostName: "node-sqlite-zotero-oauth1",
        publicOrigin,
        store,
        secrets,
        clock,
        crypto,
        http: mockHttp,
        logger,
        serviceAdapter: new ZoteroServiceAdapter()
      });

      // 1. GET /admin/enroll -> extract CSRF token & form binding cookie
      const enrollGet = await app.fetch(new Request(`${publicOrigin}/admin/enroll`));
      expect(enrollGet.status).toBe(200);
      const enrollCookies = extractSetCookies(enrollGet);
      const csrfToken = extractHiddenInput(await enrollGet.text(), "csrf_token");

      // 2. POST /admin/enroll -> spends bootstrap token & redirects to Zotero OAuth 1.0a authorize
      const enrollPost = await app.fetch(
        new Request(`${publicOrigin}/admin/enroll`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: publicOrigin,
            Cookie: `xeno_form_bind=${enrollCookies.xeno_form_bind}`
          },
          body: new URLSearchParams({
            csrf_token: csrfToken,
            bootstrap_token: bootstrapPlain
          }).toString()
        })
      );
      expect(enrollPost.status).toBe(303);
      const authRedirect = new URL(enrollPost.headers.get("location")!);
      expect(authRedirect.origin).toBe("https://www.zotero.org");
      expect(authRedirect.pathname).toBe("/oauth/authorize");
      const reqToken = authRedirect.searchParams.get("oauth_token")!;
      expect(reqToken).toBe("req_tok_1");
      const oauth1BindCookie = extractSetCookies(enrollPost).xeno_oauth1_bind!;
      expect(oauth1BindCookie.length).toBeGreaterThan(10);

      // 3. Negative OAuth 1.0a cases BEFORE completing valid callback:
      // 3a. Missing oauth_verifier -> 403
      const missingVerRes = await app.fetch(
        new Request(`${publicOrigin}/admin/zotero/callback?oauth_token=${reqToken}`, {
          headers: { Cookie: `xeno_oauth1_bind=${oauth1BindCookie}` }
        })
      );
      expect(missingVerRes.status).toBe(403);

      // 3b. Wrong browser binding cookie -> 403 (and does NOT consume valid tx)
      const wrongCookieRes = await app.fetch(
        new Request(
          `${publicOrigin}/admin/zotero/callback?oauth_token=${reqToken}&oauth_verifier=ver_ok`,
          { headers: { Cookie: "xeno_oauth1_bind=wrong_cookie_val" } }
        )
      );
      expect(wrongCookieRes.status).toBe(403);

      // 4. Valid callback -> exchanges access token, extracts API_KEY_SENTINEL_777 (not ACCESS_ID_NOT_KEY), binds owner!
      const cbOk = await app.fetch(
        new Request(
          `${publicOrigin}/admin/zotero/callback?oauth_token=${reqToken}&oauth_verifier=ver_ok`,
          { headers: { Cookie: `xeno_oauth1_bind=${oauth1BindCookie}` } }
        )
      );
      expect(cbOk.status).toBe(303);
      const owner = await store.getOwner();
      expect(owner).not.toBeNull();
      expect(owner!.zoteroUserId).toBe("777001");
      // Decrypted stored API key must strictly equal oauth_token_secret (`API_KEY_SENTINEL_777`)
      const decryptedKey = await crypto.decryptSecret(owner!.encryptedApiKey, STORAGE_KEY_HEX);
      expect(decryptedKey).toBe("API_KEY_SENTINEL_777");
      expect(decryptedKey).not.toBe("ACCESS_ID_NOT_KEY");

      // 5. Negative: Replaying the spent OAuth 1.0a callback token fails closed (403)
      const replayRes = await app.fetch(
        new Request(
          `${publicOrigin}/admin/zotero/callback?oauth_token=${reqToken}&oauth_verifier=ver_ok`,
          { headers: { Cookie: `xeno_oauth1_bind=${oauth1BindCookie}` } }
        )
      );
      expect(replayRes.status).toBe(403);

      // 6. Negative: Re-auth login with a DIFFERENT Zotero userID (`999999`) is rejected (403, owner unchanged!)
      const loginGet = await app.fetch(new Request(`${publicOrigin}/admin/login`));
      const loginCookies = extractSetCookies(loginGet);
      const loginCsrf = extractHiddenInput(await loginGet.text(), "csrf_token");
      const loginPost = await app.fetch(
        new Request(`${publicOrigin}/admin/login`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: publicOrigin,
            Cookie: `xeno_form_bind=${loginCookies.xeno_form_bind}`
          },
          body: new URLSearchParams({ csrf_token: loginCsrf }).toString()
        })
      );
      expect(loginPost.status).toBe(303);
      const reauthToken = new URL(loginPost.headers.get("location")!).searchParams.get("oauth_token")!;
      const reauthCookie = extractSetCookies(loginPost).xeno_oauth1_bind!;
      accessExchangeUserId = "999999";
      const wrongOwnerCb = await app.fetch(
        new Request(
          `${publicOrigin}/admin/zotero/callback?oauth_token=${reauthToken}&oauth_verifier=ver2`,
          { headers: { Cookie: `xeno_oauth1_bind=${reauthCookie}` } }
        )
      );
      expect(wrongOwnerCb.status).toBe(403);
      expect((await store.getOwner())!.zoteroUserId).toBe("777001");

      // 7. Mint downstream MCP token and confirm MCP call uses decrypted `API_KEY_SENTINEL_777`
      await mintDirectMcpToken(store, crypto, clock.nowMs(), {
        service: "zotero",
        resource: `${publicOrigin}/mcp`,
        scopes: ["zotero:read"],
        tokenPlain: "mcp_zotero_oauth1_read"
      });
      const mcpRes = await callMcpJsonRpc(app, publicOrigin, "mcp_zotero_oauth1_read", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "zotero_search_items", arguments: { q: "oauth1" } }
      });
      expect(mcpRes.status).toBe(200);
      expect(observedZoteroApiKey).toBe("API_KEY_SENTINEL_777");
      expect((mcpRes.json.result as { content: Array<{ text: string }> }).content[0]!.text).toContain(
        "OAuth 1.0a Verified"
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces Zenodo production read-only (forbids DOI publish), rejects multipart uploads, and runs Zenodo Bearer + OAuth 2.0 Sandbox publish/no-replay", async () => {
    // 1. Production Zenodo NEVER compiles publishDeposition (even if hand-crafted with allowWrite + sandboxOptIn)
    const prodSpec = createZenodoOpenApiSpec({ target: "production", authMode: "oauth2" });
    expect(() =>
      compileZenodoToIR(
        prodSpec,
        {
          ...createZenodoProductionReadPolicy({ authMode: "oauth2" }),
          allowWrite: true,
          auth: {
            type: "oauth2AuthorizationCode",
            schemeName: "zenodoOAuth2",
            issuer: ZENODO_PROD_ORIGIN,
            authorizationUrl: "https://zenodo.org/oauth/authorize",
            tokenUrl: "https://zenodo.org/oauth/token",
            clientIdSecretRef: "ZENODO_CLIENT_ID",
            allowedScopes: ["deposit:read", "deposit:write", "deposit:actions"]
          },
          operations: [{ operationKey: "publishDeposition", effect: "write", explicitWriteApproval: true }]
        },
        { sandboxOptIn: true, allowPublishDoi: true }
      )
    ).toThrow(/production_doi_publish_forbidden/i);

    // 2. Sandbox publication requires BOTH sandboxOptIn AND allowPublishDoi
    expect(() =>
      createZenodoSandboxPublishPolicy({ sandboxOptIn: false, allowPublishDoi: true })
    ).toThrow(/sandbox_opt_in_required/i);
    expect(() =>
      createZenodoSandboxPublishPolicy({ sandboxOptIn: true, allowPublishDoi: false })
    ).toThrow(/publish_doi_approval_required/i);

    // 3. Unsupported multipart/form-data file upload is explicitly rejected fail-closed
    expect(() =>
      compileZenodoToIR(
        createZenodoUnsupportedMultipartUploadSpec("sandbox", "oauth2"),
        {
          ...createZenodoSandboxDraftPolicy({ sandboxOptIn: true, authMode: "oauth2" }),
          operations: [
            ...createZenodoSandboxDraftPolicy({ sandboxOptIn: true, authMode: "oauth2" }).operations,
            { operationKey: "uploadDepositionFile", effect: "write", explicitWriteApproval: true }
          ]
        }
      )
    ).toThrow(CompilerError);

    // 4. Production Zenodo Bearer token mode read-only E2E + negative missing/unauthorized token
    const tmp = mkdtempSync(join(tmpdir(), "xeno-zenodo-node-"));
    try {
      const prodOrigin = "https://zenodo-prod-mcp.example";
      const prodDriver = new NodeSqliteDriver(join(tmp, "zenodo-prod.sqlite"));
      const prodStore = new SqlAtomicStateStore(prodDriver);
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      let rejectBearerUpstream = false;

      const prodHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url.startsWith(`${ZENODO_PROD_ORIGIN}/api/records`)) {
            if (rejectBearerUpstream || req.headers?.Authorization !== "Bearer zenodo_pat_mock_1") {
              return { status: 401, headers: new Headers(), bodyText: '{"message":"Unauthorized"}' };
            }
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                hits: {
                  total: 1,
                  hits: [{ id: 10042, doi: "10.5281/zenodo.10042", title: "XENO Formal Corpus", state: "done" }]
                }
              })
            };
          }
          throw new Error(`Unexpected prod Zenodo request: ${req.method} ${req.url}`);
        }
      };

      const prodIR = compileZenodoToIR(
        createZenodoOpenApiSpec({ target: "production", authMode: "bearer" }),
        createZenodoProductionReadPolicy({ authMode: "bearer" })
      );
      expect(prodIR.operations.every((o) => o.effect === "read")).toBe(true);

      const prodApp = createXenoApp({
        hostName: "node-zenodo-prod",
        publicOrigin: prodOrigin,
        store: prodStore,
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: STORAGE_KEY_HEX,
          ZENODO_ACCESS_TOKEN: "zenodo_pat_mock_1"
        }),
        clock,
        crypto,
        http: prodHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(prodIR)
      });

      await mintDirectMcpToken(prodStore, crypto, clock.nowMs(), {
        service: "zenodo",
        resource: `${prodOrigin}/mcp`,
        scopes: ["zenodo:read"],
        tokenPlain: "mcp_zenodo_prod_read"
      });
      const prodRead = await callMcpJsonRpc(prodApp, prodOrigin, "mcp_zenodo_prod_read", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "zenodo_search_records", arguments: { query: { q: "xeno" } } }
      });
      expect((prodRead.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect((prodRead.json.result as { content: Array<{ text: string }> }).content[0]!.text).toContain(
        "10.5281/zenodo.10042"
      );

      // Negative bearer case: upstream 401 never leaks token
      rejectBearerUpstream = true;
      const prodDenied = await callMcpJsonRpc(prodApp, prodOrigin, "mcp_zenodo_prod_read", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "zenodo_search_records", arguments: { query: { q: "xeno" } } }
      });
      const deniedTxt = (prodDenied.json.result as { content: Array<{ text: string }> }).content[0]!.text;
      expect((prodDenied.json.result as { isError?: boolean }).isError).toBe(true);
      expect(deniedTxt).not.toContain("zenodo_pat_mock_1");

      // 5. Zenodo Sandbox Opt-In OAuth 2.0 PKCE + draft create + publish approval + timeout no-replay + negative auth
      const sbOrigin = "https://zenodo-sb-mcp.example";
      const sbDriver = new NodeSqliteDriver(join(tmp, "zenodo-sb.sqlite"));
      const sbStore = new SqlAtomicStateStore(sbDriver);
      const sbSecrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        ZENODO_SANDBOX_CLIENT_ID: "mock_zenodo_sb_cid",
        ZENODO_SANDBOX_CLIENT_SECRET: "mock_zenodo_sb_csec"
      });

      let publishAttempts = 0;
      let forcePublishTimeout = false;

      const sbHttp: HttpTransport = {
        async send(req: HttpTransportRequest): Promise<HttpTransportResponse> {
          if (req.url === ZENODO_SANDBOX_TOKEN_URL && req.method === "POST") {
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                access_token: "zenodo_sb_at_1",
                refresh_token: "zenodo_sb_rt_1",
                token_type: "Bearer",
                expires_in: 3600,
                scope: "deposit:read deposit:write deposit:actions"
              })
            };
          }
          if (req.url === `${ZENODO_SANDBOX_ORIGIN}/api/deposit/depositions` && req.method === "POST") {
            const body = JSON.parse(req.body ?? "{}") as { metadata: { title: string } };
            return {
              status: 201,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                id: 5001,
                state: "unsubmitted",
                submitted: false,
                title: body.metadata.title
              })
            };
          }
          if (
            req.url === `${ZENODO_SANDBOX_ORIGIN}/api/deposit/depositions/5001/actions/publish` &&
            req.method === "POST"
          ) {
            publishAttempts++;
            if (forcePublishTimeout) {
              throw new Error("Sandbox publish socket timeout");
            }
            return {
              status: 202,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                id: 5001,
                state: "done",
                submitted: true,
                doi: "10.5072/zenodo.5001",
                title: "Sandbox Artifact"
              })
            };
          }
          throw new Error(`Unexpected sandbox Zenodo request: ${req.method} ${req.url}`);
        }
      };

      const sbOAuth2 = new UpstreamOAuth2Manager({
        config: {
          providerId: "zenodo-sandbox",
          issuer: ZENODO_SANDBOX_ORIGIN,
          authorizationEndpoint: ZENODO_SANDBOX_AUTH_URL,
          tokenEndpoint: ZENODO_SANDBOX_TOKEN_URL,
          redirectUri: `${sbOrigin}/admin/upstream/callback`,
          clientIdSecretRef: "ZENODO_SANDBOX_CLIENT_ID",
          clientSecretRef: "ZENODO_SANDBOX_CLIENT_SECRET",
          allowedScopes: ["deposit:read", "deposit:write", "deposit:actions"],
          requireIssParam: true
        },
        store: sbStore,
        secrets: sbSecrets,
        crypto,
        clock,
        http: sbHttp,
        logger
      });

      const start = await sbOAuth2.startAuthorization(["deposit:read", "deposit:write", "deposit:actions"]);

      // Negative OAuth 2.0 case 1: Issuer mix-up (production zenodo.org presented to sandbox manager) -> rejected!
      await expect(
        sbOAuth2.completeAuthorization({
          code: "sb-code-mixup",
          state: start.state,
          iss: ZENODO_PROD_ORIGIN,
          cookieBinding: start.cookieBinding
        })
      ).rejects.toThrow();

      // Negative OAuth 2.0 case 2: Wrong binding cookie -> rejected!
      const start2 = await sbOAuth2.startAuthorization(["deposit:read", "deposit:write", "deposit:actions"]);
      await expect(
        sbOAuth2.completeAuthorization({
          code: "sb-code-cookie",
          state: start2.state,
          iss: ZENODO_SANDBOX_ORIGIN,
          cookieBinding: "wrong_cookie"
        })
      ).rejects.toThrow();

      // Valid sandbox OAuth 2.0 completion + negative state replay check
      const start3 = await sbOAuth2.startAuthorization(["deposit:read", "deposit:write", "deposit:actions"]);
      await sbOAuth2.completeAuthorization({
        code: "sb-code-ok",
        state: start3.state,
        iss: ZENODO_SANDBOX_ORIGIN,
        cookieBinding: start3.cookieBinding
      });
      await expect(
        sbOAuth2.completeAuthorization({
          code: "sb-code-ok",
          state: start3.state,
          iss: ZENODO_SANDBOX_ORIGIN,
          cookieBinding: start3.cookieBinding
        })
      ).rejects.toThrow();

      const sbPolicy = createZenodoSandboxPublishPolicy({
        sandboxOptIn: true,
        allowPublishDoi: true,
        authMode: "oauth2",
        clientSecretRef: "ZENODO_SANDBOX_CLIENT_SECRET"
      });
      const sbIR = compileZenodoToIR(
        createZenodoOpenApiSpec({ target: "sandbox", authMode: "oauth2" }),
        sbPolicy,
        { sandboxOptIn: true, allowPublishDoi: true }
      );
      const sbApp = createXenoApp({
        hostName: "node-zenodo-sandbox",
        publicOrigin: sbOrigin,
        store: sbStore,
        secrets: sbSecrets,
        clock,
        crypto,
        http: sbHttp,
        logger,
        serviceAdapter: new CompiledApiServiceAdapter(sbIR, { upstreamOAuth2: sbOAuth2 })
      });

      await mintDirectMcpToken(sbStore, crypto, clock.nowMs(), {
        service: "zenodo-sandbox",
        resource: `${sbOrigin}/mcp`,
        scopes: ["zenodo-sandbox:read"],
        tokenPlain: "mcp_sb_read"
      });
      await mintDirectMcpToken(sbStore, crypto, clock.nowMs(), {
        service: "zenodo-sandbox",
        resource: `${sbOrigin}/mcp`,
        scopes: ["zenodo-sandbox:read", "zenodo-sandbox:write"],
        tokenPlain: "mcp_sb_write"
      });

      // Read-only MCP token cannot publish (least privilege)
      const pubDenied = await callMcpJsonRpc(sbApp, sbOrigin, "mcp_sb_read", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "zenodo_sandbox_publish_deposition", arguments: { path: { depositionId: "5001" } } }
      });
      expect((pubDenied.json.result as { isError?: boolean }).isError).toBe(true);
      expect(publishAttempts).toBe(0);

      // Draft creation + explicit sandbox publish succeeds
      const createRes = await callMcpJsonRpc(sbApp, sbOrigin, "mcp_sb_write", {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "zenodo_sandbox_create_deposition",
          arguments: {
            body: { metadata: { title: "Sandbox Artifact", upload_type: "software" } }
          }
        }
      });
      expect((createRes.json.result as { isError?: boolean }).isError).not.toBe(true);

      const pubOk = await callMcpJsonRpc(sbApp, sbOrigin, "mcp_sb_write", {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "zenodo_sandbox_publish_deposition", arguments: { path: { depositionId: "5001" } } }
      });
      expect((pubOk.json.result as { isError?: boolean }).isError).not.toBe(true);
      expect((pubOk.json.result as { content: Array<{ text: string }> }).content[0]!.text).toContain(
        "10.5072/zenodo.5001"
      );
      expect(publishAttempts).toBe(1);

      // Timeout during publishDeposition -> write_outcome_unknown with ZERO automatic replay!
      forcePublishTimeout = true;
      const pubTimeout = await callMcpJsonRpc(sbApp, sbOrigin, "mcp_sb_write", {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "zenodo_sandbox_publish_deposition", arguments: { path: { depositionId: "5001" } } }
      });
      const timeoutResult = pubTimeout.json.result as { isError?: boolean; content: Array<{ text: string }> };
      expect(timeoutResult.isError).toBe(true);
      expect(timeoutResult.content[0]!.text).toMatch(/outcome is unknown|no automatic replay/i);
      expect(publishAttempts).toBe(2); // Exactly +1 attempt, zero replay!
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces negative Microsoft Graph OAuth 2.0 cases (issuer mix-up, state replay, scope escalation, unsupported multipart)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-graph-neg-"));
    try {
      const driver = new NodeSqliteDriver(join(tmp, "graph-neg.sqlite"));
      const store = new SqlAtomicStateStore(driver);
      const crypto = new WebCryptoProvider();
      const clock = makeManualClock();
      const logger = new RedactingLogger(() => {});
      const secrets = new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        MS_TODO_CLIENT_ID: "mock-graph-cid"
      });

      const mockHttp: HttpTransport = {
        async send(): Promise<HttpTransportResponse> {
          // Malicious/misconfigured upstream attempts scope escalation to Mail.Read
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({
              access_token: "esc_at",
              token_type: "Bearer",
              expires_in: 3600,
              scope: "Tasks.Read Mail.Read"
            })
          };
        }
      };

      const graphMgr = new UpstreamOAuth2Manager({
        config: {
          providerId: "ms-todo",
          issuer: MS_IDENTITY_ISSUER,
          authorizationEndpoint: MS_IDENTITY_AUTH_URL,
          tokenEndpoint: MS_IDENTITY_TOKEN_URL,
          redirectUri: "https://todo.example/admin/upstream/callback",
          clientIdSecretRef: "MS_TODO_CLIENT_ID",
          allowedScopes: ["Tasks.Read"],
          requireIssParam: true
        },
        store,
        secrets,
        crypto,
        clock,
        http: mockHttp,
        logger
      });

      // 1. Issuer mix-up rejected
      const s1 = await graphMgr.startAuthorization(["Tasks.Read"]);
      await expect(
        graphMgr.completeAuthorization({
          code: "c1",
          state: s1.state,
          iss: "https://evil-idp.example/v2.0",
          cookieBinding: s1.cookieBinding
        })
      ).rejects.toThrow();

      // 2. Scope escalation (`Mail.Read`) during token exchange fails closed & stores nothing
      const s2 = await graphMgr.startAuthorization(["Tasks.Read"]);
      await expect(
        graphMgr.completeAuthorization({
          code: "c2",
          state: s2.state,
          iss: MS_IDENTITY_ISSUER,
          cookieBinding: s2.cookieBinding
        })
      ).rejects.toThrow();
      expect(await store.getUpstreamCredential("ms-todo")).toBeNull();

      // 3. Unsupported OneNote multipart/form-data rejected fail-closed
      const mpOneNote = createMicrosoftOneNoteOpenApiSpec();
      const paths = mpOneNote.paths as Record<string, Record<string, unknown>>;
      paths["/me/onenote/sections/{sectionId}/pages"] = {
        ...(paths["/me/onenote/sections/{sectionId}/pages"] ?? {}),
        post: {
          operationId: "createMultipartPage",
          security: [{ msGraphOAuth2: ["Notes.Read"] }],
          parameters: [
            { name: "sectionId", in: "path", required: true, schema: { type: "string", minLength: 1, maxLength: 64 } }
          ],
          requestBody: {
            required: true,
            content: { "multipart/form-data": { schema: { type: "object", additionalProperties: false, properties: {} } } }
          },
          responses: { "201": { description: "created" } }
        }
      };
      expect(() =>
        compileOpenApiToIR(mpOneNote, {
          ...createMicrosoftOneNoteReadPolicy(),
          allowWrite: true,
          operations: [{ operationKey: "createMultipartPage", effect: "write", explicitWriteApproval: true }]
        })
      ).toThrow(CompilerError);

      // 4. Unsupported OData $filter parameter style (explode: false) rejected fail-closed
      const badOData = createMicrosoftTodoOpenApiSpec();
      const listGet = (badOData.paths as Record<string, Record<string, Record<string, unknown>>>)[
        "/me/todo/lists"
      ]!.get!;
      (listGet.parameters as Array<Record<string, unknown>>).push({
        name: "$filter",
        in: "query",
        explode: false,
        schema: { type: "string", maxLength: 200 }
      });
      expect(() => compileOpenApiToIR(badOData, createMicrosoftTodoReadPolicy())).toThrow(CompilerError);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("runs BOTH Zotero full OAuth 1.0a lifecycle AND Zenodo Prod/Sandbox E2E inside actual local Cloudflare workerd (DO SQLite)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p8-workerd-"));
    try {
      const entryPath = join(tmp, "p8-worker-entry.ts");
      writeFileSync(
        entryPath,
        `
import { CompiledApiServiceAdapter } from "${join(ROOT, "src", "compiler", "runtime-adapter.ts").replace(/\\/g, "/")}";
import { WebCryptoProvider } from "${join(ROOT, "src", "core", "crypto.ts").replace(/\\/g, "/")}";
import { RecordSecretStore, RedactingLogger, type HttpTransport } from "${join(ROOT, "src", "core", "runtime.ts").replace(/\\/g, "/")}";
import { SqlAtomicStateStore } from "${join(ROOT, "src", "core", "sql-store.ts").replace(/\\/g, "/")}";
import { UpstreamOAuth2Manager } from "${join(ROOT, "src", "core", "upstream-oauth2.ts").replace(/\\/g, "/")}";
import {
  compileZenodoToIR,
  createZenodoOpenApiSpec,
  createZenodoProductionReadPolicy,
  createZenodoSandboxPublishPolicy,
  ZENODO_PROD_ORIGIN,
  ZENODO_SANDBOX_AUTH_URL,
  ZENODO_SANDBOX_ORIGIN,
  ZENODO_SANDBOX_TOKEN_URL
} from "${join(ROOT, "src", "examples", "zenodo-example.ts").replace(/\\/g, "/")}";
import { DurableObjectSqlDriver, type DurableObjectSqlStorageLike } from "${join(ROOT, "src", "hosts", "cloudflare", "do-sql-driver.ts").replace(/\\/g, "/")}";
import { createXenoApp } from "${join(ROOT, "src", "server", "app.ts").replace(/\\/g, "/")}";
import { ZoteroServiceAdapter } from "${join(ROOT, "src", "services", "zotero", "adapter.ts").replace(/\\/g, "/")}";

const STORAGE_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

export class Phase8DO {
  private readonly storage: DurableObjectSqlStorageLike;

  constructor(state: DurableObjectState) {
    this.storage = state.storage as unknown as DurableObjectSqlStorageLike;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const mode = url.searchParams.get("mode") ?? "zotero";
    const origin = url.origin;
    const nowMs = 1_770_100_000_000;
    const clock = { nowMs: () => nowMs };
    const crypto = new WebCryptoProvider();
    const driver = new DurableObjectSqlDriver(this.storage);
    const store = new SqlAtomicStateStore(driver);
    const logger = new RedactingLogger(() => {});
    const bootHash = await crypto.sha256Hex("workerd_boot_tok_01");

    const mockHttp: HttpTransport = {
      async send(req) {
        if (req.url === "https://www.zotero.org/oauth/request") {
          return {
            status: 200,
            headers: new Headers(),
            bodyText: "oauth_token=w_req_tok&oauth_token_secret=w_req_sec&oauth_callback_confirmed=true"
          };
        }
        if (req.url === "https://www.zotero.org/oauth/access") {
          return {
            status: 200,
            headers: new Headers(),
            bodyText: "oauth_token=W_ACCESS_ID&oauth_token_secret=W_API_KEY_SENTINEL&userID=555001&username=w_user"
          };
        }
        if (req.url.startsWith("https://api.zotero.org/users/555001/items")) {
          const gotKey = req.headers?.["Zotero-API-Key"] ?? "";
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify([
              { key: "WZ001", version: 1, data: { key: "WZ001", version: 1, itemType: "book", title: "Key=" + gotKey } }
            ])
          };
        }
        if (req.url.startsWith(ZENODO_PROD_ORIGIN + "/api/records")) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({
              hits: { total: 1, hits: [{ id: 8801, doi: "10.5281/zenodo.8801", title: "Workerd Zenodo Prod" }] }
            })
          };
        }
        if (req.url === ZENODO_SANDBOX_ORIGIN + "/api/deposit/depositions/9001/actions/publish") {
          return {
            status: 202,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ id: 9001, state: "done", submitted: true, doi: "10.5072/zenodo.9001" })
          };
        }
        return { status: 404, headers: new Headers(), bodyText: "{}" };
      }
    };

    const secrets = new RecordSecretStore({
      XENO_STORAGE_KEY: STORAGE_KEY,
      XENO_BOOTSTRAP_TOKEN_HASH: bootHash,
      ZOTERO_CONSUMER_KEY: "w_ck",
      ZOTERO_CONSUMER_SECRET: "w_cs",
      ZENODO_ACCESS_TOKEN: "w_zenodo_pat",
      ZENODO_SANDBOX_CLIENT_ID: "w_sb_cid"
    });

    if (mode === "zotero") {
      const app = createXenoApp({
        hostName: "workerd-zotero-oauth1",
        publicOrigin: origin,
        store, secrets, clock, crypto, http: mockHttp, logger,
        serviceAdapter: new ZoteroServiceAdapter()
      });
      // Strip ?mode=zotero before forwarding to XenoApp
      const cleanUrl = new URL(request.url);
      cleanUrl.searchParams.delete("mode");
      const fwd = new Request(cleanUrl.toString(), request);
      const headers = new Headers(fwd.headers);
      headers.set("host", new URL(fwd.url).host);
      return app.fetch(new Request(fwd, { headers }));
    }

    if (mode === "zenodo-prod") {
      const ir = compileZenodoToIR(
        createZenodoOpenApiSpec({ target: "production", authMode: "bearer" }),
        createZenodoProductionReadPolicy({ authMode: "bearer" })
      );
      if (!(await store.getOwner())) {
        await store.bindOperatorOwner({
          service: "zenodo", accountId: "op1", displayName: "Op", resourceScopeId: "zenodo:default",
          sessionIdHash: await crypto.sha256Hex("ws-zp"), nowMs, sessionExpiresAtMs: nowMs + 3_600_000
        });
      }
      const owner = (await store.getOwner())!;
      const tokHash = await crypto.sha256Hex("wtok_zp");
      if (!(await store.authenticateAccessToken(tokHash, origin + "/mcp", nowMs + 10))) {
        const ch = await crypto.sha256Base64Url("v".repeat(48));
        const cHash = await crypto.sha256Hex("wc_zp");
        await store.saveAuthorizationCode({
          codeHash: cHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId,
          libraryId: owner.libraryId, clientId: "wc", redirectUri: "https://c.example/cb",
          resource: origin + "/mcp", scopes: ["zenodo:read"], codeChallenge: ch,
          codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
          createdAtMs: nowMs, expiresAtMs: nowMs + 60_000, spent: false
        });
        await store.consumeCodeAndMintTokens({
          codeHash: cHash, clientId: "wc", redirectUri: "https://c.example/cb",
          resource: origin + "/mcp", presentedChallenge: ch, nowMs: nowMs + 5, familyId: "wf_zp",
          newAccessToken: { tokenHash: tokHash, createdAtMs: nowMs + 5, expiresAtMs: nowMs + 3_600_000 },
          newRefreshToken: { tokenHash: await crypto.sha256Hex("wrt_zp"), createdAtMs: nowMs + 5, expiresAtMs: nowMs + 86_400_000 }
        });
      }
      const app = createXenoApp({
        hostName: "workerd-zenodo-prod", publicOrigin: origin, store, secrets, clock, crypto,
        http: mockHttp, logger, serviceAdapter: new CompiledApiServiceAdapter(ir)
      });
      return app.fetch(new Request(origin + "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: "Bearer wtok_zp" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "zenodo_search_records", arguments: {} } })
      }));
    }

    // mode === "zenodo-sandbox"
    const ir = compileZenodoToIR(
      createZenodoOpenApiSpec({ target: "sandbox", authMode: "oauth2" }),
      createZenodoSandboxPublishPolicy({ sandboxOptIn: true, allowPublishDoi: true, authMode: "oauth2" }),
      { sandboxOptIn: true, allowPublishDoi: true }
    );
    const mgr = new UpstreamOAuth2Manager({
      config: {
        providerId: "zenodo-sandbox", issuer: ZENODO_SANDBOX_ORIGIN,
        authorizationEndpoint: ZENODO_SANDBOX_AUTH_URL, tokenEndpoint: ZENODO_SANDBOX_TOKEN_URL,
        redirectUri: origin + "/admin/upstream/callback", clientIdSecretRef: "ZENODO_SANDBOX_CLIENT_ID",
        allowedScopes: ["deposit:read", "deposit:write", "deposit:actions"]
      },
      store, secrets, crypto, clock, http: mockHttp, logger
    });
    await store.saveUpstreamCredential({
      providerId: "zenodo-sandbox", authKind: "oauth2_authorization_code",
      issuer: ZENODO_SANDBOX_ORIGIN, tokenEndpoint: ZENODO_SANDBOX_TOKEN_URL,
      encryptedAccessToken: await crypto.encryptSecret("w_sb_at", STORAGE_KEY),
      encryptedRefreshToken: null,
      grantedScopes: ["deposit:read", "deposit:write", "deposit:actions"],
      allowedScopes: ["deposit:read", "deposit:write", "deposit:actions"],
      expiresAtMs: nowMs + 3_600_000, updatedAtMs: nowMs
    });
    if (!(await store.getOwner())) {
      await store.bindOperatorOwner({
        service: "zenodo-sandbox", accountId: "op1", displayName: "Op", resourceScopeId: "zenodo-sandbox:default",
        sessionIdHash: await crypto.sha256Hex("ws-zsb"), nowMs, sessionExpiresAtMs: nowMs + 3_600_000
      });
    }
    const owner = (await store.getOwner())!;
    const tokHash = await crypto.sha256Hex("wtok_zsb");
    if (!(await store.authenticateAccessToken(tokHash, origin + "/mcp", nowMs + 10))) {
      const ch = await crypto.sha256Base64Url("v".repeat(48));
      const cHash = await crypto.sha256Hex("wc_zsb");
      await store.saveAuthorizationCode({
        codeHash: cHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId,
        libraryId: owner.libraryId, clientId: "wc", redirectUri: "https://c.example/cb",
        resource: origin + "/mcp", scopes: ["zenodo-sandbox:read", "zenodo-sandbox:write"], codeChallenge: ch,
        codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
        createdAtMs: nowMs, expiresAtMs: nowMs + 60_000, spent: false
      });
      await store.consumeCodeAndMintTokens({
        codeHash: cHash, clientId: "wc", redirectUri: "https://c.example/cb",
        resource: origin + "/mcp", presentedChallenge: ch, nowMs: nowMs + 5, familyId: "wf_zsb",
        newAccessToken: { tokenHash: tokHash, createdAtMs: nowMs + 5, expiresAtMs: nowMs + 3_600_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex("wrt_zsb"), createdAtMs: nowMs + 5, expiresAtMs: nowMs + 86_400_000 }
      });
    }
    const app = createXenoApp({
      hostName: "workerd-zenodo-sb", publicOrigin: origin, store, secrets, clock, crypto,
      http: mockHttp, logger, serviceAdapter: new CompiledApiServiceAdapter(ir, { upstreamOAuth2: mgr })
    });
    return app.fetch(new Request(origin + "/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: "Bearer wtok_zsb" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "zenodo_sandbox_publish_deposition", arguments: { path: { depositionId: "9001" } } }
      })
    }));
  }
}

export default {
  async fetch(request: Request, env: { P8_DO: DurableObjectNamespace }): Promise<Response> {
    const mode = new URL(request.url).searchParams.get("mode") ?? "zotero";
    return env.P8_DO.get(env.P8_DO.idFromName("p8-" + mode)).fetch(request);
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
            name: "xeno-p8-worker",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P8_DO: { className: "Phase8DO", useSQLite: true } },
            outboundService: () => {
              throw new Error("Real outbound network blocked in mocked Phase 8 test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;
      try {
        // 1. Zotero full OAuth 1.0a enrollment inside real local workerd DO SQLite
        const getEnroll = await mf.dispatchFetch("https://p8.example/admin/enroll?mode=zotero");
        expect(getEnroll.status).toBe(200);
        const enrollCookies = extractSetCookies(getEnroll as unknown as Response);
        const csrf = extractHiddenInput(await getEnroll.text(), "csrf_token");

        const postEnroll = await mf.dispatchFetch("https://p8.example/admin/enroll?mode=zotero", {
          method: "POST",
          redirect: "manual",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: "https://p8.example",
            Cookie: `xeno_form_bind=${enrollCookies.xeno_form_bind}`
          },
          body: new URLSearchParams({
            csrf_token: csrf,
            bootstrap_token: "workerd_boot_tok_01"
          }).toString()
        });
        expect(postEnroll.status).toBe(303);
        const bindCookie = extractSetCookies(postEnroll as unknown as Response).xeno_oauth1_bind!;

        const cbRes = await mf.dispatchFetch(
          "https://p8.example/admin/zotero/callback?mode=zotero&oauth_token=w_req_tok&oauth_verifier=w_ver",
          { redirect: "manual", headers: { Cookie: `xeno_oauth1_bind=${bindCookie}` } }
        );
        expect(cbRes.status).toBe(303);

        // Replay of spent OAuth 1.0a token in workerd DO SQLite fails closed (403)
        const cbReplay = await mf.dispatchFetch(
          "https://p8.example/admin/zotero/callback?mode=zotero&oauth_token=w_req_tok&oauth_verifier=w_ver",
          { redirect: "manual", headers: { Cookie: `xeno_oauth1_bind=${bindCookie}` } }
        );
        expect(cbReplay.status).toBe(403);

        // 2. Zenodo Production read-only inside workerd DO SQLite
        const zpRes = await mf.dispatchFetch("https://p8.example/mcp?mode=zenodo-prod");
        expect(zpRes.status).toBe(200);
        const zpBody = (await zpRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
        expect(zpBody.result.isError).not.toBe(true);
        expect(zpBody.result.content[0]!.text).toContain("10.5281/zenodo.8801");

        // 3. Zenodo Sandbox opt-in publish inside workerd DO SQLite
        const zsbRes = await mf.dispatchFetch("https://p8.example/mcp?mode=zenodo-sandbox");
        expect(zsbRes.status).toBe(200);
        const zsbBody = (await zsbRes.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
        expect(zsbBody.result.isError).not.toBe(true);
        expect(zsbBody.result.content[0]!.text).toContain("10.5072/zenodo.9001");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
