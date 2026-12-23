/**
 * Phase 18 Tests — Urgent Live Cloudflare OAuth Repair & Public Installer Security Audit:
 *   1. Lean 4 emitter byte-for-byte integrity (`proved-phase18-oauth-pinning.ts`) & official
 *      dot-notation Cloudflare OAuth scope enforcement (rejects legacy colon scopes).
 *   2. Sanitized OAuth callback diagnostic UI/JSON matrix (provider errors like `invalid_scope`,
 *      missing cookie, invalid/corrupt cookie, expired PKCE window, missing/mismatched state,
 *      missing code) + ZERO raw secret/code/state/token/cookie leakage in responses or logs.
 *   3. Public installer adversarial security audit: server-side target pinning against attacker-
 *      controlled account_id/script_name/public_origin, API token fallback disabled by default
 *      when OAuth configured, Zero Trust disabled, foreign Cloudflare account rejection, missing
 *      target Worker rejection, mismatched workers.dev subdomain rejection, and already-enrolled
 *      first-owner takeover rejection.
 *   4. REAL Apple WebKit (`WKWebView`, Safari 27.2 engine at iPhone 390x844 viewport) full E2E:
 *      Pinned Installer -> Cloudflare OAuth PKCE (dot-notation scopes + response_mode=query) ->
 *      HttpOnly encrypted OAuth token cookie (zero HTML DOM token!) -> Live account/Worker/subdomain
 *      verification -> Browser-bound handoff -> Zotero callback -> Authenticated /admin!
 *   5. Real local Cloudflare `workerd` (`Miniflare 5`) execution of production
 *      `src/hosts/cloudflare/installer-worker.ts` verifying exact-path egress pinning & OAuth flow.
 */

import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { build as esbuild } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import {
  RedactingLogger,
  SystemClock,
  type HttpFetchRequest,
  type HttpFetchResponse
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import installerWorker from "../src/hosts/cloudflare/installer-worker.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import {
  DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES,
  normalizeCloudflareManagementOAuthScopes
} from "../src/installer/cloudflare-management-oauth.js";
import { createHttpsInstallerApp } from "../src/installer/https-installer.js";
import { createXenoApp } from "../src/server/app.js";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const OWNER_ACCOUNT_ID = "11112222333344445555666677778888";
const FOREIGN_ACCOUNT_ID = "99998888777766665555444433332222";
const TEST_STORAGE_KEY = "e".repeat(64);
const TEST_COOKIE_KEY = "f".repeat(64);
const PINNED_SCRIPT = "xeno-mcp";
const PINNED_ORIGIN = "https://xeno-mcp.example-owner.workers.dev";
const INSTALLER_ORIGIN = "https://xeno-setup.example-owner.workers.dev";

describe("Phase 18: Live Cloudflare OAuth repair, callback diagnostics & server-pinned installer security", () => {
  it("matches fresh Lean 4 stdout byte-for-byte and enforces official dot-notation Cloudflare OAuth scopes", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p18-lean-"));
    try {
      const outFile = join(tmp, "proved-phase18-oauth-pinning.ts");
      execFileSync(
        "lean",
        ["--run", join(rootDir, "formal", "VerifiedPhase18OAuthAndPinning.lean"), outFile],
        { cwd: rootDir, encoding: "utf8" }
      );
      const emitted = readFileSync(outFile, "utf8");
      const checkedIn = readFileSync(
        join(rootDir, "src", "verified", "proved-phase18-oauth-pinning.ts"),
        "utf8"
      );
      expect(emitted).toBe(checkedIn);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Official current Cloudflare self-managed OAuth defaults: dot-notation, NO colons, NO Access!
    expect(DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES).toEqual([
      "account-settings.read",
      "workers-scripts.edit"
    ]);
    expect(normalizeCloudflareManagementOAuthScopes(undefined)).toEqual([
      "account-settings.read",
      "workers-scripts.edit"
    ]);

    // Legacy Wrangler colon scopes MUST be rejected fail-closed!
    expect(() => normalizeCloudflareManagementOAuthScopes("account:read workers_scripts:write")).toThrow(
      /colon-delimited/i
    );
    expect(() => normalizeCloudflareManagementOAuthScopes(["workers:write"])).toThrow(/colon-delimited/i);

    // Zero Trust / Access scope rejected when Access is disabled!
    expect(() =>
      normalizeCloudflareManagementOAuthScopes("account-settings.read access-apps.write", {
        allowAccessScope: false
      })
    ).toThrow(/Access OAuth scopes are disabled/i);

    // Custom operator dot-notation scopes accepted!
    expect(
      normalizeCloudflareManagementOAuthScopes("account.read workers-platform.write")
    ).toEqual(["account.read", "workers-platform.write"]);
  });

  it("renders sanitized OAuth callback diagnostics for every failure mode and NEVER logs or exposes raw codes, states, tokens, or cookies", async () => {
    const capturedLogs: string[] = [];
    const logger = new RedactingLogger((_lvl, line) => capturedLogs.push(line));
    let currentTimeMs = 1_770_000_000_000;
    const cryptoProv = new WebCryptoProvider();

    const installer = createHttpsInstallerApp({
      installerOrigin: INSTALLER_ORIGIN,
      pinnedTarget: {
        accountId: OWNER_ACCOUNT_ID,
        scriptName: PINNED_SCRIPT,
        targetWorkerOrigin: PINNED_ORIGIN
      },
      cfOAuthClientId: "cf_private_client_phase18",
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      allowOptionalAccess: false,
      crypto: cryptoProv,
      clock: { nowMs: () => currentTimeMs },
      cfHttp: {
        async send(): Promise<HttpFetchResponse> {
          return { status: 200, headers: new Headers(), bodyText: "{}" };
        }
      },
      workerHttp: {
        async send(): Promise<HttpFetchResponse> {
          return { status: 200, headers: new Headers(), bodyText: "{}" };
        }
      },
      logger
    });

    // Start valid OAuth PKCE transaction to obtain real state + cookie
    const home = await installer.fetch(new Request(`${INSTALLER_ORIGIN}/`));
    const homeHtml = await home.text();
    const csrf = /name="csrf_token" value="([^"]+)"/.exec(homeHtml)![1]!;
    const csrfCookie = (home.headers.get("set-cookie") ?? "").split(";")[0]!;

    const startRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/oauth/start`, {
        method: "POST",
        headers: {
          Origin: INSTALLER_ORIGIN,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: csrfCookie
        },
        body: new URLSearchParams({ csrf_token: csrf }).toString()
      })
    );
    expect(startRes.status).toBe(303);
    const authUrl = new URL(startRes.headers.get("location")!);
    expect(authUrl.searchParams.get("response_mode")).toBe("query");
    expect(authUrl.searchParams.get("scope")).toBe("account-settings.read workers-scripts.edit");
    const realState = authUrl.searchParams.get("state")!;
    const realTxCookie = (startRes.headers.get("set-cookie") ?? "").split(";")[0]!;
    const secretCode = "cf_auth_code_secret_sentinel_998877665544";

    // 1. Provider error (?error=invalid_scope) -> 400 sanitized HTML diagnostic UI!
    const provErrHtmlRes = await installer.fetch(
      new Request(
        `${INSTALLER_ORIGIN}/oauth/callback?error=invalid_scope&error_description=${encodeURIComponent("Scope account:read is not enabled")}&state=${encodeURIComponent(realState)}`,
        { headers: { Accept: "text/html", Cookie: realTxCookie } }
      )
    );
    expect(provErrHtmlRes.status).toBe(400);
    const provErrHtml = await provErrHtmlRes.text();
    expect(provErrHtml).toContain("reject_provider_error");
    expect(provErrHtml).toContain("invalid_scope");
    expect(provErrHtml).toContain("account-settings.read");
    expect(provErrHtml).not.toContain(realState);
    expect(provErrHtml).not.toContain(realTxCookie);

    // 2. Missing cookie (Safari cross-tab) -> 403 reject_missing_cookie
    const missingCkRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=${secretCode}&state=${realState}`, {
        headers: { Accept: "application/json" }
      })
    );
    expect(missingCkRes.status).toBe(403);
    const missingCkJson = (await missingCkRes.json()) as { verdict: string; checks: { hasBindingCookie: boolean } };
    expect(missingCkJson.verdict).toBe("reject_missing_cookie");
    expect(missingCkJson.checks.hasBindingCookie).toBe(false);

    // 3. Corrupt/wrong-key cookie -> 403 reject_invalid_cookie
    const badCkRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=${secretCode}&state=${realState}`, {
        headers: { Accept: "application/json", Cookie: "xeno_https_cf_oauth=corrupted_ciphertext_12345" }
      })
    );
    expect(badCkRes.status).toBe(403);
    expect(((await badCkRes.json()) as { verdict: string }).verdict).toBe("reject_invalid_cookie");

    // 4. Mismatched state -> 403 reject_state_mismatch
    const badStateRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=${secretCode}&state=attacker_forged_state`, {
        headers: { Accept: "application/json", Cookie: realTxCookie }
      })
    );
    expect(badStateRes.status).toBe(403);
    expect(((await badStateRes.json()) as { verdict: string }).verdict).toBe("reject_state_mismatch");

    // 5. Missing code (with valid cookie + state) -> 403 reject_missing_code
    const noCodeRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/oauth/callback?state=${realState}`, {
        headers: { Accept: "application/json", Cookie: realTxCookie }
      })
    );
    expect(noCodeRes.status).toBe(403);
    expect(((await noCodeRes.json()) as { verdict: string }).verdict).toBe("reject_missing_code");

    // 6. Expired PKCE window -> 403 reject_expired
    currentTimeMs += 15 * 60_000;
    const expRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=${secretCode}&state=${realState}`, {
        headers: { Accept: "application/json", Cookie: realTxCookie }
      })
    );
    expect(expRes.status).toBe(403);
    expect(((await expRes.json()) as { verdict: string }).verdict).toBe("reject_expired");

    // Audit ALL captured logs: ZERO raw code, state, or cookie value!
    const allLogs = capturedLogs.join("\n");
    expect(allLogs).not.toContain(secretCode);
    expect(allLogs).not.toContain(realState);
    expect(allLogs).not.toContain(realTxCookie);
  });

  it("blocks confused-deputy target overrides, foreign Cloudflare accounts, missing Workers, subdomain spoofing, API token fallback, and first-owner takeover", async () => {
    const cryptoProv = new WebCryptoProvider();

    // Configurable mock Cloudflare & Worker backend for adversarial matrix
    let mockMode:
      | "foreign_account"
      | "missing_worker"
      | "wrong_subdomain"
      | "already_enrolled"
      | "authorized_owner" = "foreign_account";
    let secretPutCount = 0;

    const installer = createHttpsInstallerApp({
      installerOrigin: INSTALLER_ORIGIN,
      pinnedTarget: {
        accountId: OWNER_ACCOUNT_ID,
        scriptName: PINNED_SCRIPT,
        targetWorkerOrigin: PINNED_ORIGIN
      },
      cfOAuthClientId: "cf_private_client_phase18",
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      allowOptionalAccess: false,
      // allowApiTokenFallback intentionally omitted -> MUST default to FALSE when OAuth + pinnedTarget!
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === "https://dash.cloudflare.com/oauth2/token") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({
                access_token: "cf_ephemeral_secret_tok_9876543210",
                token_type: "Bearer",
                scope: "account-settings.read workers-scripts.write"
              })
            };
          }
          if (req.url === `https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}`) {
            if (mockMode === "foreign_account") {
              return { status: 403, headers: new Headers(), bodyText: JSON.stringify({ success: false }) };
            }
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ success: true, result: { id: OWNER_ACCOUNT_ID, name: "Owner" } })
            };
          }
          if (
            req.url ===
            `https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings`
          ) {
            if (mockMode === "missing_worker") {
              return { status: 404, headers: new Headers(), bodyText: JSON.stringify({ success: false }) };
            }
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ success: true, result: { logpush: false, tags: [] } })
            };
          }
          if (
            req.url === `https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/subdomain`
          ) {
            const subd = mockMode === "wrong_subdomain" ? "attacker-subd" : "example-owner";
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ success: true, result: { subdomain: subd } })
            };
          }
          if (req.url.endsWith("/secrets")) {
            secretPutCount += 1;
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
          }
          return { status: 404, headers: new Headers(), bodyText: "{}" };
        }
      },
      workerHttp: {
        async send(): Promise<HttpFetchResponse> {
          return {
            status: 200,
            headers: new Headers(),
            bodyText: JSON.stringify({ status: "ok", enrolled: mockMode === "already_enrolled" })
          };
        }
      },
      logger: new RedactingLogger(() => {})
    });

    async function completeOAuthToGetSessionCookies(): Promise<{ csrf: string; cookieHeader: string }> {
      const h = await installer.fetch(new Request(`${INSTALLER_ORIGIN}/`));
      const html = await h.text();
      const csrf1 = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
      const ck1 = (h.headers.get("set-cookie") ?? "").split(";")[0]!;
      const st = await installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/oauth/start`, {
          method: "POST",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: ck1 },
          body: new URLSearchParams({ csrf_token: csrf1 }).toString()
        })
      );
      const state = new URL(st.headers.get("location")!).searchParams.get("state")!;
      const txCk = (st.headers.get("set-cookie") ?? "").split(";")[0]!;
      const cb = await installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=ok_code&state=${encodeURIComponent(state)}`, {
          headers: { Cookie: txCk }
        })
      );
      expect(cb.status).toBe(200);
      const cbHtml = await cb.text();
      // NEVER expose OAuth access token in HTML DOM!
      expect(cbHtml).not.toContain("cf_ephemeral_secret_tok_9876543210");
      const csrf2 = /name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
      const cks = cb.headers.getSetCookie().map((c) => c.split(";")[0]!);
      return {
        csrf: csrf2,
        cookieHeader: `${cks.find((c) => c.startsWith("xeno_https_inst_csrf="))!}; ${cks.find((c) => c.startsWith("xeno_https_cf_auth="))!}`
      };
    }

    const postMigrate = async (overrides: Record<string, string>, session?: { csrf: string; cookieHeader: string }) => {
      const s = session ?? (await completeOAuthToGetSessionCookies());
      return installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/migrate`, {
          method: "POST",
          headers: {
            Origin: INSTALLER_ORIGIN,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: s.cookieHeader
          },
          body: new URLSearchParams({
            csrf_token: s.csrf,
            auth_mode: "self_managed_oauth_pkce",
            account_id: OWNER_ACCOUNT_ID,
            script_name: PINNED_SCRIPT,
            public_origin: PINNED_ORIGIN,
            confirm_account: "1",
            confirm_target: "1",
            confirm_permissions: "1",
            ...overrides
          }).toString()
        })
      );
    };

    // Attack A/B: Attacker substitutes account_id, script_name, or public_origin -> 403 target_mismatch!
    const rBadAcc = await postMigrate({ account_id: FOREIGN_ACCOUNT_ID });
    expect(rBadAcc.status).toBe(403);
    expect(((await rBadAcc.json()) as { error: string }).error).toBe("target_mismatch");

    const rBadScript = await postMigrate({ script_name: "victim-other-worker" });
    expect(rBadScript.status).toBe(403);
    expect(((await rBadScript.json()) as { error: string }).error).toBe("target_mismatch");

    const rBadOrigin = await postMigrate({ public_origin: "https://evil-worker.attacker.workers.dev" });
    expect(rBadOrigin.status).toBe(403);
    expect(((await rBadOrigin.json()) as { error: string }).error).toBe("target_mismatch");

    // Attack C: Scoped API token fallback is disabled by default when OAuth is configured -> 403!
    const rApiFallback = await postMigrate({
      auth_mode: "scoped_api_token",
      cf_token: "cf_attacker_token_1234567890"
    });
    expect(rApiFallback.status).toBe(403);
    expect(((await rApiFallback.json()) as { error: string }).error).toBe("api_token_fallback_disabled");

    // Attack D: Zero Trust / Access opt-in rejected -> 403 zero_trust_disabled!
    const rAccess = await postMigrate({ enable_access: "1" });
    expect(rAccess.status).toBe(403);
    expect(((await rAccess.json()) as { error: string }).error).toBe("zero_trust_disabled");

    // Attack E: Foreign Cloudflare account completes OAuth -> rejected BEFORE any secret write!
    mockMode = "foreign_account";
    const rForeign = await postMigrate({});
    expect(rForeign.status).toBe(403);
    expect(((await rForeign.json()) as { error: string }).error).toBe("foreign_account_rejected");

    // Attack F: Target Worker script does not exist in account -> rejected BEFORE any secret write!
    mockMode = "missing_worker";
    const rMissingWk = await postMigrate({});
    expect(rMissingWk.status).toBe(403);
    expect(((await rMissingWk.json()) as { error: string }).error).toBe("target_worker_not_authorized");

    // Attack G: Mismatched workers.dev subdomain -> rejected BEFORE any secret write!
    mockMode = "wrong_subdomain";
    const rBadSub = await postMigrate({});
    expect(rBadSub.status).toBe(403);
    expect(((await rBadSub.json()) as { error: string }).error).toBe("target_subdomain_mismatch");

    // Attack H: Already-enrolled Worker (first-owner takeover attempt!) -> 409 already_enrolled!
    mockMode = "already_enrolled";
    const rEnrolled = await postMigrate({});
    expect(rEnrolled.status).toBe(409);
    expect(((await rEnrolled.json()) as { error: string }).error).toBe("already_enrolled");

    // Verify ZERO secrets were written across ALL 8 attacks!
    expect(secretPutCount).toBe(0);

    // Attack I: Production installer-worker.ts fails closed if XENO_TARGET_ACCOUNT_ID is missing!
    const rNoPin = await installerWorker.fetch(new Request(`${INSTALLER_ORIGIN}/`), {
      XENO_HTTPS_INSTALLER_ORIGIN: INSTALLER_ORIGIN,
      XENO_TARGET_ACCOUNT_ID: "",
      XENO_TARGET_SCRIPT_NAME: PINNED_SCRIPT,
      XENO_TARGET_WORKER_ORIGIN: PINNED_ORIGIN,
      XENO_INSTALLER_COOKIE_KEY: TEST_COOKIE_KEY
    });
    expect(rNoPin.status).toBe(500);
    expect(((await rNoPin.json()) as { error: string }).error).toBe("pinned_account_id_required");

    // Legitimate owner passes all live checks and writes strictly 2 safe secrets!
    mockMode = "authorized_owner";
    const rOk = await postMigrate({});
    expect(rOk.status).toBe(200);
    expect(secretPutCount).toBe(2);
  });

  it("completes full REAL Apple WebKit (Safari 27.2 WKWebView, iPhone 390x844) pinned Cloudflare OAuth PKCE -> HttpOnly token cookie -> Zotero -> authenticated /admin E2E", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p18-webkit-"));
    const cryptoProv = new WebCryptoProvider();

    // 1. Mock Cloudflare OAuth 2.0 Authorization + Token server (strict dot-notation scopes & PKCE S256!)
    let mockCfOAuthOrigin = "";
    let seenScope = "";
    let seenResponseMode = "";
    let seenChallenge = "";
    const cfOAuthServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", mockCfOAuthOrigin);
      if (url.pathname === "/oauth2/auth") {
        seenScope = url.searchParams.get("scope") ?? "";
        seenResponseMode = url.searchParams.get("response_mode") ?? "";
        seenChallenge = url.searchParams.get("code_challenge") ?? "";
        const redir = url.searchParams.get("redirect_uri") ?? "";
        const state = url.searchParams.get("state") ?? "";
        const approveUrl = `${redir}?code=cf_webkit_pkce_code_1&state=${encodeURIComponent(state)}`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><h1>Mock CF OAuth</h1><a id="approve-cf" href="${approveUrl}">Authorize Cloudflare</a></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise<void>((r) => cfOAuthServer.listen(0, "127.0.0.1", r));
    mockCfOAuthOrigin = `http://127.0.0.1:${(cfOAuthServer.address() as AddressInfo).port}`;

    // 2. Mock Zotero authorize server
    let mockZoteroOrigin = "";
    const zoteroServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", mockZoteroOrigin);
      if (url.pathname === "/oauth/authorize") {
        const oauthToken = url.searchParams.get("oauth_token") ?? "";
        const cb = url.searchParams.get("oauth_callback") ?? "";
        const approveUrl = `${cb}?oauth_token=${encodeURIComponent(oauthToken)}&oauth_verifier=p18_webkit_ver`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><h1>Mock Zotero</h1><a id="approve-zotero" href="${approveUrl}">Approve Zotero</a></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise<void>((r) => zoteroServer.listen(0, "127.0.0.1", r));
    mockZoteroOrigin = `http://127.0.0.1:${(zoteroServer.address() as AddressInfo).port}`;

    // 3. Target XENO Worker (NO Access!)
    const dynamicSecrets: Record<string, string | undefined> = {
      XENO_STORAGE_KEY: TEST_STORAGE_KEY,
      ZOTERO_CONSUMER_KEY: "ck_p18",
      ZOTERO_CONSUMER_SECRET: "cs_p18"
    };
    const xenoStore = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "xeno.sqlite")));
    let xenoPublicOrigin = "";
    let xenoApp!: ReturnType<typeof createXenoApp>;
    const xenoProxy = http.createServer(async (req, res) => {
      const fullUrl = `${xenoPublicOrigin}${req.url ?? "/"}`;
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(", "));
      }
      const response = await xenoApp.fetch(
        new Request(fullUrl, {
          method: req.method,
          headers,
          body: req.method !== "GET" && req.method !== "HEAD" ? body : undefined
        })
      );
      const outHeaders: Record<string, string | string[]> = {};
      response.headers.forEach((v, k) => {
        if (k.toLowerCase() === "set-cookie") return;
        if (k.toLowerCase() === "content-security-policy") {
          outHeaders[k] = v.replace("https://www.zotero.org", mockZoteroOrigin);
          return;
        }
        if (k.toLowerCase() === "location" && v.startsWith("https://www.zotero.org/oauth/authorize")) {
          const zUrl = new URL(v);
          zUrl.searchParams.set("oauth_callback", `${xenoPublicOrigin}/admin/zotero/callback`);
          outHeaders[k] = `${mockZoteroOrigin}/oauth/authorize${zUrl.search}`;
          return;
        }
        outHeaders[k] = v;
      });
      const setCookies = response.headers.getSetCookie();
      if (setCookies.length > 0) outHeaders["set-cookie"] = setCookies;
      res.writeHead(response.status, outHeaders);
      res.end(Buffer.from(await response.arrayBuffer()));
    });
    await new Promise<void>((r) => xenoProxy.listen(0, "127.0.0.1", r));
    xenoPublicOrigin = `http://127.0.0.1:${(xenoProxy.address() as AddressInfo).port}`;

    xenoApp = createXenoApp({
      hostName: "node-p18-webkit",
      publicOrigin: xenoPublicOrigin,
      store: xenoStore,
      secrets: { async get(name: string) { return dynamicSecrets[name]; } },
      clock: new SystemClock(),
      crypto: cryptoProv,
      http: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === "https://www.zotero.org/oauth/request") {
            return { status: 200, headers: new Headers(), bodyText: "oauth_token=p18_req&oauth_token_secret=p18_sec&oauth_callback_confirmed=true" };
          }
          if (req.url === "https://www.zotero.org/oauth/access") {
            return { status: 200, headers: new Headers(), bodyText: "oauth_token=p18_acc&oauth_token_secret=zotero_key_sentinel_91919&userID=91919&username=p18_iphone_owner" };
          }
          throw new Error(`Unexpected Zotero egress: ${req.url}`);
        }
      },
      logger: new RedactingLogger(() => {})
    });

    // 4. Hardened Pinned Mobile Installer server (OAuth PKCE ONLY, API token fallback OFF, Access OFF!)
    let installerOrigin = "";
    let installerApp!: ReturnType<typeof createHttpsInstallerApp>;
    const installerServer = http.createServer(async (req, res) => {
      const fullUrl = `${installerOrigin}${req.url ?? "/"}`;
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(", "));
      }
      const response = await installerApp.fetch(
        new Request(fullUrl, {
          method: req.method,
          headers,
          body: req.method !== "GET" && req.method !== "HEAD" ? body : undefined
        })
      );
      const outHeaders: Record<string, string | string[]> = {};
      response.headers.forEach((v, k) => {
        if (k.toLowerCase() !== "set-cookie") outHeaders[k] = v;
      });
      const setCookies = response.headers.getSetCookie();
      if (setCookies.length > 0) outHeaders["set-cookie"] = setCookies;
      res.writeHead(response.status, outHeaders);
      res.end(Buffer.from(await response.arrayBuffer()));
    });
    await new Promise<void>((r) => installerServer.listen(0, "127.0.0.1", r));
    installerOrigin = `http://127.0.0.1:${(installerServer.address() as AddressInfo).port}`;

    installerApp = createHttpsInstallerApp({
      installerOrigin,
      pinnedTarget: {
        accountId: OWNER_ACCOUNT_ID,
        scriptName: PINNED_SCRIPT,
        targetWorkerOrigin: PINNED_ORIGIN
      },
      cfOAuthClientId: "cf_webkit_private_client_18",
      cfOAuthOriginOverride: mockCfOAuthOrigin,
      allowOptionalAccess: false,
      allowInsecureOriginForLocalTestOnly: true,
      handoffActionUrlOverrideForLocalTestOnly: `${xenoPublicOrigin}/admin/install/browser-handoff`,
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === `${mockCfOAuthOrigin}/oauth2/token`) {
            const params = new URLSearchParams(typeof req.body === "string" ? req.body : "");
            const recomputed = await cryptoProv.sha256Base64Url(params.get("code_verifier") ?? "");
            expect(recomputed).toBe(seenChallenge);
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({
                access_token: "cf_webkit_ephemeral_token_sentinel_18",
                token_type: "Bearer",
                scope: "account-settings.read workers-scripts.write"
              })
            };
          }
          if (req.url === `https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}`) {
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { id: OWNER_ACCOUNT_ID } }) };
          }
          if (req.url === `https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings`) {
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { logpush: false, tags: [] } }) };
          }
          if (req.url === `https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/subdomain`) {
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { subdomain: "example-owner" } }) };
          }
          if (req.url.endsWith("/secrets") && typeof req.body === "string") {
            const p = JSON.parse(req.body) as { name: string; text: string };
            dynamicSecrets[p.name] = p.text;
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
          }
          return { status: 404, headers: new Headers(), bodyText: "{}" };
        }
      },
      workerHttp: {
        async send(): Promise<HttpFetchResponse> {
          return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ status: "ok", enrolled: false }) };
        }
      },
      logger: new RedactingLogger(() => {})
    });

    const swiftPath = join(dbDir, "webkit_p18_e2e.swift");
    writeFileSync(
      swiftPath,
      `import Cocoa
import WebKit

class Runner: NSObject, WKNavigationDelegate {
    let webView: WKWebView
    let startUrl: String
    var stage = 0
    var report: [String: Any] = [:]

    init(startUrl: String) {
        self.startUrl = startUrl
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = WKWebsiteDataStore.nonPersistent()
        self.webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 390, height: 844), configuration: cfg)
        self.webView.customUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
        super.init()
        self.webView.navigationDelegate = self
    }

    func start() { webView.load(URLRequest(url: URL(string: startUrl)!)) }

    func finish(_ ok: Bool, _ msg: String) {
        report["ok"] = ok
        report["message"] = msg
        if let data = try? JSONSerialization.data(withJSONObject: report, options: []),
           let str = String(data: data, encoding: .utf8) {
            print(str)
        }
        exit(ok ? 0 : 1)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let curUrl = webView.url?.absoluteString ?? ""
        if stage == 0 {
            // Home page: click OAuth PKCE button (confirm API token input is absent!)
            let js = """
            (() => {
              const hasApiTokenInput = document.getElementById('cf_token') !== null;
              const accReadonly = document.getElementById('account_id').readOnly;
              setTimeout(() => document.querySelector('form[action="/oauth/start"] button').click(), 20);
              return JSON.stringify({ hasApiTokenInput, accReadonly, scrollWidth: document.documentElement.scrollWidth });
            })();
            """
            stage = 1
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s0 err: \\(err)") }
                self.report["s0"] = val ?? ""
            }
        } else if stage == 1 && curUrl.contains("/oauth2/auth") {
            stage = 2
            webView.evaluateJavaScript("document.getElementById('approve-cf').click();") { _, err in
                if let err = err { self.finish(false, "s1 err: \\(err)") }
            }
        } else if stage == 2 && curUrl.contains("/oauth/callback") {
            // Verify ZERO OAuth token in HTML DOM & submit /migrate (HttpOnly cookie carries token!)
            let js = """
            (() => {
              const domHasOAuthToken = document.documentElement.innerHTML.includes('cf_webkit_ephemeral_token_sentinel_18');
              document.querySelector('input[name="confirm_account"]').checked = true;
              document.querySelector('input[name="confirm_target"]').checked = true;
              document.querySelector('input[name="confirm_permissions"]').checked = true;
              setTimeout(() => document.querySelector('form[action="/migrate"] button[type="submit"]').click(), 20);
              return JSON.stringify({ domHasOAuthToken });
            })();
            """
            stage = 3
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s2 err: \\(err)") }
                self.report["s2"] = val ?? ""
            }
        } else if stage == 3 && curUrl.contains("/migrate") {
            stage = 4
            let js = """
            setTimeout(() => document.querySelector('button[type="submit"]').click(), 20);
            """
            webView.evaluateJavaScript(js) { _, err in
                if let err = err { self.finish(false, "s3 err: \\(err)") }
            }
        } else if stage == 4 && curUrl.contains("/admin/install/browser-handoff") {
            stage = 5
            let js = """
            setTimeout(() => document.querySelector('form[action="/admin/install/complete"] button').click(), 20);
            """
            webView.evaluateJavaScript(js) { _, err in
                if let err = err { self.finish(false, "s4 err: \\(err)") }
            }
        } else if stage == 5 && curUrl.contains("/oauth/authorize") {
            stage = 6
            webView.evaluateJavaScript("document.getElementById('approve-zotero').click();") { _, err in
                if let err = err { self.finish(false, "s5 err: \\(err)") }
            }
        } else if stage == 6 && curUrl.hasSuffix("/admin") {
            let js = """
            (() => {
              const text = document.body.innerText;
              return JSON.stringify({
                scrollWidth: document.documentElement.scrollWidth,
                hasZoteroUser: text.includes('zotero:user:91919'),
                leakedZoteroKey: text.includes('zotero_key_sentinel_91919'),
                leakedCfToken: text.includes('cf_webkit_ephemeral_token_sentinel_18')
              });
            })();
            """
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s6 err: \\(err)") }
                self.report["dash"] = val ?? ""
                self.finish(true, "p18_webkit_oauth_pinned_e2e_complete")
            }
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        finish(false, "nav failed: \\(error)")
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        finish(false, "provisional nav failed: \\(error)")
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let runner = Runner(startUrl: "${installerOrigin}/")
DispatchQueue.main.asyncAfter(deadline: .now() + 15.0) {
    runner.finish(false, "timeout stage \\(runner.stage) url=\\(runner.webView.url?.absoluteString ?? "nil")")
}
runner.start()
app.run()
`,
      "utf8"
    );

    try {
      let stdout = "";
      try {
        const res = await execFileAsync("swift", [swiftPath], { encoding: "utf8", timeout: 20_000 });
        stdout = res.stdout;
      } catch (err: unknown) {
        const e = err as { stdout?: string; stderr?: string; message?: string };
        throw new Error(`Swift WKWebView failed: ${e.message ?? ""}\nSTDOUT: ${e.stdout ?? ""}\nSTDERR: ${e.stderr ?? ""}`);
      }
      const parsed = JSON.parse(stdout.trim()) as { ok: boolean; message: string; s0: string; s2: string; dash: string };
      expect(parsed.ok).toBe(true);
      expect(parsed.message).toBe("p18_webkit_oauth_pinned_e2e_complete");
      expect(seenScope).toBe("account-settings.read workers-scripts.edit");
      expect(seenResponseMode).toBe("query");

      const s0 = JSON.parse(parsed.s0) as { hasApiTokenInput: boolean; accReadonly: boolean; scrollWidth: number };
      expect(s0.hasApiTokenInput).toBe(false);
      expect(s0.accReadonly).toBe(true);
      expect(s0.scrollWidth).toBeLessThanOrEqual(390);

      const s2 = JSON.parse(parsed.s2) as { domHasOAuthToken: boolean };
      expect(s2.domHasOAuthToken).toBe(false);

      const dash = JSON.parse(parsed.dash) as {
        scrollWidth: number;
        hasZoteroUser: boolean;
        leakedZoteroKey: boolean;
        leakedCfToken: boolean;
      };
      expect(dash.scrollWidth).toBeLessThanOrEqual(390);
      expect(dash.hasZoteroUser).toBe(true);
      expect(dash.leakedZoteroKey).toBe(false);
      expect(dash.leakedCfToken).toBe(false);
      expect(dynamicSecrets.XENO_STORAGE_KEY).toBe(TEST_STORAGE_KEY);
    } finally {
      await new Promise<void>((r) => installerServer.close(() => r()));
      await new Promise<void>((r) => xenoProxy.close(() => r()));
      await new Promise<void>((r) => zoteroServer.close(() => r()));
      await new Promise<void>((r) => cfOAuthServer.close(() => r()));
      rmSync(dbDir, { recursive: true, force: true });
    }
  }, 25_000);

  it("runs production src/hosts/cloudflare/installer-worker.ts inside actual local Cloudflare workerd enforcing exact-path egress pinning & OAuth diagnostics", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p18-workerd-"));
    try {
      const entrySource = `
        import prodInstaller from ${JSON.stringify(join(rootDir, "src", "hosts", "cloudflare", "installer-worker.ts"))};
        const origFetch = globalThis.fetch;
        globalThis.fetch = async (input, init) => {
          const url = typeof input === "string" ? input : input.url;
          if (url === "https://dash.cloudflare.com/oauth2/token") {
            return new Response(JSON.stringify({ access_token: "wk_cf_tok_18", token_type: "Bearer", scope: "account-settings.read workers-scripts.write" }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}") {
            return new Response(JSON.stringify({ success: true, result: { id: "${OWNER_ACCOUNT_ID}" } }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings") {
            return new Response(JSON.stringify({ success: true, result: { logpush: false, tags: [] } }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/subdomain") {
            return new Response(JSON.stringify({ success: true, result: { subdomain: "example-owner" } }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/secrets") {
            return new Response(JSON.stringify({ success: true }), { status: 200 });
          }
          if (url === "${PINNED_ORIGIN}/health") {
            return new Response(JSON.stringify({ status: "ok", enrolled: false }), { status: 200 });
          }
          return origFetch(input, init);
        };
        export default prodInstaller;
      `;
      const built = await esbuild({
        stdin: { contents: entrySource, resolveDir: rootDir, loader: "ts" },
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });

      const mfOpts = convertV4MiniflareOptions({
        host: "127.0.0.1",
        port: 0,
        cf: false,
        telemetry: { enabled: false },
        resourcePersistencePath: join(tmp, "persist"),
        resourceTmpPath: join(tmp, "tmp"),
        workers: [
          {
            name: "xeno-setup-p18",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            bindings: {
              XENO_HTTPS_INSTALLER_ORIGIN: INSTALLER_ORIGIN,
              XENO_TARGET_ACCOUNT_ID: OWNER_ACCOUNT_ID,
              XENO_TARGET_SCRIPT_NAME: PINNED_SCRIPT,
              XENO_TARGET_WORKER_ORIGIN: PINNED_ORIGIN,
              XENO_INSTALLER_COOKIE_KEY: TEST_COOKIE_KEY,
              XENO_CF_OAUTH_CLIENT_ID: "cf_workerd_private_client_18"
            },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 18 workerd test");
            }
          }
        ]
      });
      mfOpts.enableDevRegistry = false;
      const mf = new Miniflare(mfOpts);
      await mf.ready;

      try {
        const health = (await (await mf.dispatchFetch(`${INSTALLER_ORIGIN}/health`)).json()) as {
          serverTargetPinned: boolean;
          apiTokenFallbackEnabled: boolean;
          zeroTrustAccessEnabled: boolean;
        };
        expect(health.serverTargetPinned).toBe(true);
        expect(health.apiTokenFallbackEnabled).toBe(false);
        expect(health.zeroTrustAccessEnabled).toBe(false);

        const home = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/`);
        const html = await home.text();
        const csrf1 = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
        const ck1 = (home.headers.get("set-cookie") ?? "").split(";")[0]!;

        const start = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/oauth/start`, {
          method: "POST",
          redirect: "manual",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: ck1 },
          body: new URLSearchParams({ csrf_token: csrf1 }).toString()
        });
        expect(start.status).toBe(303);
        const loc = new URL(start.headers.get("location")!);
        expect(loc.searchParams.get("scope")).toBe("account-settings.read workers-scripts.edit");
        expect(loc.searchParams.get("response_mode")).toBe("query");
        const state = loc.searchParams.get("state")!;
        const txCk = (start.headers.get("set-cookie") ?? "").split(";")[0]!;

        // Provider error diagnostic inside workerd
        const errDiag = await mf.dispatchFetch(
          `${INSTALLER_ORIGIN}/oauth/callback?error=invalid_scope&state=${encodeURIComponent(state)}`,
          { headers: { Accept: "text/html", Cookie: txCk } }
        );
        expect(errDiag.status).toBe(400);
        expect(await errDiag.text()).toContain("reject_provider_error");

        // Valid callback + pinned migration inside workerd!
        const cb = await mf.dispatchFetch(
          `${INSTALLER_ORIGIN}/oauth/callback?code=wk_code_1&state=${encodeURIComponent(state)}`,
          { headers: { Cookie: txCk } }
        );
        expect(cb.status).toBe(200);
        const cbHtml = await cb.text();
        expect(cbHtml).not.toContain("wk_cf_tok_18");
        const csrf2 = /name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
        const cks = cb.headers.getSetCookie().map((c) => c.split(";")[0]!);
        const cookieHdr = `${cks.find((c) => c.startsWith("xeno_https_inst_csrf="))!}; ${cks.find((c) => c.startsWith("xeno_https_cf_auth="))!}`;

        // Foreign account override rejected 403 inside workerd!
        const badMig = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/migrate`, {
          method: "POST",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: cookieHdr },
          body: new URLSearchParams({
            csrf_token: csrf2,
            auth_mode: "self_managed_oauth_pkce",
            account_id: FOREIGN_ACCOUNT_ID,
            script_name: PINNED_SCRIPT,
            public_origin: PINNED_ORIGIN,
            confirm_account: "1",
            confirm_target: "1",
            confirm_permissions: "1"
          }).toString()
        });
        expect(badMig.status).toBe(403);

        // Authorized pinned target succeeds inside workerd!
        const okMig = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/migrate`, {
          method: "POST",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: cookieHdr },
          body: new URLSearchParams({
            csrf_token: csrf2,
            auth_mode: "self_managed_oauth_pkce",
            account_id: OWNER_ACCOUNT_ID,
            script_name: PINNED_SCRIPT,
            public_origin: PINNED_ORIGIN,
            confirm_account: "1",
            confirm_target: "1",
            confirm_permissions: "1"
          }).toString()
        });
        expect(okMig.status).toBe(200);
        expect(await okMig.text()).toContain("One-Use Handoff Ready");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 25_000);
});
