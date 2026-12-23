/**
 * XENO / XENOMORPH — Phase 15 Live Browser-Bound Handoff, Cookie Continuity, Non-Destructive
 * Existing Worker Recovery & Dual-Host `workerd` Tests.
 *
 * Covers:
 *   1. LIVE HEADLESS MOZILLA FIREFOX 162 full end-to-end zero-CLI Zotero enrollment:
 *      Local Loopback Installer -> POST /admin/install/browser-handoff (POST body, zero URL secret)
 *      -> Stage-2 same-origin POST /admin/install/complete (`xeno_form_bind` cookie)
 *      -> Zotero OAuth 1.0a login/approve (`xeno_oauth1_bind` cookie preserved in Firefox!)
 *      -> GET /admin/zotero/callback -> authenticated GET /admin dashboard (`xeno_owner_session` cookie)!
 *   2. Adversarial security matrix: rejects foreign non-loopback Origin, Origin: null, URL query
 *      secrets, Stage-1 handoff replay, Stage-2 CSRF replay, and cross-origin direct POST to
 *      /admin/install/complete (strict same-origin CSRF never weakened!).
 *   3. Non-destructive existing-worker recovery (`recoverExistingWorkerHandoff` + local installer
 *      POST /prepare-recovery): updates ONLY `XENO_INSTALL_HANDOFF_HASH`, preserves existing
 *      `XENO_STORAGE_KEY` & Zotero secrets, zero script redeploy, zero DELETE, and refuses
 *      already-enrolled Workers (409).
 *   4. Dual-host real local Cloudflare `workerd` (Miniflare 5 + DO SQLite) E2E verifying exact
 *      browser cookie chain (`xeno_form_bind` -> `xeno_oauth1_bind` -> `xeno_owner_session`)
 *      and replay rejection inside real `workerd` DO SQLite.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import * as esbuild from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLOUDFLARE_API_ORIGIN,
  NodeSqliteDriver,
  RecordSecretStore,
  RedactingLogger,
  SqlAtomicStateStore,
  WebCryptoProvider,
  ZeroCliCloudflareDeployer,
  createXenoApp,
  generateAutoInstallSecrets,
  startLocalZeroCliInstallerServer,
  startNodeXenoHost,
  type HttpFetchRequest,
  type HttpFetchResponse,
  type HttpTransport
} from "../src/index.js";

const REPO_ROOT = resolve(process.cwd());
const STORAGE_KEY_HEX = "77".repeat(32);
const FIREFOX_BIN = "/Applications/Firefox.app/Contents/MacOS/firefox";

async function getFreePort(): Promise<number> {
  const s = http.createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
  const p = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return p;
}

async function runHeadlessFirefoxUrl(url: string, waitUntil: () => boolean, timeoutMs = 20_000): Promise<void> {
  const profileDir = mkdtempSync(join(tmpdir(), "xeno-p15-ff-"));
  const ff = spawn(
    FIREFOX_BIN,
    ["--headless", "--no-remote", "--profile", profileDir, url],
    { stdio: "ignore" }
  );
  const exitP = new Promise<void>((r) => ff.once("exit", () => r()));
  const deadline = Date.now() + timeoutMs;
  try {
    while (!waitUntil() && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
    }
  } finally {
    ff.kill("SIGKILL");
    await exitP;
    try {
      rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup race
    }
  }
}

describe("Phase 15: Real browser-bound automatic handoff, cookie continuity & non-destructive recovery", () => {
  it("completes full live Firefox 162 browser-bound Zotero OAuth 1.0a enrollment & lands on authenticated /admin dashboard with zero manual token copy/paste", async () => {
    if (!existsSync(FIREFOX_BIN)) {
      return;
    }

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p15-firefox-e2e-"));
    try {
      const crypto = new WebCryptoProvider();
      const auto = await generateAutoInstallSecrets(crypto);
      const xenoPort = await getFreePort();
      const proxyPort = await getFreePort();
      const xenoOrigin = `http://127.0.0.1:${proxyPort}`;

      // 1. Mock Zotero web authorize screen (runs locally so Firefox never touches real internet)
      let zoteroApproveHit = false;
      const mockZoteroWeb = http.createServer((req, res) => {
        const u = new URL(req.url ?? "/", "http://127.0.0.1");
        if (u.pathname === "/oauth/authorize") {
          const tok = u.searchParams.get("oauth_token") ?? "";
          zoteroApproveHit = true;
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end(`<!doctype html><html><body>
            <h1>Mock Zotero Login &amp; Authorize</h1>
            <a id="approve" href="${xenoOrigin}/admin/zotero/callback?oauth_token=${encodeURIComponent(tok)}&oauth_verifier=zot_ver_p15">Approve</a>
            <script>document.getElementById("approve").click();</script>
          </body></html>`);
          return;
        }
        res.writeHead(404);
        res.end();
      });
      await new Promise<void>((r) => mockZoteroWeb.listen(0, "127.0.0.1", () => r()));
      const zotPort = (mockZoteroWeb.address() as AddressInfo).port;

      // 2. Real XENO Host with Zotero OAuth 1.0a adapter (owner NOT enrolled yet!)
      const mockZoteroApi: HttpTransport = {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === "https://www.zotero.org/oauth/request") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText: "oauth_token=zot_req_p15&oauth_token_secret=zot_req_sec_p15&oauth_callback_confirmed=true"
            };
          }
          if (req.url === "https://www.zotero.org/oauth/access") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText:
                "oauth_token=ACCESS_ID_NOT_KEY&oauth_token_secret=REAL_ZOTERO_API_KEY_P15&userID=88888&username=junhu_owner"
            };
          }
          throw new Error(`Unexpected outbound call: ${req.url}`);
        }
      };

      const runningXeno = await startNodeXenoHost({
        publicOrigin: xenoOrigin,
        host: "127.0.0.1",
        port: xenoPort,
        dbPath: join(tmp, "xeno.sqlite"),
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: STORAGE_KEY_HEX,
          XENO_INSTALL_HANDOFF_HASH: auto.handoffTokenHash,
          ZOTERO_CONSUMER_KEY: "zck_p15",
          ZOTERO_CONSUMER_SECRET: "zcs_p15"
        }),
        http: mockZoteroApi,
        logger: new RedactingLogger(() => {})
      });

      // Transparent proxy in front of XENO that ONLY:
      //   (a) forwards real Firefox cookies/Origin verbatim to XENO,
      //   (b) clicks the Stage-2 "Sign in with Zotero" confirmation button in Firefox,
      //   (c) rewrites Location: https://www.zotero.org/oauth/authorize -> local mockZoteroWeb,
      //   (d) records landing on authenticated GET /admin (status 200)!
      let stage1SawUrlQuery = true;
      let stage2OriginObserved: string | null = null;
      let callbackHadOauth1Cookie = false;
      let landedOnAdminDashboard = false;
      let adminDashboardHtml = "";

      const xenoProxy = http.createServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? "/", xenoOrigin);
        if (req.method === "POST" && reqUrl.pathname === "/admin/install/browser-handoff") {
          stage1SawUrlQuery = reqUrl.search.length > 0;
        }
        if (req.method === "POST" && reqUrl.pathname === "/admin/install/complete") {
          stage2OriginObserved = req.headers.origin ?? null;
        }
        if (req.method === "GET" && reqUrl.pathname === "/admin/zotero/callback") {
          callbackHadOauth1Cookie = (req.headers.cookie ?? "").includes("xeno_oauth1_bind=");
        }
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        const bodyBuf = Buffer.concat(chunks);

        const fwdHeaders: Record<string, string | string[]> = {};
        for (const [k, v] of Object.entries(req.headers)) {
          if (!v) continue;
          fwdHeaders[k] = v;
        }
        fwdHeaders.host = `127.0.0.1:${proxyPort}`;

        const up = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string }>(
          (resolveUp, rejectUp) => {
            const pReq = http.request(
              {
                hostname: "127.0.0.1",
                port: xenoPort,
                path: req.url ?? "/",
                method: req.method,
                headers: fwdHeaders
              },
              (pRes) => {
                const rChunks: Buffer[] = [];
                pRes.on("data", (d) => rChunks.push(d as Buffer));
                pRes.on("end", () =>
                  resolveUp({
                    status: pRes.statusCode ?? 500,
                    headers: pRes.headers,
                    text: Buffer.concat(rChunks).toString("utf8")
                  })
                );
              }
            );
            pReq.on("error", rejectUp);
            if (req.method !== "GET" && req.method !== "HEAD") pReq.write(bodyBuf);
            pReq.end();
          }
        );

        const outHeaders: Record<string, string | string[]> = {};
        for (const [k, v] of Object.entries(up.headers)) {
          if (v === undefined) continue;
          const lk = k.toLowerCase();
          if (lk === "content-length" || lk === "transfer-encoding") continue;
          if (lk === "content-security-policy" && reqUrl.pathname === "/admin/install/browser-handoff") continue;
          if (lk === "location" && typeof v === "string" && v.startsWith("https://www.zotero.org/oauth/authorize")) {
            outHeaders[k] = v.replace("https://www.zotero.org", `http://127.0.0.1:${zotPort}`);
            continue;
          }
          outHeaders[k] = v;
        }

        let text = up.text;
        if (req.method === "POST" && reqUrl.pathname === "/admin/install/browser-handoff" && up.status === 200) {
          // Simulate user clicking "Sign in with Zotero to Bind Owner" on Stage-2 confirmation screen
          text = text.replace(
            "</body>",
            `<script>document.querySelector('form[action="/admin/install/complete"]').submit();</script></body>`
          );
        }
        if (req.method === "GET" && reqUrl.pathname === "/admin" && up.status === 200) {
          adminDashboardHtml = text;
          landedOnAdminDashboard = true;
        }
        res.writeHead(up.status, outHeaders);
        res.end(text);
      });
      await new Promise<void>((r) => xenoProxy.listen(proxyPort, "127.0.0.1", () => r()));

      // 3. Real User-Owned Local Installer Server on a SEPARATE loopback port!
      const installer = await startLocalZeroCliInstallerServer({
        port: 0,
        autoSubmitHandoff: true,
        initialHandoff: {
          workerOrigin: xenoOrigin,
          mcpResource: `${xenoOrigin}/mcp`,
          zoteroCallbackUrl: `${xenoOrigin}/admin/zotero/callback`,
          handoffActionUrl: `${xenoOrigin}/admin/install/browser-handoff`,
          handoffToken: auto.handoffToken,
          handoffExpiresAtMs: Date.now() + 900_000,
          preservedExistingSecrets: true,
          createdFreshScript: false
        },
        logger: new RedactingLogger(() => {})
      });

      try {
        // Launch REAL Firefox 162 at the local installer URL -> zero token copy/paste!
        await runHeadlessFirefoxUrl(installer.listenUrl, () => landedOnAdminDashboard);

        expect(stage1SawUrlQuery).toBe(false);
        expect(stage2OriginObserved).toBe(xenoOrigin);
        expect(zoteroApproveHit).toBe(true);
        expect(callbackHadOauth1Cookie).toBe(true);
        expect(landedOnAdminDashboard).toBe(true);
        expect(adminDashboardHtml).toContain("zotero:user:88888");
        expect(adminDashboardHtml).not.toContain("REAL_ZOTERO_API_KEY_P15");
        expect(adminDashboardHtml).not.toContain(auto.handoffToken);

        const boundOwner = await runningXeno.store.getOwner();
        expect(boundOwner?.principal).toBe("zotero:user:88888");
        expect(boundOwner?.zoteroUserId).toBe("88888");

        // Replaying the same handoff token after binding fails closed with 409 already_enrolled!
        const replay = await fetch(`${xenoOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: installer.listenUrl
          },
          body: new URLSearchParams({ handoff_token: auto.handoffToken }).toString()
        });
        expect(replay.status).toBe(409);
      } finally {
        await installer.close();
        await new Promise<void>((r) => xenoProxy.close(() => r()));
        await runningXeno.close();
        await new Promise<void>((r) => mockZoteroWeb.close(() => r()));
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);

  it("enforces adversarial CSRF, origin, URL-secret, and replay defenses on browser-handoff & complete endpoints", async () => {
    const origin = "https://xeno-live.example.workers.dev";
    const crypto = new WebCryptoProvider();
    const auto = await generateAutoInstallSecrets(crypto);
    const store = new SqlAtomicStateStore(new NodeSqliteDriver(":memory:"));

    const app = createXenoApp({
      hostName: "cf-adv",
      publicOrigin: origin,
      store,
      secrets: new RecordSecretStore({
        XENO_STORAGE_KEY: STORAGE_KEY_HEX,
        XENO_INSTALL_HANDOFF_HASH: auto.handoffTokenHash,
        ZOTERO_CONSUMER_KEY: "zck",
        ZOTERO_CONSUMER_SECRET: "zcs"
      }),
      clock: { nowMs: () => 1_770_000_000_000 },
      crypto,
      http: {
        async send(req) {
          if (req.url === "https://www.zotero.org/oauth/request") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText: "oauth_token=rt1&oauth_token_secret=rs1&oauth_callback_confirmed=true"
            };
          }
          throw new Error(`Unexpected: ${req.url}`);
        }
      },
      logger: new RedactingLogger(() => {})
    });

    const body = new URLSearchParams({ handoff_token: auto.handoffToken }).toString();

    // 1. Foreign non-loopback origin rejected 403
    const evilOrigin = await app.fetch(
      new Request(`${origin}/admin/install/browser-handoff`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "https://evil.example" },
        body
      })
    );
    expect(evilOrigin.status).toBe(403);

    // 2. Origin: null rejected 403
    const nullOrigin = await app.fetch(
      new Request(`${origin}/admin/install/browser-handoff`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "null" },
        body
      })
    );
    expect(nullOrigin.status).toBe(403);

    // 3. URL query secret rejected 400
    const urlQuery = await app.fetch(
      new Request(`${origin}/admin/install/browser-handoff?handoff_token=${auto.handoffToken}`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "http://127.0.0.1:4321" },
        body
      })
    );
    expect(urlQuery.status).toBe(400);

    // 4. Valid loopback Origin succeeds ONCE -> sets xeno_form_bind + returns CSRF form
    const okStage1 = await app.fetch(
      new Request(`${origin}/admin/install/browser-handoff`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "http://127.0.0.1:4321" },
        body
      })
    );
    expect(okStage1.status).toBe(200);
    expect(okStage1.headers.get("referrer-policy")).toBe("same-origin");
    const formCookie = (okStage1.headers.get("set-cookie") ?? "").split(";")[0]!;
    expect(formCookie).toContain("xeno_form_bind=");
    const html = await okStage1.text();
    const csrf = /name="csrf_token"\s+value="([^"]+)"/.exec(html)?.[1] ?? "";
    expect(csrf.length).toBeGreaterThan(10);

    // 5. Replaying handoff_token at Stage 1 fails closed 403 handoff_already_used!
    const replayStage1 = await app.fetch(
      new Request(`${origin}/admin/install/browser-handoff`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "http://127.0.0.1:4321" },
        body
      })
    );
    expect(replayStage1.status).toBe(403);
    expect(((await replayStage1.json()) as { error: string }).error).toBe("handoff_already_used");

    // 6. Stage 2 (/admin/install/complete) rejects EVEN loopback cross-origin (strict same-origin!)
    const crossStage2 = await app.fetch(
      new Request(`${origin}/admin/install/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "http://127.0.0.1:4321",
          Cookie: formCookie
        },
        body: new URLSearchParams({ csrf_token: csrf }).toString()
      })
    );
    expect(crossStage2.status).toBe(403);

    // 7. Stage 2 with exact same-origin succeeds -> sets xeno_oauth1_bind & redirects 303 to Zotero!
    const okStage2 = await app.fetch(
      new Request(`${origin}/admin/install/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: origin,
          "Sec-Fetch-Site": "same-origin",
          Cookie: formCookie
        },
        body: new URLSearchParams({ csrf_token: csrf }).toString()
      })
    );
    expect(okStage2.status).toBe(303);
    expect(okStage2.headers.get("location")).toContain("https://www.zotero.org/oauth/authorize?oauth_token=rt1");

    // 8. Replaying Stage-2 CSRF fails closed 403!
    const replayStage2 = await app.fetch(
      new Request(`${origin}/admin/install/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: origin,
          "Sec-Fetch-Site": "same-origin",
          Cookie: formCookie
        },
        body: new URLSearchParams({ csrf_token: csrf }).toString()
      })
    );
    expect(replayStage2.status).toBe(403);
  });

  it("recoverExistingWorkerHandoff preserves XENO_STORAGE_KEY & Zotero secrets without redeploying and refuses enrolled Workers", async () => {
    const accountId = "11223344556677889900aabbccddeeff";
    const scriptName = "xeno-mcp";
    const workerOrigin = "https://xeno-mcp.example-user.workers.dev";
    const cfCalls: Array<{ method: string; url: string; secretName?: string }> = [];
    let workerEnrolled = false;

    const cfHttp: HttpTransport = {
      async send(req) {
        let secretName: string | undefined;
        if (req.url.endsWith("/secrets") && req.body) {
          secretName = (JSON.parse(String(req.body)) as { name?: string }).name;
        }
        cfCalls.push({ method: req.method, url: req.url, secretName });
        return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
      }
    };
    const workerHttp: HttpTransport = {
      async send(req) {
        if (req.url === `${workerOrigin}/health`) {
          return {
            status: 200,
            headers: new Headers(),
            bodyText: JSON.stringify({ status: "ok", enrolled: workerEnrolled })
          };
        }
        throw new Error(`Unexpected worker call: ${req.url}`);
      }
    };

    const deployer = new ZeroCliCloudflareDeployer({
      auth: { mode: "scoped_api_token", apiToken: "cf_scoped_rec" },
      cfHttp,
      workerHttp,
      crypto: new WebCryptoProvider(),
      clock: { nowMs: () => 1_770_000_000_000 },
      logger: new RedactingLogger(() => {})
    });

    const prepared = await deployer.recoverExistingWorkerHandoff({
      accountId,
      scriptName,
      publicOrigin: workerOrigin,
      confirmation: { confirmedAccount: true, confirmedTarget: true, confirmedPermissions: true }
    });

    expect(prepared.preservedExistingSecrets).toBe(true);
    expect(prepared.createdFreshScript).toBe(false);
    expect(prepared.handoffActionUrl).toBe(`${workerOrigin}/admin/install/browser-handoff`);
    expect(prepared.handoffToken.startsWith("xeno_ih_")).toBe(true);

    // STRICTLY ONE Cloudflare API call: PUT .../secrets for XENO_INSTALL_HANDOFF_HASH ONLY!
    expect(cfCalls).toHaveLength(1);
    expect(cfCalls[0]).toEqual({
      method: "PUT",
      url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${accountId}/workers/scripts/${scriptName}/secrets`,
      secretName: "XENO_INSTALL_HANDOFF_HASH"
    });

    // Refuses to touch an already-enrolled Worker (409 already_enrolled)
    workerEnrolled = true;
    await expect(
      deployer.recoverExistingWorkerHandoff({
        accountId,
        scriptName,
        publicOrigin: workerOrigin,
        confirmation: { confirmedAccount: true, confirmedTarget: true, confirmedPermissions: true }
      })
    ).rejects.toThrow(/already has a bound owner/i);
    expect(cfCalls).toHaveLength(1);
  });

  it("executes two-stage browser handoff and Zotero cookie continuity inside real local Cloudflare workerd DO SQLite", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p15-workerd-"));
    try {
      const crypto = new WebCryptoProvider();
      const auto = await generateAutoInstallSecrets(crypto);
      const entryPath = join(tmp, "worker.ts");
      writeFileSync(
        entryPath,
        `
import { WebCryptoProvider } from ${JSON.stringify(join(REPO_ROOT, "src/core/crypto.ts"))};
import { RecordSecretStore, RedactingLogger, type HttpTransport } from ${JSON.stringify(join(REPO_ROOT, "src/core/runtime.ts"))};
import { SqlAtomicStateStore } from ${JSON.stringify(join(REPO_ROOT, "src/core/sql-store.ts"))};
import { DurableObjectSqlDriver } from ${JSON.stringify(join(REPO_ROOT, "src/hosts/cloudflare/do-sql-driver.ts"))};
import { createXenoApp } from ${JSON.stringify(join(REPO_ROOT, "src/server/app.ts"))};

export class Phase15DO {
  private readonly state: DurableObjectState;
  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const origin = "https://p15-workerd.example";
    const store = new SqlAtomicStateStore(new DurableObjectSqlDriver(this.state.storage));
    const mockZotero: HttpTransport = {
      async send(req) {
        if (req.url === "https://www.zotero.org/oauth/request") {
          return {
            status: 200, headers: new Headers(),
            bodyText: "oauth_token=w15_req&oauth_token_secret=w15_sec&oauth_callback_confirmed=true"
          };
        }
        if (req.url === "https://www.zotero.org/oauth/access") {
          return {
            status: 200, headers: new Headers(),
            bodyText: "oauth_token=ACC&oauth_token_secret=W15_API_KEY&userID=90001&username=w15_owner"
          };
        }
        return { status: 404, headers: new Headers(), bodyText: "" };
      }
    };

    const app = createXenoApp({
      hostName: "workerd-p15",
      publicOrigin: origin,
      store,
      secrets: new RecordSecretStore({
        XENO_STORAGE_KEY: ${JSON.stringify(STORAGE_KEY_HEX)},
        XENO_INSTALL_HANDOFF_HASH: ${JSON.stringify(auto.handoffTokenHash)},
        ZOTERO_CONSUMER_KEY: "wck",
        ZOTERO_CONSUMER_SECRET: "wcs"
      }),
      clock: { nowMs: () => 1_770_000_000_000 },
      crypto: new WebCryptoProvider(),
      http: mockZotero,
      logger: new RedactingLogger(() => {})
    });
    const headers = new Headers(request.headers);
    headers.set("host", new URL(request.url).host);
    return app.fetch(new Request(request, { headers }));
  }
}

export default {
  async fetch(request: Request, env: { P15_DO: DurableObjectNamespace }): Promise<Response> {
    return env.P15_DO.get(env.P15_DO.idFromName("p15-primary")).fetch(request);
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
            name: "xeno-p15-worker",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { P15_DO: { className: "Phase15DO", useSQLite: true } },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 15 workerd test");
            }
          }
        ]
      });
      opts.enableDevRegistry = false;
      const mf = new Miniflare(opts);
      await mf.ready;
      try {
        // Stage 1: loopback browser handoff
        const s1 = await mf.dispatchFetch("https://p15-workerd.example/admin/install/browser-handoff", {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: "http://127.0.0.1:4321"
          },
          body: new URLSearchParams({ handoff_token: auto.handoffToken }).toString()
        });
        expect(s1.status).toBe(200);
        const formCookie = (s1.headers.get("set-cookie") ?? "").split(";")[0]!;
        const s1Html = await s1.text();
        const csrf = /name="csrf_token"\s+value="([^"]+)"/.exec(s1Html)?.[1] ?? "";

        // Stage 2: same-origin complete -> sets xeno_oauth1_bind & redirects 303 to Zotero
        const s2 = await mf.dispatchFetch("https://p15-workerd.example/admin/install/complete", {
          method: "POST",
          redirect: "manual",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: "https://p15-workerd.example",
            "Sec-Fetch-Site": "same-origin",
            Cookie: formCookie
          },
          body: new URLSearchParams({ csrf_token: csrf }).toString()
        });
        expect(s2.status).toBe(303);
        const setCookiesS2 =
          typeof (s2.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === "function"
            ? (s2.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
            : [s2.headers.get("set-cookie") ?? ""];
        const oauth1Cookie = setCookiesS2
          .find((c) => c.startsWith("xeno_oauth1_bind="))!
          .split(";")[0]!;

        // Stage 3: Zotero callback with browser's xeno_oauth1_bind cookie -> binds owner & redirects /admin!
        const cb = await mf.dispatchFetch(
          "https://p15-workerd.example/admin/zotero/callback?oauth_token=w15_req&oauth_verifier=w15_ver",
          {
            method: "GET",
            redirect: "manual",
            headers: { Cookie: oauth1Cookie }
          }
        );
        expect(cb.status).toBe(303);
        expect(cb.headers.get("location")).toBe("/admin");
        const setCookiesCb =
          typeof (cb.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === "function"
            ? (cb.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
            : [cb.headers.get("set-cookie") ?? ""];
        const ownerSessionCookie = setCookiesCb
          .find((c) => c.startsWith("xeno_owner_session="))!
          .split(";")[0]!;

        // Stage 4: Authenticated /admin dashboard loads with owner bound!
        const admin = await mf.dispatchFetch("https://p15-workerd.example/admin", {
          headers: { Cookie: ownerSessionCookie }
        });
        expect(admin.status).toBe(200);
        const adminText = await admin.text();
        expect(adminText).toContain("zotero:user:90001");
        expect(adminText).not.toContain("W15_API_KEY");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
