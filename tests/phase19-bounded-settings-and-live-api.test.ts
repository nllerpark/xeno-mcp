/**
 * Phase 19 Tests — Targeted Live Fix for `upstream_response_too_large` & `.edit` OAuth Scopes:
 *   1. Realistic oversized (2.3 MiB) Worker script response regression:
 *      - Verifies `PinnedEgressTransport` keeps its exact 2 MiB size cap (NO bypass!).
 *      - Verifies pre-handoff verification uses bounded `GET .../script-settings` (~250 B JSON)
 *        instead of downloading the 2.2+ MiB Worker bundle.
 *      - Verifies an oversized >2 MiB response on `/script-settings` STILL fails closed with
 *        `upstream_response_too_large` and sanitized `stage: "verify_worker_script"` (both JSON &
 *        mobile HTML diagnostic card, zero secret leakage).
 *   2. Stage-specific sanitized error reporting across all 5 stages (`verify_account`,
 *      `verify_worker_script`, `verify_workers_subdomain`, `verify_worker_health`,
 *      `write_handoff_secrets`) including Cloudflare HTTP 200 `{ success: false }` secret rejection.
 *   3. Production `src/hosts/cloudflare/installer-worker.ts` in real local Cloudflare `workerd`:
 *      - Confirms exact-path egress blocks `GET .../workers/scripts/xeno-mcp` (script download)
 *        and permits ONLY `GET .../workers/scripts/xeno-mcp/script-settings`,
 *      - Confirms default live OAuth scopes `account-settings.read workers-scripts.edit` and
 *        end-to-end bounded migration preserving existing secrets.
 */

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import {
  PinnedEgressTransport,
  RedactingLogger,
  SystemClock,
  type HttpFetchRequest,
  type HttpFetchResponse
} from "../src/core/runtime.js";
import {
  CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES,
  DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES
} from "../src/installer/cloudflare-management-oauth.js";
import { createHttpsInstallerApp } from "../src/installer/https-installer.js";
import { CLOUDFLARE_API_ORIGIN } from "../src/installer/zero-cli.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const OWNER_ACCOUNT_ID = "aaaa1111bbbb2222cccc3333dddd4444";
const PINNED_SCRIPT = "xeno-mcp";
const PINNED_ORIGIN = "https://xeno-mcp.example-owner.workers.dev";
const INSTALLER_ORIGIN = "https://xeno-setup.example-owner.workers.dev";
const COOKIE_KEY = "a".repeat(64);

describe("Phase 19: Bounded /script-settings metadata check, oversized response regression & .edit scopes", () => {
  it("uses bounded /script-settings instead of 2.3 MiB script download while preserving PinnedEgressTransport 2 MiB size limit and stage-specific sanitized errors", async () => {
    expect(DEFAULT_CF_MANAGEMENT_OAUTH_SCOPES).toEqual([
      "account-settings.read",
      "workers-scripts.edit"
    ]);

    const cryptoProv = new WebCryptoProvider();
    let returnOversizedSettings = false;
    let rawScriptEndpointHit = false;
    const calledUrls: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calledUrls.push(`${init?.method ?? "GET"} ${url}`);

      if (url === "https://dash.cloudflare.com/oauth2/token") {
        return new Response(
          JSON.stringify({
            access_token: "cf_live_oauth_token_sentinel_p19",
            token_type: "Bearer",
            scope: "account-settings.read workers-scripts.edit"
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}`) {
        return new Response(
          JSON.stringify({ success: true, errors: [], messages: [], result: { id: OWNER_ACCOUNT_ID, name: "Owner" } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      // Realistic 2.3 MiB Worker bundle on the OLD /workers/scripts/<name> endpoint (must NEVER be called!)
      if (url === `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}`) {
        rawScriptEndpointHit = true;
        return new Response("x".repeat(2_300_000), { status: 200, headers: { "Content-Type": "application/javascript" } });
      }
      if (url === `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings`) {
        if (returnOversizedSettings) {
          // Simulate an adversarial >2 MiB response on /script-settings -> MUST still fail closed!
          return new Response(JSON.stringify({ success: true, result: { pad: "z".repeat(2_200_000) } }), {
            status: 200,
            headers: { "Content-Type": "application/json" }
          });
        }
        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            messages: [],
            result: { logpush: false, observability: { enabled: true }, tags: [], tail_consumers: [] }
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/subdomain`) {
        return new Response(
          JSON.stringify({ success: true, errors: [], messages: [], result: { subdomain: "example-owner" } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/secrets`) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { name: string; type: string };
        return new Response(
          JSON.stringify({ success: true, errors: [], messages: [], result: { name: body.name, type: body.type } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === `${PINNED_ORIGIN}/health`) {
        return new Response(JSON.stringify({ status: "ok", enrolled: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      return new Response("not found", { status: 404 });
    };

    // Real PinnedEgressTransport with default 2 MiB maxResponseBytes (NO bypass!) and exact-path rules
    const cfTransport = new PinnedEgressTransport({
      rules: [
        {
          origin: CLOUDFLARE_API_ORIGIN,
          exactPaths: [
            `/client/v4/accounts/${OWNER_ACCOUNT_ID}`,
            `/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/subdomain`,
            `/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings`,
            `/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/secrets`
          ]
        },
        ...CLOUDFLARE_MANAGEMENT_OAUTH_EGRESS_RULES
      ],
      fetchImpl: mockFetch
    });
    const workerTransport = new PinnedEgressTransport({
      rules: [{ origin: PINNED_ORIGIN, exactPaths: ["/health"] }],
      fetchImpl: mockFetch
    });

    // Confirm raw 2.3 MiB script endpoint is ALSO blocked at egress layer!
    await expect(
      cfTransport.send({
        url: `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}`,
        method: "GET"
      })
    ).rejects.toThrow(/not allowlisted/i);

    const installer = createHttpsInstallerApp({
      installerOrigin: INSTALLER_ORIGIN,
      pinnedTarget: {
        accountId: OWNER_ACCOUNT_ID,
        scriptName: PINNED_SCRIPT,
        targetWorkerOrigin: PINNED_ORIGIN
      },
      cfOAuthClientId: "cf_p19_private_client",
      cookieEncryptionKeyHex: COOKIE_KEY,
      allowOptionalAccess: false,
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: cfTransport,
      workerHttp: workerTransport,
      logger: new RedactingLogger(() => {})
    });

    const getAuthCookies = async () => {
      const home = await installer.fetch(new Request(`${INSTALLER_ORIGIN}/`));
      const html = await home.text();
      const csrf1 = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
      const ck1 = (home.headers.get("set-cookie") ?? "").split(";")[0]!;
      const st = await installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/oauth/start`, {
          method: "POST",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: ck1 },
          body: new URLSearchParams({ csrf_token: csrf1 }).toString()
        })
      );
      const loc = new URL(st.headers.get("location")!);
      expect(loc.searchParams.get("scope")).toBe("account-settings.read workers-scripts.edit");
      const state = loc.searchParams.get("state")!;
      const txCk = (st.headers.get("set-cookie") ?? "").split(";")[0]!;
      const cb = await installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=c_p19&state=${encodeURIComponent(state)}`, {
          headers: { Cookie: txCk }
        })
      );
      const cbHtml = await cb.text();
      const csrf2 = /name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
      const cks = cb.headers.getSetCookie().map((c) => c.split(";")[0]!);
      return {
        csrf: csrf2,
        cookie: `${cks.find((c) => c.startsWith("xeno_https_inst_csrf="))!}; ${cks.find((c) => c.startsWith("xeno_https_cf_auth="))!}`
      };
    };

    // 1. Oversized >2 MiB response on /script-settings MUST fail closed with stage: verify_worker_script!
    returnOversizedSettings = true;
    const s1 = await getAuthCookies();
    const oversizedJsonRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/migrate`, {
        method: "POST",
        headers: {
          Origin: INSTALLER_ORIGIN,
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: s1.cookie
        },
        body: new URLSearchParams({
          csrf_token: s1.csrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: OWNER_ACCOUNT_ID,
          script_name: PINNED_SCRIPT,
          public_origin: PINNED_ORIGIN,
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(oversizedJsonRes.status).toBe(502);
    const oversizedJson = (await oversizedJsonRes.json()) as { error: string; stage: string };
    expect(oversizedJson.error).toBe("upstream_response_too_large");
    expect(oversizedJson.stage).toBe("verify_worker_script");

    // Also verify HTML mobile diagnostic card renders stage cleanly without leaking OAuth token!
    const s1Html = await getAuthCookies();
    const oversizedHtmlRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/migrate`, {
        method: "POST",
        headers: {
          Origin: INSTALLER_ORIGIN,
          Accept: "text/html",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: s1Html.cookie
        },
        body: new URLSearchParams({
          csrf_token: s1Html.csrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: OWNER_ACCOUNT_ID,
          script_name: PINNED_SCRIPT,
          public_origin: PINNED_ORIGIN,
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(oversizedHtmlRes.status).toBe(502);
    const oversizedHtml = await oversizedHtmlRes.text();
    expect(oversizedHtml).toContain("upstream_response_too_large");
    expect(oversizedHtml).toContain("verify_worker_script");
    expect(oversizedHtml).not.toContain("cf_live_oauth_token_sentinel_p19");

    // 2. Normal bounded /script-settings response succeeds cleanly with ZERO download of 2.3 MiB bundle!
    returnOversizedSettings = false;
    const s2 = await getAuthCookies();
    const okRes = await installer.fetch(
      new Request(`${INSTALLER_ORIGIN}/migrate`, {
        method: "POST",
        headers: {
          Origin: INSTALLER_ORIGIN,
          Accept: "text/html",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: s2.cookie
        },
        body: new URLSearchParams({
          csrf_token: s2.csrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: OWNER_ACCOUNT_ID,
          script_name: PINNED_SCRIPT,
          public_origin: PINNED_ORIGIN,
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(okRes.status).toBe(200);
    expect(await okRes.text()).toContain("One-Use Handoff Ready");
    expect(rawScriptEndpointHit).toBe(false);
    expect(
      calledUrls.includes(
        `GET ${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings`
      )
    ).toBe(true);
  });

  it("reports sanitized stage-specific errors across all 5 verification/write stages including HTTP 200 { success: false } secret responses", async () => {
    const cryptoProv = new WebCryptoProvider();
    let failAt:
      | "verify_account"
      | "verify_worker_script"
      | "verify_workers_subdomain"
      | "verify_worker_health"
      | "write_handoff_secrets_false" = "verify_account";

    const installer = createHttpsInstallerApp({
      installerOrigin: INSTALLER_ORIGIN,
      pinnedTarget: {
        accountId: OWNER_ACCOUNT_ID,
        scriptName: PINNED_SCRIPT,
        targetWorkerOrigin: PINNED_ORIGIN
      },
      cfOAuthClientId: "cf_p19_stage_client",
      cookieEncryptionKeyHex: COOKIE_KEY,
      allowOptionalAccess: false,
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === "https://dash.cloudflare.com/oauth2/token") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ access_token: "cf_stage_tok", token_type: "Bearer" })
            };
          }
          if (req.url === `${CLOUDFLARE_API_ORIGIN}/client/v4/accounts/${OWNER_ACCOUNT_ID}`) {
            if (failAt === "verify_account") {
              return { status: 403, headers: new Headers(), bodyText: JSON.stringify({ success: false }) };
            }
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ success: true, result: { id: OWNER_ACCOUNT_ID } })
            };
          }
          if (req.url.endsWith("/script-settings")) {
            if (failAt === "verify_worker_script") {
              return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: false, result: null }) };
            }
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ success: true, result: { logpush: false } })
            };
          }
          if (req.url.endsWith("/workers/subdomain")) {
            if (failAt === "verify_workers_subdomain") {
              return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { subdomain: "wrong-subd" } }) };
            }
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { subdomain: "example-owner" } }) };
          }
          if (req.url.endsWith("/secrets")) {
            if (failAt === "write_handoff_secrets_false") {
              // HTTP 200 with Cloudflare envelope success: false MUST fail closed!
              return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: false, errors: [{ code: 10000 }] }) };
            }
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
          }
          return { status: 404, headers: new Headers(), bodyText: "{}" };
        }
      },
      workerHttp: {
        async send(): Promise<HttpFetchResponse> {
          if (failAt === "verify_worker_health") {
            return { status: 503, headers: new Headers(), bodyText: "unavailable" };
          }
          return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ status: "ok", enrolled: false }) };
        }
      },
      logger: new RedactingLogger(() => {})
    });

    const runMigrate = async () => {
      const h = await installer.fetch(new Request(`${INSTALLER_ORIGIN}/`));
      const html = await h.text();
      const c1 = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
      const ck1 = (h.headers.get("set-cookie") ?? "").split(";")[0]!;
      const st = await installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/oauth/start`, {
          method: "POST",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: ck1 },
          body: new URLSearchParams({ csrf_token: c1 }).toString()
        })
      );
      const state = new URL(st.headers.get("location")!).searchParams.get("state")!;
      const txCk = (st.headers.get("set-cookie") ?? "").split(";")[0]!;
      const cb = await installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/oauth/callback?code=c&state=${encodeURIComponent(state)}`, {
          headers: { Cookie: txCk }
        })
      );
      const cbHtml = await cb.text();
      const c2 = /name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
      const cks = cb.headers.getSetCookie().map((c) => c.split(";")[0]!);
      const cookie = `${cks.find((c) => c.startsWith("xeno_https_inst_csrf="))!}; ${cks.find((c) => c.startsWith("xeno_https_cf_auth="))!}`;
      return installer.fetch(
        new Request(`${INSTALLER_ORIGIN}/migrate`, {
          method: "POST",
          headers: {
            Origin: INSTALLER_ORIGIN,
            Accept: "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: cookie
          },
          body: new URLSearchParams({
            csrf_token: c2,
            auth_mode: "self_managed_oauth_pkce",
            account_id: OWNER_ACCOUNT_ID,
            script_name: PINNED_SCRIPT,
            public_origin: PINNED_ORIGIN,
            confirm_account: "1",
            confirm_target: "1",
            confirm_permissions: "1"
          }).toString()
        })
      );
    };

    const cases: Array<[typeof failAt, number, string, string]> = [
      ["verify_account", 403, "foreign_account_rejected", "verify_account"],
      ["verify_worker_script", 403, "target_worker_not_authorized", "verify_worker_script"],
      ["verify_workers_subdomain", 403, "target_subdomain_mismatch", "verify_workers_subdomain"],
      ["verify_worker_health", 502, "worker_health_check_failed", "verify_worker_health"],
      ["write_handoff_secrets_false", 502, "cloudflare_secret_provision_failed", "write_handoff_secrets"]
    ];

    for (const [mode, expectedStatus, expectedError, expectedStage] of cases) {
      failAt = mode;
      const res = await runMigrate();
      expect(res.status).toBe(expectedStatus);
      const body = (await res.json()) as { error: string; stage: string };
      expect(body.error).toBe(expectedError);
      expect(body.stage).toBe(expectedStage);
    }
  });

  it("verifies production installer-worker.ts in real local Cloudflare workerd against 2.3 MiB script source trap & bounded /script-settings", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p19-workerd-"));
    try {
      const entrySource = `
        import prodInstaller from ${JSON.stringify(join(rootDir, "src", "hosts", "cloudflare", "installer-worker.ts"))};
        const origFetch = globalThis.fetch;
        globalThis.fetch = async (input, init) => {
          const url = typeof input === "string" ? input : input.url;
          if (url === "https://dash.cloudflare.com/oauth2/token") {
            return new Response(JSON.stringify({ access_token: "wk_p19_tok", token_type: "Bearer", scope: "account-settings.read workers-scripts.edit" }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}") {
            return new Response(JSON.stringify({ success: true, result: { id: "${OWNER_ACCOUNT_ID}" } }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}") {
            return new Response("Y".repeat(2300000), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/script-settings") {
            return new Response(JSON.stringify({ success: true, result: { logpush: false, observability: { enabled: true }, tags: [] } }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/subdomain") {
            return new Response(JSON.stringify({ success: true, result: { subdomain: "example-owner" } }), { status: 200 });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${OWNER_ACCOUNT_ID}/workers/scripts/${PINNED_SCRIPT}/secrets") {
            return new Response(JSON.stringify({ success: true, result: { name: "ok", type: "secret_text" } }), { status: 200 });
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
            name: "xeno-setup-p19",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            bindings: {
              XENO_HTTPS_INSTALLER_ORIGIN: INSTALLER_ORIGIN,
              XENO_TARGET_ACCOUNT_ID: OWNER_ACCOUNT_ID,
              XENO_TARGET_SCRIPT_NAME: PINNED_SCRIPT,
              XENO_TARGET_WORKER_ORIGIN: PINNED_ORIGIN,
              XENO_INSTALLER_COOKIE_KEY: COOKIE_KEY,
              XENO_CF_OAUTH_CLIENT_ID: "cf_p19_workerd_client"
            },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 19 workerd test");
            }
          }
        ]
      });
      mfOpts.enableDevRegistry = false;
      const mf = new Miniflare(mfOpts);
      await mf.ready;

      try {
        const home = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/`);
        const html = await home.text();
        expect(home.headers.get("content-security-policy")).toContain("img-src 'self'");
        for (const [name, type] of [
          ["favicon.svg", "image/svg+xml"],
          ["favicon.ico", "image/vnd.microsoft.icon"],
          ["apple-touch-icon.png", "image/png"],
        ] as const) {
          expect(html).toContain(`href="/${name}"`);
          const icon = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/${name}`);
          expect(icon.status).toBe(200);
          expect(icon.headers.get("content-type")).toBe(type);
          expect(icon.headers.has("set-cookie")).toBe(false);
          expect(Buffer.from(await icon.arrayBuffer())).toEqual(readFileSync(join(rootDir, "public", name)));
        }
        expect((await mf.dispatchFetch("https://unconfigured.test/favicon.svg")).status).toBe(421);
        const csrf1 = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
        const ck1 = (home.headers.get("set-cookie") ?? "").split(";")[0]!;
        const start = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/oauth/start`, {
          method: "POST",
          redirect: "manual",
          headers: { Origin: INSTALLER_ORIGIN, "Content-Type": "application/x-www-form-urlencoded", Cookie: ck1 },
          body: new URLSearchParams({ csrf_token: csrf1 }).toString()
        });
        const loc = new URL(start.headers.get("location")!);
        expect(loc.searchParams.get("scope")).toBe("account-settings.read workers-scripts.edit");
        const state = loc.searchParams.get("state")!;
        const txCk = (start.headers.get("set-cookie") ?? "").split(";")[0]!;
        const cb = await mf.dispatchFetch(
          `${INSTALLER_ORIGIN}/oauth/callback?code=wk19&state=${encodeURIComponent(state)}`,
          { headers: { Cookie: txCk } }
        );
        const cbHtml = await cb.text();
        const csrf2 = /name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
        const cks = cb.headers.getSetCookie().map((c) => c.split(";")[0]!);
        const cookieHdr = `${cks.find((c) => c.startsWith("xeno_https_inst_csrf="))!}; ${cks.find((c) => c.startsWith("xeno_https_cf_auth="))!}`;

        const mig = await mf.dispatchFetch(`${INSTALLER_ORIGIN}/migrate`, {
          method: "POST",
          headers: {
            Origin: INSTALLER_ORIGIN,
            Accept: "text/html",
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: cookieHdr
          },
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
        expect(mig.status).toBe(200);
        expect(await mig.text()).toContain("One-Use Handoff Ready");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 25_000);
});
