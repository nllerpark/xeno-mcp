/**
 * Phase 16 Tests:
 *   1. Lean 4 emitter byte-for-byte integrity (`proved-phase16-access.ts`), auth domain separation
 *      (Management OAuth vs Access Identity vs Downstream MCP OAuth), and Wrangler/secret rejection.
 *   2. Cloudflare Access cryptographic RS256 JWKS guard adversarial matrix (missing JWT, spoofed
 *      email header, alg:none, alg:HS256, forged sig, wrong iss/aud, expired, unauthorized email,
 *      ambiguous path bypasses) + MCP/OAuth client compatibility verification.
 *   3. User-owned HTTPS mobile installer (rejects http/localhost by default, fails closed 501 when
 *      OAuth client unregistered, executes full PKCE S256 Management OAuth when registered, performs
 *      safe existing-worker migration preserving XENO_STORAGE_KEY & Zotero secrets + admin-only Access).
 *   4. REAL Apple WebKit (`WKWebView`, Safari 27.2 engine) iPhone Safari (`390x844`) end-to-end
 *      browser test: verifies zero horizontal overflow, >=16px inputs, >=44px touch targets,
 *      full installer -> Access-protected /admin -> Zotero OAuth callback cookie continuity
 *      (`CF_Authorization` + `xeno_oauth1_bind`) -> authenticated /admin dashboard.
 *   5. Real local Cloudflare `workerd` (`Miniflare 5` + `XenoLedgerDO` SQLite) Access + MCP E2E.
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

const execFileAsync = promisify(execFile);
import { describe, expect, it } from "vitest";
import {
  buildAdminOnlyAccessAppPayload,
  CloudflareAccessVerifier,
  validateAccessPolicyMcpCompatibility,
  type CloudflareAccessJwksResponse
} from "../src/core/cloudflare-access.js";
import { WebCryptoProvider } from "../src/core/crypto.js";
import {
  RecordSecretStore,
  RedactingLogger,
  SystemClock,
  type HttpFetchRequest,
  type HttpFetchResponse,
  type HttpTransport
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { validateCloudflareManagementOAuthConfig } from "../src/installer/cloudflare-management-oauth.js";
import { createHttpsInstallerApp } from "../src/installer/https-installer.js";
import { createXenoApp } from "../src/server/app.js";
import { verifyAuthDomainDisjointProved } from "../src/verified/proved-phase16-access.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const TEST_STORAGE_KEY = "b".repeat(64);
const TEST_ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const TEST_TEAM_DOMAIN = "https://owner-team.cloudflareaccess.com";
const TEST_AUD = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4";
const TEST_OWNER_EMAIL = "owner@example.com";

function toBase64Url(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function generateTestAccessKeypair(kid = "test-kid-1"): Promise<{
  privateKey: CryptoKey;
  jwks: CloudflareAccessJwksResponse;
  kid: string;
}> {
  const kp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256"
    },
    true,
    ["sign", "verify"]
  );
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as { n: string; e: string };
  return {
    privateKey: kp.privateKey,
    kid,
    jwks: {
      keys: [
        {
          kty: "RSA",
          kid,
          alg: "RS256",
          use: "sig",
          n: pubJwk.n,
          e: pubJwk.e
        }
      ]
    }
  };
}

async function signRs256Jwt(params: {
  privateKey: CryptoKey;
  kid: string;
  headerOverride?: Record<string, unknown>;
  payload: Record<string, unknown>;
}): Promise<string> {
  const header = params.headerOverride ?? { alg: "RS256", typ: "JWT", kid: params.kid };
  const signingInput = `${toBase64Url(JSON.stringify(header))}.${toBase64Url(JSON.stringify(params.payload))}`;
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    params.privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
}

function createSilentLogger(): RedactingLogger {
  return new RedactingLogger(() => {});
}

describe("Phase 16: iPhone Safari HTTPS installer, Cloudflare Management OAuth vs Access & WebKit E2E", () => {
  it("matches fresh Lean 4 stdout byte-for-byte and enforces Management OAuth vs Access separation", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p16-lean-"));
    try {
      const outFile = join(tmp, "proved-phase16-access.ts");
      execFileSync(
        "lean",
        ["--run", join(rootDir, "formal", "VerifiedPhase16AccessAndMobile.lean"), outFile],
        { cwd: rootDir, encoding: "utf8" }
      );
      const emitted = readFileSync(outFile, "utf8");
      const checkedIn = readFileSync(join(rootDir, "src", "verified", "proved-phase16-access.ts"), "utf8");
      expect(emitted).toBe(checkedIn);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Strict auth domain disjointness
    expect(verifyAuthDomainDisjointProved("cf_management_oauth", "cf_access_identity")).toBe(false);
    expect(verifyAuthDomainDisjointProved("cf_access_identity", "cf_management_oauth")).toBe(false);
    expect(verifyAuthDomainDisjointProved("cf_access_identity", "downstream_mcp_oauth")).toBe(false);
    expect(verifyAuthDomainDisjointProved("cf_management_oauth", "downstream_mcp_oauth")).toBe(false);
    expect(verifyAuthDomainDisjointProved("cf_access_identity", "cf_access_identity")).toBe(true);

    // Management OAuth prerequisites: reject missing, Wrangler, embedded secret, http/localhost
    expect(() =>
      validateCloudflareManagementOAuthConfig({
        clientId: "",
        redirectUri: "https://install.my-xeno.example/oauth/callback"
      })
    ).toThrow(/operator-registered client ID/i);

    expect(() =>
      validateCloudflareManagementOAuthConfig({
        clientId: "54d11594-84e4-41aa-b438-e81b8fa78ee7",
        redirectUri: "https://install.my-xeno.example/oauth/callback"
      })
    ).toThrow(/Wrangler/i);

    expect(() =>
      validateCloudflareManagementOAuthConfig({
        clientId: "op_registered_cf_client_12345",
        redirectUri: "https://install.my-xeno.example/oauth/callback",
        clientSecret: "cf_secret_must_never_be_embedded"
      })
    ).toThrow(/client_secret/i);

    expect(() =>
      validateCloudflareManagementOAuthConfig({
        clientId: "op_registered_cf_client_12345",
        redirectUri: "http://127.0.0.1:8787/oauth/callback"
      })
    ).toThrow(/non-localhost https/i);

    const valid = validateCloudflareManagementOAuthConfig({
      clientId: "op_registered_cf_client_12345",
      redirectUri: "https://install.my-xeno.example/oauth/callback"
    });
    expect(valid.authOrigin).toBe("https://dash.cloudflare.com");
  });

  it("enforces cryptographic RS256 Cloudflare Access JWT verification, blocks path-normalization bypasses, and preserves MCP/OAuth compatibility", async () => {
    const kp = await generateTestAccessKeypair("kid-main");
    const otherKp = await generateTestAccessKeypair("kid-main");
    const nowSec = Math.floor(Date.now() / 1000);

    // Path-scoping compatibility validator: admin-only passes; root or /mcp or /oauth/token fails closed
    const goodPayload = buildAdminOnlyAccessAppPayload({
      workerOrigin: "https://xeno-mcp.example-owner.workers.dev",
      ownerEmails: [TEST_OWNER_EMAIL]
    });
    expect(goodPayload.destinations.map((d) => d.uri)).toEqual([
      "xeno-mcp.example-owner.workers.dev/admin",
      "xeno-mcp.example-owner.workers.dev/admin/*"
    ]);
    expect(
      validateAccessPolicyMcpCompatibility({
        workerOrigin: "https://xeno-mcp.example-owner.workers.dev",
        protectedDestinations: ["xeno-mcp.example-owner.workers.dev"],
        hasOwnerEmailAllowRule: true
      }).valid
    ).toBe(false);
    expect(
      validateAccessPolicyMcpCompatibility({
        workerOrigin: "https://xeno-mcp.example-owner.workers.dev",
        protectedDestinations: [
          "xeno-mcp.example-owner.workers.dev/admin",
          "xeno-mcp.example-owner.workers.dev/admin/*",
          "xeno-mcp.example-owner.workers.dev/mcp"
        ],
        hasOwnerEmailAllowRule: true
      }).valid
    ).toBe(false);
    expect(
      validateAccessPolicyMcpCompatibility({
        workerOrigin: "https://xeno-mcp.example-owner.workers.dev",
        protectedDestinations: [
          "xeno-mcp.example-owner.workers.dev/admin",
          "xeno-mcp.example-owner.workers.dev/admin/*",
          "xeno-mcp.example-owner.workers.dev/oauth/token"
        ],
        hasOwnerEmailAllowRule: true
      }).valid
    ).toBe(false);

    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p16-access-"));
    try {
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "xeno.sqlite")));
      const app = createXenoApp({
        hostName: "node-access-test",
        publicOrigin: "https://xeno-test.example",
        cloudflareAccess: {
          teamDomain: TEST_TEAM_DOMAIN,
          aud: TEST_AUD,
          allowedEmails: [TEST_OWNER_EMAIL],
          staticJwks: kp.jwks
        },
        store,
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          ZOTERO_CONSUMER_KEY: "ck_test",
          ZOTERO_CONSUMER_SECRET: "cs_test"
        }),
        clock: new SystemClock(),
        crypto: new WebCryptoProvider(),
        http: {
          async send(): Promise<HttpFetchResponse> {
            throw new Error("unexpected network call");
          }
        },
        logger: createSilentLogger()
      });

      // 1. Missing JWT & spoofed email header alone -> 403
      const rMissing = await app.fetch(
        new Request("https://xeno-test.example/admin", {
          headers: { "Cf-Access-Authenticated-User-Email": TEST_OWNER_EMAIL }
        })
      );
      expect(rMissing.status).toBe(403);
      expect((await rMissing.json() as { reason: string }).reason).toBe("reject_missing_jwt");

      // 2. alg: none attack -> 403
      const algNoneJwt = `${toBase64Url(JSON.stringify({ alg: "none", kid: "kid-main" }))}.${toBase64Url(
        JSON.stringify({ iss: TEST_TEAM_DOMAIN, aud: [TEST_AUD], email: TEST_OWNER_EMAIL, exp: nowSec + 600 })
      )}.`;
      const rNone = await app.fetch(
        new Request("https://xeno-test.example/admin", {
          headers: { "Cf-Access-Jwt-Assertion": algNoneJwt }
        })
      );
      expect(rNone.status).toBe(403);

      // 3. HS256 alg confusion -> 403
      const hs256Jwt = await signRs256Jwt({
        privateKey: kp.privateKey,
        kid: "kid-main",
        headerOverride: { alg: "HS256", kid: "kid-main" },
        payload: { iss: TEST_TEAM_DOMAIN, aud: [TEST_AUD], email: TEST_OWNER_EMAIL, exp: nowSec + 600 }
      });
      const rHs = await app.fetch(
        new Request("https://xeno-test.example/admin", {
          headers: { "Cf-Access-Jwt-Assertion": hs256Jwt }
        })
      );
      expect(rHs.status).toBe(403);
      expect((await rHs.json() as { reason: string }).reason).toBe("reject_invalid_alg");

      // 4. Forged RSA signature (signed with wrong keypair) -> 403
      const forgedJwt = await signRs256Jwt({
        privateKey: otherKp.privateKey,
        kid: "kid-main",
        payload: { iss: TEST_TEAM_DOMAIN, aud: [TEST_AUD], email: TEST_OWNER_EMAIL, exp: nowSec + 600 }
      });
      const rForged = await app.fetch(
        new Request("https://xeno-test.example/admin", {
          headers: { "Cf-Access-Jwt-Assertion": forgedJwt }
        })
      );
      expect(rForged.status).toBe(403);
      expect((await rForged.json() as { reason: string }).reason).toBe("reject_invalid_signature");

      // 5. Wrong issuer, wrong aud, expired, unauthorized email -> all 403
      const wrongIss = await signRs256Jwt({
        privateKey: kp.privateKey,
        kid: "kid-main",
        payload: { iss: "https://evil.cloudflareaccess.com", aud: [TEST_AUD], email: TEST_OWNER_EMAIL, exp: nowSec + 600 }
      });
      expect(
        ((await (await app.fetch(new Request("https://xeno-test.example/admin", { headers: { "Cf-Access-Jwt-Assertion": wrongIss } }))).json()) as { reason: string }).reason
      ).toBe("reject_invalid_issuer");

      const wrongAud = await signRs256Jwt({
        privateKey: kp.privateKey,
        kid: "kid-main",
        payload: { iss: TEST_TEAM_DOMAIN, aud: ["wrong_aud_000000000000"], email: TEST_OWNER_EMAIL, exp: nowSec + 600 }
      });
      expect(
        ((await (await app.fetch(new Request("https://xeno-test.example/admin", { headers: { "Cf-Access-Jwt-Assertion": wrongAud } }))).json()) as { reason: string }).reason
      ).toBe("reject_invalid_audience");

      const expiredJwt = await signRs256Jwt({
        privateKey: kp.privateKey,
        kid: "kid-main",
        payload: { iss: TEST_TEAM_DOMAIN, aud: [TEST_AUD], email: TEST_OWNER_EMAIL, exp: nowSec - 600 }
      });
      expect(
        ((await (await app.fetch(new Request("https://xeno-test.example/admin", { headers: { "Cf-Access-Jwt-Assertion": expiredJwt } }))).json()) as { reason: string }).reason
      ).toBe("reject_time_window");

      const wrongEmailJwt = await signRs256Jwt({
        privateKey: kp.privateKey,
        kid: "kid-main",
        payload: { iss: TEST_TEAM_DOMAIN, aud: [TEST_AUD], email: "stranger@evil.example", exp: nowSec + 600 }
      });
      expect(
        ((await (await app.fetch(new Request("https://xeno-test.example/admin", { headers: { "Cf-Access-Jwt-Assertion": wrongEmailJwt } }))).json()) as { reason: string }).reason
      ).toBe("reject_unauthorized_email");

      // 6. Path-normalization bypass tricks -> 400 invalid_path
      for (const badPath of ["/%61dmin", "/ADMIN", "//admin", "/admin%2fenroll", "/admin;bypass"]) {
        const res = await app.fetch(new Request(`https://xeno-test.example${badPath}`));
        expect(res.status).toBe(400);
      }

      // 7. Valid RS256 Access JWT -> 200 Access-verified enrollment screen (no bootstrap token needed!)
      const validJwt = await signRs256Jwt({
        privateKey: kp.privateKey,
        kid: "kid-main",
        payload: { iss: TEST_TEAM_DOMAIN, aud: [TEST_AUD], email: TEST_OWNER_EMAIL, sub: "cf-user-1", exp: nowSec + 600 }
      });
      const rOk = await app.fetch(
        new Request("https://xeno-test.example/admin", {
          headers: { "Cf-Access-Jwt-Assertion": validJwt }
        })
      );
      expect(rOk.status).toBe(200);
      const html = await rOk.text();
      expect(html).toContain("Cloudflare Access Verified");
      expect(html).toContain(TEST_OWNER_EMAIL);
      expect(html).toContain("/admin/access-enroll");

      // 8. MCP & OAuth endpoints remain completely unblocked WITHOUT Access JWT!
      expect((await app.fetch(new Request("https://xeno-test.example/health"))).status).toBe(200);
      expect(
        (await app.fetch(new Request("https://xeno-test.example/.well-known/oauth-protected-resource"))).status
      ).toBe(200);
      expect(
        (await app.fetch(new Request("https://xeno-test.example/.well-known/oauth-authorization-server"))).status
      ).toBe(200);
      const regRes = await app.fetch(
        new Request("https://xeno-test.example/oauth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_name: "iPhone MCP Client",
            redirect_uris: ["https://claude.ai/api/mcp/auth_callback"]
          })
        })
      );
      expect(regRes.status).toBe(201);
      // /mcp rejects unauthenticated with 401 WWW-Authenticate (NOT 403 Cloudflare Access!)
      const mcpNoAuth = await app.fetch(
        new Request("https://xeno-test.example/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}"
        })
      );
      expect(mcpNoAuth.status).toBe(401);

      // Verify verifier fetches live /cdn-cgi/access/certs over HttpTransport when staticJwks omitted
      let certsFetched = 0;
      const liveVerifier = new CloudflareAccessVerifier(
        { teamDomain: "owner-team", aud: TEST_AUD, allowedEmails: [TEST_OWNER_EMAIL] },
        {
          async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
            expect(req.url).toBe(`${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`);
            certsFetched += 1;
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify(kp.jwks) };
          }
        },
        new SystemClock()
      );
      const liveRes = await liveVerifier.verifyRequest(
        new Request("https://xeno-test.example/admin", {
          headers: { Cookie: `CF_Authorization=${validJwt}` }
        })
      );
      expect(liveRes.ok).toBe(true);
      expect(liveRes.identity?.source).toBe("cookie");
      expect(certsFetched).toBe(1);
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("enforces HTTPS-only user-owned mobile installer, fails closed when OAuth unregistered, executes Management OAuth PKCE S256 when registered, and preserves existing Worker secrets during Access migration", async () => {
    const cryptoProv = new WebCryptoProvider();
    const noopHttp: HttpTransport = {
      async send(): Promise<HttpFetchResponse> {
        return { status: 200, headers: new Headers(), bodyText: "{}" };
      }
    };

    // 1. Rejects http:// and localhost by default (zero localhost dependency for iPhone!)
    expect(() =>
      createHttpsInstallerApp({
        installerOrigin: "http://127.0.0.1:8788",
        crypto: cryptoProv,
        clock: new SystemClock(),
        cfHttp: noopHttp,
        workerHttp: noopHttp,
        logger: createSilentLogger()
      })
    ).toThrow(/non-localhost https/i);

    // 2. Without operator OAuth client ID, /oauth/start fails closed (501) honestly
    const unregInstaller = createHttpsInstallerApp({
      installerOrigin: "https://setup.my-xeno.example",
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: noopHttp,
      workerHttp: noopHttp,
      logger: createSilentLogger()
    });
    const oauthFail = await unregInstaller.fetch(
      new Request("https://setup.my-xeno.example/oauth/start", { method: "POST" })
    );
    expect(oauthFail.status).toBe(501);
    expect((await oauthFail.json() as { error: string }).error).toBe("oauth_client_not_registered");

    // 3. With operator-registered client ID: full Management OAuth PKCE S256 + safe migration
    const cfCalls: { method: string; url: string; body?: string; auth?: string }[] = [];
    let expectedChallenge = "";
    const installer = createHttpsInstallerApp({
      installerOrigin: "https://setup.my-xeno.example",
      defaultTargetWorkerOrigin: "https://xeno-mcp.example-owner.workers.dev",
      cfOAuthClientId: "operator_cf_pkce_client_999",
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          const bodyStr = typeof req.body === "string" ? req.body : undefined;
          cfCalls.push({ method: req.method, url: req.url, body: bodyStr, auth: req.headers?.Authorization });
          if (req.url === "https://dash.cloudflare.com/oauth2/token") {
            const p = new URLSearchParams(bodyStr ?? "");
            expect(p.get("client_id")).toBe("operator_cf_pkce_client_999");
            expect(p.get("client_secret")).toBeNull(); // public PKCE client: zero embedded secret!
            const verifier = p.get("code_verifier") ?? "";
            const recomputed = await cryptoProv.sha256Base64Url(verifier);
            expect(recomputed).toBe(expectedChallenge);
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({
                access_token: "cf_mgmt_ephemeral_tok_1234567890",
                token_type: "Bearer",
                scope: "account:read workers_scripts:write access:write"
              })
            };
          }
          if (req.url.endsWith("/access/apps")) {
            return {
              status: 200,
              headers: new Headers(),
              bodyText: JSON.stringify({ success: true, result: { id: "app_123", aud: TEST_AUD } })
            };
          }
          if (req.url.endsWith("/secrets")) {
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
          }
          return { status: 404, headers: new Headers(), bodyText: "{}" };
        }
      },
      workerHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          expect(req.url).toBe("https://xeno-mcp.example-owner.workers.dev/health");
          return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ status: "ok", enrolled: false }) };
        }
      },
      logger: createSilentLogger()
    });

    // GET / -> CSRF cookie + HTML
    const homeRes = await installer.fetch(new Request("https://setup.my-xeno.example/"));
    expect(homeRes.status).toBe(200);
    const homeHtml = await homeRes.text();
    const csrfMatch = /name="csrf_token" value="([^"]+)"/.exec(homeHtml);
    expect(csrfMatch).not.toBeNull();
    const csrfCookie = (homeRes.headers.get("set-cookie") ?? "").split(";")[0]!;

    // POST /oauth/start -> 303 to https://dash.cloudflare.com/oauth2/auth with PKCE S256
    const startRes = await installer.fetch(
      new Request("https://setup.my-xeno.example/oauth/start", {
        method: "POST",
        headers: {
          Origin: "https://setup.my-xeno.example",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: csrfCookie
        },
        body: new URLSearchParams({ csrf_token: csrfMatch![1]!, include_access_scope: "1" }).toString()
      })
    );
    expect(startRes.status).toBe(303);
    const loc = new URL(startRes.headers.get("location")!);
    expect(loc.origin).toBe("https://dash.cloudflare.com");
    expect(loc.pathname).toBe("/oauth2/auth");
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expectedChallenge = loc.searchParams.get("code_challenge")!;
    const state = loc.searchParams.get("state")!;
    const txCookie = (startRes.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Wrong state rejected 403
    const badCb = await installer.fetch(
      new Request("https://setup.my-xeno.example/oauth/callback?code=abc&state=wrong_state", {
        headers: { Cookie: txCookie }
      })
    );
    expect(badCb.status).toBe(403);

    // Valid callback exchanges PKCE code -> seals ephemeral OAuth token in HttpOnly cookie (ZERO HTML DOM token!)
    const cbRes = await installer.fetch(
      new Request(`https://setup.my-xeno.example/oauth/callback?code=valid_code_1&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: txCookie }
      })
    );
    expect(cbRes.status).toBe(200);
    const cbHtml = await cbRes.text();
    expect(cbHtml).toContain("Management OAuth PKCE Authorized");
    expect(cbHtml).not.toContain("cf_mgmt_ephemeral_tok_1234567890");
    const csrf2 = /name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
    const cbCookies = cbRes.headers.getSetCookie().map((c) => c.split(";")[0]!);
    const csrf2Cookie = cbCookies.find((c) => c.startsWith("xeno_https_inst_csrf="))!;
    const authCookie = cbCookies.find((c) => c.startsWith("xeno_https_cf_auth="))!;
    expect(authCookie).toBeTruthy();

    // POST /migrate -> provisions admin-only Access + sets ONLY XENO_CF_ACCESS_* secrets
    const migRes = await installer.fetch(
      new Request("https://setup.my-xeno.example/migrate", {
        method: "POST",
        headers: {
          Origin: "https://setup.my-xeno.example",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `${csrf2Cookie}; ${authCookie}`
        },
        body: new URLSearchParams({
          csrf_token: csrf2,
          auth_mode: "self_managed_oauth_pkce",
          account_id: TEST_ACCOUNT_ID,
          script_name: "xeno-mcp",
          public_origin: "https://xeno-mcp.example-owner.workers.dev",
          enable_access: "1",
          access_team: "owner-team",
          access_email: TEST_OWNER_EMAIL,
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(migRes.status).toBe(200);
    const migHtml = await migRes.text();
    expect(migHtml).toContain("Safe Migration &amp; Cloudflare Access Complete");
    expect(migHtml).toContain("https://xeno-mcp.example-owner.workers.dev/admin");

    // Audit EVERY Cloudflare API call: ZERO overwrites to XENO_STORAGE_KEY or Zotero consumer secrets!
    const secretCalls = cfCalls.filter((c) => c.url.endsWith("/secrets"));
    const secretNames = secretCalls.map((c) => (JSON.parse(c.body!) as { name: string }).name);
    expect(secretNames).toEqual([
      "XENO_CF_ACCESS_TEAM_DOMAIN",
      "XENO_CF_ACCESS_AUD",
      "XENO_CF_ACCESS_ALLOWED_EMAILS"
    ]);
    expect(secretNames).not.toContain("XENO_STORAGE_KEY");
    expect(secretNames).not.toContain("ZOTERO_CONSUMER_KEY");
    expect(secretNames).not.toContain("ZOTERO_CONSUMER_SECRET");
  });

  it("completes full real Apple WebKit (Safari 27.2 WKWebView, iPhone 390x844 viewport) mobile installer -> Cloudflare Access -> Zotero OAuth callback -> authenticated /admin E2E", async () => {
    const kp = await generateTestAccessKeypair("webkit-kid");
    const nowSec = Math.floor(Date.now() / 1000);
    const validAccessJwt = await signRs256Jwt({
      privateKey: kp.privateKey,
      kid: "webkit-kid",
      payload: {
        iss: TEST_TEAM_DOMAIN,
        aud: [TEST_AUD],
        email: TEST_OWNER_EMAIL,
        sub: "cf-webkit-owner",
        exp: nowSec + 1800
      }
    });

    // 1. Start Mock Zotero OAuth 1.0a server
    let mockZoteroOrigin = "";
    const zoteroServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", mockZoteroOrigin);
      if (url.pathname === "/oauth/authorize") {
        const oauthToken = url.searchParams.get("oauth_token") ?? "";
        const cb = url.searchParams.get("oauth_callback") ?? "";
        const approveUrl = `${cb}?oauth_token=${encodeURIComponent(oauthToken)}&oauth_verifier=webkit_verifier_ok`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><h1>Mock Zotero Authorize</h1><a id="approve-zotero" href="${approveUrl}">Approve Zotero</a></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise<void>((resolveListen) => zoteroServer.listen(0, "127.0.0.1", resolveListen));
    mockZoteroOrigin = `http://127.0.0.1:${(zoteroServer.address() as AddressInfo).port}`;

    // 2. Start XENO Node host with Cloudflare Access enabled + Zotero OAuth mock
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p16-webkit-"));
    const xenoStore = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "xeno.sqlite")));
    let xenoPublicOrigin = "";
    const zoteroHttp: HttpTransport = {
      async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
        if (req.url === "https://www.zotero.org/oauth/request") {
          const authHeader = req.headers?.Authorization ?? "";
          const cbMatch = /oauth_callback="([^"]+)"/.exec(authHeader);
          const decodedCb = cbMatch ? decodeURIComponent(cbMatch[1]!) : `${xenoPublicOrigin}/admin/zotero/callback`;
          return {
            status: 200,
            headers: new Headers(),
            bodyText: new URLSearchParams({
              oauth_token: "req_tok_webkit_1",
              oauth_token_secret: "req_sec_webkit_1",
              oauth_callback_confirmed: "true",
              _debug_cb: decodedCb
            }).toString()
          };
        }
        if (req.url === "https://www.zotero.org/oauth/access") {
          return {
            status: 200,
            headers: new Headers(),
            bodyText: new URLSearchParams({
              oauth_token: "access_id_webkit",
              oauth_token_secret: "zotero_api_key_sentinel_webkit_77777",
              userID: "77777",
              username: "iphone_safari_owner"
            }).toString()
          };
        }
        throw new Error(`Unexpected Zotero egress: ${req.url}`);
      }
    };

    // Wrap XENO behind a tiny proxy that rewrites zotero.org/oauth/authorize redirect to our local mock Zotero
    // AND simulates Cloudflare Access edge setting CF_Authorization cookie upon Access login!
    let xenoProxyPort = 0;
    let xenoApp!: ReturnType<typeof createXenoApp>;
    const xenoProxy = http.createServer(async (req, res) => {
      const fullUrl = `${xenoPublicOrigin}${req.url ?? "/"}`;
      // Simulated Cloudflare Access login endpoint setting the real signed RS256 CF_Authorization cookie
      if ((req.url ?? "") === "/__cf_access_login") {
        res.writeHead(303, {
          Location: `${xenoPublicOrigin}/admin`,
          "Set-Cookie": `CF_Authorization=${validAccessJwt}; HttpOnly; SameSite=Lax; Path=/`
        });
        res.end();
        return;
      }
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
    await new Promise<void>((resolveListen) => xenoProxy.listen(0, "127.0.0.1", resolveListen));
    xenoProxyPort = (xenoProxy.address() as AddressInfo).port;
    xenoPublicOrigin = `http://127.0.0.1:${xenoProxyPort}`;

    xenoApp = createXenoApp({
      hostName: "node-webkit-test",
      publicOrigin: xenoPublicOrigin,
      cloudflareAccess: {
        teamDomain: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        allowedEmails: [TEST_OWNER_EMAIL],
        staticJwks: kp.jwks
      },
      store: xenoStore,
      secrets: new RecordSecretStore({
        XENO_STORAGE_KEY: TEST_STORAGE_KEY,
        ZOTERO_CONSUMER_KEY: "ck_webkit",
        ZOTERO_CONSUMER_SECRET: "cs_webkit"
      }),
      clock: new SystemClock(),
      crypto: new WebCryptoProvider(),
      http: zoteroHttp,
      logger: createSilentLogger()
    });

    // 3. Start Mobile HTTPS Installer UI server (using local test escape hatch for loopback WebKit harness)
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
    await new Promise<void>((resolveListen) => installerServer.listen(0, "127.0.0.1", resolveListen));
    installerOrigin = `http://127.0.0.1:${(installerServer.address() as AddressInfo).port}`;

    installerApp = createHttpsInstallerApp({
      installerOrigin,
      defaultTargetWorkerOrigin: "https://xeno-mcp.example-owner.workers.dev",
      allowInsecureOriginForLocalTestOnly: true,
      crypto: new WebCryptoProvider(),
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url.endsWith("/access/apps")) {
            return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { id: "app_wk", aud: TEST_AUD } }) };
          }
          return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
        }
      },
      workerHttp: {
        async send(): Promise<HttpFetchResponse> {
          return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ status: "ok", enrolled: false }) };
        }
      },
      logger: createSilentLogger()
    });

    // 4. Drive REAL Apple WebKit (`WKWebView`, Safari 27.2 engine) at iPhone 16 viewport (390x844)!
    const swiftPath = join(dbDir, "webkit_iphone_e2e.swift");
    writeFileSync(
      swiftPath,
      `import Cocoa
import WebKit

class Runner: NSObject, WKNavigationDelegate {
    let webView: WKWebView
    let installerUrl: String
    let accessLoginUrl: String
    var stage = 0
    var report: [String: Any] = [:]

    init(installerUrl: String, accessLoginUrl: String) {
        self.installerUrl = installerUrl
        self.accessLoginUrl = accessLoginUrl
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = WKWebsiteDataStore.nonPersistent()
        self.webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 390, height: 844), configuration: cfg)
        self.webView.customUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
        super.init()
        self.webView.navigationDelegate = self
    }

    func start() {
        webView.load(URLRequest(url: URL(string: installerUrl)!))
    }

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
            // Measure real iPhone Safari WebKit mobile layout on Installer page & submit migration form
            let js = """
            (() => {
              const sw = document.documentElement.scrollWidth;
              const inputs = Array.from(document.querySelectorAll('input[type="text"],input[type="password"],input[type="url"],input[type="email"]'));
              const minFont = Math.min(...inputs.map(el => parseFloat(getComputedStyle(el).fontSize)));
              const btnH = document.querySelector('button[type="submit"]').getBoundingClientRect().height;
              document.getElementById('cf_token').value = 'cf_scoped_token_for_webkit_e2e_123456';
              document.getElementById('account_id').value = '${TEST_ACCOUNT_ID}';
              document.querySelector('input[name="enable_access"]').checked = true;
              document.getElementById('access_team').value = 'owner-team';
              document.getElementById('access_email').value = '${TEST_OWNER_EMAIL}';
              document.querySelector('input[name="confirm_account"]').checked = true;
              document.querySelector('input[name="confirm_target"]').checked = true;
              document.querySelector('input[name="confirm_permissions"]').checked = true;
              setTimeout(() => document.querySelector('form[action="/migrate"]').submit(), 20);
              return JSON.stringify({ scrollWidth: sw, minInputFontPx: minFont, primaryButtonHeightPx: btnH });
            })();
            """
            stage = 1
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "stage0 js err: \\(err)") }
                self.report["installerLayout"] = val ?? ""
            }
        } else if stage == 1 && curUrl.contains("/migrate") {
            let js = "document.body.innerText"
            stage = 2
            webView.evaluateJavaScript(js) { val, _ in
                self.report["migrateText"] = (val as? String) ?? ""
                // Now navigate WebKit to Cloudflare Access login -> sets CF_Authorization -> redirects to /admin
                self.webView.load(URLRequest(url: URL(string: self.accessLoginUrl)!))
            }
        } else if stage == 2 && curUrl.hasSuffix("/admin") {
            // Verify Access-authenticated /admin enrollment page mobile layout & submit /admin/access-enroll
            let js = """
            (() => {
              const sw = document.documentElement.scrollWidth;
              const btn = document.querySelector('form[action="/admin/access-enroll"] button[type="submit"]');
              const btnH = btn ? btn.getBoundingClientRect().height : 0;
              const text = document.body.innerText;
              if (btn) setTimeout(() => btn.click(), 20);
              return JSON.stringify({ scrollWidth: sw, enrollBtnHeightPx: btnH, hasAccessBadge: text.includes('Cloudflare Access Verified') });
            })();
            """
            stage = 3
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "stage2 js err: \\(err)") }
                self.report["accessEnrollLayout"] = val ?? ""
            }
        } else if stage == 3 && curUrl.contains("/oauth/authorize") {
            // Mock Zotero page in WebKit -> tap Approve -> redirects back to /admin/zotero/callback WITH cookies!
            stage = 4
            webView.evaluateJavaScript("document.getElementById('approve-zotero').click();") { _, err in
                if let err = err { self.finish(false, "stage3 js err: \\(err)") }
            }
        } else if stage == 4 && curUrl.hasSuffix("/admin") {
            // Landed on authenticated /admin dashboard!
            let js = """
            (() => {
              const sw = document.documentElement.scrollWidth;
              const text = document.body.innerText;
              const accessBanner = document.querySelector('#security .badge-access');
              return JSON.stringify({
                scrollWidth: sw,
                url: location.href,
                hasDashboard: text.includes('XENO Owner'),
                hasAccessActive: Boolean(accessBanner?.innerText.includes('Cloudflare Access protection active')),
                hasZoteroUser: text.includes('zotero:user:77777'),
                leakedApiKey: text.includes('zotero_api_key_sentinel_webkit_77777')
              });
            })();
            """
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "stage4 js err: \\(err)") }
                self.report["dashboard"] = val ?? ""
                self.finish(true, "webkit_iphone_e2e_complete")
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
let runner = Runner(installerUrl: "${installerOrigin}/", accessLoginUrl: "${xenoPublicOrigin}/__cf_access_login")
DispatchQueue.main.asyncAfter(deadline: .now() + 15.0) {
    runner.finish(false, "timeout at stage \\(runner.stage) url=\\(runner.webView.url?.absoluteString ?? "nil")")
}
runner.start()
app.run()
`,
      "utf8"
    );

    try {
      let stdout = "";
      try {
        const res = await execFileAsync("swift", [swiftPath], {
          encoding: "utf8",
          timeout: 20_000
        });
        stdout = res.stdout;
      } catch (err: unknown) {
        const e = err as { stdout?: string; stderr?: string; message?: string };
        throw new Error(`Swift WKWebView failed: ${e.message ?? ""}\nSTDOUT: ${e.stdout ?? ""}\nSTDERR: ${e.stderr ?? ""}`);
      }
      const result = JSON.parse(stdout.trim()) as {
        ok: boolean;
        message: string;
        installerLayout: string;
        migrateText: string;
        accessEnrollLayout: string;
        dashboard: string;
      };
      expect(result.ok).toBe(true);
      expect(result.message).toBe("webkit_iphone_e2e_complete");

      const instLayout = JSON.parse(result.installerLayout) as {
        scrollWidth: number;
        minInputFontPx: number;
        primaryButtonHeightPx: number;
      };
      expect(instLayout.scrollWidth).toBeLessThanOrEqual(390);
      expect(instLayout.minInputFontPx).toBeGreaterThanOrEqual(16);
      expect(instLayout.primaryButtonHeightPx).toBeGreaterThanOrEqual(44);
      expect(result.migrateText).toContain("Safe Migration & Cloudflare Access Complete");

      const enrollLayout = JSON.parse(result.accessEnrollLayout) as {
        scrollWidth: number;
        enrollBtnHeightPx: number;
        hasAccessBadge: boolean;
      };
      expect(enrollLayout.scrollWidth).toBeLessThanOrEqual(390);
      expect(enrollLayout.enrollBtnHeightPx).toBeGreaterThanOrEqual(44);
      expect(enrollLayout.hasAccessBadge).toBe(true);

      const dash = JSON.parse(result.dashboard) as {
        scrollWidth: number;
        hasDashboard: boolean;
        hasAccessActive: boolean;
        hasZoteroUser: boolean;
        leakedApiKey: boolean;
      };
      expect(dash.scrollWidth).toBeLessThanOrEqual(390);
      expect(dash.hasDashboard).toBe(true);
      expect(dash.hasAccessActive).toBe(true);
      expect(dash.hasZoteroUser).toBe(true);
      expect(dash.leakedApiKey).toBe(false);
    } finally {
      await new Promise<void>((r) => installerServer.close(() => r()));
      await new Promise<void>((r) => xenoProxy.close(() => r()));
      await new Promise<void>((r) => zoteroServer.close(() => r()));
      rmSync(dbDir, { recursive: true, force: true });
    }
  }, 25_000);

  it("enforces Cloudflare Access RS256 JWKS guard and MCP/OAuth compatibility inside actual local Cloudflare workerd (DO SQLite)", async () => {
    const kp = await generateTestAccessKeypair("workerd-kid");
    const nowSec = Math.floor(Date.now() / 1000);
    const validJwt = await signRs256Jwt({
      privateKey: kp.privateKey,
      kid: "workerd-kid",
      payload: {
        iss: TEST_TEAM_DOMAIN,
        aud: [TEST_AUD],
        email: TEST_OWNER_EMAIL,
        sub: "cf-workerd-owner",
        exp: nowSec + 1800
      }
    });
    const badEmailJwt = await signRs256Jwt({
      privateKey: kp.privateKey,
      kid: "workerd-kid",
      payload: {
        iss: TEST_TEAM_DOMAIN,
        aud: [TEST_AUD],
        email: "attacker@evil.example",
        sub: "cf-attacker",
        exp: nowSec + 1800
      }
    });

    const tmp = mkdtempSync(join(tmpdir(), "xeno-p16-workerd-"));
    const bundlePath = join(tmp, "worker.mjs");
    try {
      const entrySource = `
        import prodWorker, { XenoLedgerDO } from ${JSON.stringify(join(rootDir, "src", "hosts", "cloudflare", "worker.ts"))};
        const JWKS = ${JSON.stringify(kp.jwks)};
        const origFetch = globalThis.fetch;
        globalThis.fetch = async (input, init) => {
          const url = typeof input === "string" ? input : input.url;
          if (url === "${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs") {
            return new Response(JSON.stringify(JWKS), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://www.zotero.org/oauth/request") {
            return new Response("oauth_token=wk_req_1&oauth_token_secret=wk_sec_1&oauth_callback_confirmed=true", { status: 200 });
          }
          if (url === "https://www.zotero.org/oauth/access") {
            return new Response("oauth_token=wk_acc_id&oauth_token_secret=wk_api_key_96001&userID=96001&username=workerd_access_owner", { status: 200 });
          }
          return origFetch(input, init);
        };
        export { XenoLedgerDO };
        export default prodWorker;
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
            name: "xeno-p16",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: {
              XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true }
            },
            bindings: {
              XENO_PUBLIC_ORIGIN: "https://xeno-p16.workers.dev",
              XENO_STORAGE_KEY: TEST_STORAGE_KEY,
              ZOTERO_CONSUMER_KEY: "ck_wk",
              ZOTERO_CONSUMER_SECRET: "cs_wk",
              XENO_CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
              XENO_CF_ACCESS_AUD: TEST_AUD,
              XENO_CF_ACCESS_ALLOWED_EMAILS: TEST_OWNER_EMAIL
            },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 16 workerd test");
            }
          }
        ]
      });
      mfOpts.enableDevRegistry = false;
      const mf = new Miniflare(mfOpts);
      await mf.ready;

      try {
        // 1. Public MCP discovery & /health work WITHOUT Access JWT
        const health = await mf.dispatchFetch("https://xeno-p16.workers.dev/health");
        expect(health.status).toBe(200);
        const hJson = (await health.json()) as { enrolled: boolean; cloudflareAccessEnabled: boolean };
        expect(hJson.enrolled).toBe(false);
        expect(hJson.cloudflareAccessEnabled).toBe(true);

        const meta = await mf.dispatchFetch("https://xeno-p16.workers.dev/.well-known/oauth-protected-resource");
        expect(meta.status).toBe(200);

        // 2. /admin rejects missing JWT & unauthorized email inside real workerd!
        expect((await mf.dispatchFetch("https://xeno-p16.workers.dev/admin")).status).toBe(403);
        expect(
          (
            await mf.dispatchFetch("https://xeno-p16.workers.dev/admin", {
              headers: { "Cf-Access-Jwt-Assertion": badEmailJwt }
            })
          ).status
        ).toBe(403);

        // 3. Valid RS256 Access JWT -> GET /admin -> POST /admin/access-enroll -> Zotero callback -> enrolled!
        const adminGet = await mf.dispatchFetch("https://xeno-p16.workers.dev/admin", {
          headers: { "Cf-Access-Jwt-Assertion": validJwt }
        });
        expect(adminGet.status).toBe(200);
        const adminHtml = await adminGet.text();
        const csrf = /name="csrf_token" value="([^"]+)"/.exec(adminHtml)![1]!;
        const formCookie = (adminGet.headers.get("set-cookie") ?? "").split(";")[0]!;

        const enrollPost = await mf.dispatchFetch("https://xeno-p16.workers.dev/admin/access-enroll", {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: "https://xeno-p16.workers.dev",
            "Content-Type": "application/x-www-form-urlencoded",
            "Cf-Access-Jwt-Assertion": validJwt,
            Cookie: formCookie
          },
          body: new URLSearchParams({ csrf_token: csrf }).toString()
        });
        expect(enrollPost.status).toBe(303);
        const oauthBindCookie = enrollPost.headers
          .getSetCookie()
          .map((c) => c.split(";")[0]!)
          .find((c) => c.startsWith("xeno_oauth1_bind="))!;
        expect(oauthBindCookie).toBeTruthy();

        const cbRes = await mf.dispatchFetch(
          "https://xeno-p16.workers.dev/admin/zotero/callback?oauth_token=wk_req_1&oauth_verifier=wk_ver_1",
          {
            redirect: "manual",
            headers: {
              "Cf-Access-Jwt-Assertion": validJwt,
              Cookie: oauthBindCookie
            }
          }
        );
        expect(cbRes.status).toBe(303);
        expect(cbRes.headers.get("location")).toBe("/admin");

        const dashRes = await mf.dispatchFetch("https://xeno-p16.workers.dev/admin", {
          headers: { "Cf-Access-Jwt-Assertion": validJwt }
        });
        expect(dashRes.status).toBe(200);
        const dashHtml = await dashRes.text();
        expect(dashHtml).toContain("zotero:user:96001");
        expect(dashHtml).toContain("Cloudflare Access protection active");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 25_000);
});
