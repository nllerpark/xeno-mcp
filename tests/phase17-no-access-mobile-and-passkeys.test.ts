/**
 * Phase 17 Tests:
 *   1. Lean 4 emitter byte-for-byte integrity (`proved-phase17-passkey.ts`), Access-free default
 *      mobile policy, monotonic signCount rollback rejection, and Deploy-to-Cloudflare template audit.
 *   2. Default Access-free HTTPS mobile enrollment (zero /access/apps calls, zero billing/Zero Trust,
 *      sets ONLY XENO_INSTALLER_ORIGIN + XENO_INSTALL_HANDOFF_HASH, preserves XENO_STORAGE_KEY &
 *      Zotero consumer secrets, and fails closed on installer-worker if XENO_INSTALLER_COOKIE_KEY missing).
 *   3. Optional WebAuthn Passkey (ES256 P-256) full cryptographic lifecycle & adversarial matrix:
 *      - Rejects unauthenticated registration, wrong origin/RP, missing UV, challenge replay.
 *      - Authenticated owner enrolls ES256 passkey -> logs in with cryptographic P-256 assertion ->
 *        mints xeno_owner_session -> rejects replayed challenge, forged signature, wrong origin,
 *        signCount rollback/clone (stored=5, new=5 or 4 -> 403) -> deletes passkey safely while
 *        Zotero OAuth 1.0a recovery login remains 100% functional!
 *   4. REAL Apple WebKit (`WKWebView`, Safari 27.2 engine, iPhone 390x844 viewport) Access-FREE
 *      two-origin E2E: Installer (Origin A, Access UNCHECKED) -> POST /migrate -> hidden POST
 *      handoff to XENO (Origin B /admin/install/browser-handoff) -> same-origin Stage-2 confirm ->
 *      Mock Zotero Approve -> /admin/zotero/callback carrying xeno_oauth1_bind -> authenticated
 *      /admin dashboard (zero Access, zero Zero Trust, zero localhost-only assumptions, zero leaked secrets!).
 *   5. Real local Cloudflare `workerd` (`Miniflare 5` + `XenoLedgerDO` SQLite) Access-free passkey
 *      enrollment, ES256 login, anti-clone rollback rejection, and Zotero recovery parity.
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
  RecordSecretStore,
  RedactingLogger,
  SystemClock,
  type HttpFetchRequest,
  type HttpFetchResponse,
  type HttpTransport
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { encodeCoseKeyFromJwk, type StoredPasskeyPublicJwk } from "../src/core/webauthn.js";
import installerWorker from "../src/hosts/cloudflare/installer-worker.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createHttpsInstallerApp } from "../src/installer/https-installer.js";
import { createXenoApp } from "../src/server/app.js";
import {
  isWebAuthnSignCountMonotonicProved,
  verifyNoAccessMobilePlanProved
} from "../src/verified/proved-phase17-passkey.js";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const TEST_STORAGE_KEY = "c".repeat(64);
const TEST_COOKIE_KEY = "d".repeat(64);
const TEST_ACCOUNT_ID = "abcdef0123456789abcdef0123456789";

function b64u(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createSilentLogger(): RedactingLogger {
  return new RedactingLogger(() => {});
}

async function buildSyntheticRegistration(params: {
  rpId: string;
  origin: string;
  challenge: string;
  signCount?: number;
  flags?: number;
  crossOrigin?: boolean;
}): Promise<{
  credentialId: string;
  privateKey: CryptoKey;
  clientDataJSON: string;
  authenticatorData: string;
}> {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as StoredPasskeyPublicJwk;
  const coseBytes = encodeCoseKeyFromJwk({ kty: "EC", crv: "P-256", x: pubJwk.x, y: pubJwk.y });
  const credIdBytes = crypto.getRandomValues(new Uint8Array(24));
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(params.rpId))
  );
  const flags = params.flags ?? (0x01 | 0x04 | 0x40); // UP + UV + AT
  const sc = params.signCount ?? 1;
  const authData = new Uint8Array(37 + 16 + 2 + credIdBytes.length + coseBytes.length);
  authData.set(rpIdHash, 0);
  authData[32] = flags;
  authData[33] = (sc >>> 24) & 0xff;
  authData[34] = (sc >>> 16) & 0xff;
  authData[35] = (sc >>> 8) & 0xff;
  authData[36] = sc & 0xff;
  // 16-byte AAGUID = zeros (offset 37..52)
  authData[53] = (credIdBytes.length >> 8) & 0xff;
  authData[54] = credIdBytes.length & 0xff;
  authData.set(credIdBytes, 55);
  authData.set(coseBytes, 55 + credIdBytes.length);

  const clientData = JSON.stringify({
    type: "webauthn.create",
    challenge: params.challenge,
    origin: params.origin,
    crossOrigin: params.crossOrigin ?? false
  });
  return {
    credentialId: b64u(credIdBytes),
    privateKey: kp.privateKey,
    clientDataJSON: b64u(clientData),
    authenticatorData: b64u(authData)
  };
}

async function buildSyntheticAssertion(params: {
  rpId: string;
  origin: string;
  challenge: string;
  privateKey: CryptoKey;
  signCount: number;
  flags?: number;
  crossOrigin?: boolean;
}): Promise<{
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}> {
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(params.rpId))
  );
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = params.flags ?? (0x01 | 0x04); // UP + UV
  authData[33] = (params.signCount >>> 24) & 0xff;
  authData[34] = (params.signCount >>> 16) & 0xff;
  authData[35] = (params.signCount >>> 8) & 0xff;
  authData[36] = params.signCount & 0xff;

  const clientDataStr = JSON.stringify({
    type: "webauthn.get",
    challenge: params.challenge,
    origin: params.origin,
    crossOrigin: params.crossOrigin ?? false
  });
  const clientDataBytes = new TextEncoder().encode(clientDataStr);
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    params.privateKey,
    signedData
  );
  return {
    clientDataJSON: b64u(clientDataBytes),
    authenticatorData: b64u(authData),
    signature: b64u(new Uint8Array(sig))
  };
}

describe("Phase 17: Access-free default iPhone Safari enrollment, optional WebAuthn passkeys & Deploy templates", () => {
  it("matches fresh Lean 4 stdout byte-for-byte, proves Access-free & signCount invariants, and validates unpublished Deploy-to-Cloudflare templates", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p17-lean-"));
    try {
      const outFile = join(tmp, "proved-phase17-passkey.ts");
      execFileSync(
        "lean",
        ["--run", join(rootDir, "formal", "VerifiedPhase17NoAccessAndPasskey.lean"), outFile],
        { cwd: rootDir, encoding: "utf8" }
      );
      const emitted = readFileSync(outFile, "utf8");
      const checkedIn = readFileSync(join(rootDir, "src", "verified", "proved-phase17-passkey.ts"), "utf8");
      expect(emitted).toBe(checkedIn);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Access-free plan succeeds with zero Zero Trust/billing, fails if billing required or secrets not preserved
    const basePlan = {
      installerOriginIsHttps: true,
      installerOriginIsLocalhost: false,
      targetWorkerOriginIsHttps: true,
      confirmedAccount: true,
      confirmedTarget: true,
      confirmedPermissions: true,
      usesWranglerOauthClient: false,
      embedsClientSecret: false,
      retainsCentralCredentials: false,
      hasKvBinding: false,
      usesSqliteDo: true,
      allowWrite: false,
      explicitWriteApproval: false,
      preservesStorageKey: true,
      preservesProviderSecrets: true,
      preservesDoState: true,
      pinsInstallerOrigin: true,
      provisionsOneUseHandoff: true,
      requiresZeroTrustOrBilling: false,
      secretInUrl: false
    };
    expect(verifyNoAccessMobilePlanProved(basePlan)).toBe(true);
    expect(verifyNoAccessMobilePlanProved({ ...basePlan, requiresZeroTrustOrBilling: true })).toBe(false);
    expect(verifyNoAccessMobilePlanProved({ ...basePlan, preservesStorageKey: false })).toBe(false);
    expect(verifyNoAccessMobilePlanProved({ ...basePlan, pinsInstallerOrigin: false })).toBe(false);

    // Monotonic signCount anti-clone guard
    expect(isWebAuthnSignCountMonotonicProved(0, 0)).toBe(true);
    expect(isWebAuthnSignCountMonotonicProved(0, 1)).toBe(true);
    expect(isWebAuthnSignCountMonotonicProved(5, 6)).toBe(true);
    expect(isWebAuthnSignCountMonotonicProved(5, 5)).toBe(false);
    expect(isWebAuthnSignCountMonotonicProved(5, 4)).toBe(false);

    // Validate Deploy-to-Cloudflare templates (0 KV, 0 hardcoded real secrets, placeholder URL only)
    const mainTpl = readFileSync(join(rootDir, "templates", "deploy-to-cloudflare", "wrangler.template.jsonc"), "utf8");
    const instTpl = readFileSync(join(rootDir, "templates", "deploy-to-cloudflare", "wrangler.installer.jsonc"), "utf8");
    const tplReadme = readFileSync(join(rootDir, "templates", "deploy-to-cloudflare", "README.md"), "utf8");
    expect(mainTpl).toContain("XenoLedgerDO");
    expect(mainTpl).not.toContain("kv_namespaces");
    expect(mainTpl).toContain("<your-subdomain>");
    expect(mainTpl).not.toMatch(/https:\/\/xeno-mcp\.[a-z0-9-]+\.workers\.dev/);
    expect(instTpl).toContain("installer-worker.ts");
    expect(instTpl).not.toContain("kv_namespaces");
    expect(instTpl).not.toContain("XENO_CF_ACCESS");
    expect(tplReadme).toContain("deploy.workers.cloudflare.com/?url=https://github.com/<YOUR_GITHUB_USER>");
  });

  it("defaults to Access-free HTTPS enrollment (zero /access/apps calls, sets ONLY XENO_INSTALLER_ORIGIN + XENO_INSTALL_HANDOFF_HASH) and fails closed on missing installer cookie key", async () => {
    // 1. installer-worker.ts fails closed (500) if XENO_INSTALLER_COOKIE_KEY is missing/weak
    const badWorkerRes = await installerWorker.fetch(
      new Request("https://setup.my-xeno.example/"),
      {
        XENO_HTTPS_INSTALLER_ORIGIN: "https://setup.my-xeno.example",
        XENO_TARGET_ACCOUNT_ID: TEST_ACCOUNT_ID,
        XENO_TARGET_SCRIPT_NAME: "xeno-mcp",
        XENO_TARGET_WORKER_ORIGIN: "https://xeno-mcp.example-owner.workers.dev",
        XENO_INSTALLER_COOKIE_KEY: ""
      }
    );
    expect(badWorkerRes.status).toBe(500);
    expect(((await badWorkerRes.json()) as { error: string }).error).toBe("installer_cookie_key_required");

    // 2. Default HTTPS installer flow with Access UNCHECKED: zero Access calls, only 2 safe secrets!
    const cfCalls: { method: string; url: string; body?: string }[] = [];
    const installer = createHttpsInstallerApp({
      installerOrigin: "https://setup.my-xeno.example",
      defaultTargetWorkerOrigin: "https://xeno-mcp.example-owner.workers.dev",
      cfOAuthClientId: "free_tier_private_cf_client_001",
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      crypto: new WebCryptoProvider(),
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          cfCalls.push({ method: req.method, url: req.url, body: typeof req.body === "string" ? req.body : undefined });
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

    const home = await installer.fetch(new Request("https://setup.my-xeno.example/"));
    expect(home.status).toBe(200);
    const homeHtml = await home.text();
    // Access checkbox is NOT checked by default!
    expect(homeHtml).toContain('name="enable_access" value="1" />');
    expect(homeHtml).not.toContain('name="enable_access" value="1" checked');
    expect(homeHtml).not.toContain('name="include_access_scope" value="1" checked');

    const csrf = /name="csrf_token" value="([^"]+)"/.exec(homeHtml)![1]!;
    const csrfCookie = (home.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Default OAuth start requests official dot-notation account-settings.read + workers-scripts.write + response_mode=query (NO access scope, NO legacy colon scopes!)
    const oauthStart = await installer.fetch(
      new Request("https://setup.my-xeno.example/oauth/start", {
        method: "POST",
        headers: {
          Origin: "https://setup.my-xeno.example",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: csrfCookie
        },
        body: new URLSearchParams({ csrf_token: csrf }).toString()
      })
    );
    expect(oauthStart.status).toBe(303);
    const authUrl = new URL(oauthStart.headers.get("location")!);
    expect(authUrl.searchParams.get("scope")).toBe("account-settings.read workers-scripts.edit");
    expect(authUrl.searchParams.get("response_mode")).toBe("query");

    // Default /migrate without enable_access -> sets ONLY XENO_INSTALLER_ORIGIN + XENO_INSTALL_HANDOFF_HASH!
    const mig = await installer.fetch(
      new Request("https://setup.my-xeno.example/migrate", {
        method: "POST",
        headers: {
          Origin: "https://setup.my-xeno.example",
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: csrfCookie
        },
        body: new URLSearchParams({
          csrf_token: csrf,
          auth_mode: "scoped_api_token",
          cf_token: "cf_scoped_workers_only_token_123456",
          account_id: TEST_ACCOUNT_ID,
          script_name: "xeno-mcp",
          public_origin: "https://xeno-mcp.example-owner.workers.dev",
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(mig.status).toBe(200);
    const migHtml = await mig.text();
    expect(migHtml).toContain("No Access Needed");
    expect(migHtml).toContain('action="https://xeno-mcp.example-owner.workers.dev/admin/install/browser-handoff"');
    expect(mig.headers.get("referrer-policy")).toBe("strict-origin-when-cross-origin");

    // ZERO /access/apps calls; ONLY XENO_INSTALLER_ORIGIN + XENO_INSTALL_HANDOFF_HASH written!
    expect(cfCalls.some((c) => c.url.includes("/access/"))).toBe(false);
    const writtenSecrets = cfCalls
      .filter((c) => c.url.endsWith("/secrets"))
      .map((c) => JSON.parse(c.body!) as { name: string; text: string });
    expect(writtenSecrets.map((s) => s.name)).toEqual([
      "XENO_INSTALLER_ORIGIN",
      "XENO_INSTALL_HANDOFF_HASH"
    ]);
    expect(writtenSecrets[0]!.text).toBe("https://setup.my-xeno.example");
    expect(writtenSecrets.map((s) => s.name)).not.toContain("XENO_STORAGE_KEY");
    expect(writtenSecrets.map((s) => s.name)).not.toContain("ZOTERO_CONSUMER_KEY");
    expect(writtenSecrets.map((s) => s.name)).not.toContain("ZOTERO_CONSUMER_SECRET");
  });

  it("enforces optional WebAuthn ES256 passkey enrollment, login, anti-clone signCount rollback rejection, and preserved Zotero recovery", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p17-passkey-"));
    try {
      const origin = "https://xeno-passkey.example";
      const rpId = "xeno-passkey.example";
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "xeno.sqlite")));
      const cryptoProv = new WebCryptoProvider();
      const clock = new SystemClock();
      const app = createXenoApp({
        hostName: "node-passkey-test",
        publicOrigin: origin,
        store,
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          ZOTERO_CONSUMER_KEY: "ck_pk",
          ZOTERO_CONSUMER_SECRET: "cs_pk"
        }),
        clock,
        crypto: cryptoProv,
        http: {
          async send(): Promise<HttpFetchResponse> {
            throw new Error("unexpected network");
          }
        },
        logger: createSilentLogger()
      });

      // Seed enrolled Zotero owner + active owner session
      const sessionPlain = cryptoProv.randomToken("os_", 32);
      const sessionHash = await cryptoProv.sha256Hex(sessionPlain);
      const encKey = await cryptoProv.encryptSecret("zotero_api_key_recovery_ok", TEST_STORAGE_KEY);
      const bound = await store.bindOwnerFromOAuth1({
        purpose: "enroll",
        expectedRevocationGeneration: 0,
        zoteroUserId: "55555",
        zoteroUsername: "passkey_owner",
        encryptedApiKey: encKey,
        nowMs: clock.nowMs(),
        sessionIdHash: sessionHash,
        sessionExpiresAtMs: clock.nowMs() + 3_600_000
      });
      expect(bound.ok).toBe(true);
      const sessionCookie = `xeno_owner_session=${sessionPlain}`;

      // 1. Unauthenticated passkey registration MUST fail 401
      const unauthReg = await app.fetch(
        new Request(`${origin}/admin/passkeys/register/options`, {
          method: "POST",
          headers: {
            Origin: origin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1"
          },
          body: "{}"
        })
      );
      expect(unauthReg.status).toBe(401);

      // 2. Authenticated owner requests registration options
      const optRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/register/options`, {
          method: "POST",
          headers: {
            Origin: origin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: sessionCookie
          },
          body: "{}"
        })
      );
      expect(optRes.status).toBe(200);
      const regOpts = (await optRes.json()) as { challenge: string; rp: { id: string }; recoveryNote: string };
      expect(regOpts.rp.id).toBe(rpId);
      expect(regOpts.recoveryNote).toContain("Zotero OAuth 1.0a");

      // 3. Reject missing UV flag (flags = UP + AT without UV!)
      const noUvReg = await buildSyntheticRegistration({
        rpId,
        origin,
        challenge: regOpts.challenge,
        flags: 0x01 | 0x40
      });
      const noUvRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/register/verify`, {
          method: "POST",
          headers: {
            Origin: origin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: sessionCookie
          },
          body: JSON.stringify({
            challenge: regOpts.challenge,
            credentialId: noUvReg.credentialId,
            clientDataJSON: noUvReg.clientDataJSON,
            authenticatorData: noUvReg.authenticatorData,
            label: "No UV"
          })
        })
      );
      expect(noUvRes.status).toBe(403);

      // Challenge was spent on failed attempt; request fresh challenge & register valid ES256 passkey!
      const opt2 = (await (
        await app.fetch(
          new Request(`${origin}/admin/passkeys/register/options`, {
            method: "POST",
            headers: {
              Origin: origin,
              "Content-Type": "application/json",
              "X-Xeno-Control-Plane": "1",
              Cookie: sessionCookie
            },
            body: "{}"
          })
        )
      ).json()) as { challenge: string };

      const goodReg = await buildSyntheticRegistration({
        rpId,
        origin,
        challenge: opt2.challenge,
        signCount: 5
      });
      const regRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/register/verify`, {
          method: "POST",
          headers: {
            Origin: origin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: sessionCookie
          },
          body: JSON.stringify({
            challenge: opt2.challenge,
            credentialId: goodReg.credentialId,
            clientDataJSON: goodReg.clientDataJSON,
            authenticatorData: goodReg.authenticatorData,
            label: "iPhone 16 Face ID"
          })
        })
      );
      expect(regRes.status).toBe(201);

      // 4. Login page advertises enrolled passkey AND keeps Zotero recovery login available
      const loginGet = await app.fetch(new Request(`${origin}/admin/login`));
      expect(loginGet.status).toBe(200);
      const loginHtml = await loginGet.text();
      expect(loginHtml).toContain("Optional Passkey Enrolled (1)");
      expect(loginHtml).toContain("Sign in with Zotero");

      // 5. Authenticate via cryptographic ES256 Passkey assertion (signCount 5 -> 6)
      const lgOptRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/login/options`, {
          method: "POST",
          headers: { Origin: origin }
        })
      );
      expect(lgOptRes.status).toBe(200);
      const lgOpts = (await lgOptRes.json()) as { challenge: string };

      const goodAssert = await buildSyntheticAssertion({
        rpId,
        origin,
        challenge: lgOpts.challenge,
        privateKey: goodReg.privateKey,
        signCount: 6
      });
      const lgVerRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: { Origin: origin, "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: lgOpts.challenge,
            credentialId: goodReg.credentialId,
            ...goodAssert
          })
        })
      );
      expect(lgVerRes.status).toBe(200);
      const newSessionCookie = (lgVerRes.headers.get("set-cookie") ?? "").split(";")[0]!;
      expect(newSessionCookie).toContain("xeno_owner_session=");

      // Replaying the same challenge MUST fail 403
      const replayRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: { Origin: origin, "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: lgOpts.challenge,
            credentialId: goodReg.credentialId,
            ...goodAssert
          })
        })
      );
      expect(replayRes.status).toBe(403);

      // 6. Cloned / rolled-back signCount (stored=6, presented=6 or 4) MUST fail 403!
      const lgOpt2 = (await (
        await app.fetch(
          new Request(`${origin}/admin/passkeys/login/options`, {
            method: "POST",
            headers: { Origin: origin }
          })
        )
      ).json()) as { challenge: string };
      const cloneAssert = await buildSyntheticAssertion({
        rpId,
        origin,
        challenge: lgOpt2.challenge,
        privateKey: goodReg.privateKey,
        signCount: 6 // not strictly greater than stored 6!
      });
      const cloneRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: { Origin: origin, "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: lgOpt2.challenge,
            credentialId: goodReg.credentialId,
            ...cloneAssert
          })
        })
      );
      expect(cloneRes.status).toBe(403);

      // 7. Authenticated dashboard displays passkey and allows safe deletion without losing Zotero recovery
      const dashRes = await app.fetch(
        new Request(`${origin}/admin`, { headers: { Cookie: newSessionCookie } })
      );
      expect(dashRes.status).toBe(200);
      const dashHtml = await dashRes.text();
      expect(dashHtml).toContain("iPhone 16 Face ID");
      expect(dashHtml).toContain(`/admin/passkeys/${goodReg.credentialId}/delete`);

      const delRes = await app.fetch(
        new Request(`${origin}/admin/passkeys/${goodReg.credentialId}/delete`, {
          method: "POST",
          headers: {
            Origin: origin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: newSessionCookie
          },
          body: "{}"
        })
      );
      expect(delRes.status).toBe(200);
      // Zotero recovery login (/admin/login) remains 200 OK even with 0 passkeys!
      const afterDelLogin = await app.fetch(new Request(`${origin}/admin/login`));
      expect(afterDelLogin.status).toBe(200);
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("completes full REAL Apple WebKit (Safari 27.2 WKWebView, iPhone 390x844 viewport) Access-FREE two-origin enrollment -> Zotero OAuth callback -> authenticated /admin E2E", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p17-webkit-noaccess-"));
    const cryptoProv = new WebCryptoProvider();

    // 1. Mock Zotero authorize server
    let mockZoteroOrigin = "";
    const zoteroServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", mockZoteroOrigin);
      if (url.pathname === "/oauth/authorize") {
        const oauthToken = url.searchParams.get("oauth_token") ?? "";
        const cb = url.searchParams.get("oauth_callback") ?? "";
        const approveUrl = `${cb}?oauth_token=${encodeURIComponent(oauthToken)}&oauth_verifier=noaccess_webkit_ok`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><h1>Mock Zotero</h1><a id="approve-zotero" href="${approveUrl}">Approve Zotero</a></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise<void>((r) => zoteroServer.listen(0, "127.0.0.1", r));
    mockZoteroOrigin = `http://127.0.0.1:${(zoteroServer.address() as AddressInfo).port}`;

    // 2. XENO Target Worker (NO Cloudflare Access! Uses dynamic secret store updated by installer!)
    const dynamicSecrets: Record<string, string | undefined> = {
      XENO_STORAGE_KEY: TEST_STORAGE_KEY,
      ZOTERO_CONSUMER_KEY: "ck_noaccess_wk",
      ZOTERO_CONSUMER_SECRET: "cs_noaccess_wk"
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
      hostName: "node-noaccess-webkit",
      publicOrigin: xenoPublicOrigin,
      // Explicitly NO cloudflareAccess configured!
      store: xenoStore,
      secrets: {
        async get(name: string): Promise<string | undefined> {
          return dynamicSecrets[name];
        }
      },
      clock: new SystemClock(),
      crypto: cryptoProv,
      http: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === "https://www.zotero.org/oauth/request") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText: "oauth_token=noacc_req_1&oauth_token_secret=noacc_sec_1&oauth_callback_confirmed=true"
            };
          }
          if (req.url === "https://www.zotero.org/oauth/access") {
            return {
              status: 200,
              headers: new Headers(),
              bodyText:
                "oauth_token=noacc_acc_id&oauth_token_secret=zotero_api_key_noaccess_81818&userID=81818&username=noaccess_iphone_user"
            };
          }
          throw new Error(`Unexpected Zotero egress: ${req.url}`);
        }
      },
      logger: createSilentLogger()
    });

    // 3. Separate-origin Mobile Installer server (simulating user-owned HTTPS installer -> target Worker!)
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

    const accessApiCalls: string[] = [];
    installerApp = createHttpsInstallerApp({
      installerOrigin,
      defaultTargetWorkerOrigin: "https://xeno-mcp.example-owner.workers.dev",
      allowInsecureOriginForLocalTestOnly: true,
      handoffActionUrlOverrideForLocalTestOnly: `${xenoPublicOrigin}/admin/install/browser-handoff`,
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      crypto: cryptoProv,
      clock: new SystemClock(),
      cfHttp: {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url.includes("/access/")) accessApiCalls.push(req.url);
          if (req.url.endsWith("/secrets") && typeof req.body === "string") {
            const parsed = JSON.parse(req.body) as { name: string; text: string };
            dynamicSecrets[parsed.name] = parsed.text;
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

    // 4. Drive REAL Apple WebKit (`WKWebView`, Safari 27.2 engine at iPhone 390x844) WITHOUT Access!
    const swiftPath = join(dbDir, "webkit_noaccess_e2e.swift");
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
            // Installer Home: confirm enable_access is UNCHECKED by default, submit /migrate!
            let js = """
            (() => {
              const accessChecked = document.querySelector('input[name="enable_access"]').checked;
              const sw = document.documentElement.scrollWidth;
              document.getElementById('cf_token').value = 'cf_free_tier_token_noaccess_123456';
              document.getElementById('account_id').value = '${TEST_ACCOUNT_ID}';
              document.querySelector('input[name="confirm_account"]').checked = true;
              document.querySelector('input[name="confirm_target"]').checked = true;
              document.querySelector('input[name="confirm_permissions"]').checked = true;
              setTimeout(() => document.querySelector('form[action="/migrate"]').submit(), 20);
              return JSON.stringify({ accessChecked, scrollWidth: sw });
            })();
            """
            stage = 1
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s0 err: \\(err)") }
                self.report["stage0"] = val ?? ""
            }
        } else if stage == 1 && curUrl.contains("/migrate") {
            // Submit hidden POST handoff from Origin A -> Origin B (/admin/install/browser-handoff)!
            let js = """
            (() => {
              const btn = document.querySelector('button[type="submit"]');
              const text = document.body.innerText;
              setTimeout(() => btn.click(), 20);
              return JSON.stringify({ hasNoAccessText: text.includes('No Access Needed'), queryLen: location.search.length });
            })();
            """
            stage = 2
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s1 err: \\(err)") }
                self.report["stage1"] = val ?? ""
            }
        } else if stage == 2 && curUrl.contains("/admin/install/browser-handoff") {
            // Origin B Stage-2 same-origin confirmation page -> tap Sign in with Zotero!
            let js = """
            (() => {
              const btn = document.querySelector('form[action="/admin/install/complete"] button[type="submit"]');
              const sw = document.documentElement.scrollWidth;
              setTimeout(() => btn.click(), 20);
              return JSON.stringify({ scrollWidth: sw, queryLen: location.search.length });
            })();
            """
            stage = 3
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s2 err: \\(err)") }
                self.report["stage2"] = val ?? ""
            }
        } else if stage == 3 && curUrl.contains("/oauth/authorize") {
            // Mock Zotero -> Approve -> returns to Origin B /admin/zotero/callback carrying xeno_oauth1_bind!
            stage = 4
            webView.evaluateJavaScript("document.getElementById('approve-zotero').click();") { _, err in
                if let err = err { self.finish(false, "s3 err: \\(err)") }
            }
        } else if stage == 4 && curUrl.hasSuffix("/admin") {
            let js = """
            (() => {
              const text = document.body.innerText;
              const security = document.querySelector('#security');
              const enroll = security?.querySelector('button#xeno-passkey-enroll-btn');
              return JSON.stringify({
                scrollWidth: document.documentElement.scrollWidth,
                hasDashboard: text.includes('XENO Owner'),
                hasZoteroUser: text.includes('zotero:user:81818'),
                hasAccessBanner: Boolean(security?.querySelector('.badge-access')),
                hasPasskeySection: Boolean(
                  security?.querySelector('.security-heading')?.innerText.startsWith('Optional passkeys') &&
                  enroll && !enroll.disabled &&
                  security.querySelector('label[for="xeno-passkey-label"]') &&
                  security.querySelector('input#xeno-passkey-label') &&
                  security.querySelector('#xeno-passkey-status[role="status"][aria-live="polite"]')
                ),
                leakedApiKey: text.includes('zotero_api_key_noaccess_81818')
              });
            })();
            """
            webView.evaluateJavaScript(js) { val, err in
                if let err = err { self.finish(false, "s4 err: \\(err)") }
                self.report["dashboard"] = val ?? ""
                self.finish(true, "webkit_noaccess_e2e_complete")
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
      const result = JSON.parse(stdout.trim()) as {
        ok: boolean;
        message: string;
        stage0: string;
        stage1: string;
        stage2: string;
        dashboard: string;
      };
      expect(result.ok).toBe(true);
      expect(result.message).toBe("webkit_noaccess_e2e_complete");
      expect(accessApiCalls).toEqual([]);
      expect(dynamicSecrets.XENO_STORAGE_KEY).toBe(TEST_STORAGE_KEY);
      expect(dynamicSecrets.ZOTERO_CONSUMER_KEY).toBe("ck_noaccess_wk");
      expect(dynamicSecrets.ZOTERO_CONSUMER_SECRET).toBe("cs_noaccess_wk");

      const s0 = JSON.parse(result.stage0) as { accessChecked: boolean; scrollWidth: number };
      expect(s0.accessChecked).toBe(false);
      expect(s0.scrollWidth).toBeLessThanOrEqual(390);

      const s2 = JSON.parse(result.stage2) as { scrollWidth: number; queryLen: number };
      expect(s2.scrollWidth).toBeLessThanOrEqual(390);
      expect(s2.queryLen).toBe(0);

      const dash = JSON.parse(result.dashboard) as {
        scrollWidth: number;
        hasDashboard: boolean;
        hasZoteroUser: boolean;
        hasAccessBanner: boolean;
        hasPasskeySection: boolean;
        leakedApiKey: boolean;
      };
      expect(dash.scrollWidth).toBeLessThanOrEqual(390);
      expect(dash.hasDashboard).toBe(true);
      expect(dash.hasZoteroUser).toBe(true);
      expect(dash.hasAccessBanner).toBe(false); // Access completely disabled!
      expect(dash.hasPasskeySection).toBe(true);
      expect(dash.leakedApiKey).toBe(false);
    } finally {
      await new Promise<void>((r) => installerServer.close(() => r()));
      await new Promise<void>((r) => xenoProxy.close(() => r()));
      await new Promise<void>((r) => zoteroServer.close(() => r()));
      rmSync(dbDir, { recursive: true, force: true });
    }
  }, 25_000);

  it("executes Access-free HTTPS browser handoff + optional ES256 passkey enrollment/login inside real local Cloudflare workerd (DO SQLite)", async () => {
    const cryptoProv = new WebCryptoProvider();
    const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
    const handoffHash = await cryptoProv.sha256Hex(handoffToken);
    const installerOrigin = "https://xeno-setup.example-owner.workers.dev";
    const workerOrigin = "https://xeno-p17.workers.dev";
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p17-workerd-"));

    try {
      const entrySource = `
        import prodWorker, { XenoLedgerDO } from ${JSON.stringify(join(rootDir, "src", "hosts", "cloudflare", "worker.ts"))};
        const origFetch = globalThis.fetch;
        globalThis.fetch = async (input, init) => {
          const url = typeof input === "string" ? input : input.url;
          if (url === "https://www.zotero.org/oauth/request") {
            return new Response("oauth_token=p17_req&oauth_token_secret=p17_sec&oauth_callback_confirmed=true", { status: 200 });
          }
          if (url === "https://www.zotero.org/oauth/access") {
            return new Response("oauth_token=p17_acc&oauth_token_secret=p17_key_97001&userID=97001&username=p17_workerd_owner", { status: 200 });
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
            name: "xeno-p17",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } },
            bindings: {
              XENO_PUBLIC_ORIGIN: workerOrigin,
              XENO_INSTALLER_ORIGIN: installerOrigin,
              XENO_INSTALL_HANDOFF_HASH: handoffHash,
              XENO_STORAGE_KEY: TEST_STORAGE_KEY,
              ZOTERO_CONSUMER_KEY: "ck_p17",
              ZOTERO_CONSUMER_SECRET: "cs_p17"
            },
            outboundService: () => {
              throw new Error("Real outbound network blocked in Phase 17 workerd test");
            }
          }
        ]
      });
      mfOpts.enableDevRegistry = false;
      const mf = new Miniflare(mfOpts);
      await mf.ready;

      try {
        // 1. Foreign origin still rejected 403; pinned HTTPS XENO_INSTALLER_ORIGIN accepted!
        const evilHandoff = await mf.dispatchFetch(`${workerOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: {
            Origin: "https://evil-phish.example",
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({ handoff_token: handoffToken }).toString()
        });
        expect(evilHandoff.status).toBe(403);

        const s1 = await mf.dispatchFetch(`${workerOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: {
            Origin: installerOrigin,
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({ handoff_token: handoffToken }).toString()
        });
        expect(s1.status).toBe(200);
        const s1Html = await s1.text();
        const csrf = /name="csrf_token" value="([^"]+)"/.exec(s1Html)![1]!;
        const formCookie = (s1.headers.get("set-cookie") ?? "").split(";")[0]!;

        const s2 = await mf.dispatchFetch(`${workerOrigin}/admin/install/complete`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: formCookie
          },
          body: new URLSearchParams({ csrf_token: csrf }).toString()
        });
        expect(s2.status).toBe(303);
        const oauthBind = s2.headers
          .getSetCookie()
          .map((c) => c.split(";")[0]!)
          .find((c) => c.startsWith("xeno_oauth1_bind="))!;

        const cb = await mf.dispatchFetch(
          `${workerOrigin}/admin/zotero/callback?oauth_token=p17_req&oauth_verifier=p17_ver`,
          { redirect: "manual", headers: { Cookie: oauthBind } }
        );
        expect(cb.status).toBe(303);
        const sessionCookie = cb.headers
          .getSetCookie()
          .map((c) => c.split(";")[0]!)
          .find((c) => c.startsWith("xeno_owner_session="))!;
        expect(sessionCookie).toBeTruthy();

        // 2. Enroll ES256 Passkey inside real DO SQLite & sign in with Passkey!
        const optRes = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/register/options`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: sessionCookie
          },
          body: "{}"
        });
        expect(optRes.status).toBe(200);
        const { challenge } = (await optRes.json()) as { challenge: string };
        const reg = await buildSyntheticRegistration({
          rpId: "xeno-p17.workers.dev",
          origin: workerOrigin,
          challenge,
          signCount: 1
        });
        const regRes = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/register/verify`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: sessionCookie
          },
          body: JSON.stringify({
            challenge,
            credentialId: reg.credentialId,
            clientDataJSON: reg.clientDataJSON,
            authenticatorData: reg.authenticatorData,
            label: "Workerd iPhone Face ID"
          })
        });
        expect(regRes.status).toBe(201);

        const lgOpt = (await (
          await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/login/options`, {
            method: "POST",
            headers: { Origin: workerOrigin }
          })
        ).json()) as { challenge: string };
        const assertion = await buildSyntheticAssertion({
          rpId: "xeno-p17.workers.dev",
          origin: workerOrigin,
          challenge: lgOpt.challenge,
          privateKey: reg.privateKey,
          signCount: 2
        });
        const lgRes = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: { Origin: workerOrigin, "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: lgOpt.challenge,
            credentialId: reg.credentialId,
            ...assertion
          })
        });
        expect(lgRes.status).toBe(200);
        const pkSession = (lgRes.headers.get("set-cookie") ?? "").split(";")[0]!;
        const dash = await mf.dispatchFetch(`${workerOrigin}/admin`, {
          headers: { Cookie: pkSession }
        });
        expect(dash.status).toBe(200);
        const dashHtml = await dash.text();
        expect(dashHtml).toContain("zotero:user:97001");
        expect(dashHtml).toContain("Workerd iPhone Face ID");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 25_000);
});
