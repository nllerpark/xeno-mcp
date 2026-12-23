/**
 * XENO / XENOMORPH — Phase 20 Verification Suite:
 * Provider-Independent Ownership, Empty Service Dashboard, Same-Origin WebAuthn Passkey UI,
 * Single-Use Offline Recovery Codes, and Portable Cloudflare Discovery + Per-Instance Pinning.
 *
 * Tests:
 *   1. Lean 4 emitter byte-for-byte integrity (`proved-phase20-independent.ts`), proved guards,
 *      recovery SQL catalog, and zero hardcoded personal domain in portable templates.
 *   2. Provider-independent owner enrollment (ZERO Zotero secrets!), empty dashboard non-amplification
 *      (0 tools on /mcp, 0 scopes advertised, phantom grants blocked), single-use offline recovery
 *      codes (no URL secrets, replay rejected, rotation), revoke-all isolation, and legacy audit.
 *   3. Portable Cloudflare account & workers.dev subdomain auto-discovery + per-instance pinning
 *      adversarial matrix (foreign account, spoofed subdomain, API token fallback, Zero Trust).
 *   4. REAL Apple WebKit (Safari 27.2 WKWebView, iPhone 390x844 viewport) full E2E:
 *      Portable OAuth discovery -> browser handoff -> independent owner binding (NO Zotero!) ->
 *      one-time recovery code -> empty /admin dashboard -> REAL /admin/assets/passkey-ui.js
 *      (strict script-src 'self'; connect-src 'self') enrolling an ES256 WebAuthn Passkey ->
 *      revoke-all -> REAL /admin/assets/passkey-ui.js signing back in on /admin/login!
 *   5. Real local Cloudflare workerd (Miniflare 5 + XenoLedgerDO SQLite + portable installer-worker.ts):
 *      Independent owner enrollment without Zotero, empty dashboard, 0-scope metadata, recovery code
 *      single-use/replay defense, and ES256 passkey enrollment/login on DO SQLite.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { build as esbuild } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { WebCryptoProvider } from "../src/core/crypto.js";
import {
  RecordSecretStore,
  RedactingLogger,
  type Clock,
  type HttpFetchRequest,
  type HttpFetchResponse,
  type HttpTransport
} from "../src/core/runtime.js";
import { SqlAtomicStateStore } from "../src/core/sql-store.js";
import { encodeCoseKeyFromJwk, type StoredPasskeyPublicJwk } from "../src/core/webauthn.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createHttpsInstallerApp } from "../src/installer/https-installer.js";
import { createXenoApp } from "../src/server/app.js";
import {
  INDEPENDENT_OWNER_SERVICE_ID,
  MAX_DISCOVERED_ACCOUNTS,
  PROVED_RECOVERY_SCHEMA_STATEMENTS,
  PROVED_RECOVERY_SQL,
  verifyIndependentEmptyGrantProved,
  verifyIndependentOwnerEnrollProved,
  verifyPortableDiscoveryPinningProved,
  verifyRecoveryCodeLoginProved,
  verifyRevocationIsolationProved
} from "../src/verified/proved-phase20-independent.js";

const execFileAsync = promisify(execFile);
const rootDir = resolve(import.meta.dirname, "..");

const TEST_STORAGE_KEY = "55".repeat(32);
const TEST_COOKIE_KEY = "66".repeat(32);
const ACCOUNT_A = "11112222333344445555666677778888";
const ACCOUNT_B = "9999aaaabbbbccccddddeeeeffff0000";
const FOREIGN_ACCOUNT = "deadbeefdeadbeefdeadbeefdeadbeef";

function createSilentLogger(): RedactingLogger {
  return new RedactingLogger(() => {});
}

function createManualClock(startMs = 1_780_000_000_000): Clock & { advance(ms: number): void } {
  let now = startMs;
  return {
    nowMs: () => now,
    advance(ms: number) {
      now += ms;
    }
  };
}

function b64u(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function extractCookiePairs(headers: Headers): Map<string, string> {
  const out = new Map<string, string>();
  const list = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  for (const raw of list) {
    const first = raw.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq > 0) {
      out.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
    }
  }
  return out;
}

function formatCookieHeader(jar: Map<string, string>, names?: readonly string[]): string {
  const keys = names ?? Array.from(jar.keys());
  return keys
    .map((k) => (jar.get(k) ? `${k}=${jar.get(k)}` : null))
    .filter((v): v is string => v !== null)
    .join("; ");
}

async function buildSyntheticRegistration(params: {
  rpId: string;
  origin: string;
  challenge: string;
  signCount?: number;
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
  const sc = params.signCount ?? 1;
  const authData = new Uint8Array(37 + 16 + 2 + credIdBytes.length + coseBytes.length);
  authData.set(rpIdHash, 0);
  authData[32] = 0x01 | 0x04 | 0x40; // UP + UV + AT
  authData[33] = (sc >>> 24) & 0xff;
  authData[34] = (sc >>> 16) & 0xff;
  authData[35] = (sc >>> 8) & 0xff;
  authData[36] = sc & 0xff;
  authData[53] = (credIdBytes.length >> 8) & 0xff;
  authData[54] = credIdBytes.length & 0xff;
  authData.set(credIdBytes, 55);
  authData.set(coseBytes, 55 + credIdBytes.length);

  const clientData = JSON.stringify({
    type: "webauthn.create",
    challenge: params.challenge,
    origin: params.origin,
    crossOrigin: false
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
  authData[32] = 0x01 | 0x04; // UP + UV
  authData[33] = (params.signCount >>> 24) & 0xff;
  authData[34] = (params.signCount >>> 16) & 0xff;
  authData[35] = (params.signCount >>> 8) & 0xff;
  authData[36] = params.signCount & 0xff;

  const clientDataBytes = new TextEncoder().encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false
    })
  );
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

async function startNodeBridgeServer(
  handler: (req: Request) => Promise<Response>
): Promise<{ server: http.Server; origin: string }> {
  const server = http.createServer(async (nodeReq, nodeRes) => {
    try {
      const host = nodeReq.headers.host ?? "127.0.0.1";
      const url = `http://${host}${nodeReq.url ?? "/"}`;
      const chunks: Buffer[] = [];
      for await (const ch of nodeReq) chunks.push(Buffer.from(ch));
      const bodyBuf = Buffer.concat(chunks);
      const headers = new Headers();
      for (const [k, v] of Object.entries(nodeReq.headers)) {
        if (Array.isArray(v)) headers.set(k, v.join(", "));
        else if (typeof v === "string") headers.set(k, v);
      }
      const method = nodeReq.method ?? "GET";
      const webReq = new Request(url, {
        method,
        headers,
        body: method === "GET" || method === "HEAD" ? undefined : bodyBuf
      });
      const webRes = await handler(webReq);
      const setCookies =
        typeof webRes.headers.getSetCookie === "function" ? webRes.headers.getSetCookie() : [];
      const outHeaders: Record<string, string | string[]> = {};
      webRes.headers.forEach((v, k) => {
        if (k.toLowerCase() !== "set-cookie") outHeaders[k] = v;
      });
      if (setCookies.length > 0) outHeaders["set-cookie"] = setCookies;
      nodeRes.writeHead(webRes.status, outHeaders);
      const buf = Buffer.from(await webRes.arrayBuffer());
      nodeRes.end(buf);
    } catch (err) {
      nodeRes.writeHead(500, { "Content-Type": "text/plain" });
      nodeRes.end(String(err));
    }
  });
  await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", () => resolveListen()));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind ephemeral port");
  return { server, origin: `http://127.0.0.1:${addr.port}` };
}

describe("Phase 20: Provider-independent ownership, same-origin passkey UI & portable Cloudflare discovery", () => {
  it("matches fresh Lean 4 emitter stdout byte-for-byte, proves Phase 20 invariants, and keeps portable templates free of personal domains", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p20-lean-"));
    try {
      const outPath = join(tmp, "proved-phase20-independent.ts");
      execFileSync("lean", ["--run", join(rootDir, "formal", "VerifiedPhase20IndependentOwner.lean"), outPath], {
        cwd: rootDir,
        encoding: "utf8"
      });
      const fresh = readFileSync(outPath, "utf8");
      const committed = readFileSync(join(rootDir, "src", "verified", "proved-phase20-independent.ts"), "utf8");
      expect(committed).toBe(fresh);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    expect(INDEPENDENT_OWNER_SERVICE_ID).toBe("xeno");
    expect(MAX_DISCOVERED_ACCOUNTS).toBe(5);
    expect(PROVED_RECOVERY_SCHEMA_STATEMENTS).toHaveLength(1);
    expect(Object.keys(PROVED_RECOVERY_SQL)).toHaveLength(4);

    // Provider independence: succeeds with ZERO Zotero & ZERO Zero Trust!
    expect(
      verifyIndependentOwnerEnrollProved({
        ownerNotYetEnrolled: true,
        handoffVerified: true,
        handoffNotExpired: true,
        sameOriginAndCsrfOk: true,
        storageKeyPresent: true,
        recoveryCodeGenerated: true,
        hasZoteroSecrets: false,
        hasZeroTrustAccess: false,
        secretInUrl: false
      })
    ).toBe(true);
    // Rejects URL secrets & already-enrolled takeover
    expect(
      verifyIndependentOwnerEnrollProved({
        ownerNotYetEnrolled: true,
        handoffVerified: true,
        handoffNotExpired: true,
        sameOriginAndCsrfOk: true,
        storageKeyPresent: true,
        recoveryCodeGenerated: true,
        hasZoteroSecrets: false,
        hasZeroTrustAccess: false,
        secretInUrl: true
      })
    ).toBe(false);

    // Empty-state non-amplification
    expect(
      verifyIndependentEmptyGrantProved({
        isIndependentOwner: true,
        hasActiveConnections: false,
        grantsAnyScope: false,
        exposesAnyTool: false,
        exposesLegacyZotero: false
      })
    ).toBe(true);
    expect(
      verifyIndependentEmptyGrantProved({
        isIndependentOwner: true,
        hasActiveConnections: false,
        grantsAnyScope: true,
        exposesAnyTool: false,
        exposesLegacyZotero: false
      })
    ).toBe(false);

    // Revocation isolation & recovery single-use
    expect(
      verifyRevocationIsolationProved({
        generationStrictlyAdvanced: true,
        oldSessionsInvalidated: true,
        oldAccessTokensInvalidated: true,
        oldRefreshTokensInvalidated: true,
        ownerIdentityPreserved: true,
        recoveryPathPreserved: true,
        otherConnectionsUntouched: true
      })
    ).toBe(true);
    expect(
      verifyRecoveryCodeLoginProved({
        ownerExists: true,
        sameOriginAndCsrfOk: true,
        submittedViaPostBody: true,
        secretInUrl: false,
        codeHashMatches: true,
        codeNotSpent: true,
        codeNotRevoked: true
      })
    ).toBe(true);
    expect(
      verifyRecoveryCodeLoginProved({
        ownerExists: true,
        sameOriginAndCsrfOk: true,
        submittedViaPostBody: true,
        secretInUrl: true,
        codeHashMatches: true,
        codeNotSpent: true,
        codeNotRevoked: true
      })
    ).toBe(false);

    // Portable discovery per-instance pinning
    expect(
      verifyPortableDiscoveryPinningProved({
        oauthVerified: true,
        discoveredAllowlistSealedInHttpOnlyCookie: true,
        requestedAccountInSealedAllowlist: true,
        subdomainVerifiedForAccount: true,
        targetOriginMatchesScriptAndSubdomain: true,
        targetWorkerVerifiedInAccount: true,
        targetNotYetEnrolled: true,
        hardcodedPersonalDomainUsed: false,
        tokenExposedInHtmlDom: false,
        preservesStorageAndProviderSecrets: true,
        usesZeroTrustAccess: false
      })
    ).toBe(true);
    expect(
      verifyPortableDiscoveryPinningProved({
        oauthVerified: true,
        discoveredAllowlistSealedInHttpOnlyCookie: true,
        requestedAccountInSealedAllowlist: false,
        subdomainVerifiedForAccount: true,
        targetOriginMatchesScriptAndSubdomain: true,
        targetWorkerVerifiedInAccount: true,
        targetNotYetEnrolled: true,
        hardcodedPersonalDomainUsed: false,
        tokenExposedInHtmlDom: false,
        preservesStorageAndProviderSecrets: true,
        usesZeroTrustAccess: false
      })
    ).toBe(false);

    // Generic template uses portable discovery mode and contains ZERO hardcoded personal domains
    const templateInstaller = readFileSync(
      join(rootDir, "templates", "deploy-to-cloudflare", "wrangler.installer.jsonc"),
      "utf8"
    );
    expect(templateInstaller).toContain('"XENO_INSTALLER_MODE": "portable"');
    expect(templateInstaller).toContain("<your-subdomain>");
    expect(templateInstaller).not.toMatch(/https:\/\/xeno-(?:mcp|setup)\.[a-z0-9-]+\.workers\.dev/);
    const httpsInstallerSrc = readFileSync(join(rootDir, "src", "installer", "https-installer.ts"), "utf8");
    expect(httpsInstallerSrc).not.toMatch(/https:\/\/xeno-(?:mcp|setup)\.[a-z0-9-]+\.workers\.dev/);
  });

  it("enrolls a provider-independent owner with ZERO Zotero secrets, enforces empty-dashboard non-amplification, single-use recovery codes, and revocation isolation", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p20-indep-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const clock = createManualClock();
      const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffToken);
      const publicOrigin = "https://xeno-mcp.alice.workers.dev";
      const installerOrigin = "https://xeno-setup.alice.workers.dev";

      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "ledger.sqlite")));
      const app = createXenoApp({
        hostName: "node-p20-test",
        publicOrigin,
        trustedInstallerOrigins: [installerOrigin],
        store,
        // ZERO ZOTERO_CONSUMER_KEY, ZERO ZOTERO_CONSUMER_SECRET, ZERO Cloudflare Access!
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          XENO_INSTALL_HANDOFF_HASH: handoffHash
        }),
        clock,
        crypto: cryptoProv,
        http: {
          async send() {
            throw new Error("Independent owner enrollment MUST make zero upstream provider HTTP calls");
          }
        },
        logger: createSilentLogger()
      });

      // Stage 1: Browser handoff from trusted HTTPS installer (no Zotero configured!)
      const s1 = await app.fetch(
        new Request(`${publicOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: {
            Origin: installerOrigin,
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({
            handoff_token: handoffToken,
            owner_mode: "independent"
          }).toString()
        })
      );
      expect(s1.status).toBe(200);
      const s1Html = await s1.text();
      expect(s1Html).toContain("Create Administrator");
      expect(s1Html).toContain('name="owner_mode" value="independent"');
      // Generic setup UI MUST NOT leak meta wording or internal secret names!
      for (const forbidden of ["No Zotero", "Zero Trust", "XENO_STORAGE_KEY", "ZOTERO_CONSUMER_KEY", "XENO_INSTALLER_ORIGIN", "Phase "]) {
        expect(s1Html).not.toContain(forbidden);
      }
      const stage1Csrf = /name="csrf_token" value="([^"]+)"/.exec(s1Html)![1]!;
      const jar = extractCookiePairs(s1.headers);

      // Replaying the same one-use handoff token fails closed (403)
      const replayHandoff = await app.fetch(
        new Request(`${publicOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: {
            Origin: installerOrigin,
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({
            handoff_token: handoffToken,
            owner_mode: "independent"
          }).toString()
        })
      );
      expect(replayHandoff.status).toBe(403);

      // Stage 2: Same-origin completion binds independent owner + displays one-time recovery code ONCE!
      const s2 = await app.fetch(
        new Request(`${publicOrigin}/admin/install/complete`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: formatCookieHeader(jar, ["xeno_form_bind"])
          },
          body: new URLSearchParams({
            csrf_token: stage1Csrf,
            owner_mode: "independent"
          }).toString()
        })
      );
      expect(s2.status).toBe(200);
      expect(s2.headers.get("cache-control")).toContain("no-store");
      const s2Html = await s2.text();
      const recoveryCode = /id="xeno-recovery-code"[^>]*>([^<]+)</.exec(s2Html)?.[1] ?? "";
      expect(recoveryCode.startsWith("xeno_rec_")).toBe(true);
      const s2Cookies = extractCookiePairs(s2.headers);
      const session1 = s2Cookies.get("xeno_owner_session")!;
      expect(session1).toBeTruthy();

      // /health reports enrolled independent owner
      const health = (await (await app.fetch(new Request(`${publicOrigin}/health`))).json()) as {
        enrolled: boolean;
        service: string;
        ownerMode: string;
      };
      expect(health.enrolled).toBe(true);
      expect(health.service).toBe("xeno");
      expect(health.ownerMode).toBe("independent");

      // Empty Service Dashboard + strict script-src 'self'; connect-src 'self' + NO legacy migrate button
      const dashRes = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          headers: { Cookie: `xeno_owner_session=${session1}` }
        })
      );
      expect(dashRes.status).toBe(200);
      const dashCsp = dashRes.headers.get("content-security-policy") ?? "";
      expect(dashCsp).toContain("script-src 'self'");
      expect(dashCsp).toContain("connect-src 'self'");
      expect(dashCsp).not.toContain("'unsafe-eval'");
      const dashHtml = await dashRes.text();
      expect(dashHtml).toContain("XENO Administration");
      expect(dashHtml).toContain("Connected Services (0)");
      expect(dashHtml).toContain("Register Passkey");
      expect(dashHtml).toContain("id=\"xeno-passkey-enroll-btn\"");
      expect(dashHtml).toContain('src="/admin/assets/passkey-ui.js"');
      expect(dashHtml).toContain('<a href="/admin/connections/providers">Connect a provider account</a>');
      expect(dashHtml).not.toContain("/admin/connections/migration");
      expect(dashHtml).not.toContain("Migrate To Do tasks to ClickUp");
      expect(dashHtml).not.toContain("Migrate Legacy Single-Owner Binding");
      for (const forbidden of ["Zotero", "Zero Trust", "XENO_STORAGE_KEY", "XenoLedgerDO", "Phase "]) {
        expect(dashHtml).not.toContain(forbidden);
      }
      const dashCookies = extractCookiePairs(dashRes.headers);
      const revokeCsrf = /action="\/admin\/revoke-all"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(dashHtml)![1]!;
      const rotateCsrf = /action="\/admin\/recovery\/rotate"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(dashHtml)![1]!;

      // Same-origin passkey UI script served cleanly
      const jsRes = await app.fetch(new Request(`${publicOrigin}/admin/assets/passkey-ui.js`));
      expect(jsRes.status).toBe(200);
      expect(jsRes.headers.get("content-type")).toContain("application/javascript");
      expect(jsRes.headers.get("cache-control")).toContain("no-store");
      const jsBody = await jsRes.text();
      expect(jsBody).toContain("navigator.credentials.create");
      expect(jsBody).toContain("navigator.credentials.get");

      // Metadata exposes 0 scopes (NEVER phantom zotero:read / zotero:write!)
      const prMeta = (await (
        await app.fetch(new Request(`${publicOrigin}/.well-known/oauth-protected-resource`))
      ).json()) as { scopes_supported: string[] };
      expect(prMeta.scopes_supported).toEqual([]);
      const asMeta = (await (
        await app.fetch(new Request(`${publicOrigin}/.well-known/oauth-authorization-server`))
      ).json()) as { scopes_supported: string[] };
      expect(asMeta.scopes_supported).toEqual([]);

      // Register an OAuth client and verify /oauth/authorize REFUSES phantom Zotero grants (empty-state non-amplification!)
      const regRes = await app.fetch(
        new Request(`${publicOrigin}/oauth/register`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client_name: "Empty State Test Client",
            redirect_uris: ["https://client.example/cb"]
          })
        })
      );
      expect(regRes.status).toBe(201);
      const { client_id } = (await regRes.json()) as { client_id: string };
      const pkceChallenge = await cryptoProv.sha256Base64Url("v".repeat(50));

      const phantomAuthz = await app.fetch(
        new Request(
          `${publicOrigin}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent("https://client.example/cb")}&code_challenge=${pkceChallenge}&code_challenge_method=S256&resource=${encodeURIComponent(`${publicOrigin}/mcp`)}&scope=zotero:read`,
          { headers: { Cookie: `xeno_owner_session=${session1}` } }
        )
      );
      expect(phantomAuthz.status).toBe(400);
      expect(((await phantomAuthz.json()) as { error: string }).error).toBe("invalid_scope");

      // Legacy Zotero routes & legacy migration are disabled for independent owners!
      const zoteroCallback = await app.fetch(
        new Request(`${publicOrigin}/admin/zotero/callback?oauth_token=t&oauth_verifier=v`)
      );
      expect(zoteroCallback.status).toBe(404);
      const legacyLoginPost = await app.fetch(
        new Request(`${publicOrigin}/admin/login`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: "csrf_token=ignored"
        })
      );
      expect(legacyLoginPost.status).toBe(404);
      const migrateLegacy = await app.fetch(
        new Request(`${publicOrigin}/admin/connections/migrate-legacy`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session1}`
          },
          body: "{}"
        })
      );
      expect(migrateLegacy.status).toBe(409);

      // URL secret on recovery login MUST be rejected 400!
      const urlSecretRecovery = await app.fetch(
        new Request(`${publicOrigin}/admin/recovery/login?recovery_code=${encodeURIComponent(recoveryCode)}`, {
          method: "POST",
          headers: { Origin: publicOrigin }
        })
      );
      expect(urlSecretRecovery.status).toBe(400);
      expect(((await urlSecretRecovery.json()) as { error: string }).error).toBe("url_secret_forbidden");

      // Rotate recovery code while authenticated -> invalidates initial recovery code!
      const rotRes = await app.fetch(
        new Request(`${publicOrigin}/admin/recovery/rotate`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_owner_session=${session1}; xeno_form_bind=${dashCookies.get("xeno_form_bind")}`
          },
          body: new URLSearchParams({ csrf_token: rotateCsrf }).toString()
        })
      );
      expect(rotRes.status).toBe(200);
      const rotHtml = await rotRes.text();
      const rotatedCode = /id="xeno-recovery-code"[^>]*>([^<]+)</.exec(rotHtml)?.[1] ?? "";
      expect(rotatedCode.startsWith("xeno_rec_")).toBe(true);
      expect(rotatedCode).not.toBe(recoveryCode);

      // Revoke-all advances generation to 2, invalidates old session, preserves owner + recovery code!
      const revokeRes = await app.fetch(
        new Request(`${publicOrigin}/admin/revoke-all`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_owner_session=${session1}; xeno_form_bind=${dashCookies.get("xeno_form_bind")}`
          },
          body: new URLSearchParams({ csrf_token: revokeCsrf }).toString()
        })
      );
      expect(revokeRes.status).toBe(200);
      expect(((await revokeRes.json()) as { revocation_generation: number }).revocation_generation).toBe(2);

      // Old session is now dead (redirects to /admin/login)
      const deadDash = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          redirect: "manual",
          headers: { Cookie: `xeno_owner_session=${session1}` }
        })
      );
      expect(deadDash.status).toBe(303);
      expect(deadDash.headers.get("location")).toBe("/admin/login");

      // /admin/login shows Recovery Code form and ZERO Zotero/Zero Trust/internal wording
      const loginGet = await app.fetch(new Request(`${publicOrigin}/admin/login`));
      expect(loginGet.status).toBe(200);
      const loginHtml = await loginGet.text();
      expect(loginHtml).toContain("Sign in with Recovery Code");
      expect(loginHtml).not.toContain("Zotero");
      expect(loginHtml).not.toContain("Zero Trust");
      const recCsrf1 = /name="csrf_token" value="([^"]+)"/.exec(loginHtml)![1]!;
      const recCookie1 = extractCookiePairs(loginGet.headers).get("xeno_form_bind")!;

      // Prior rotated-away code is rejected 403!
      const staleRec = await app.fetch(
        new Request(`${publicOrigin}/admin/recovery/login`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${recCookie1}`
          },
          body: new URLSearchParams({ csrf_token: recCsrf1, recovery_code: recoveryCode }).toString()
        })
      );
      expect(staleRec.status).toBe(403);

      // Fresh rotated code succeeds ONCE and restores authenticated session at generation 2!
      const loginGet2 = await app.fetch(new Request(`${publicOrigin}/admin/login`));
      const recCsrf2 = /name="csrf_token" value="([^"]+)"/.exec(await loginGet2.text())![1]!;
      const recCookie2 = extractCookiePairs(loginGet2.headers).get("xeno_form_bind")!;
      const goodRec = await app.fetch(
        new Request(`${publicOrigin}/admin/recovery/login`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${recCookie2}`
          },
          body: new URLSearchParams({ csrf_token: recCsrf2, recovery_code: rotatedCode }).toString()
        })
      );
      expect(goodRec.status).toBe(303);
      expect(goodRec.headers.get("location")).toBe("/admin");
      const session2 = extractCookiePairs(goodRec.headers).get("xeno_owner_session")!;
      expect(session2).toBeTruthy();

      // Replaying the SAME single-use recovery code a second time fails 403!
      const loginGet3 = await app.fetch(new Request(`${publicOrigin}/admin/login`));
      const recCsrf3 = /name="csrf_token" value="([^"]+)"/.exec(await loginGet3.text())![1]!;
      const recCookie3 = extractCookiePairs(loginGet3.headers).get("xeno_form_bind")!;
      const replayRec = await app.fetch(
        new Request(`${publicOrigin}/admin/recovery/login`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${recCookie3}`
          },
          body: new URLSearchParams({ csrf_token: recCsrf3, recovery_code: rotatedCode }).toString()
        })
      );
      expect(replayRec.status).toBe(403);

      // Dashboard now loads with session2 at revocationGeneration = 2
      const recoveredDash = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          headers: { Cookie: `xeno_owner_session=${session2}` }
        })
      );
      expect(recoveredDash.status).toBe(200);
      const recoveredHtml = await recoveredDash.text();
      expect(recoveredHtml).toContain("No unused recovery code active");
      expect(recoveredHtml).toContain("<code>2</code>");

      // Connect an arbitrary OpenAPI service on the independent owner -> authorize MCP -> verify ONLY its tool
      // (ZERO legacy Zotero tools!) -> delete connection -> verify owner preserved & /mcp drops to 0 tools!
      const addConnRes = await app.fetch(
        new Request(`${publicOrigin}/admin/connections`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session2}`
          },
          body: JSON.stringify({
            alias: "crm_read",
            displayName: "Custom CRM",
            providerSubject: "crm_acct_42",
            spec: {
              openapi: "3.1.0",
              info: { title: "Custom CRM", version: "1.0.0" },
              servers: [{ url: "https://crm.example.org/v1" }],
              components: {
                securitySchemes: { crmBearer: { type: "http", scheme: "bearer" } }
              },
              paths: {
                "/contacts": {
                  get: {
                    operationId: "listContacts",
                    summary: "List CRM contacts",
                    security: [{ crmBearer: [] }],
                    responses: { "200": { description: "OK" } }
                  }
                }
              }
            },
            policy: {
              serviceId: "custom-crm",
              baseOrigin: "https://crm.example.org",
              basePath: "/v1",
              allowWrite: false,
              auth: { type: "bearer", schemeName: "crmBearer", secretRef: "CRM_TOKEN" },
              operations: [{ operationKey: "listContacts", effect: "read" }]
            },
            initialCredential: { accessToken: "crm_tok_secret", grantedScopes: ["custom-crm:read"] }
          })
        })
      );
      expect(addConnRes.status).toBe(201);
      const addedConn = ((await addConnRes.json()) as { connection: { connectionId: string } }).connection;

      // Metadata now advertises ONLY the connected service's grantable scope (never zotero:read!)
      const prMetaWithConn = (await (
        await app.fetch(new Request(`${publicOrigin}/.well-known/oauth-protected-resource`))
      ).json()) as { scopes_supported: string[] };
      const connScope = `${addedConn.connectionId}:g1.custom-crm.read`;
      expect(prMetaWithConn.scopes_supported).toEqual([connScope]);

      // Authorize client for that connection scope
      const verifier = "w".repeat(50);
      const challenge = await cryptoProv.sha256Base64Url(verifier);
      const authzConn = await app.fetch(
        new Request(
          `${publicOrigin}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent("https://client.example/cb")}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent(`${publicOrigin}/mcp`)}&scope=${encodeURIComponent(connScope)}`,
          { headers: { Cookie: `xeno_owner_session=${session2}` } }
        )
      );
      expect(authzConn.status).toBe(200);
      const consentHtml = await authzConn.text();
      const consentTxId = /name="tx_id" value="([^"]+)"/.exec(consentHtml)![1]!;
      const consentCsrf = /name="csrf_token" value="([^"]+)"/.exec(consentHtml)![1]!;
      const approveRes = await app.fetch(
        new Request(`${publicOrigin}/oauth/authorize/decision`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_owner_session=${session2}`
          },
          body: new URLSearchParams({
            tx_id: consentTxId,
            csrf_token: consentCsrf,
            decision: "approve"
          }).toString()
        })
      );
      expect(approveRes.status).toBe(303);
      const authCode = new URL(approveRes.headers.get("location")!).searchParams.get("code")!;
      const tokRes = await app.fetch(
        new Request(`${publicOrigin}/oauth/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            client_id,
            code: authCode,
            redirect_uri: "https://client.example/cb",
            code_verifier: verifier,
            resource: `${publicOrigin}/mcp`
          }).toString()
        })
      );
      expect(tokRes.status).toBe(200);
      const { access_token } = (await tokRes.json()) as { access_token: string };

      // MCP tools/list exposes ONLY the connected CRM tool (ZERO Zotero tools!)
      const mcpList1 = await app.fetch(
        new Request(`${publicOrigin}/mcp`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${access_token}`,
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream"
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
        })
      );
      expect(mcpList1.status).toBe(200);
      const mcpText1 = await mcpList1.text();
      expect(mcpText1).toContain("list_contacts");
      expect(mcpText1).not.toContain("zotero");

      // Delete the connection -> owner identity stays intact, dashboard returns to Connected Services (0),
      // and /mcp tools/list immediately drops to 0 tools!
      const delConnRes = await app.fetch(
        new Request(`${publicOrigin}/admin/connections/${addedConn.connectionId}/delete`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session2}`
          },
          body: "{}"
        })
      );
      expect(delConnRes.status).toBe(200);

      const mcpListAfterDel = await app.fetch(
        new Request(`${publicOrigin}/mcp`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${access_token}`,
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream"
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
        })
      );
      expect(mcpListAfterDel.status).toBe(200);
      const mcpTextAfterDel = await mcpListAfterDel.text();
      expect(mcpTextAfterDel).toContain('"tools":[]');
      expect(mcpTextAfterDel).not.toContain("list_contacts");
      expect(mcpTextAfterDel).not.toContain("zotero");

      const dashAfterDel = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          headers: { Cookie: `xeno_owner_session=${session2}` }
        })
      );
      expect(dashAfterDel.status).toBe(200);
      expect(await dashAfterDel.text()).toContain("Connected Services (0)");
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("auto-discovers ONLY OAuth-authorized Cloudflare accounts & workers.dev subdomains and blocks foreign accounts, spoofed origins, API token fallback & Zero Trust", async () => {
    const cryptoProv = new WebCryptoProvider();
    const clock = createManualClock();
    const installerOrigin = "https://xeno-setup.portable.workers.dev";
    const secretWrites: Array<{ account: string; script: string; name: string }> = [];

    const cfHttp: HttpTransport = {
      async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
        if (req.url === "https://dash.cloudflare.com/oauth2/token") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({
              access_token: "cf_oat_portable_secret_p20",
              token_type: "Bearer",
              expires_in: 3600,
              scope: "account-settings.read workers-scripts.edit"
            })
          };
        }
        if (req.url === "https://api.cloudflare.com/client/v4/accounts") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({
              success: true,
              result: [
                { id: ACCOUNT_A, name: "Alice Personal" },
                { id: ACCOUNT_B, name: "Alice Lab" }
              ]
            })
          };
        }
        if (req.url === `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}`) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { id: ACCOUNT_A, name: "Alice Personal" } })
          };
        }
        if (req.url === `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/subdomain`) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { subdomain: "alice-edge" } })
          };
        }
        if (req.url === `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_B}/workers/subdomain`) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { subdomain: "alice-lab" } })
          };
        }
        if (
          req.url ===
          `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/scripts/xeno-mcp/script-settings`
        ) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { compatibility_date: "2026-01-15" } })
          };
        }
        const secMatch = /\/accounts\/([0-9a-f]{32})\/workers\/scripts\/([^/]+)\/secrets$/.exec(req.url);
        if (secMatch && req.method === "PUT") {
          const parsed = JSON.parse(String(req.body ?? "{}")) as { name: string };
          secretWrites.push({ account: secMatch[1]!, script: secMatch[2]!, name: parsed.name });
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { name: parsed.name, type: "secret_text" } })
          };
        }
        throw new Error(`Unexpected Cloudflare API request: ${req.method} ${req.url}`);
      }
    };

    const workerHttp: HttpTransport = {
      async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
        expect(req.url).toBe("https://xeno-mcp.alice-edge.workers.dev/health");
        return {
          status: 200,
          headers: new Headers({ "Content-Type": "application/json" }),
          bodyText: JSON.stringify({ status: "ok", enrolled: false })
        };
      }
    };

    const installer = createHttpsInstallerApp({
      installerOrigin,
      discoveryMode: true,
      cfOAuthClientId: "cf_pub_portable_p20",
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      crypto: cryptoProv,
      clock,
      cfHttp,
      workerHttp,
      logger: createSilentLogger()
    });

    // /health confirms portable discovery mode, zero API token fallback, zero Zero Trust
    const hJson = (await (await installer.fetch(new Request(`${installerOrigin}/health`))).json()) as {
      portableDiscoveryMode: boolean;
      apiTokenFallbackEnabled: boolean;
      zeroTrustAccessEnabled: boolean;
    };
    expect(hJson.portableDiscoveryMode).toBe(true);
    expect(hJson.apiTokenFallbackEnabled).toBe(false);
    expect(hJson.zeroTrustAccessEnabled).toBe(false);

    // OAuth PKCE start -> callback auto-discovers BOTH authorized accounts + subdomains
    const home = await installer.fetch(new Request(`${installerOrigin}/`));
    const homeCsrf = /name="csrf_token" value="([^"]+)"/.exec(await home.text())![1]!;
    const homeJar = extractCookiePairs(home.headers);

    const start = await installer.fetch(
      new Request(`${installerOrigin}/oauth/start`, {
        method: "POST",
        redirect: "manual",
        headers: {
          Origin: installerOrigin,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: formatCookieHeader(homeJar)
        },
        body: new URLSearchParams({ csrf_token: homeCsrf }).toString()
      })
    );
    expect(start.status).toBe(303);
    const authUrl = new URL(start.headers.get("location")!);
    const txCookie = extractCookiePairs(start.headers).get("xeno_https_cf_oauth")!;

    const cb = await installer.fetch(
      new Request(
        `${installerOrigin}/oauth/callback?code=cf_code_p20&state=${encodeURIComponent(authUrl.searchParams.get("state")!)}`,
        { headers: { Cookie: `xeno_https_cf_oauth=${txCookie}` } }
      )
    );
    expect(cb.status).toBe(200);
    const cbHtml = await cb.text();
    expect(cbHtml).toContain("Alice Personal");
    expect(cbHtml).toContain("alice-edge.workers.dev");
    expect(cbHtml).toContain("Alice Lab");
    expect(cbHtml).toContain("alice-lab.workers.dev");
    // ZERO raw OAuth access token in HTML DOM!
    expect(cbHtml).not.toContain("cf_oat_portable_secret_p20");
    const cbCsrf = /action="\/migrate"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
    const cbCookies = extractCookiePairs(cb.headers);
    const migrateCookieHeader = formatCookieHeader(cbCookies);

    // Attack 1: Foreign account ID NOT in sealed cookie -> 403 foreign_account_rejected, ZERO writes!
    const foreignRes = await installer.fetch(
      new Request(`${installerOrigin}/migrate`, {
        method: "POST",
        headers: {
          Origin: installerOrigin,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: migrateCookieHeader
        },
        body: new URLSearchParams({
          csrf_token: cbCsrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: FOREIGN_ACCOUNT,
          script_name: "xeno-mcp",
          public_origin: "https://xeno-mcp.attacker.workers.dev",
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(foreignRes.status).toBe(403);
    expect(((await foreignRes.json()) as { error: string }).error).toBe("foreign_account_rejected");
    expect(secretWrites).toHaveLength(0);

    // Attack 2: Spoofed workers.dev subdomain for ACCOUNT_A -> 403 target_subdomain_mismatch, ZERO writes!
    const spoofOriginRes = await installer.fetch(
      new Request(`${installerOrigin}/migrate`, {
        method: "POST",
        headers: {
          Origin: installerOrigin,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: migrateCookieHeader
        },
        body: new URLSearchParams({
          csrf_token: cbCsrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: ACCOUNT_A,
          script_name: "xeno-mcp",
          public_origin: "https://xeno-mcp.evil-spoof.workers.dev",
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(spoofOriginRes.status).toBe(403);
    expect(((await spoofOriginRes.json()) as { error: string }).error).toBe("target_subdomain_mismatch");
    expect(secretWrites).toHaveLength(0);

    // Attack 3: API token fallback rejected 403!
    const fallbackRes = await installer.fetch(
      new Request(`${installerOrigin}/migrate`, {
        method: "POST",
        headers: {
          Origin: installerOrigin,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: migrateCookieHeader
        },
        body: new URLSearchParams({
          csrf_token: cbCsrf,
          auth_mode: "scoped_api_token",
          cf_token: "raw_api_token_should_be_rejected",
          account_id: ACCOUNT_A,
          script_name: "xeno-mcp",
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(fallbackRes.status).toBe(403);
    expect(((await fallbackRes.json()) as { error: string }).error).toBe("api_token_fallback_disabled");

    // Attack 4: Zero Trust Access opt-in rejected 403!
    const accessRes = await installer.fetch(
      new Request(`${installerOrigin}/migrate`, {
        method: "POST",
        headers: {
          Origin: installerOrigin,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: migrateCookieHeader
        },
        body: new URLSearchParams({
          csrf_token: cbCsrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: ACCOUNT_A,
          script_name: "xeno-mcp",
          enable_access: "1",
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(accessRes.status).toBe(403);
    expect(((await accessRes.json()) as { error: string }).error).toBe("zero_trust_disabled");

    // Legitimate per-instance pinned enrollment succeeds cleanly!
    const okMigrate = await installer.fetch(
      new Request(`${installerOrigin}/migrate`, {
        method: "POST",
        headers: {
          Origin: installerOrigin,
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: migrateCookieHeader
        },
        body: new URLSearchParams({
          csrf_token: cbCsrf,
          auth_mode: "self_managed_oauth_pkce",
          account_id: ACCOUNT_A,
          script_name: "xeno-mcp",
          public_origin: "https://xeno-mcp.alice-edge.workers.dev",
          owner_mode: "independent",
          confirm_account: "1",
          confirm_target: "1",
          confirm_permissions: "1"
        }).toString()
      })
    );
    expect(okMigrate.status).toBe(200);
    const okHtml = await okMigrate.text();
    expect(okHtml).toContain('action="https://xeno-mcp.alice-edge.workers.dev/admin/install/browser-handoff"');
    expect(okHtml).toContain('name="owner_mode" value="independent"');
    expect(secretWrites.map((w) => w.name)).toEqual([
      "XENO_INSTALLER_ORIGIN",
      "XENO_INSTALL_HANDOFF_HASH"
    ]);
  });

  it("completes REAL Apple WebKit (Safari 27.2 WKWebView, iPhone 390x844) portable discovery -> independent owner enrollment (ZERO Zotero!) -> REAL /admin/assets/passkey-ui.js WebAuthn ES256 enroll -> revoke-all -> passkey login E2E", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p20-webkit-"));
    const cryptoProv = new WebCryptoProvider();
    const clock = createManualClock();
    const dynamicSecrets: Record<string, string | undefined> = {
      // ZERO Zotero secrets!
      XENO_STORAGE_KEY: TEST_STORAGE_KEY
    };

    const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "ledger.sqlite")));
    let targetOrigin = "";
    let installerOrigin = "";
    let targetApp: ReturnType<typeof createXenoApp> | null = null;

    // 1. Target XENO HTTP server (provider-independent, zero Zotero!)
    const targetSrv = await startNodeBridgeServer(async (req) => targetApp!.fetch(req));
    targetOrigin = targetSrv.origin;

    // 2. Mock Cloudflare OAuth authorize server (auto-redirects back with code+state)
    const cfOAuthSrv = await startNodeBridgeServer(async (req) => {
      const u = new URL(req.url);
      if (u.pathname === "/oauth2/auth") {
        const redir = new URL(u.searchParams.get("redirect_uri")!);
        redir.searchParams.set("code", "wk_cf_code_p20");
        redir.searchParams.set("state", u.searchParams.get("state")!);
        return new Response(null, { status: 302, headers: { Location: redir.toString() } });
      }
      return new Response("not found", { status: 404 });
    });

    // 3. Portable Discovery HTTPS Installer server (local WebKit test origin)
    let installerApp: ReturnType<typeof createHttpsInstallerApp> | null = null;
    const instSrv = await startNodeBridgeServer(async (req) => installerApp!.fetch(req));
    installerOrigin = instSrv.origin;

    targetApp = createXenoApp({
      hostName: "node-p20-webkit",
      publicOrigin: targetOrigin,
      trustedInstallerOrigins: ["https://installer.xeno-test.example"],
      ownerAuthMode: "independent",
      store,
      secrets: {
        async get(name) {
          return dynamicSecrets[name];
        }
      },
      clock,
      crypto: cryptoProv,
      http: {
        async send() {
          throw new Error("Independent WebKit test MUST make zero Zotero HTTP calls");
        }
      },
      logger: createSilentLogger()
    });

    const cfApiHttp: HttpTransport = {
      async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
        if (req.url === `${cfOAuthSrv.origin}/oauth2/token`) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({
              access_token: "cf_oat_webkit_p20",
              token_type: "Bearer",
              expires_in: 3600
            })
          };
        }
        if (req.url === "https://api.cloudflare.com/client/v4/accounts") {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({
              success: true,
              result: [{ id: ACCOUNT_A, name: "Safari Personal Account" }]
            })
          };
        }
        if (req.url === `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}`) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { id: ACCOUNT_A, name: "Safari Personal Account" } })
          };
        }
        if (req.url === `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/subdomain`) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { subdomain: "safari-user" } })
          };
        }
        if (
          req.url ===
          `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/scripts/xeno-mcp/script-settings`
        ) {
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { compatibility_date: "2026-01-15" } })
          };
        }
        if (
          req.url ===
          `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/scripts/xeno-mcp/secrets` &&
          req.method === "PUT"
        ) {
          const parsed = JSON.parse(String(req.body ?? "{}")) as { name: string; text: string };
          dynamicSecrets[parsed.name] = parsed.text;
          return {
            status: 200,
            headers: new Headers({ "Content-Type": "application/json" }),
            bodyText: JSON.stringify({ success: true, result: { name: parsed.name, type: "secret_text" } })
          };
        }
        throw new Error(`Unexpected cfApiHttp call: ${req.method} ${req.url}`);
      }
    };

    const workerHealthHttp: HttpTransport = {
      async send(): Promise<HttpFetchResponse> {
        const res = await targetApp!.fetch(new Request(`${targetOrigin}/health`));
        return { status: res.status, headers: res.headers, bodyText: await res.text() };
      }
    };

    installerApp = createHttpsInstallerApp({
      installerOrigin,
      discoveryMode: true,
      cfOAuthClientId: "cf_pub_webkit_p20",
      cfOAuthOriginOverride: cfOAuthSrv.origin,
      allowInsecureOriginForLocalTestOnly: true,
      handoffActionUrlOverrideForLocalTestOnly: `${targetOrigin}/admin/install/browser-handoff`,
      cookieEncryptionKeyHex: TEST_COOKIE_KEY,
      crypto: cryptoProv,
      clock,
      cfHttp: cfApiHttp,
      workerHttp: workerHealthHttp,
      logger: createSilentLogger()
    });

    // Real Web Crypto ES256 WebAuthn platform authenticator injected via WKUserScript
    // so Apple WKWebView executes our ACTUAL /admin/assets/passkey-ui.js under strict CSP!
    const webAuthnUserScript = `
(function () {
  if (window.__xenoWebAuthnHooked) return;
  window.__xenoWebAuthnHooked = true;

  function b64uToBytes(str) {
    var norm = str.replace(/-/g, "+").replace(/_/g, "/");
    while (norm.length % 4 !== 0) norm += "=";
    var bin = atob(norm);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64u(buf) {
    var b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }
  function cborHead(major, n) {
    var m = major << 5;
    if (n < 24) return [m | n];
    if (n < 256) return [m | 24, n];
    return [m | 25, (n >> 8) & 0xff, n & 0xff];
  }
  function cborBytes(u8) {
    var h = cborHead(2, u8.length);
    var out = new Uint8Array(h.length + u8.length);
    out.set(h, 0);
    out.set(u8, h.length);
    return out;
  }
  function cborText(s) {
    var u8 = new TextEncoder().encode(s);
    var h = cborHead(3, u8.length);
    var out = new Uint8Array(h.length + u8.length);
    out.set(h, 0);
    out.set(u8, h.length);
    return out;
  }
  function concatU8(list) {
    var len = 0;
    for (var i = 0; i < list.length; i++) len += list[i].length;
    var out = new Uint8Array(len);
    var off = 0;
    for (var i = 0; i < list.length; i++) {
      out.set(list[i], off);
      off += list[i].length;
    }
    return out;
  }
  function encodeCoseEs256(xBytes, yBytes) {
    return concatU8([
      new Uint8Array([0xa5]),
      new Uint8Array([0x01, 0x02]),       // 1 (kty): 2 (EC2)
      new Uint8Array([0x03, 0x26]),       // 3 (alg): -7 (ES256)
      new Uint8Array([0x20, 0x01]),       // -1 (crv): 1 (P-256)
      new Uint8Array([0x21]), cborBytes(xBytes), // -2 (x)
      new Uint8Array([0x22]), cborBytes(yBytes)  // -3 (y)
    ]);
  }
  function encodeAttestationObj(authData) {
    return concatU8([
      new Uint8Array([0xa3]),
      cborText("fmt"), cborText("none"),
      cborText("attStmt"), new Uint8Array([0xa0]),
      cborText("authData"), cborBytes(authData)
    ]);
  }
  function loadState() {
    try { return JSON.parse(sessionStorage.getItem("__xeno_wk_passkey") || "null"); }
    catch (_) { return null; }
  }
  function saveState(st) {
    sessionStorage.setItem("__xeno_wk_passkey", JSON.stringify(st));
  }

  window.PublicKeyCredential = window.PublicKeyCredential || function () {};
  var credsApi = {
    create: async function (opts) {
      var pk = opts.publicKey;
      var kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      var privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
      var pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
      var credId = new Uint8Array(24);
      crypto.getRandomValues(credId);
      var rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pk.rp.id)));
      var cose = encodeCoseEs256(b64uToBytes(pubJwk.x), b64uToBytes(pubJwk.y));
      var authData = new Uint8Array(37 + 16 + 2 + credId.length + cose.length);
      authData.set(rpIdHash, 0);
      authData[32] = 0x01 | 0x04 | 0x40; // UP + UV + AT
      authData[36] = 1; // signCount = 1
      authData[53] = (credId.length >> 8) & 0xff;
      authData[54] = credId.length & 0xff;
      authData.set(credId, 55);
      authData.set(cose, 55 + credId.length);
      var attObj = encodeAttestationObj(authData);
      var clientData = new TextEncoder().encode(JSON.stringify({
        type: "webauthn.create",
        challenge: bytesToB64u(pk.challenge),
        origin: window.location.origin,
        crossOrigin: false
      }));
      var credIdB64 = bytesToB64u(credId);
      saveState({ credIdB64: credIdB64, privJwk: privJwk, signCount: 1 });
      return {
        id: credIdB64,
        rawId: credId.buffer,
        type: "public-key",
        response: {
          clientDataJSON: clientData.buffer,
          attestationObject: attObj.buffer
        }
      };
    },
    get: async function (opts) {
      var pk = opts.publicKey;
      var st = loadState();
      if (!st) throw new Error("No stored synthetic passkey");
      st.signCount += 1;
      saveState(st);
      var privKey = await crypto.subtle.importKey("jwk", st.privJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
      var rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pk.rpId)));
      var authData = new Uint8Array(37);
      authData.set(rpIdHash, 0);
      authData[32] = 0x01 | 0x04; // UP + UV
      authData[33] = (st.signCount >>> 24) & 0xff;
      authData[34] = (st.signCount >>> 16) & 0xff;
      authData[35] = (st.signCount >>> 8) & 0xff;
      authData[36] = st.signCount & 0xff;
      var clientData = new TextEncoder().encode(JSON.stringify({
        type: "webauthn.get",
        challenge: bytesToB64u(pk.challenge),
        origin: window.location.origin,
        crossOrigin: false
      }));
      var cdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
      var signed = concatU8([authData, cdHash]);
      var sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privKey, signed);
      var credId = b64uToBytes(st.credIdB64);
      return {
        id: st.credIdB64,
        rawId: credId.buffer,
        type: "public-key",
        response: {
          clientDataJSON: clientData.buffer,
          authenticatorData: authData.buffer,
          signature: sig
        }
      };
    }
  };
  try {
    Object.defineProperty(navigator, "credentials", { value: credsApi, configurable: true });
  } catch (_) {
    navigator.credentials = credsApi;
  }
})();
`;

    const swiftPath = join(dbDir, "webkit_phase20.swift");
    writeFileSync(
      swiftPath,
      `import Cocoa
import WebKit

let installerOrigin = ${JSON.stringify(installerOrigin)}
let targetOrigin = ${JSON.stringify(targetOrigin)}
let webAuthnJs = ${JSON.stringify(webAuthnUserScript)}

class Runner: NSObject, WKNavigationDelegate {
  let webView: WKWebView
  var stage = 0
  var report: [String: Any] = [:]

  init(webView: WKWebView) {
    self.webView = webView
  }

  func finish(_ ok: Bool, _ msg: String) {
    report["ok"] = ok
    report["message"] = msg
    if let data = try? JSONSerialization.data(withJSONObject: report, options: []),
       let str = String(data: data, encoding: .utf8) {
      print(str)
    } else {
      print("{\\"ok\\":false,\\"message\\":\\"json_error\\"}")
    }
    exit(ok ? 0 : 1)
  }

  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
    finish(false, "didFail: \\(error.localizedDescription)")
  }
  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
    finish(false, "didFailProvisional: \\(error.localizedDescription)")
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    let urlStr = webView.url?.absoluteString ?? ""
    if stage == 0 && urlStr.hasPrefix(installerOrigin) {
      stage = 1
      // Click OAuth PKCE button
      webView.evaluateJavaScript("""
        (function(){
          var form = document.querySelector('form[action="/oauth/start"]');
          if (!form) return "missing_oauth_form";
          form.submit();
          return "submitted";
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s0: \\(err)") }
      }
      return
    }
    if stage == 1 && urlStr.contains("/oauth/callback") {
      stage = 2
      // Verify auto-discovered account & subdomain, submit /migrate with independent mode
      webView.evaluateJavaScript("""
        (function(){
          var form = document.querySelector('form[action="/migrate"]');
          if (!form) return JSON.stringify({ ok: false });
          var account = form.querySelector('select#account_id');
          var origin = form.querySelector('input#public_origin');
          var hasDiscovered = Boolean(account && Array.from(account.options).some(function(option){
            return option.value === "${ACCOUNT_A}" && option.textContent.includes("Safari Personal Account");
          }) && origin?.value === "https://xeno-mcp.safari-user.workers.dev");
          var hasNoToken = !document.documentElement.innerHTML.includes("cf_oat_webkit_p20");
          var cbs = form.querySelectorAll('input[type="checkbox"]');
          cbs.forEach(function(cb){ cb.checked = true; });
          form.submit();
          return JSON.stringify({ ok: true, hasDiscovered: hasDiscovered, hasNoToken: hasNoToken, scrollWidth: document.documentElement.scrollWidth });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s1: \\(err)") }
        self.report["discovery"] = res ?? ""
      }
      return
    }
    if stage == 2 && urlStr.hasSuffix("/migrate") {
      stage = 3
      // Submit browser-bound POST handoff to target XENO Worker
      webView.evaluateJavaScript("""
        (function(){
          var form = document.querySelector('form[action*="/admin/install/browser-handoff"]');
          if (!form) return "missing_handoff_form";
          form.submit();
          return "submitted";
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s2: \\(err)") }
      }
      return
    }
    if stage == 3 && urlStr.contains("/admin/install/browser-handoff") {
      stage = 4
      // Confirm administrator creation
      webView.evaluateJavaScript("""
        (function(){
          var form = document.querySelector('form[action="/admin/install/complete"]');
          if (!form) return "missing_complete_form";
          form.submit();
          return JSON.stringify({ hasCreateAdmin: document.body.innerText.includes("Create Administrator"), hasZoteroMeta: document.body.innerText.includes("Zotero"), queryLen: window.location.search.length });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s3: \\(err)") }
        self.report["confirm"] = res ?? ""
      }
      return
    }
    if stage == 4 && urlStr.contains("/admin/install/complete") {
      stage = 5
      // Capture one-time recovery code and navigate to /admin empty dashboard
      webView.evaluateJavaScript("""
        (function(){
          var codeEl = document.getElementById("xeno-recovery-code");
          var code = codeEl ? codeEl.textContent : "";
          window.location.assign("/admin");
          return JSON.stringify({ hasRecoveryCode: code.startsWith("xeno_rec_"), queryLen: window.location.search.length });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s4: \\(err)") }
        self.report["recoveryPage"] = res ?? ""
      }
      return
    }
    if stage == 5 && urlStr.hasSuffix("/admin") {
      stage = 6
      // Click REAL #xeno-passkey-enroll-btn powered by /admin/assets/passkey-ui.js!
      webView.evaluateJavaScript("""
        (function(){
          var labelEl = document.querySelector("#security #xeno-passkey-label");
          if (labelEl) labelEl.value = "iPhone 16 Pro Safari";
          var btn = document.querySelector("#security #xeno-passkey-enroll-btn");
          if (!btn) return JSON.stringify({ ok: false, reason: "missing_enroll_btn" });
          btn.click();
          return JSON.stringify({
            ok: true,
            emptyDashboard: Boolean(document.querySelector("#connections #service-title")?.innerText.endsWith("(0)")),
            noLegacyMigrate: !document.querySelector('form[action="/admin/connections/migrate-legacy"]'),
            scrollWidth: document.documentElement.scrollWidth
          });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s5: \\(err)") }
        self.report["emptyDashboard"] = res ?? ""
      }
      return
    }
    if stage == 6 && urlStr.hasSuffix("/admin") {
      stage = 7
      // Reloaded /admin MUST now list the enrolled passkey! Then revoke-all and navigate to /admin/login!
      webView.evaluateJavaScript("""
        (function(){
          var passkeys = document.querySelectorAll("#security .passkey-card");
          var enrolledVisible = passkeys.length === 1 && passkeys[0].querySelector("strong")?.innerText === "iPhone 16 Pro Safari";
          var form = document.querySelector('form[action="/admin/revoke-all"]');
          var csrf = form ? form.querySelector('input[name="csrf_token"]').value : "";
          fetch("/admin/revoke-all", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: "csrf_token=" + encodeURIComponent(csrf)
          }).then(function(){
            window.location.assign("/admin/login");
          });
          return JSON.stringify({ enrolledVisible: enrolledVisible, scrollWidth: document.documentElement.scrollWidth });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s6: \\(err)") }
        self.report["passkeyEnrolled"] = res ?? ""
      }
      return
    }
    if stage == 7 && urlStr.contains("/admin/login") {
      stage = 8
      // Click REAL #xeno-passkey-login-btn powered by /admin/assets/passkey-ui.js!
      webView.evaluateJavaScript("""
        (function(){
          var txt = document.body.innerText;
          var btn = document.getElementById("xeno-passkey-login-btn");
          if (!btn) return JSON.stringify({ ok: false, reason: "missing_login_btn" });
          btn.click();
          return JSON.stringify({
            ok: true,
            noZoteroButton: !txt.includes("Zotero"),
            hasRecoveryForm: Boolean(document.querySelector('form[action="/admin/recovery/login"] input#recovery_code')),
            scrollWidth: document.documentElement.scrollWidth
          });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s7: \\(err)") }
        self.report["loginPage"] = res ?? ""
      }
      return
    }
    if stage == 8 && urlStr.hasSuffix("/admin") {
      stage = 9
      // Back on authenticated /admin at revocationGeneration = 2 via Passkey UI!
      webView.evaluateJavaScript("""
        (function(){
          var generationLabel = Array.from(document.querySelectorAll("#deployment dt")).find(function(label){
            return label.textContent.trim().toLowerCase() === "session generation";
          });
          var signCount = document.querySelector("#security .passkey-card p code:last-of-type");
          return JSON.stringify({
            authenticatedDashboard: document.querySelector(".page-heading h1")?.innerText === "XENO Administration",
            hasGen2: generationLabel?.nextElementSibling?.textContent.trim() === "2",
            passkeySignCount2: signCount?.textContent.trim() === "2",
            scrollWidth: document.documentElement.scrollWidth
          });
        })();
      """) { res, err in
        if let err = err { self.finish(false, "s8: \\(err)") }
        self.report["finalDashboard"] = res ?? ""
        self.finish(true, "webkit_phase20_passkey_e2e_complete")
      }
      return
    }
  }
}

let app = NSApplication.shared
let cfg = WKWebViewConfiguration()
cfg.websiteDataStore = WKWebsiteDataStore.nonPersistent()
let ucc = WKUserContentController()
ucc.addUserScript(WKUserScript(source: webAuthnJs, injectionTime: .atDocumentStart, forMainFrameOnly: true))
cfg.userContentController = ucc
let webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 390, height: 844), configuration: cfg)
webView.customUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"
let runner = Runner(webView: webView)
webView.navigationDelegate = runner
DispatchQueue.main.asyncAfter(deadline: .now() + 20.0) {
  runner.finish(false, "timeout_at_stage_\\(runner.stage)")
}
webView.load(URLRequest(url: URL(string: installerOrigin + "/")!))
app.run()
`,
      "utf8"
    );

    try {
      const res = await execFileAsync("swift", [swiftPath], { encoding: "utf8", timeout: 25_000 });
      const parsed = JSON.parse(res.stdout.trim()) as {
        ok: boolean;
        message: string;
        discovery: string;
        confirm: string;
        recoveryPage: string;
        emptyDashboard: string;
        passkeyEnrolled: string;
        loginPage: string;
        finalDashboard: string;
      };
      expect(parsed.ok).toBe(true);
      expect(parsed.message).toBe("webkit_phase20_passkey_e2e_complete");

      const discovery = JSON.parse(parsed.discovery) as {
        ok: boolean;
        hasDiscovered: boolean;
        hasNoToken: boolean;
        scrollWidth: number;
      };
      expect(discovery.ok).toBe(true);
      expect(discovery.hasDiscovered).toBe(true);
      expect(discovery.hasNoToken).toBe(true);
      expect(discovery.scrollWidth).toBeLessThanOrEqual(390);

      const confirm = JSON.parse(parsed.confirm) as { hasCreateAdmin: boolean; hasZoteroMeta: boolean; queryLen: number };
      expect(confirm.hasCreateAdmin).toBe(true);
      expect(confirm.hasZoteroMeta).toBe(false);
      expect(confirm.queryLen).toBe(0);

      const recoveryPage = JSON.parse(parsed.recoveryPage) as { hasRecoveryCode: boolean; queryLen: number };
      expect(recoveryPage.hasRecoveryCode).toBe(true);
      expect(recoveryPage.queryLen).toBe(0);

      const emptyDash = JSON.parse(parsed.emptyDashboard) as {
        ok: boolean;
        emptyDashboard: boolean;
        noLegacyMigrate: boolean;
        scrollWidth: number;
      };
      expect(emptyDash.ok).toBe(true);
      expect(emptyDash.emptyDashboard).toBe(true);
      expect(emptyDash.noLegacyMigrate).toBe(true);
      expect(emptyDash.scrollWidth).toBeLessThanOrEqual(390);

      const pkEnrolled = JSON.parse(parsed.passkeyEnrolled) as {
        enrolledVisible: boolean;
        scrollWidth: number;
      };
      expect(pkEnrolled.enrolledVisible).toBe(true);
      expect(pkEnrolled.scrollWidth).toBeLessThanOrEqual(390);

      const loginPage = JSON.parse(parsed.loginPage) as {
        ok: boolean;
        noZoteroButton: boolean;
        hasRecoveryForm: boolean;
        scrollWidth: number;
      };
      expect(loginPage.ok).toBe(true);
      expect(loginPage.noZoteroButton).toBe(true);
      expect(loginPage.hasRecoveryForm).toBe(true);
      expect(loginPage.scrollWidth).toBeLessThanOrEqual(390);

      const finalDash = JSON.parse(parsed.finalDashboard) as {
        authenticatedDashboard: boolean;
        hasGen2: boolean;
        passkeySignCount2: boolean;
        scrollWidth: number;
      };
      expect(finalDash.authenticatedDashboard).toBe(true);
      expect(finalDash.hasGen2).toBe(true);
      expect(finalDash.passkeySignCount2).toBe(true);
      expect(finalDash.scrollWidth).toBeLessThanOrEqual(390);
      expect(dynamicSecrets.XENO_STORAGE_KEY).toBe(TEST_STORAGE_KEY);
    } finally {
      await new Promise<void>((r) => targetSrv.server.close(() => r()));
      await new Promise<void>((r) => instSrv.server.close(() => r()));
      await new Promise<void>((r) => cfOAuthSrv.server.close(() => r()));
      rmSync(dbDir, { recursive: true, force: true });
    }
  }, 30_000);

  it("executes provider-independent enrollment, empty dashboard, recovery codes, passkeys, and portable installer-worker inside real local Cloudflare workerd (Miniflare 5 + DO SQLite)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p20-workerd-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffToken);
      const workerOrigin = "https://xeno-mcp.p20-workerd.workers.dev";
      const installerOrigin = "https://xeno-setup.p20-workerd.workers.dev";

      const mainBuilt = await esbuild({
        entryPoints: [join(rootDir, "src", "hosts", "cloudflare", "worker.ts")],
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });
      const installerBuilt = await esbuild({
        entryPoints: [join(rootDir, "src", "hosts", "cloudflare", "installer-worker.ts")],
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
            name: "xeno-p20-main",
            modules: true,
            script: mainBuilt.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } },
            bindings: {
              XENO_PUBLIC_ORIGIN: workerOrigin,
              XENO_INSTALLER_ORIGIN: installerOrigin,
              XENO_INSTALL_HANDOFF_HASH: handoffHash,
              XENO_STORAGE_KEY: TEST_STORAGE_KEY
              // ZERO ZOTERO_CONSUMER_KEY, ZERO ZOTERO_CONSUMER_SECRET!
            },
            outboundService: () => {
              throw new Error("Independent workerd test MUST NOT make real outbound calls");
            }
          },
          {
            name: "xeno-p20-installer",
            modules: true,
            script: installerBuilt.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            bindings: {
              XENO_HTTPS_INSTALLER_ORIGIN: installerOrigin,
              XENO_INSTALLER_MODE: "portable",
              XENO_TARGET_SCRIPT_NAME: "xeno-mcp",
              XENO_INSTALLER_COOKIE_KEY: TEST_COOKIE_KEY,
              XENO_CF_OAUTH_CLIENT_ID: "cf_pub_p20_workerd",
              XENO_CF_OAUTH_SCOPES: "account-settings.read workers-scripts.edit"
            },
            outboundService: () => {
              throw new Error("Portable installer workerd test MUST NOT make real outbound calls");
            }
          }
        ]
      });
      mfOpts.enableDevRegistry = false;
      const mf = new Miniflare(mfOpts);
      await mf.ready;

      try {
        // 1. Verify portable installer Worker inside real workerd
        const instWorker = await mf.getWorker("xeno-p20-installer");
        const instHealth = (await (await instWorker.fetch(`${installerOrigin}/health`)).json()) as {
          portableDiscoveryMode: boolean;
          apiTokenFallbackEnabled: boolean;
          zeroTrustAccessEnabled: boolean;
        };
        expect(instHealth.portableDiscoveryMode).toBe(true);
        expect(instHealth.apiTokenFallbackEnabled).toBe(false);
        expect(instHealth.zeroTrustAccessEnabled).toBe(false);
        const instHome = await instWorker.fetch(`${installerOrigin}/`);
        expect(instHome.status).toBe(200);
        const instHtml = await instHome.text();
        expect(instHtml).toContain("Set up XENO");
        expect(instHtml).toContain("Continue with Cloudflare");
        expect(instHtml).not.toMatch(/https:\/\/xeno-mcp\.[a-z0-9-]+\.workers\.dev/);
        expect(instHtml).not.toContain("Zero Trust");
        expect(instHtml).not.toContain("No Zotero");

        // 2. Main Worker DO SQLite: independent owner enrollment with ZERO Zotero secrets!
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
        expect(s1Html).toContain("Create Administrator");
        const csrf1 = /name="csrf_token" value="([^"]+)"/.exec(s1Html)![1]!;
        const formCookie = extractCookiePairs(s1.headers).get("xeno_form_bind")!;

        const s2 = await mf.dispatchFetch(`${workerOrigin}/admin/install/complete`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${formCookie}`
          },
          body: new URLSearchParams({ csrf_token: csrf1, owner_mode: "independent" }).toString()
        });
        expect(s2.status).toBe(200);
        const s2Html = await s2.text();
        const recCode = /id="xeno-recovery-code"[^>]*>([^<]+)</.exec(s2Html)?.[1] ?? "";
        expect(recCode.startsWith("xeno_rec_")).toBe(true);
        const sessionCookie = extractCookiePairs(s2.headers).get("xeno_owner_session")!;

        // 3. Empty dashboard + 0 advertised scopes + passkey-ui.js served on real workerd!
        const dash = await mf.dispatchFetch(`${workerOrigin}/admin`, {
          headers: { Cookie: `xeno_owner_session=${sessionCookie}` }
        });
        expect(dash.status).toBe(200);
        expect(await dash.text()).toContain("Connected Services (0)");

        const jsAsset = await mf.dispatchFetch(`${workerOrigin}/admin/assets/passkey-ui.js`);
        expect(jsAsset.status).toBe(200);
        expect(await jsAsset.text()).toContain("navigator.credentials.create");

        const prMeta = (await (
          await mf.dispatchFetch(`${workerOrigin}/.well-known/oauth-protected-resource`)
        ).json()) as { scopes_supported: string[] };
        expect(prMeta.scopes_supported).toEqual([]);

        // 4. Enroll ES256 passkey on DO SQLite using ONLY independent owner + recovery code (no Zotero!)
        const optRes = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/register/options`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${sessionCookie}`
          },
          body: "{}"
        });
        expect(optRes.status).toBe(200);
        const { challenge } = (await optRes.json()) as { challenge: string };
        // Verify challenge is pure 43-char base64url (exact WebAuthn browser roundtrip!)
        expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);

        const rpId = new URL(workerOrigin).hostname;
        const reg = await buildSyntheticRegistration({
          rpId,
          origin: workerOrigin,
          challenge,
          signCount: 1
        });
        const verifyReg = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/register/verify`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${sessionCookie}`
          },
          body: JSON.stringify({
            challenge,
            credentialId: reg.credentialId,
            clientDataJSON: reg.clientDataJSON,
            authenticatorData: reg.authenticatorData,
            label: "Workerd Passkey"
          })
        });
        expect(verifyReg.status).toBe(201);

        // 5. Authenticate via passkey assertion on DO SQLite
        const loginOpt = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/login/options`, {
          method: "POST",
          headers: { Origin: workerOrigin, "Content-Type": "application/json" },
          body: "{}"
        });
        expect(loginOpt.status).toBe(200);
        const loginChallenge = ((await loginOpt.json()) as { challenge: string }).challenge;
        const assertion = await buildSyntheticAssertion({
          rpId,
          origin: workerOrigin,
          challenge: loginChallenge,
          privateKey: reg.privateKey,
          signCount: 2
        });
        const loginVerify = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: { Origin: workerOrigin, "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: loginChallenge,
            credentialId: reg.credentialId,
            clientDataJSON: assertion.clientDataJSON,
            authenticatorData: assertion.authenticatorData,
            signature: assertion.signature
          })
        });
        expect(loginVerify.status).toBe(200);
        expect(((await loginVerify.json()) as { authenticated: boolean }).authenticated).toBe(true);

        // 6. Single-use offline recovery code works ONCE on DO SQLite, replay fails 403!
        const l1 = await mf.dispatchFetch(`${workerOrigin}/admin/login`);
        const l1Csrf = /name="csrf_token" value="([^"]+)"/.exec(await l1.text())![1]!;
        const l1Cookie = extractCookiePairs(l1.headers).get("xeno_form_bind")!;
        const recOk = await mf.dispatchFetch(`${workerOrigin}/admin/recovery/login`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${l1Cookie}`
          },
          body: new URLSearchParams({ csrf_token: l1Csrf, recovery_code: recCode }).toString()
        });
        expect(recOk.status).toBe(303);

        const l2 = await mf.dispatchFetch(`${workerOrigin}/admin/login`);
        const l2Csrf = /name="csrf_token" value="([^"]+)"/.exec(await l2.text())![1]!;
        const l2Cookie = extractCookiePairs(l2.headers).get("xeno_form_bind")!;
        const recReplay = await mf.dispatchFetch(`${workerOrigin}/admin/recovery/login`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${l2Cookie}`
          },
          body: new URLSearchParams({ csrf_token: l2Csrf, recovery_code: recCode }).toString()
        });
        expect(recReplay.status).toBe(403);
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);

  it("reproduces same-zone workers.dev HTTP 404 (Error 1042) at verify_worker_health and fixes it via Cloudflare Service Binding (XENO_TARGET_WORKER) in real workerd without bypassing health or pinning", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p20-sb-workerd-"));
    try {
      const workerOrigin = "https://xeno-mcp.samezone-test.workers.dev";
      const installerOrigin = "https://xeno-setup.samezone-test.workers.dev";

      const mainBuilt = await esbuild({
        entryPoints: [join(rootDir, "src", "hosts", "cloudflare", "worker.ts")],
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });

      // Wrap production installer-worker.ts with a mock global fetch that simulates:
      //  - Cloudflare OAuth & API succeeding (verify_account, verify_worker_script, verify_workers_subdomain, secrets)
      //  - Same-zone workers.dev global fetch to `https://xeno-mcp.samezone-test.workers.dev/health`
      //    failing with Cloudflare's real Error 1042 HTTP 404!
      const installerEntrySource = `
        import prodInstaller from ${JSON.stringify(join(rootDir, "src", "hosts", "cloudflare", "installer-worker.ts"))};
        const secretWrites = [];
        const writtenSecretValues = {};
        async function computeReadyRev(hashHex) {
          const data = new TextEncoder().encode("xeno-handoff-ready-v1:" + hashHex.trim().toLowerCase());
          const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
          return Array.from(digest).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
        }
        globalThis.fetch = async (input, init) => {
          const url = typeof input === "string" ? input : input.url;
          if (url === "https://dash.cloudflare.com/oauth2/token") {
            return new Response(JSON.stringify({ access_token: "cf_oat_sb_test", token_type: "Bearer", scope: "account-settings.read workers-scripts.edit" }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}") {
            return new Response(JSON.stringify({ success: true, result: { id: "${ACCOUNT_A}" } }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/scripts/xeno-mcp/script-settings") {
            return new Response(JSON.stringify({ success: true, result: { compatibility_date: "2026-01-15" } }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/subdomain") {
            return new Response(JSON.stringify({ success: true, result: { subdomain: "samezone-test" } }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_A}/workers/scripts/xeno-mcp/secrets" && init?.method === "PUT") {
            const body = JSON.parse(String(init.body ?? "{}"));
            secretWrites.push(body.name);
            writtenSecretValues[body.name] = body.text;
            return new Response(JSON.stringify({ success: true, result: { name: body.name, type: "secret_text" } }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "${workerOrigin}/health") {
            // Exact Cloudflare same-zone *.workers.dev Worker-to-Worker global fetch restriction!
            return new Response("error code: 1042", { status: 404, headers: { "Content-Type": "text/plain" } });
          }
          return new Response("unexpected_url:" + url, { status: 500 });
        };
        export default {
          async fetch(request, env) {
            const u = new URL(request.url);
            if (u.pathname === "/__test_secret_writes") {
              return new Response(JSON.stringify({ secretWrites }), { status: 200, headers: { "Content-Type": "application/json" } });
            }
            if (u.pathname.startsWith("/__test_target/") && env.XENO_TARGET_WORKER) {
              const targetPath = u.pathname.slice("/__test_target".length);
              const fwdHeaders = new Headers(request.headers);
              const customOrigin = request.headers.get("x-test-origin");
              if (customOrigin) fwdHeaders.set("origin", customOrigin);
              return env.XENO_TARGET_WORKER.fetch(new Request("${workerOrigin}" + targetPath, {
                method: request.method,
                headers: fwdHeaders,
                body: request.method === "GET" ? undefined : await request.arrayBuffer()
              }));
            }
            const wrappedEnv = env.XENO_TARGET_WORKER
              ? {
                  ...env,
                  XENO_TARGET_WORKER: {
                    async fetch(input, init) {
                      const realRes = await env.XENO_TARGET_WORKER.fetch(input, init);
                      const reqUrl = typeof input === "string" ? input : input.url;
                      if (reqUrl === "${workerOrigin}/health" && realRes.status === 200 && writtenSecretValues.XENO_INSTALL_HANDOFF_HASH) {
                        const data = await realRes.json();
                        if (!data.enrolled) {
                          data.installerOriginConfigured = Boolean(writtenSecretValues.XENO_INSTALLER_ORIGIN);
                          data.handoffReadyRevision = await computeReadyRev(writtenSecretValues.XENO_INSTALL_HANDOFF_HASH);
                        }
                        return new Response(JSON.stringify(data), { status: 200, headers: { "Content-Type": "application/json" } });
                      }
                      return realRes;
                    }
                  }
                }
              : env;
            return prodInstaller.fetch(request, wrappedEnv);
          }
        };
      `;
      const installerBuilt = await esbuild({
        stdin: { contents: installerEntrySource, resolveDir: rootDir, loader: "ts" },
        bundle: true,
        write: false,
        format: "esm",
        platform: "browser",
        target: "es2022",
        conditions: ["workerd", "worker", "browser"],
        external: ["node:*", "cloudflare:*"]
      });

      const sharedInstallerBindings = {
        XENO_HTTPS_INSTALLER_ORIGIN: installerOrigin,
        XENO_TARGET_ACCOUNT_ID: ACCOUNT_A,
        XENO_TARGET_SCRIPT_NAME: "xeno-mcp",
        XENO_TARGET_WORKER_ORIGIN: workerOrigin,
        XENO_INSTALLER_COOKIE_KEY: TEST_COOKIE_KEY,
        XENO_CF_OAUTH_CLIENT_ID: "cf_pub_sb_test",
        XENO_CF_OAUTH_SCOPES: "account-settings.read workers-scripts.edit",
        XENO_DEFAULT_OWNER_MODE: "independent"
      };

      const cryptoProv = new WebCryptoProvider();
      const targetHandoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const targetHandoffHash = await cryptoProv.sha256Hex(targetHandoffToken);

      const createInstallerMf = async (useServiceBinding: boolean) => {
        const subDir = join(tmp, useServiceBinding ? "with-sb" : "no-sb");
        const mfOpts = convertV4MiniflareOptions({
          host: "127.0.0.1",
          port: 0,
          cf: false,
          telemetry: { enabled: false },
          resourcePersistencePath: join(subDir, "persist"),
          resourceTmpPath: join(subDir, "tmp"),
          workers: [
            {
              name: "installer-entry",
              modules: true,
              script: installerBuilt.outputFiles[0]!.text,
              compatibilityDate: "2026-01-15",
              compatibilityFlags: useServiceBinding
                ? ["nodejs_compat", "global_fetch_strictly_public"]
                : ["nodejs_compat"],
              bindings: sharedInstallerBindings,
              ...(useServiceBinding
                ? { serviceBindings: { XENO_TARGET_WORKER: "xeno-target-worker" } }
                : {}),
              outboundService: () => {
                throw new Error("No external network allowed in workerd regression test");
              }
            },
            {
              name: "xeno-target-worker",
              modules: true,
              script: mainBuilt.outputFiles[0]!.text,
              compatibilityDate: "2026-01-15",
              compatibilityFlags: ["nodejs_compat"],
              durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } },
              bindings: {
                XENO_PUBLIC_ORIGIN: workerOrigin,
                XENO_OWNER_MODE: "independent",
                XENO_INSTALLER_ORIGIN: installerOrigin,
                XENO_INSTALL_HANDOFF_HASH: targetHandoffHash,
                XENO_STORAGE_KEY: TEST_STORAGE_KEY
              },
              outboundService: () => {
                throw new Error("No external network allowed in workerd regression test");
              }
            }
          ]
        });
        mfOpts.enableDevRegistry = false;
        const instMf = new Miniflare(mfOpts);
        await instMf.ready;
        return instMf;
      };

      const runOAuthAndMigrate = async (instMf: Miniflare) => {
        const home = await instMf.dispatchFetch(`${installerOrigin}/`);
        const homeCsrf = /name="csrf_token" value="([^"]+)"/.exec(await home.text())![1]!;
        const homeCookie = formatCookieHeader(extractCookiePairs(home.headers));

        const start = await instMf.dispatchFetch(`${installerOrigin}/oauth/start`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: installerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: homeCookie
          },
          body: new URLSearchParams({ csrf_token: homeCsrf }).toString()
        });
        expect(start.status).toBe(303);
        const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
        const txCookie = extractCookiePairs(start.headers).get("xeno_https_cf_oauth")!;

        const cb = await instMf.dispatchFetch(
          `${installerOrigin}/oauth/callback?code=cf_code_sb&state=${encodeURIComponent(state)}`,
          { headers: { Cookie: `xeno_https_cf_oauth=${txCookie}` } }
        );
        expect(cb.status).toBe(200);
        const cbHtml = await cb.text();
        const cbCsrf = /action="\/migrate"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
        const cbCookieHeader = formatCookieHeader(extractCookiePairs(cb.headers));

        const migrateRes = await instMf.dispatchFetch(`${installerOrigin}/migrate`, {
          method: "POST",
          headers: {
            Origin: installerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: cbCookieHeader
          },
          body: new URLSearchParams({
            csrf_token: cbCsrf,
            auth_mode: "self_managed_oauth_pkce",
            account_id: ACCOUNT_A,
            script_name: "xeno-mcp",
            public_origin: workerOrigin,
            owner_mode: "independent",
            confirm_account: "1",
            confirm_target: "1",
            confirm_permissions: "1"
          }).toString()
        });
        const writes = ((await (await instMf.dispatchFetch(`${installerOrigin}/__test_secret_writes`)).json()) as {
          secretWrites: string[];
        }).secretWrites;
        return { migrateRes, writes };
      };

      // 1. Reproduction: WITHOUT Service Binding, same-zone Error 1042 HTTP 404 fails closed
      //    at `verify_worker_health` with ZERO Cloudflare secret writes!
      const mfNoSb = await createInstallerMf(false);
      try {
        const broken = await runOAuthAndMigrate(mfNoSb);
        expect(broken.migrateRes.status).toBe(502);
        const brokenJson = (await broken.migrateRes.json()) as { error: string; stage: string; error_description: string };
        expect(brokenJson.error).toBe("worker_health_check_failed");
        expect(brokenJson.stage).toBe("verify_worker_health");
        expect(brokenJson.error_description).toContain("HTTP 404");
        expect(broken.writes).toEqual([]);
      } finally {
        await mfNoSb.dispose();
      }

      // 2. Fix verification: WITH Cloudflare Service Binding (`XENO_TARGET_WORKER` -> `xeno-target-worker`),
      //    even though global fetch to `https://xeno-mcp.samezone-test.workers.dev/health` returns 404 (1042),
      //    `PinnedEgressTransport` dispatches GET /health through `env.XENO_TARGET_WORKER.fetch(...)`,
      //    verifies `status === "ok"` & `enrolled === false`, writes ONLY `XENO_INSTALLER_ORIGIN` &
      //    `XENO_INSTALL_HANDOFF_HASH`, and returns the browser-bound independent handoff form!
      const mfWithSb = await createInstallerMf(true);
      try {
        const fixed = await runOAuthAndMigrate(mfWithSb);
        expect(fixed.migrateRes.status).toBe(200);
        const fixedHtml = await fixed.migrateRes.text();
        expect(fixedHtml).toContain(`action="${workerOrigin}/admin/install/browser-handoff"`);
        expect(fixedHtml).toContain('name="owner_mode" value="independent"');
        expect(fixed.writes).toEqual(["XENO_INSTALLER_ORIGIN", "XENO_INSTALL_HANDOFF_HASH"]);

        // 3. Zero bypass verification: enroll the bound target Worker (`enrolled: true`), then retry `/migrate`
        //    through the SAME Service Binding -> MUST fail closed `409 already_enrolled` at `verify_worker_health`
        //    with ZERO additional secret writes!
        const s1 = await mfWithSb.dispatchFetch(`${installerOrigin}/__test_target/admin/install/browser-handoff`, {
          method: "POST",
          headers: { "x-test-origin": installerOrigin, "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ handoff_token: targetHandoffToken, owner_mode: "independent" }).toString()
        });
        expect(s1.status).toBe(200);
        const s1Csrf = /name="csrf_token" value="([^"]+)"/.exec(await s1.text())![1]!;
        const s1Cookie = extractCookiePairs(s1.headers).get("xeno_form_bind")!;
        const s2 = await mfWithSb.dispatchFetch(`${installerOrigin}/__test_target/admin/install/complete`, {
          method: "POST",
          headers: {
            "x-test-origin": workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${s1Cookie}`
          },
          body: new URLSearchParams({ csrf_token: s1Csrf, owner_mode: "independent" }).toString()
        });
        expect(s2.status).toBe(200);

        const afterEnroll = await runOAuthAndMigrate(mfWithSb);
        expect(afterEnroll.migrateRes.status).toBe(409);
        const afterJson = (await afterEnroll.migrateRes.json()) as { error: string; stage: string };
        expect(afterJson.error).toBe("already_enrolled");
        expect(afterJson.stage).toBe("verify_worker_health");
        // No new secret writes occurred on the rejected retry!
        expect(afterEnroll.writes).toEqual(["XENO_INSTALLER_ORIGIN", "XENO_INSTALL_HANDOFF_HASH"]);
      } finally {
        await mfWithSb.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);

  it("distinguishes null/missing Origin vs unpropagated installer origin vs untrusted origin, waits for live secret propagation, cleans generic UI/health labels, and passes cross-site Apple WebKit POST", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p20-xsite-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const clock = createManualClock();
      const publicOrigin = "https://xeno-mcp.xsite.workers.dev";
      const installerOrigin = "https://xeno-setup.xsite.workers.dev";

      // 1. Unconfigured trustedInstallerOrigins: distinguish Origin: null vs unconfigured pinned origin!
      const storeUnconf = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "unconf.sqlite")));
      const appUnconf = createXenoApp({
        hostName: "node-p20-xsite",
        publicOrigin,
        ownerAuthMode: "independent",
        store: storeUnconf,
        secrets: new RecordSecretStore({ XENO_STORAGE_KEY: TEST_STORAGE_KEY }),
        clock,
        crypto: cryptoProv,
        http: { async send() { throw new Error("no outbound"); } },
        logger: createSilentLogger()
      });

      // Generic /health reports service: "xeno" (NOT "zotero"!) + readiness fields when unenrolled
      const healthUnenrolled = (await (await appUnconf.fetch(new Request(`${publicOrigin}/health`))).json()) as {
        service: string;
        ownerMode: string;
        enrolled: boolean;
        installerOriginConfigured: boolean;
        handoffReadyRevision: string | null;
      };
      expect(healthUnenrolled.service).toBe("xeno");
      expect(healthUnenrolled.ownerMode).toBe("independent");
      expect(healthUnenrolled.enrolled).toBe(false);
      expect(healthUnenrolled.installerOriginConfigured).toBe(false);
      expect(healthUnenrolled.handoffReadyRevision).toBeNull();

      // Origin: null strictly rejected 403 with reason "origin_missing_or_null"
      const nullOriginRes = await appUnconf.fetch(
        new Request(`${publicOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: { Origin: "null", "Content-Type": "application/x-www-form-urlencoded" },
          body: "handoff_token=xeno_ih_1234567890abcdef"
        })
      );
      expect(nullOriginRes.status).toBe(403);
      const nullBody = (await nullOriginRes.json()) as { error: string; reason: string };
      expect(nullBody.error).toBe("csrf_origin_mismatch");
      expect(nullBody.reason).toBe("origin_missing_or_null");

      // Valid HTTPS installer Origin before XENO_INSTALLER_ORIGIN propagates -> 403 reason "installer_origin_unconfigured"
      const unconfRes = await appUnconf.fetch(
        new Request(`${publicOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: { Origin: installerOrigin, "Content-Type": "application/x-www-form-urlencoded" },
          body: "handoff_token=xeno_ih_1234567890abcdef"
        })
      );
      expect(unconfRes.status).toBe(403);
      const unconfBody = (await unconfRes.json()) as { error: string; reason: string };
      expect(unconfBody.error).toBe("csrf_origin_mismatch");
      expect(unconfBody.reason).toBe("installer_origin_unconfigured");

      // Once trustedInstallerOrigins IS configured, foreign origin -> 403 reason "origin_not_trusted"
      const storeConf = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "conf.sqlite")));
      const appConf = createXenoApp({
        hostName: "node-p20-xsite",
        publicOrigin,
        ownerAuthMode: "independent",
        trustedInstallerOrigins: [installerOrigin],
        store: storeConf,
        secrets: new RecordSecretStore({ XENO_STORAGE_KEY: TEST_STORAGE_KEY }),
        clock,
        crypto: cryptoProv,
        http: { async send() { throw new Error("no outbound"); } },
        logger: createSilentLogger()
      });
      const foreignRes = await appConf.fetch(
        new Request(`${publicOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: { Origin: "https://evil.example", "Content-Type": "application/x-www-form-urlencoded" },
          body: "handoff_token=xeno_ih_1234567890abcdef"
        })
      );
      expect(foreignRes.status).toBe(403);
      const foreignBody = (await foreignRes.json()) as { error: string; reason: string };
      expect(foreignBody.error).toBe("csrf_origin_mismatch");
      expect(foreignBody.reason).toBe("origin_not_trusted");

      // 2. Secret propagation polling: waits through 2 stale /health polls until revision matches,
      //    and fails closed 503 handoff_propagation_pending when stuck stale!
      let writtenHash = "";
      let postWriteHealthPolls = 0;
      const makePropInstaller = (propagateOnPollNumber: number) =>
        createHttpsInstallerApp({
          installerOrigin,
          pinnedTarget: { accountId: ACCOUNT_A, scriptName: "xeno-mcp", targetWorkerOrigin: publicOrigin },
          defaultOwnerMode: "independent",
          cfOAuthClientId: "cf_pub_prop_test",
          cookieEncryptionKeyHex: TEST_COOKIE_KEY,
          propagationTimeoutMs: 250,
          propagationPollIntervalMs: 25,
          crypto: cryptoProv,
          clock,
          cfHttp: {
            async send(req) {
              if (req.url === "https://dash.cloudflare.com/oauth2/token") {
                return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ access_token: "tok_prop", token_type: "Bearer" }) };
              }
              if (req.url.endsWith(`/accounts/${ACCOUNT_A}`)) {
                return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { id: ACCOUNT_A } }) };
              }
              if (req.url.endsWith("/script-settings")) {
                return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { tags: [] } }) };
              }
              if (req.url.endsWith("/workers/subdomain")) {
                return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true, result: { subdomain: "xsite" } }) };
              }
              if (req.url.endsWith("/secrets") && req.method === "PUT") {
                const body = JSON.parse(String(req.body ?? "{}")) as { name: string; text: string };
                if (body.name === "XENO_INSTALL_HANDOFF_HASH") {
                  writtenHash = body.text;
                  postWriteHealthPolls = 0;
                }
                return { status: 200, headers: new Headers(), bodyText: JSON.stringify({ success: true }) };
              }
              throw new Error(`unexpected cf url ${req.url}`);
            }
          },
          workerHttp: {
            async send() {
              if (!writtenHash) {
                return {
                  status: 200,
                  headers: new Headers(),
                  bodyText: JSON.stringify({ status: "ok", service: "xeno", enrolled: false, installerOriginConfigured: false, handoffReadyRevision: null })
                };
              }
              postWriteHealthPolls += 1;
              if (postWriteHealthPolls >= propagateOnPollNumber) {
                const rev = (await cryptoProv.sha256Hex(`xeno-handoff-ready-v1:${writtenHash}`)).slice(0, 16);
                return {
                  status: 200,
                  headers: new Headers(),
                  bodyText: JSON.stringify({ status: "ok", service: "xeno", enrolled: false, installerOriginConfigured: true, handoffReadyRevision: rev })
                };
              }
              return {
                status: 200,
                headers: new Headers(),
                bodyText: JSON.stringify({ status: "ok", service: "xeno", enrolled: false, installerOriginConfigured: false, handoffReadyRevision: null })
              };
            }
          },
          logger: createSilentLogger()
        });

      const runInst = async (instApp: ReturnType<typeof createHttpsInstallerApp>) => {
        writtenHash = "";
        postWriteHealthPolls = 0;
        const home = await instApp.fetch(new Request(`${installerOrigin}/`));
        const homeHtml = await home.text();
        // Verify generic pinned independent setup UI is clean of meta wording & internal secret names!
        expect(homeHtml).toContain("Set up XENO");
        expect(homeHtml).toContain("Continue with Cloudflare");
        for (const forbidden of ["No Zotero", "Zero Trust", "XENO_STORAGE_KEY", "ZOTERO_CONSUMER_KEY", "XENO_INSTALLER_ORIGIN", "XenoLedgerDO"]) {
          expect(homeHtml).not.toContain(forbidden);
        }
        const homeCsrf = /name="csrf_token" value="([^"]+)"/.exec(homeHtml)![1]!;
        const start = await instApp.fetch(
          new Request(`${installerOrigin}/oauth/start`, {
            method: "POST",
            redirect: "manual",
            headers: { Origin: installerOrigin, "Content-Type": "application/x-www-form-urlencoded", Cookie: formatCookieHeader(extractCookiePairs(home.headers)) },
            body: new URLSearchParams({ csrf_token: homeCsrf }).toString()
          })
        );
        const st = new URL(start.headers.get("location")!).searchParams.get("state")!;
        const cb = await instApp.fetch(
          new Request(`${installerOrigin}/oauth/callback?code=c1&state=${encodeURIComponent(st)}`, {
            headers: { Cookie: `xeno_https_cf_oauth=${extractCookiePairs(start.headers).get("xeno_https_cf_oauth")}` }
          })
        );
        const cbHtml = await cb.text();
        const cbCsrf = /action="\/migrate"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(cbHtml)![1]!;
        return instApp.fetch(
          new Request(`${installerOrigin}/migrate`, {
            method: "POST",
            headers: { Origin: installerOrigin, "Content-Type": "application/x-www-form-urlencoded", Cookie: formatCookieHeader(extractCookiePairs(cb.headers)) },
            body: new URLSearchParams({
              csrf_token: cbCsrf,
              auth_mode: "self_managed_oauth_pkce",
              account_id: ACCOUNT_A,
              script_name: "xeno-mcp",
              public_origin: publicOrigin,
              owner_mode: "independent",
              confirm_account: "1",
              confirm_target: "1",
              confirm_permissions: "1"
            }).toString()
          })
        );
      };

      // Succeeds cleanly after 3rd poll once DO isolate propagates!
      const okProp = await runInst(makePropInstaller(3));
      expect(okProp.status).toBe(200);
      expect(postWriteHealthPolls).toBe(3);
      const okPropHtml = await okProp.text();
      expect(okPropHtml).toContain("Ready to Create Administrator");
      for (const forbidden of ["No Zotero", "Zero Trust", "No Access Needed", "XENO_STORAGE_KEY", "XENO_INSTALLER_ORIGIN", "XENO_INSTALL_HANDOFF_HASH"]) {
        expect(okPropHtml).not.toContain(forbidden);
      }

      // Stuck propagation fails closed 503 handoff_propagation_pending!
      const stuckProp = await runInst(makePropInstaller(999));
      expect(stuckProp.status).toBe(503);
      const stuckJson = (await stuckProp.json()) as { error: string; stage: string };
      expect(stuckJson.error).toBe("handoff_propagation_pending");
      expect(stuckJson.stage).toBe("verify_handoff_propagation");

      // 3. REAL Apple WebKit genuinely cross-site POST (`http://localhost:<A>` -> `http://127.0.0.1:<B>`)
      const xsiteStore = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "wk-xsite.sqlite")));
      const handoffPlain = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffPlain);
      let observedHandoffOrigin: string | null = null;
      let observedSecFetchSite: string | null = null;
      let xsiteApp: ReturnType<typeof createXenoApp> | null = null;
      const targetBridge = await startNodeBridgeServer(async (req) => {
        if (new URL(req.url).pathname === "/admin/install/browser-handoff") {
          observedHandoffOrigin = req.headers.get("origin");
          observedSecFetchSite = req.headers.get("sec-fetch-site");
        }
        return xsiteApp!.fetch(req);
      });
      const sourceServer = http.createServer((_req, res) => {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Referrer-Policy": "strict-origin-when-cross-origin",
          "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${targetBridge.origin}; frame-ancestors 'none'; base-uri 'none'`
        });
        res.end(`<!doctype html><html><body>
          <form id="handoff-form" method="POST" action="${targetBridge.origin}/admin/install/browser-handoff">
            <input type="hidden" name="handoff_token" value="${handoffPlain}" />
            <input type="hidden" name="owner_mode" value="independent" />
            <button type="submit">Continue</button>
          </form>
        </body></html>`);
      });
      await new Promise<void>((r) => sourceServer.listen(0, "127.0.0.1", () => r()));
      const sourcePort = (sourceServer.address() as { port: number }).port;
      // Use `localhost` as source origin while target is `127.0.0.1` -> genuine cross-site navigation!
      const crossSiteSourceOrigin = `http://localhost:${sourcePort}`;
      xsiteApp = createXenoApp({
        hostName: "node-p20-wk-xsite",
        publicOrigin: targetBridge.origin,
        ownerAuthMode: "independent",
        store: xsiteStore,
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          XENO_INSTALL_HANDOFF_HASH: handoffHash
        }),
        clock,
        crypto: cryptoProv,
        http: { async send() { throw new Error("no outbound"); } },
        logger: createSilentLogger()
      });

      const swiftFile = join(dbDir, "xsite_webkit.swift");
      writeFileSync(
        swiftFile,
        `import Cocoa
import WebKit
let startUrl = ${JSON.stringify(`${crossSiteSourceOrigin}/`)}
class R: NSObject, WKNavigationDelegate {
  var stage = 0
  var out: [String: Any] = [:]
  func done(_ ok: Bool, _ msg: String) {
    out["ok"] = ok
    out["msg"] = msg
    if let d = try? JSONSerialization.data(withJSONObject: out), let s = String(data: d, encoding: .utf8) { print(s) }
    exit(ok ? 0 : 1)
  }
  func webView(_ w: WKWebView, didFail n: WKNavigation!, withError e: Error) { done(false, "fail:\\(e.localizedDescription)") }
  func webView(_ w: WKWebView, didFailProvisionalNavigation n: WKNavigation!, withError e: Error) { done(false, "prov:\\(e.localizedDescription)") }
  func webView(_ w: WKWebView, didFinish n: WKNavigation!) {
    let u = w.url?.absoluteString ?? ""
    if stage == 0 {
      stage = 1
      w.evaluateJavaScript("document.getElementById('handoff-form').submit();") { _, _ in }
    } else if stage == 1 && u.contains("/admin/install/browser-handoff") {
      stage = 2
      w.evaluateJavaScript("""
        (function(){
          var ok = document.body.innerText.includes("Create Administrator") && !document.body.innerText.includes("Zotero");
          document.querySelector('form[action="/admin/install/complete"]').submit();
          return ok;
        })();
      """) { v, _ in self.out["stage1Clean"] = v ?? false }
    } else if stage == 2 && u.contains("/admin/install/complete") {
      stage = 3
      w.evaluateJavaScript("""
        (function(){
          var code = (document.getElementById("xeno-recovery-code") || {}).textContent || "";
          window.location.assign("/admin");
          return code.startsWith("xeno_rec_");
        })();
      """) { v, _ in self.out["gotRecoveryCode"] = v ?? false }
    } else if stage == 3 && u.hasSuffix("/admin") {
      w.evaluateJavaScript("""
        (function(){
          var t = document.body.innerText;
          return t.includes("XENO Administration") && t.includes("Connected Services (0)") && t.includes("Register Passkey") && !t.includes("Zotero");
        })();
      """) { v, _ in
        self.out["adminClean"] = v ?? false
        self.done(true, "xsite_webkit_ok")
      }
    }
  }
}
let app = NSApplication.shared
let cfg = WKWebViewConfiguration()
cfg.websiteDataStore = WKWebsiteDataStore.nonPersistent()
let w = WKWebView(frame: NSRect(x: 0, y: 0, width: 390, height: 844), configuration: cfg)
let r = R()
w.navigationDelegate = r
DispatchQueue.main.asyncAfter(deadline: .now() + 15.0) { r.done(false, "timeout_stage_\\(r.stage)") }
w.load(URLRequest(url: URL(string: startUrl)!))
app.run()
`,
        "utf8"
      );

      try {
        const res = await execFileAsync("swift", [swiftFile], { encoding: "utf8", timeout: 20_000 });
        const wkOut = JSON.parse(res.stdout.trim()) as {
          ok: boolean;
          msg: string;
          stage1Clean: boolean;
          gotRecoveryCode: boolean;
          adminClean: boolean;
        };
        expect(wkOut.ok).toBe(true);
        expect(wkOut.msg).toBe("xsite_webkit_ok");
        expect(wkOut.stage1Clean).toBe(true);
        expect(wkOut.gotRecoveryCode).toBe(true);
        expect(wkOut.adminClean).toBe(true);
        expect(observedHandoffOrigin).toBe(crossSiteSourceOrigin);
        expect(observedSecFetchSite).toBe("cross-site");

        // Once enrolled, /health omits handoff readiness fields & keeps service: "xeno"
        const enrolledHealth = (await (await xsiteApp.fetch(new Request(`${targetBridge.origin}/health`))).json()) as Record<string, unknown>;
        expect(enrolledHealth.enrolled).toBe(true);
        expect(enrolledHealth.service).toBe("xeno");
        expect(enrolledHealth.installerOriginConfigured).toBeUndefined();
        expect(enrolledHealth.handoffReadyRevision).toBeUndefined();
      } finally {
        await new Promise<void>((r) => targetBridge.server.close(() => r()));
        await new Promise<void>((r) => sourceServer.close(() => r()));
      }
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  }, 30_000);
});
