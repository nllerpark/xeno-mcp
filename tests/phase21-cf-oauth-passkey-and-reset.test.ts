/**
 * XENO / XENOMORPH — Phase 21 Verification Suite:
 * Two-Factor Cloudflare OAuth + WebAuthn Administrator Authentication, Multi-Passkey Management
 * (List / Add / Rename / Remove + Step-Up + Last-Key Protection), Infrastructure-Authorized
 * Atomic Reset Isolation, Android Chrome WebAuthn Wire-Format Audit & Real Cloudflare workerd E2E.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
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
import {
  encodeCoseKeyFromJwk,
  verifyPasskeyAssertionResponse,
  verifyPasskeyRegistrationResponse,
  type StoredPasskeyPublicJwk
} from "../src/core/webauthn.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { createXenoApp } from "../src/server/app.js";
import {
  ADMIN_OAUTH_GRANT_TTL_MS,
  ADMIN_RESET_TOKEN_TTL_MS,
  ADMIN_STEP_UP_TTL_MS,
  PROVED_PHASE21_SCHEMA_STATEMENTS,
  PROVED_PHASE21_SQL,
  verifyAdminAuthResetProved,
  verifyAdminTwoFactorLoginProved,
  verifyPasskeyManagementProved
} from "../src/verified/proved-phase21-admin-auth.js";

const rootDir = resolve(import.meta.dirname, "..");
const TEST_STORAGE_KEY = "77".repeat(32);
const PINNED_ACCOUNT = "11223344556677889900aabbccddeeff";
const ORIG_SUBJECT = "cf_user_orig_111122223333";
const OTHER_SUBJECT = "cf_user_other_999988887777";
const OAUTH_ACCESS_TOKEN_SENTINEL = "cf_oat_zero_retention_sentinel_p21_never_store";
const ANDROID_CHROME_UA =
  "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Mobile Safari/537.36";

function createSilentLogger(sink?: (line: string) => void): RedactingLogger {
  return new RedactingLogger((_lvl, line) => {
    if (sink) sink(line);
  });
}

function createManualClock(startMs = 1_781_000_000_000): Clock & { advance(ms: number): void } {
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

function extractCookies(headers: Headers): Map<string, string> {
  const map = new Map<string, string>();
  const list = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  for (const raw of list) {
    const first = raw.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq > 0) map.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
  }
  return map;
}

function cborHead(major: number, n: number): Uint8Array {
  const m = major << 5;
  if (n < 24) return new Uint8Array([m | n]);
  if (n < 256) return new Uint8Array([m | 24, n]);
  return new Uint8Array([m | 25, (n >> 8) & 0xff, n & 0xff]);
}

function cborBytes(u8: Uint8Array): Uint8Array {
  const h = cborHead(2, u8.length);
  const out = new Uint8Array(h.length + u8.length);
  out.set(h, 0);
  out.set(u8, h.length);
  return out;
}

function cborText(s: string): Uint8Array {
  const u8 = new TextEncoder().encode(s);
  const h = cborHead(3, u8.length);
  const out = new Uint8Array(h.length + u8.length);
  out.set(h, 0);
  out.set(u8, h.length);
  return out;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Encode P-1363 64-byte raw ECDSA signature into ASN.1 DER (matching Android Chrome / Google Password Manager) */
function p1363ToDerEcdsa(rawSig: Uint8Array): Uint8Array {
  const encodeInt = (slice: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < slice.length - 1 && slice[start] === 0) start++;
    let body = slice.slice(start);
    if ((body[0]! & 0x80) !== 0) {
      const padded = new Uint8Array(body.length + 1);
      padded[0] = 0x00;
      padded.set(body, 1);
      body = padded;
    }
    return concatBytes([new Uint8Array([0x02, body.length]), body]);
  };
  const rDer = encodeInt(rawSig.slice(0, 32));
  const sDer = encodeInt(rawSig.slice(32, 64));
  const seqBody = concatBytes([rDer, sDer]);
  return concatBytes([new Uint8Array([0x30, seqBody.length]), seqBody]);
}

async function buildEs256Registration(params: {
  rpId: string;
  origin: string;
  challenge: string;
  signCount?: number;
  withAndroidKeyAttestationChainBytes?: number;
}): Promise<{
  credentialId: string;
  privateKey: CryptoKey;
  publicKeyJwk: StoredPasskeyPublicJwk;
  clientDataJSON: string;
  authenticatorData: string;
  attestationObject?: string;
}> {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as StoredPasskeyPublicJwk;
  const cose = encodeCoseKeyFromJwk({ kty: "EC", crv: "P-256", x: pubJwk.x, y: pubJwk.y });
  const credId = crypto.getRandomValues(new Uint8Array(24));
  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(params.rpId)));
  const sc = params.signCount ?? 1;
  const authData = new Uint8Array(37 + 16 + 2 + credId.length + cose.length);
  authData.set(rpIdHash, 0);
  authData[32] = 0x01 | 0x04 | 0x40; // UP + UV + AT
  authData[33] = (sc >>> 24) & 0xff;
  authData[34] = (sc >>> 16) & 0xff;
  authData[35] = (sc >>> 8) & 0xff;
  authData[36] = sc & 0xff;
  authData[53] = (credId.length >> 8) & 0xff;
  authData[54] = credId.length & 0xff;
  authData.set(credId, 55);
  authData.set(cose, 55 + credId.length);

  const clientDataJSON = b64u(
    JSON.stringify({
      type: "webauthn.create",
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false
    })
  );

  let attestationObject: string | undefined;
  if (params.withAndroidKeyAttestationChainBytes) {
    // Realistic Android Keystore `android-key` attestationObject with >4KB x5c cert chain!
    const fakeLeafCert = new Uint8Array(params.withAndroidKeyAttestationChainBytes).fill(0x30);
    const fakeInterCert = new Uint8Array(1536).fill(0x31);
    const attStmt = concatBytes([
      new Uint8Array([0xa3]),
      cborText("alg"),
      new Uint8Array([0x26]), // -7
      cborText("sig"),
      cborBytes(new Uint8Array(71).fill(0x42)),
      cborText("x5c"),
      new Uint8Array([0x82]), // 2-element array
      cborBytes(fakeLeafCert),
      cborBytes(fakeInterCert)
    ]);
    const attObj = concatBytes([
      new Uint8Array([0xa3]),
      cborText("fmt"),
      cborText("android-key"),
      cborText("attStmt"),
      attStmt,
      cborText("authData"),
      cborBytes(authData)
    ]);
    attestationObject = b64u(attObj);
  }

  return {
    credentialId: b64u(credId),
    privateKey: kp.privateKey,
    publicKeyJwk: pubJwk,
    clientDataJSON,
    authenticatorData: b64u(authData),
    attestationObject
  };
}

async function buildEs256Assertion(params: {
  rpId: string;
  origin: string;
  challenge: string;
  privateKey: CryptoKey;
  signCount: number;
  derEncodeSignature?: boolean;
}): Promise<{ clientDataJSON: string; authenticatorData: string; signature: string }> {
  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(params.rpId)));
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
  const cdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signed = concatBytes([authData, cdHash]);
  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, params.privateKey, signed)
  );
  const finalSig = params.derEncodeSignature ? p1363ToDerEcdsa(rawSig) : rawSig;
  return {
    clientDataJSON: b64u(clientDataBytes),
    authenticatorData: b64u(authData),
    signature: b64u(finalSig)
  };
}

async function enrollIndependentOwner(
  app: ReturnType<typeof createXenoApp>,
  publicOrigin: string,
  installerOrigin: string,
  handoffToken: string
): Promise<string> {
  const s1 = await app.fetch(
    new Request(`${publicOrigin}/admin/install/browser-handoff`, {
      method: "POST",
      headers: { Origin: installerOrigin, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ handoff_token: handoffToken, owner_mode: "independent" }).toString()
    })
  );
  expect(s1.status).toBe(200);
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(await s1.text())![1]!;
  const fb = extractCookies(s1.headers).get("xeno_form_bind")!;
  const s2 = await app.fetch(
    new Request(`${publicOrigin}/admin/install/complete`, {
      method: "POST",
      headers: {
        Origin: publicOrigin,
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `xeno_form_bind=${fb}`
      },
      body: new URLSearchParams({ csrf_token: csrf, owner_mode: "independent" }).toString()
    })
  );
  expect(s2.status).toBe(200);
  return extractCookies(s2.headers).get("xeno_owner_session")!;
}

async function registerPasskeyOnApp(
  app: ReturnType<typeof createXenoApp>,
  publicOrigin: string,
  sessionCookie: string,
  label: string,
  opts?: { signCount?: number; androidKeyChainBytes?: number; userAgent?: string }
) {
  const headers: Record<string, string> = {
    Origin: publicOrigin,
    "Content-Type": "application/json",
    "X-Xeno-Control-Plane": "1",
    Cookie: `xeno_owner_session=${sessionCookie}`
  };
  if (opts?.userAgent) headers["User-Agent"] = opts.userAgent;

  const optRes = await app.fetch(
    new Request(`${publicOrigin}/admin/passkeys/register/options`, {
      method: "POST",
      headers,
      body: "{}"
    })
  );
  if (optRes.status !== 200) return { status: optRes.status, body: await optRes.json() };
  const { challenge } = (await optRes.json()) as { challenge: string };
  const reg = await buildEs256Registration({
    rpId: new URL(publicOrigin).hostname,
    origin: publicOrigin,
    challenge,
    signCount: opts?.signCount ?? 1,
    withAndroidKeyAttestationChainBytes: opts?.androidKeyChainBytes
  });
  const verRes = await app.fetch(
    new Request(`${publicOrigin}/admin/passkeys/register/verify`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        challenge,
        credentialId: reg.credentialId,
        clientDataJSON: reg.clientDataJSON,
        ...(reg.attestationObject
          ? { attestationObject: reg.attestationObject }
          : { authenticatorData: reg.authenticatorData }),
        label
      })
    })
  );
  return { status: verRes.status, body: await verRes.json(), reg };
}

describe("Phase 21: Cloudflare OAuth + WebAuthn 2FA admin auth, multi-passkey step-up/last-key, infra reset isolation & Android WebAuthn audit", () => {
  it("matches fresh Lean 4 emitter stdout byte-for-byte, proves Phase 21 guards, and rejects non-minimal admin OAuth scopes fail-closed", () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p21-lean-"));
    try {
      const outPath = join(tmp, "proved-phase21-admin-auth.ts");
      execFileSync("lean", ["--run", join(rootDir, "formal", "VerifiedPhase21AdminAuthAndReset.lean"), outPath], {
        cwd: rootDir,
        encoding: "utf8"
      });
      const fresh = readFileSync(outPath, "utf8");
      const committed = readFileSync(join(rootDir, "src", "verified", "proved-phase21-admin-auth.ts"), "utf8");
      expect(committed).toBe(fresh);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    expect(ADMIN_STEP_UP_TTL_MS).toBe(300_000);
    expect(ADMIN_OAUTH_GRANT_TTL_MS).toBe(300_000);
    expect(ADMIN_RESET_TOKEN_TTL_MS).toBe(900_000);
    expect(PROVED_PHASE21_SCHEMA_STATEMENTS).toHaveLength(4);
    expect(Object.keys(PROVED_PHASE21_SQL)).toHaveLength(14);

    // 2FA login requires BOTH verified OAuth + passkey, zero token retention, no reset lock
    expect(
      verifyAdminTwoFactorLoginProved({
        ownerExists: true,
        cfOAuthRequired: true,
        cfOAuthFreshVerified: true,
        cfPinnedAccountMatches: true,
        cfSubjectBound: true,
        cfSubjectMatches: true,
        cfOAuthScopesMinimalReadOnly: true,
        cfAccessTokenRetained: false,
        passkeyAssertionValid: true,
        signCountMonotonic: true,
        resetLockActive: false
      })
    ).toBe(true);
    expect(
      verifyAdminTwoFactorLoginProved({
        ownerExists: true,
        cfOAuthRequired: true,
        cfOAuthFreshVerified: false,
        cfPinnedAccountMatches: true,
        cfSubjectBound: true,
        cfSubjectMatches: true,
        cfOAuthScopesMinimalReadOnly: true,
        cfAccessTokenRetained: false,
        passkeyAssertionValid: true,
        signCountMonotonic: true,
        resetLockActive: false
      })
    ).toBe(false);

    // Last-key protection & step-up
    expect(
      verifyPasskeyManagementProved({
        adminSessionActive: true,
        sameOriginAndCsrfOk: true,
        resetLockActive: false,
        isRegisterAction: false,
        isDeleteAction: true,
        stepUpFresh: true,
        hasMultiplePasskeys: false
      })
    ).toBe(false);

    // Account membership alone (infraResetTokenVerified: false) can NEVER reset!
    expect(
      verifyAdminAuthResetProved({
        ownerExists: true,
        sameOriginAndCsrfOk: true,
        explicitConfirmationChecked: true,
        secretInUrl: false,
        infraResetTokenVerified: false,
        infraResetTokenSingleUse: true,
        cfOAuthRequired: true,
        cfOAuthFreshVerified: true,
        cfPinnedAccountMatches: true,
        cfSubjectBound: true,
        cfSubjectMatches: true,
        clearsOnlyAdminAuthState: true,
        preservesServiceConnections: true,
        preservesUpstreamCredentials: true,
        preservesMcpConfigAndTokens: true,
        preservesDoData: true,
        requiresNewPasskeyBeforeAdminAccess: true
      })
    ).toBe(false);

    // Startup rejects non-minimal write/edit admin OAuth scopes fail-closed!
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p21-scope-"));
    try {
      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "s.sqlite")));
      expect(() =>
        createXenoApp({
          hostName: "node-p21",
          publicOrigin: "https://xeno.example.workers.dev",
          adminCloudflareOAuth: {
            clientId: "cf_pub_admin_test",
            pinnedAccountId: PINNED_ACCOUNT,
            scopes: ["account-settings.read", "workers-scripts.edit"]
          },
          store,
          secrets: new RecordSecretStore({ XENO_STORAGE_KEY: TEST_STORAGE_KEY }),
          clock: createManualClock(),
          crypto: new WebCryptoProvider(),
          http: { async send() { throw new Error("unused"); } },
          logger: createSilentLogger()
        })
      ).toThrow(/minimal read-only scope/);
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("preserves Cloudflare OAuth continuations with bound state, cookies, PKCE and reset purpose", async () => {
    const dir = mkdtempSync(join(tmpdir(), "xeno-cf-continuation-"));
    const driver = new NodeSqliteDriver(join(dir, "ledger.sqlite"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const clock = createManualClock();
      const publicOrigin = "https://xeno-cf.example.test";
      const installerOrigin = "https://xeno-setup.example.test";
      const handoff = cryptoProv.randomToken("xeno_ih_", 32);
      const store = new SqlAtomicStateStore(driver);
      const challenges = new Map<string, string>();
      let exchanges = 0;
      const json = (data: unknown): HttpFetchResponse => ({
        status: 200, headers: new Headers({ "Content-Type": "application/json" }),
        bodyText: JSON.stringify(data)
      });
      const http: HttpTransport = {
        async send(req) {
          if (req.url === "https://dash.cloudflare.com/oauth2/token") {
            exchanges++;
            expect(typeof req.body).toBe("string");
            const form = new URLSearchParams(String(req.body));
            const verifier = form.get("code_verifier") ?? "";
            const challenge = challenges.get(form.get("code") ?? "");
            expect(challenge).toBeTruthy();
            expect(verifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
            expect(await cryptoProv.sha256Base64Url(verifier)).toBe(challenge);
            return json({ access_token: OAUTH_ACCESS_TOKEN_SENTINEL, token_type: "Bearer", expires_in: 3600 });
          }
          if (req.url === "https://api.cloudflare.com/client/v4/accounts/" + PINNED_ACCOUNT) {
            return json({ success: true, result: { id: PINNED_ACCOUNT } });
          }
          if (req.url === "https://api.cloudflare.com/client/v4/user") {
            return json({ success: true, result: { id: ORIG_SUBJECT } });
          }
          throw new Error("Unexpected Cloudflare test request");
        }
      };
      const app = createXenoApp({
        hostName: "node-cf-continuation", publicOrigin, trustedInstallerOrigins: [installerOrigin],
        ownerAuthMode: "independent",
        adminCloudflareOAuth: {
          clientId: "cf_pub_continuation", pinnedAccountId: PINNED_ACCOUNT,
          scopes: ["account-settings.read", "user-details.read"]
        },
        store, secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          XENO_INSTALL_HANDOFF_HASH: await cryptoProv.sha256Hex(handoff)
        }),
        clock, crypto: cryptoProv, http, logger: createSilentLogger()
      });
      const ownerSession = await enrollIndependentOwner(app, publicOrigin, installerOrigin, handoff);
      expect((await registerPasskeyOnApp(app, publicOrigin, ownerSession, "Continuation passkey")).status).toBe(201);
      const downstreamChallenge = await cryptoProv.sha256Base64Url("d".repeat(64));
      const continuation = (state: string) => "/oauth/authorize?" + new URLSearchParams({
        response_type: "code", client_id: "synthetic_mcp_client",
        redirect_uri: "https://agent.example.test/callback", resource: publicOrigin + "/mcp",
        code_challenge_method: "S256", code_challenge: downstreamChallenge,
        scope: "fixture:read", state
      }).toString();

      const begin = async (purpose: "login" | "reset", returnTo?: string) => {
        const page = new URL(purpose === "reset" ? "/admin/reset" : "/admin/login", publicOrigin);
        if (returnTo !== undefined) page.searchParams.set("return_to", returnTo);
        const pageRes = await app.fetch(new Request(page));
        expect(pageRes.status).toBe(200);
        const html = await pageRes.text();
        const formHtml = /<form[^>]*action="\/admin\/oauth\/start"[\s\S]*?<\/form>/.exec(html)![0];
        const csrf = /name="csrf_token" value="([^"]+)"/.exec(formHtml)![1]!;
        const formBind = extractCookies(pageRes.headers).get("xeno_form_bind")!;
        const form = new URLSearchParams({ csrf_token: csrf, purpose });
        // Submit even an unsafe value to exercise the POST sanitizer independently.
        if (returnTo !== undefined) form.set("return_to", returnTo);
        const start = await app.fetch(new Request(publicOrigin + "/admin/oauth/start", {
          method: "POST", headers: {
            Origin: publicOrigin, "Content-Type": "application/x-www-form-urlencoded",
            Cookie: "xeno_form_bind=" + formBind
          }, body: form.toString()
        }));
        expect(start.status).toBe(303);
        const authorize = new URL(start.headers.get("location")!);
        expect(authorize.searchParams.has("return_to")).toBe(false);
        const state = authorize.searchParams.get("state")!;
        const code = "cf_code_" + state;
        challenges.set(code, authorize.searchParams.get("code_challenge")!);
        const binding = extractCookies(start.headers).get("xeno_admin_cf_bind")!;
        const callback = (override: { state?: string; cookie?: string; returnTo?: string } = {}) => {
          const url = new URL("/admin/oauth/callback", publicOrigin);
          url.searchParams.set("code", code);
          url.searchParams.set("state", override.state ?? state);
          if (override.returnTo !== undefined) url.searchParams.set("return_to", override.returnTo);
          return app.fetch(new Request(url, { headers: {
            Cookie: "xeno_admin_cf_bind=" + (override.cookie ?? binding)
          } }));
        };
        return { formHtml, state, binding, callback };
      };

      const returnA = continuation("state A &= +");
      const returnB = continuation("state B");
      const first = await begin("login", returnA);
      const second = await begin("login", returnB);
      expect(first.formHtml).toContain('name="return_to" value="' + returnA.replaceAll("&", "&amp;") + '"');
      const callsBefore = exchanges;
      const swappedCookie = await first.callback({ cookie: second.binding });
      expect(swappedCookie.status).toBe(403);
      expect((await swappedCookie.json()).error).toBe("oauth_cookie_mismatch");
      const wrongState = await first.callback({ state: "lg_cfst_unknown" });
      expect(wrongState.status).toBe(403);
      expect(exchanges).toBe(callsBefore);

      const completed = await first.callback({ returnTo: returnB });
      expect(completed.status).toBe(303);
      const next = new URL(completed.headers.get("location")!, publicOrigin);
      expect(next.origin).toBe(publicOrigin);
      expect(next.pathname).toBe("/admin/login");
      expect(next.searchParams.get("cf")).toBe("verified");
      expect(next.searchParams.get("return_to")).toBe(returnA);
      const cookies = extractCookies(completed.headers);
      expect(cookies.has("xeno_owner_session")).toBe(false);
      const cfCookie = "xeno_admin_cf_verified=" + cookies.get("xeno_admin_cf_verified")!;
      const nextPage = await app.fetch(new Request(next, { headers: { Cookie: cfCookie } }));
      expect(await nextPage.text()).toContain('data-return-to="' + returnA.replaceAll("&", "&amp;") + '"');
      expect((await app.fetch(new Request(publicOrigin + "/admin", { headers: { Cookie: cfCookie } }))).status).toBe(303);
      const replay = await first.callback();
      expect(replay.status).toBe(403);
      expect((await replay.json()).error).toBe("oauth_state_replayed");
      expect(exchanges).toBe(callsBefore + 1);
      const secondDone = await second.callback({ returnTo: "https://untrusted.example.test/" });
      expect(new URL(secondDone.headers.get("location")!, publicOrigin).searchParams.get("return_to")).toBe(returnB);

      // A pending raw verifier from before this upgrade must still exchange correctly.
      const legacy = await begin("login");
      const legacyRow = driver.get<{ encrypted_code_verifier: string }>(
        "SELECT encrypted_code_verifier FROM admin_oauth_pending WHERE state_hash = ?",
        [await cryptoProv.sha256Hex(legacy.state)]
      )!;
      expect(await cryptoProv.decryptSecret(legacyRow.encrypted_code_verifier, TEST_STORAGE_KEY))
        .toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
      expect((await legacy.callback()).headers.get("location")).toBe("/admin/login?cf=verified");

      for (const unsafe of [
        "https://untrusted.example.test/", "//untrusted.example.test/",
        "/oauth/authorize\\@untrusted.example.test", "/admin",
        "/oauth/authorize?client_id=x#fragment", "/oauth/authorize?state=" + "x".repeat(2048)
      ]) {
        const flow = await begin("login", unsafe);
        expect(flow.formHtml).not.toContain('name="return_to"');
        const result = await flow.callback({ returnTo: returnA });
        expect(result.status).toBe(303);
        expect(result.headers.get("location")).toBe("/admin/login?cf=verified");
      }

      const reset = await begin("reset", returnA);
      expect(reset.formHtml).not.toContain('name="return_to"');
      const resetDone = await reset.callback({ returnTo: returnB });
      expect(resetDone.status).toBe(303);
      expect(resetDone.headers.get("location")).toBe("/admin/reset?cf=verified");

      // Corrupt optional envelopes fail before exchange and never reflect their contents.
      for (const variant of ["version", "returnTo", "json"]) {
        const flow = await begin("login", returnA);
        const stateHash = await cryptoProv.sha256Hex(flow.state);
        const row = driver.get<{ encrypted_code_verifier: string }>(
          "SELECT encrypted_code_verifier FROM admin_oauth_pending WHERE state_hash = ?", [stateHash]
        )!;
        const payload = JSON.parse(await cryptoProv.decryptSecret(row.encrypted_code_verifier, TEST_STORAGE_KEY));
        if (variant === "version") payload.version = 2;
        if (variant === "returnTo") payload.returnTo = "https://untrusted.example.test/";
        const plaintext = variant === "json" ? "{" : JSON.stringify(payload);
        driver.run("UPDATE admin_oauth_pending SET encrypted_code_verifier = ? WHERE state_hash = ?",
          [await cryptoProv.encryptSecret(plaintext, TEST_STORAGE_KEY), stateHash]);
        const before = exchanges;
        const rejected = await flow.callback();
        expect(rejected.status).toBe(403);
        expect((await rejected.json()).error).toBe("invalid_oauth_callback");
        expect(exchanges).toBe(before);
        expect(rejected.headers.get("location")).toBeNull();
        expect(extractCookies(rejected.headers).get("xeno_admin_cf_bind")).toBe("");
      }
    } finally {
      driver.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces two-factor Cloudflare OAuth + passkey login, stable subject pinning, zero OAuth token retention, and grant replay rejection", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p21-2fa-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const clock = createManualClock();
      const publicOrigin = "https://xeno-mcp.p21.workers.dev";
      const installerOrigin = "https://xeno-setup.p21.workers.dev";
      const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffToken);
      const logLines: string[] = [];

      let mockAccountOk = true;
      let mockUserStatus = 200;
      let mockUserSubject = ORIG_SUBJECT;

      const cfHttp: HttpTransport = {
        async send(req: HttpFetchRequest): Promise<HttpFetchResponse> {
          if (req.url === "https://dash.cloudflare.com/oauth2/token") {
            return {
              status: 200,
              headers: new Headers({ "Content-Type": "application/json" }),
              bodyText: JSON.stringify({
                access_token: OAUTH_ACCESS_TOKEN_SENTINEL,
                token_type: "Bearer",
                expires_in: 3600
              })
            };
          }
          if (req.url === `https://api.cloudflare.com/client/v4/accounts/${PINNED_ACCOUNT}`) {
            return mockAccountOk
              ? {
                  status: 200,
                  headers: new Headers({ "Content-Type": "application/json" }),
                  bodyText: JSON.stringify({ success: true, result: { id: PINNED_ACCOUNT } })
                }
              : {
                  status: 403,
                  headers: new Headers({ "Content-Type": "application/json" }),
                  bodyText: JSON.stringify({ success: false })
                };
          }
          if (req.url === "https://api.cloudflare.com/client/v4/user") {
            return mockUserStatus === 200
              ? {
                  status: 200,
                  headers: new Headers({ "Content-Type": "application/json" }),
                  bodyText: JSON.stringify({ success: true, result: { id: mockUserSubject } })
                }
              : {
                  status: mockUserStatus,
                  headers: new Headers({ "Content-Type": "application/json" }),
                  bodyText: JSON.stringify({ success: false })
                };
          }
          throw new Error(`Unexpected outbound URL: ${req.url}`);
        }
      };

      const dbPath = join(dbDir, "ledger.sqlite");
      const driver = new NodeSqliteDriver(dbPath);
      const store = new SqlAtomicStateStore(driver);
      const app = createXenoApp({
        hostName: "node-p21-2fa",
        publicOrigin,
        trustedInstallerOrigins: [installerOrigin],
        ownerAuthMode: "independent",
        adminCloudflareOAuth: {
          clientId: "cf_pub_admin_p21",
          pinnedAccountId: PINNED_ACCOUNT,
          scopes: ["account-settings.read", "user-details.read"]
        },
        store,
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          XENO_INSTALL_HANDOFF_HASH: handoffHash
        }),
        clock,
        crypto: cryptoProv,
        http: cfHttp,
        logger: createSilentLogger((l) => logLines.push(l))
      });

      const session1 = await enrollIndependentOwner(app, publicOrigin, installerOrigin, handoffToken);
      const pk1 = await registerPasskeyOnApp(app, publicOrigin, session1, "Primary Passkey");
      expect(pk1.status).toBe(201);

      const completeCfOAuth = async (purpose: "login" | "reset") => {
        const pagePath = purpose === "reset" ? "/admin/reset" : "/admin/login";
        const pageRes = await app.fetch(new Request(`${publicOrigin}${pagePath}`));
        const pageHtml = await pageRes.text();
        const csrf = /action="\/admin\/oauth\/start"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(pageHtml)![1]!;
        const fb = extractCookies(pageRes.headers).get("xeno_form_bind")!;
        const startRes = await app.fetch(
          new Request(`${publicOrigin}/admin/oauth/start`, {
            method: "POST",
            redirect: "manual",
            headers: {
              Origin: publicOrigin,
              "Content-Type": "application/x-www-form-urlencoded",
              Cookie: `xeno_form_bind=${fb}`
            },
            body: new URLSearchParams({ csrf_token: csrf, purpose }).toString()
          })
        );
        expect(startRes.status).toBe(303);
        const authUrl = new URL(startRes.headers.get("location")!);
        expect(authUrl.searchParams.get("scope")).toBe("account-settings.read user-details.read");
        const bindCookie = extractCookies(startRes.headers).get("xeno_admin_cf_bind")!;
        return app.fetch(
          new Request(
            `${publicOrigin}/admin/oauth/callback?code=cf_code_2fa&state=${encodeURIComponent(authUrl.searchParams.get("state")!)}`,
            {
              redirect: "manual",
              headers: { Cookie: `xeno_admin_cf_bind=${bindCookie}` }
            }
          )
        );
      };

      // 1. Passkey alone WITHOUT Cloudflare OAuth -> 403 cloudflare_oauth_required!
      const lo1 = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/login/options`, {
          method: "POST",
          headers: { Origin: publicOrigin, "Content-Type": "application/json" },
          body: "{}"
        })
      );
      const c1 = ((await lo1.json()) as { challenge: string }).challenge;
      const a1 = await buildEs256Assertion({
        rpId: new URL(publicOrigin).hostname,
        origin: publicOrigin,
        challenge: c1,
        privateKey: pk1.reg!.privateKey,
        signCount: 2
      });
      const noOAuthLogin = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: { Origin: publicOrigin, "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: c1,
            credentialId: pk1.reg!.credentialId,
            clientDataJSON: a1.clientDataJSON,
            authenticatorData: a1.authenticatorData,
            signature: a1.signature
          })
        })
      );
      expect(noOAuthLogin.status).toBe(403);
      expect(((await noOAuthLogin.json()) as { error: string }).error).toBe("cloudflare_oauth_required");

      // 2. Foreign Cloudflare account rejected 403!
      mockAccountOk = false;
      const foreignCb = await completeCfOAuth("login");
      expect(foreignCb.status).toBe(403);
      expect(((await foreignCb.json()) as { error: string }).error).toBe("foreign_account_rejected");
      mockAccountOk = true;

      // 3. Valid Cloudflare OAuth (binds ORIG_SUBJECT) -> OAuth alone does NOT grant /admin!
      const okCb = await completeCfOAuth("login");
      expect(okCb.status).toBe(303);
      expect(okCb.headers.get("location")).toBe("/admin/login?cf=verified");
      const cfGrantCookie = extractCookies(okCb.headers).get("xeno_admin_cf_verified")!;
      expect(cfGrantCookie).toBeTruthy();
      expect(cfGrantCookie).not.toContain(OAUTH_ACCESS_TOKEN_SENTINEL);

      const oauthOnlyAdmin = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          redirect: "manual",
          headers: { Cookie: `xeno_admin_cf_verified=${cfGrantCookie}` }
        })
      );
      expect(oauthOnlyAdmin.status).toBe(303);
      expect(oauthOnlyAdmin.headers.get("location")).toBe("/admin/login");

      // 4. Full 2FA (verified Cloudflare OAuth cookie + valid passkey assertion) succeeds!
      const lo2 = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/login/options`, {
          method: "POST",
          headers: { Origin: publicOrigin, "Content-Type": "application/json" },
          body: "{}"
        })
      );
      const c2 = ((await lo2.json()) as { challenge: string }).challenge;
      const a2 = await buildEs256Assertion({
        rpId: new URL(publicOrigin).hostname,
        origin: publicOrigin,
        challenge: c2,
        privateKey: pk1.reg!.privateKey,
        signCount: 2
      });
      const twoFaRes = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            Cookie: `xeno_admin_cf_verified=${cfGrantCookie}`
          },
          body: JSON.stringify({
            challenge: c2,
            credentialId: pk1.reg!.credentialId,
            clientDataJSON: a2.clientDataJSON,
            authenticatorData: a2.authenticatorData,
            signature: a2.signature
          })
        })
      );
      expect(twoFaRes.status).toBe(200);
      expect(((await twoFaRes.json()) as { twoFactorVerified: boolean }).twoFactorVerified).toBe(true);

      // 5. Replaying the SAME xeno_admin_cf_verified cookie fails 403 cf_oauth_grant_replayed!
      const lo3 = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/login/options`, {
          method: "POST",
          headers: { Origin: publicOrigin, "Content-Type": "application/json" },
          body: "{}"
        })
      );
      const c3 = ((await lo3.json()) as { challenge: string }).challenge;
      const a3 = await buildEs256Assertion({
        rpId: new URL(publicOrigin).hostname,
        origin: publicOrigin,
        challenge: c3,
        privateKey: pk1.reg!.privateKey,
        signCount: 3
      });
      const replayGrant = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            Cookie: `xeno_admin_cf_verified=${cfGrantCookie}`
          },
          body: JSON.stringify({
            challenge: c3,
            credentialId: pk1.reg!.credentialId,
            clientDataJSON: a3.clientDataJSON,
            authenticatorData: a3.authenticatorData,
            signature: a3.signature
          })
        })
      );
      expect(replayGrant.status).toBe(403);
      expect(((await replayGrant.json()) as { error: string }).error).toBe("cf_oauth_grant_replayed");

      // 6. Different Cloudflare user on the SAME pinned account -> 403 cf_subject_mismatch!
      mockUserSubject = OTHER_SUBJECT;
      const wrongUserCb = await completeCfOAuth("login");
      expect(wrongUserCb.status).toBe(403);
      expect(((await wrongUserCb.json()) as { error: string }).error).toBe("cf_subject_mismatch");

      // 7. ZERO Cloudflare OAuth access token retention anywhere in SQLite file or logs!
      const rawDbBytes = readFileSync(dbPath, "utf8");
      expect(rawDbBytes).not.toContain(OAUTH_ACCESS_TOKEN_SENTINEL);
      expect(logLines.join("\n")).not.toContain(OAUTH_ACCESS_TOKEN_SENTINEL);
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("supports multiple passkeys (list, add, rename, remove), enforces step-up after timeout, and protects the last remaining passkey", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p21-multi-pk-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const clock = createManualClock();
      const publicOrigin = "https://xeno-mcp.multipk.workers.dev";
      const installerOrigin = "https://xeno-setup.multipk.workers.dev";
      const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffToken);

      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "ledger.sqlite")));
      const app = createXenoApp({
        hostName: "node-p21-multi",
        publicOrigin,
        trustedInstallerOrigins: [installerOrigin],
        ownerAuthMode: "independent",
        store,
        secrets: new RecordSecretStore({
          XENO_STORAGE_KEY: TEST_STORAGE_KEY,
          XENO_INSTALL_HANDOFF_HASH: handoffHash
        }),
        clock,
        crypto: cryptoProv,
        http: { async send() { throw new Error("no outbound"); } },
        logger: createSilentLogger()
      });

      const session = await enrollIndependentOwner(app, publicOrigin, installerOrigin, handoffToken);

      // Register Passkey #1 (first key requires no prior passkey step-up; records fresh step-up!)
      const pk1 = await registerPasskeyOnApp(app, publicOrigin, session, "Laptop Passkey", { signCount: 1 });
      expect(pk1.status).toBe(201);

      // Last-key protection blocks deleting the ONLY passkey!
      const delLast1 = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/${pk1.reg!.credentialId}/delete`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: "{}"
        })
      );
      expect(delLast1.status).toBe(409);
      expect(((await delLast1.json()) as { error: string }).error).toBe("last_passkey_protected");

      // Advance clock past ADMIN_STEP_UP_TTL_MS (5 min) -> adding/renaming/deleting passkeys require fresh step-up!
      clock.advance(ADMIN_STEP_UP_TTL_MS + 10_000);

      const staleAdd = await registerPasskeyOnApp(app, publicOrigin, session, "Android Phone");
      expect(staleAdd.status).toBe(403);
      expect((staleAdd.body as { error: string }).error).toBe("step_up_required");

      const staleRename = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/${pk1.reg!.credentialId}/rename`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: JSON.stringify({ label: "Renamed Laptop" })
        })
      );
      expect(staleRename.status).toBe(403);
      expect(((await staleRename.json()) as { error: string }).error).toBe("step_up_required");

      // Complete fresh step-up assertion using Passkey #1
      const suOpt = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/step-up/options`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: "{}"
        })
      );
      expect(suOpt.status).toBe(200);
      const suChallenge = ((await suOpt.json()) as { challenge: string }).challenge;
      const suAssert = await buildEs256Assertion({
        rpId: new URL(publicOrigin).hostname,
        origin: publicOrigin,
        challenge: suChallenge,
        privateKey: pk1.reg!.privateKey,
        signCount: 2
      });
      const suVer = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/step-up/verify`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: JSON.stringify({
            challenge: suChallenge,
            credentialId: pk1.reg!.credentialId,
            clientDataJSON: suAssert.clientDataJSON,
            authenticatorData: suAssert.authenticatorData,
            signature: suAssert.signature
          })
        })
      );
      expect(suVer.status).toBe(200);
      expect(((await suVer.json()) as { stepUpVerified: boolean }).stepUpVerified).toBe(true);

      // Now add Passkey #2, list both, rename Passkey #1, delete Passkey #1, and confirm Passkey #2 is protected!
      const pk2 = await registerPasskeyOnApp(app, publicOrigin, session, "Android Phone", {
        signCount: 0,
        userAgent: ANDROID_CHROME_UA
      });
      expect(pk2.status).toBe(201);

      const listRes = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys`, {
          headers: { Cookie: `xeno_owner_session=${session}` }
        })
      );
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        passkeys: Array<{ credentialId: string; label: string }>;
        stepUpFresh: boolean;
        lastKeyProtected: boolean;
      };
      expect(listJson.passkeys).toHaveLength(2);
      expect(listJson.stepUpFresh).toBe(true);
      expect(listJson.lastKeyProtected).toBe(false);

      const renameOk = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/${pk1.reg!.credentialId}/rename`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: JSON.stringify({ label: "Main Workstation" })
        })
      );
      expect(renameOk.status).toBe(200);
      expect(((await renameOk.json()) as { label: string }).label).toBe("Main Workstation");

      const delOk = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/${pk1.reg!.credentialId}/delete`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: "{}"
        })
      );
      expect(delOk.status).toBe(200);

      // Remaining Passkey #2 is now protected as the last key!
      const delLast2 = await app.fetch(
        new Request(`${publicOrigin}/admin/passkeys/${pk2.reg!.credentialId}/delete`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${session}`
          },
          body: "{}"
        })
      );
      expect(delLast2.status).toBe(409);
      expect(((await delLast2.json()) as { error: string }).error).toBe("last_passkey_protected");
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("requires explicit infrastructure reset token (never membership alone), atomically resets ONLY admin credentials/sessions, preserves services/MCP/DO data, and enforces new passkey before admin access", async () => {
    const dbDir = mkdtempSync(join(tmpdir(), "xeno-p21-reset-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const clock = createManualClock();
      const publicOrigin = "https://xeno-mcp.reset.workers.dev";
      const installerOrigin = "https://xeno-setup.reset.workers.dev";
      const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffToken);
      const resetTokenPlain = cryptoProv.randomToken("xeno_rst_", 32);
      const resetTokenHash = await cryptoProv.sha256Hex(resetTokenPlain);
      const secretsMap: Record<string, string | undefined> = {
        XENO_STORAGE_KEY: TEST_STORAGE_KEY,
        XENO_INSTALL_HANDOFF_HASH: handoffHash
        // XENO_ADMIN_RESET_TOKEN_HASH intentionally NOT set initially!
      };

      const store = new SqlAtomicStateStore(new NodeSqliteDriver(join(dbDir, "ledger.sqlite")));
      const app = createXenoApp({
        hostName: "node-p21-reset",
        publicOrigin,
        trustedInstallerOrigins: [installerOrigin],
        ownerAuthMode: "independent",
        store,
        secrets: {
          async get(name) {
            return secretsMap[name];
          }
        },
        clock,
        crypto: cryptoProv,
        http: { async send() { throw new Error("no outbound"); } },
        logger: createSilentLogger()
      });

      const oldSession = await enrollIndependentOwner(app, publicOrigin, installerOrigin, handoffToken);
      const pkOld = await registerPasskeyOnApp(app, publicOrigin, oldSession, "Lost Device");
      expect(pkOld.status).toBe(201);

      // Connect an active service + mint a live MCP OAuth access token to verify reset preserves BOTH!
      const addConn = await app.fetch(
        new Request(`${publicOrigin}/admin/connections`, {
          method: "POST",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${oldSession}`
          },
          body: JSON.stringify({
            alias: "crm_preserved",
            displayName: "Preserved CRM",
            providerSubject: "crm_sub_99",
            spec: {
              openapi: "3.1.0",
              info: { title: "Preserved CRM", version: "1.0.0" },
              servers: [{ url: "https://crm.example.org/v1" }],
              components: { securitySchemes: { b: { type: "http", scheme: "bearer" } } },
              paths: {
                "/contacts": {
                  get: {
                    operationId: "listContacts",
                    summary: "List contacts",
                    security: [{ b: [] }],
                    responses: { "200": { description: "OK" } }
                  }
                }
              }
            },
            policy: {
              serviceId: "crm",
              baseOrigin: "https://crm.example.org",
              basePath: "/v1",
              allowWrite: false,
              auth: { type: "bearer", schemeName: "b", secretRef: "CRM_TOK" },
              operations: [{ operationKey: "listContacts", effect: "read" }]
            },
            initialCredential: { accessToken: "crm_secret_preserved", grantedScopes: ["crm:read"] }
          })
        })
      );
      expect(addConn.status).toBe(201);
      const connId = ((await addConn.json()) as { connection: { connectionId: string } }).connection.connectionId;

      // Register MCP client & mint live access token
      const regClient = await app.fetch(
        new Request(`${publicOrigin}/oauth/register`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client_name: "Preserved MCP Client", redirect_uris: ["https://mcp.example/cb"] })
        })
      );
      const { client_id } = (await regClient.json()) as { client_id: string };
      const verifier = "z".repeat(50);
      const challenge = await cryptoProv.sha256Base64Url(verifier);
      const authz = await app.fetch(
        new Request(
          `${publicOrigin}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent("https://mcp.example/cb")}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent(`${publicOrigin}/mcp`)}&scope=${encodeURIComponent(`${connId}:g1.crm.read`)}`,
          { headers: { Cookie: `xeno_owner_session=${oldSession}` } }
        )
      );
      const authzHtml = await authz.text();
      const txId = /name="tx_id" value="([^"]+)"/.exec(authzHtml)![1]!;
      const txCsrf = /name="csrf_token" value="([^"]+)"/.exec(authzHtml)![1]!;
      const approve = await app.fetch(
        new Request(`${publicOrigin}/oauth/authorize/decision`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: publicOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_owner_session=${oldSession}`
          },
          body: new URLSearchParams({ tx_id: txId, csrf_token: txCsrf, decision: "approve" }).toString()
        })
      );
      const code = new URL(approve.headers.get("location")!).searchParams.get("code")!;
      const tok = await app.fetch(
        new Request(`${publicOrigin}/oauth/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            client_id,
            code,
            redirect_uri: "https://mcp.example/cb",
            code_verifier: verifier,
            resource: `${publicOrigin}/mcp`
          }).toString()
        })
      );
      const { access_token: preservedMcpToken } = (await tok.json()) as { access_token: string };

      const submitReset = async (formFields: Record<string, string>) => {
        const g = await app.fetch(new Request(`${publicOrigin}/admin/reset`));
        const html = await g.text();
        const csrf = /action="\/admin\/reset"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
        const fb = extractCookies(g.headers).get("xeno_form_bind")!;
        return app.fetch(
          new Request(`${publicOrigin}/admin/reset`, {
            method: "POST",
            redirect: "manual",
            headers: {
              Origin: publicOrigin,
              "Content-Type": "application/x-www-form-urlencoded",
              Cookie: `xeno_form_bind=${fb}`
            },
            body: new URLSearchParams({ csrf_token: csrf, ...formFields }).toString()
          })
        );
      };

      // Attack 1: URL query secret rejected 400!
      const urlReset = await app.fetch(
        new Request(`${publicOrigin}/admin/reset?reset_token=${encodeURIComponent(resetTokenPlain)}`, {
          method: "POST",
          headers: { Origin: publicOrigin }
        })
      );
      expect(urlReset.status).toBe(400);

      // Attack 2: Without XENO_ADMIN_RESET_TOKEN_HASH provisioned via infrastructure -> 403 infra_reset_token_required!
      const noInfraSecret = await submitReset({ confirm_reset: "1", reset_token: resetTokenPlain });
      expect(noInfraSecret.status).toBe(403);
      expect(((await noInfraSecret.json()) as { error: string }).error).toBe("infra_reset_token_required");

      // Operator provisions one-time XENO_ADMIN_RESET_TOKEN_HASH via infrastructure:
      secretsMap.XENO_ADMIN_RESET_TOKEN_HASH = resetTokenHash;

      // Attack 3: Missing explicit confirmation rejected 400!
      const noConfirm = await submitReset({ reset_token: resetTokenPlain });
      expect(noConfirm.status).toBe(400);
      expect(((await noConfirm.json()) as { error: string }).error).toBe("confirmation_required");

      // Valid authorized reset succeeds!
      const resetOk = await submitReset({ confirm_reset: "1", reset_token: resetTokenPlain });
      expect(resetOk.status).toBe(303);
      expect(resetOk.headers.get("location")).toBe("/admin");
      const enrollOnlySession = extractCookies(resetOk.headers).get("xeno_owner_session")!;
      expect(enrollOnlySession).toBeTruthy();

      // Replaying the SAME reset token fails 403 invalid_or_spent_reset_token!
      const replayReset = await submitReset({ confirm_reset: "1", reset_token: resetTokenPlain });
      expect(replayReset.status).toBe(403);
      expect(((await replayReset.json()) as { error: string }).error).toBe("invalid_or_spent_reset_token");

      // Old admin session is revoked!
      const oldSessionRes = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          redirect: "manual",
          headers: { Cookie: `xeno_owner_session=${oldSession}` }
        })
      );
      expect(oldSessionRes.status).toBe(303);
      expect(oldSessionRes.headers.get("location")).toBe("/admin/login");

      // While locked awaiting replacement passkey:
      //  - /admin renders ONLY the replacement passkey registration screen
      //  - /admin/connections & /admin/revoke-all return 423 passkey_enrollment_required!
      const lockedDash = await app.fetch(
        new Request(`${publicOrigin}/admin`, {
          headers: { Cookie: `xeno_owner_session=${enrollOnlySession}` }
        })
      );
      expect(lockedDash.status).toBe(200);
      const lockedHtml = await lockedDash.text();
      expect(lockedHtml).toContain("Register Replacement Passkey");
      expect(lockedHtml).not.toContain("Revoke All Tokens");

      const lockedConns = await app.fetch(
        new Request(`${publicOrigin}/admin/connections`, {
          headers: { Cookie: `xeno_owner_session=${enrollOnlySession}` }
        })
      );
      expect(lockedConns.status).toBe(423);
      expect(((await lockedConns.json()) as { error: string }).error).toBe("passkey_enrollment_required");

      // CRITICAL ISOLATION PROOF: MCP client token + connected service STILL WORK untouched during/after reset!
      const mcpDuringReset = await app.fetch(
        new Request(`${publicOrigin}/mcp`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${preservedMcpToken}`,
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream"
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
        })
      );
      expect(mcpDuringReset.status).toBe(200);
      expect(await mcpDuringReset.text()).toContain("list_contacts");

      // Register replacement passkey -> atomically unlocks administration & shows preserved service!
      const replacement = await registerPasskeyOnApp(app, publicOrigin, enrollOnlySession, "Replacement Passkey");
      expect(replacement.status).toBe(201);
      expect((replacement.body as { unlockedFromReset: boolean }).unlockedFromReset).toBe(true);

      const unlockedConns = await app.fetch(
        new Request(`${publicOrigin}/admin/connections`, {
          headers: { Cookie: `xeno_owner_session=${enrollOnlySession}` }
        })
      );
      expect(unlockedConns.status).toBe(200);
      const connsJson = (await unlockedConns.json()) as { connections: Array<{ alias: string }> };
      expect(connsJson.connections.map((c) => c.alias)).toEqual(["crm_preserved"]);
    } finally {
      rmSync(dbDir, { recursive: true, force: true });
    }
  });

  it("passes Android Chrome WebAuthn wire-format audit (android-key >4KB x5c CBOR, DER ECDSA sig, synced signCount=0, platform-neutral UI) and runs 2FA + reset inside real Cloudflare workerd", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "xeno-p21-android-workerd-"));
    try {
      const cryptoProv = new WebCryptoProvider();
      const workerOrigin = "https://xeno-mcp.p21-workerd.workers.dev";
      const installerOrigin = "https://xeno-setup.p21-workerd.workers.dev";
      const rpId = new URL(workerOrigin).hostname;

      // 1. Android Chrome WebAuthn wire-format audit:
      //    - `android-key` attestationObject with 6KB x5c certificate chain (> old 4096-byte CBOR cap)
      //    - Google Password Manager synced passkey (`signCount = 0` on registration AND repeated assertions)
      //    - ASN.1 DER ECDSA signature encoding
      const regChallenge = cryptoProv.randomToken("", 32);
      const androidReg = await buildEs256Registration({
        rpId,
        origin: workerOrigin,
        challenge: regChallenge,
        signCount: 0,
        withAndroidKeyAttestationChainBytes: 6144
      });
      const verifiedReg = await verifyPasskeyRegistrationResponse({
        expectedChallenge: regChallenge,
        expectedOrigin: workerOrigin,
        expectedRpId: rpId,
        clientDataJSONB64u: androidReg.clientDataJSON,
        attestationObjectB64u: androidReg.attestationObject,
        ownerSessionActive: true,
        sameOriginAndCsrfOk: true,
        challengeValid: true,
        credentialIdUnique: true,
        underPasskeyLimit: true,
        recoveryPathPresent: true
      });
      expect(verifiedReg.signCount).toBe(0);

      const assertChallenge = cryptoProv.randomToken("", 32);
      const androidAssert = await buildEs256Assertion({
        rpId,
        origin: workerOrigin,
        challenge: assertChallenge,
        privateKey: androidReg.privateKey,
        signCount: 0,
        derEncodeSignature: true
      });
      const verifiedAssert = await verifyPasskeyAssertionResponse({
        expectedChallenge: assertChallenge,
        expectedOrigin: workerOrigin,
        expectedRpId: rpId,
        clientDataJSONB64u: androidAssert.clientDataJSON,
        authenticatorDataB64u: androidAssert.authenticatorData,
        signatureB64u: androidAssert.signature,
        storedCoseAlg: verifiedReg.coseAlg,
        storedPublicKeyJwk: verifiedReg.publicKeyJwk,
        storedSignCount: 0,
        ownerExists: true,
        passkeyMatchesOwner: true,
        sameOriginOk: true,
        challengeValid: true
      });
      expect(verifiedAssert.newSignCount).toBe(0);

      // 2. Real local Cloudflare workerd (Miniflare 5 + XenoLedgerDO SQLite) with Android Chrome UA,
      //    2FA Cloudflare OAuth + synced signCount=0 passkey + infra-authorized atomic reset!
      const handoffToken = cryptoProv.randomToken("xeno_ih_", 32);
      const handoffHash = await cryptoProv.sha256Hex(handoffToken);
      const resetToken = cryptoProv.randomToken("xeno_rst_", 32);
      const resetHash = await cryptoProv.sha256Hex(resetToken);

      const workerdEntry = `
        import prodWorker, { XenoLedgerDO } from ${JSON.stringify(join(rootDir, "src", "hosts", "cloudflare", "worker.ts"))};
        globalThis.fetch = async (input) => {
          const url = typeof input === "string" ? input : input.url;
          if (url === "https://dash.cloudflare.com/oauth2/token") {
            return new Response(JSON.stringify({ access_token: "wk_cf_tok_p21", token_type: "Bearer" }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/accounts/${PINNED_ACCOUNT}") {
            return new Response(JSON.stringify({ success: true, result: { id: "${PINNED_ACCOUNT}" } }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          if (url === "https://api.cloudflare.com/client/v4/user") {
            return new Response(JSON.stringify({ success: true, result: { id: "${ORIG_SUBJECT}" } }), { status: 200, headers: { "Content-Type": "application/json" } });
          }
          return new Response("blocked:" + url, { status: 500 });
        };
        export { XenoLedgerDO };
        export default prodWorker;
      `;
      const built = await esbuild({
        stdin: { contents: workerdEntry, resolveDir: rootDir, loader: "ts" },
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
            name: "xeno-p21-workerd",
            modules: true,
            script: built.outputFiles[0]!.text,
            compatibilityDate: "2026-01-15",
            compatibilityFlags: ["nodejs_compat"],
            durableObjects: { XENO_LEDGER: { className: "XenoLedgerDO", useSQLite: true } },
            bindings: {
              XENO_PUBLIC_ORIGIN: workerOrigin,
              XENO_INSTALLER_ORIGIN: installerOrigin,
              XENO_OWNER_MODE: "independent",
              XENO_ADMIN_CF_OAUTH_CLIENT_ID: "cf_pub_wk_p21",
              XENO_PINNED_CF_ACCOUNT_ID: PINNED_ACCOUNT,
              XENO_ADMIN_CF_OAUTH_SCOPES: "account-settings.read user-details.read",
              XENO_STORAGE_KEY: TEST_STORAGE_KEY,
              XENO_INSTALL_HANDOFF_HASH: handoffHash,
              XENO_ADMIN_RESET_TOKEN_HASH: resetHash
            },
            outboundService: () => {
              throw new Error("No external network allowed in workerd test");
            }
          }
        ]
      });
      mfOpts.enableDevRegistry = false;
      const mf = new Miniflare(mfOpts);
      await mf.ready;

      try {
        // Enroll independent owner with Android Chrome UA
        const s1 = await mf.dispatchFetch(`${workerOrigin}/admin/install/browser-handoff`, {
          method: "POST",
          headers: {
            Origin: installerOrigin,
            "User-Agent": ANDROID_CHROME_UA,
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({ handoff_token: handoffToken, owner_mode: "independent" }).toString()
        });
        expect(s1.status).toBe(200);
        const s1Csrf = /name="csrf_token" value="([^"]+)"/.exec(await s1.text())![1]!;
        const s1Cookie = extractCookies(s1.headers).get("xeno_form_bind")!;
        const s2 = await mf.dispatchFetch(`${workerOrigin}/admin/install/complete`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "User-Agent": ANDROID_CHROME_UA,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${s1Cookie}`
          },
          body: new URLSearchParams({ csrf_token: s1Csrf, owner_mode: "independent" }).toString()
        });
        expect(s2.status).toBe(200);
        const sess = extractCookies(s2.headers).get("xeno_owner_session")!;

        // Platform-neutral /admin with Android Chrome UA (no iPhone/Face ID-only wording!)
        const dashHtml = await (
          await mf.dispatchFetch(`${workerOrigin}/admin`, {
            headers: { "User-Agent": ANDROID_CHROME_UA, Cookie: `xeno_owner_session=${sess}` }
          })
        ).text();
        expect(dashHtml).toContain("Register Passkey");
        expect(dashHtml).not.toContain("Face ID");
        expect(dashHtml).not.toContain("iPhone");

        // Register Android synced passkey (signCount=0 + 6KB android-key x5c chain) on DO SQLite!
        const optR = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/register/options`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "User-Agent": ANDROID_CHROME_UA,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${sess}`
          },
          body: "{}"
        });
        expect(optR.status).toBe(200);
        const ch = ((await optR.json()) as { challenge: string }).challenge;
        const wkAndroidReg = await buildEs256Registration({
          rpId,
          origin: workerOrigin,
          challenge: ch,
          signCount: 0,
          withAndroidKeyAttestationChainBytes: 6144
        });
        const verR = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/register/verify`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "User-Agent": ANDROID_CHROME_UA,
            "Content-Type": "application/json",
            "X-Xeno-Control-Plane": "1",
            Cookie: `xeno_owner_session=${sess}`
          },
          body: JSON.stringify({
            challenge: ch,
            credentialId: wkAndroidReg.credentialId,
            clientDataJSON: wkAndroidReg.clientDataJSON,
            attestationObject: wkAndroidReg.attestationObject,
            label: "Pixel 9 Chrome"
          })
        });
        expect(verR.status).toBe(201);

        // Two-factor login on real workerd: Cloudflare OAuth -> passkey assertion (DER sig, signCount=0)
        const loginGet = await mf.dispatchFetch(`${workerOrigin}/admin/login`, {
          headers: { "User-Agent": ANDROID_CHROME_UA }
        });
        const loginHtml = await loginGet.text();
        expect(loginHtml).toContain("Continue with Cloudflare");
        expect(loginHtml).toContain("Sign in with Passkey");
        expect(loginHtml).not.toContain("Face ID");
        const oauthCsrf = /action="\/admin\/oauth\/start"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(loginHtml)![1]!;
        const fbCookie = extractCookies(loginGet.headers).get("xeno_form_bind")!;

        const oauthStart = await mf.dispatchFetch(`${workerOrigin}/admin/oauth/start`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${fbCookie}`
          },
          body: new URLSearchParams({ csrf_token: oauthCsrf, purpose: "login" }).toString()
        });
        expect(oauthStart.status).toBe(303);
        const oauthState = new URL(oauthStart.headers.get("location")!).searchParams.get("state")!;
        const oauthBind = extractCookies(oauthStart.headers).get("xeno_admin_cf_bind")!;
        const oauthCb = await mf.dispatchFetch(
          `${workerOrigin}/admin/oauth/callback?code=wk_c&state=${encodeURIComponent(oauthState)}`,
          { redirect: "manual", headers: { Cookie: `xeno_admin_cf_bind=${oauthBind}` } }
        );
        expect(oauthCb.status).toBe(303);
        const cfVerified = extractCookies(oauthCb.headers).get("xeno_admin_cf_verified")!;

        const lo = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/login/options`, {
          method: "POST",
          headers: { Origin: workerOrigin, "Content-Type": "application/json" },
          body: "{}"
        });
        const lch = ((await lo.json()) as { challenge: string }).challenge;
        const wkAssert = await buildEs256Assertion({
          rpId,
          origin: workerOrigin,
          challenge: lch,
          privateKey: wkAndroidReg.privateKey,
          signCount: 0,
          derEncodeSignature: true
        });
        const lv = await mf.dispatchFetch(`${workerOrigin}/admin/passkeys/login/verify`, {
          method: "POST",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/json",
            Cookie: `xeno_admin_cf_verified=${cfVerified}`
          },
          body: JSON.stringify({
            challenge: lch,
            credentialId: wkAndroidReg.credentialId,
            clientDataJSON: wkAssert.clientDataJSON,
            authenticatorData: wkAssert.authenticatorData,
            signature: wkAssert.signature
          })
        });
        expect(lv.status).toBe(200);
        expect(((await lv.json()) as { twoFactorVerified: boolean }).twoFactorVerified).toBe(true);

        // Infrastructure-authorized reset on real workerd (requires BOTH fresh Cloudflare OAuth + reset token!)
        const rstGet = await mf.dispatchFetch(`${workerOrigin}/admin/reset`);
        const rstHtml = await rstGet.text();
        const rstOAuthCsrf = /action="\/admin\/oauth\/start"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(rstHtml)![1]!;
        const rstFormCsrf = /action="\/admin\/reset"[\s\S]*?name="csrf_token" value="([^"]+)"/.exec(rstHtml)![1]!;
        const rstFb = extractCookies(rstGet.headers).get("xeno_form_bind")!;

        const rstStart = await mf.dispatchFetch(`${workerOrigin}/admin/oauth/start`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${rstFb}`
          },
          body: new URLSearchParams({ csrf_token: rstOAuthCsrf, purpose: "reset" }).toString()
        });
        const rstState = new URL(rstStart.headers.get("location")!).searchParams.get("state")!;
        const rstBind = extractCookies(rstStart.headers).get("xeno_admin_cf_bind")!;
        const rstCb = await mf.dispatchFetch(
          `${workerOrigin}/admin/oauth/callback?code=wk_rst_c&state=${encodeURIComponent(rstState)}`,
          { redirect: "manual", headers: { Cookie: `xeno_admin_cf_bind=${rstBind}` } }
        );
        expect(rstCb.status).toBe(303);
        const rstCfVerified = extractCookies(rstCb.headers).get("xeno_admin_cf_verified")!;

        const rstPost = await mf.dispatchFetch(`${workerOrigin}/admin/reset`, {
          method: "POST",
          redirect: "manual",
          headers: {
            Origin: workerOrigin,
            "Content-Type": "application/x-www-form-urlencoded",
            Cookie: `xeno_form_bind=${rstFb}; xeno_admin_cf_verified=${rstCfVerified}`
          },
          body: new URLSearchParams({
            csrf_token: rstFormCsrf,
            confirm_reset: "1",
            reset_token: resetToken
          }).toString()
        });
        expect(rstPost.status).toBe(303);
        const enrollSess = extractCookies(rstPost.headers).get("xeno_owner_session")!;
        const locked = await mf.dispatchFetch(`${workerOrigin}/admin`, {
          headers: { Cookie: `xeno_owner_session=${enrollSess}` }
        });
        expect(await locked.text()).toContain("Register Replacement Passkey");
      } finally {
        await mf.dispose();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, 30_000);
});
